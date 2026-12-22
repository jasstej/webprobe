"""Shared typed data shapes + enums for webprobe (architecture contract §2).

Stdlib only — zero project imports. All dataclasses are frozen with slots
unless the contract specifies otherwise. Every public symbol is fully typed.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import IntEnum, StrEnum
from pathlib import Path
from typing import Final, Literal

# ---- enums ----

type RunMode = Literal["safe", "full"]
type StageName = Literal[
    "status",
    "techdetect",
    "exposure",
    "cve",
    "crawl",
    "audit",
    "xss",
    "sqli",
    "lfi",
    "cmdinj",
]


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Classification(StrEnum):
    LIVE = "LIVE"
    REDIRECT = "REDIRECT"
    DOWN = "DOWN"
    TIMEOUT = "TIMEOUT"
    BLOCKED = "BLOCKED"
    ERROR = "ERROR"  # ERROR per ADR-019


class TechCategory(StrEnum):
    SERVER = "server"
    LANGUAGE = "language"
    CMS = "cms"
    FRAMEWORK = "framework"
    JS_LIB = "js_lib"
    CDN_WAF = "cdn_waf"
    ANALYTICS = "analytics"
    PANEL = "panel"
    CACHING = "caching"
    MISC = "misc"


class FindingCategory(StrEnum):
    XSS_REFLECTED = "xss_reflected"
    XSS_STORED = "xss_stored"
    SQLI_ERROR = "sqli_error"
    SQLI_BOOLEAN = "sqli_boolean"
    SQLI_TIME = "sqli_time"
    SQLI_UNION = "sqli_union"
    LFI = "lfi"
    CMD_INJECTION = "cmd_injection"
    OPEN_REDIRECT = "open_redirect"
    EXPOSED_PATH = "exposed_path"
    INFO_LEAK = "info_leak"
    HEADER_MISSING = "header_missing"
    COOKIE_FLAGS = "cookie_flags"
    CORS = "cors"
    SSL = "ssl"
    WAF_DETECTED = "waf_detected"  # informational finding, severity INFO
    RATE_LIMITED = "rate_limited"  # reserved, unused in v0.1


class FetchError(StrEnum):
    DNS = "dns"
    CONN = "conn"
    TIMEOUT = "timeout"
    TLS = "tls"
    TOO_MANY_REDIRECTS = "too_many_redirects"
    OFF_ORIGIN = "off_origin"
    OTHER = "other"


class OriginPolicy(StrEnum):
    ANY = "any"
    SAME_ORIGIN = "same_origin"


class ExitCode(IntEnum):
    OK = 0
    FINDINGS = 1
    USAGE = 2
    FAILURE = 3


# Severity ranking for report ordering (severity desc, then stage order).
# Design-owned taxonomy lives in spec §9; this rank only orders display.
SEVERITY_RANK: Final[Mapping[Severity, int]] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


# ---- input ----


@dataclass(frozen=True, slots=True)
class Target:
    raw: str  # exactly as the user supplied it
    scheme: str | None  # None → try "https" then "http" (spec §1)
    host: str  # lowercased, no port
    port: int | None  # explicit port preserved; None → scheme default
    path: str  # "" allowed; "/" on fetch
    query: str  # without leading "?"; "" if absent
    fragment: str  # kept for display/PoC; never sent on the wire

    @property
    def authority(self) -> str:
        """ "host" or "host:port"."""
        return f"{self.host}:{self.port}" if self.port is not None else self.host

    def url(self, scheme: str) -> str:
        """scheme://authority/path[?query] — fragment is never sent on the wire."""
        path = self.path if self.path else "/"
        base = f"{scheme}://{self.authority}{path}"
        return f"{base}?{self.query}" if self.query else base


# ---- fetch layer (produced by fetcher.py, consumed everywhere) ----


@dataclass(frozen=True, slots=True)
class RedirectHop:
    url: str
    status_code: int


@dataclass(frozen=True, slots=True)
class FetchResult:
    request_url: str
    final_url: str
    status_code: int | None  # None when transport failed before a response
    headers: Mapping[str, str]  # lowercased keys, last-wins on duplicates
    body: bytes  # raw bytes (decoding deferred to consumers)
    ttfb_ms: float  # request sent → response headers
    total_ms: float  # request sent → body fully read
    hops: tuple[RedirectHop, ...]  # every followed hop (cap 10, ADR-006)
    error: FetchError | None
    error_detail: str | None  # exception text, truncated

    @property
    def ok(self) -> bool:
        """True when a response arrived without a transport/redirect error."""
        return self.error is None and self.status_code is not None


# ---- stage: status ----


@dataclass(frozen=True, slots=True)
class StatusResult:
    classification: Classification
    final_url: str
    final_status: int | None
    hops: tuple[RedirectHop, ...]
    ttfb_ms: float | None
    total_ms: float | None
    title: str | None
    server: str | None
    x_powered_by: str | None
    content_length: str | None  # raw header value, not parsed
    content_type: str | None
    ip: str | None  # first resolved address, asyncio.getaddrinfo
    schemes_attempted: tuple[str, ...]  # e.g. ("https", "http")
    note: str | None  # e.g. "redirect cap exceeded at hop 10"


# ---- stage: techdetect ----


@dataclass(frozen=True, slots=True)
class TechMatch:
    product: str  # canonical name, e.g. "nginx"
    version: str | None  # None → CVE check skipped (spec §4)
    category: TechCategory
    source: Literal["header", "cookie", "body", "path", "hash"]
    evidence: str  # matched header/line/hash, truncated to 200 chars
    rule_id: str  # stable id from data/fingerprints.py


@dataclass(frozen=True, slots=True)
class TechResult:  # StageResult payload for techdetect
    matches: tuple[TechMatch, ...]
    favicon_hash: str | None  # decimal mmh3 string, or None if no favicon


# ---- stage: cve ----


@dataclass(frozen=True, slots=True)
class CveFinding:
    cve_id: str  # "CVE-YYYY-NNNNN"
    severity: str  # "CRITICAL"|"HIGH"|"MEDIUM"|"LOW"|"NONE" (CVSS-based)
    cvss: float | None
    summary: str
    source: Literal["osv", "nvd"]
    product: str
    version: str | None
    url: str | None  # advisory/reference URL


@dataclass(frozen=True, slots=True)
class CveResult:  # StageResult payload for cve
    cves: tuple[CveFinding, ...]
    versionless: tuple[str, ...]  # "product — version unknown, CVE check skipped"
    lookup_error: str | None  # never rendered as "no vulnerabilities" (apis.md)


# ---- stage: crawl ----


@dataclass(frozen=True, slots=True)
class CrawlPage:
    url: str  # canonicalized
    depth: int  # root = 0
    status_code: int | None
    title: str | None
    content_type: str | None
    link_count: int
    param_count: int


@dataclass(frozen=True, slots=True)
class ParamRef:
    url: str
    method: Literal["GET", "POST"]
    name: str


@dataclass(frozen=True, slots=True)
class CrawlResult:  # StageResult payload for crawl
    pages: tuple[CrawlPage, ...]
    params: tuple[ParamRef, ...]
    truncated_pages: bool  # hit --max-pages
    truncated_params: bool  # hit --max-params (count = unique url+method+name)
    skipped_external: int  # off-origin links seen, not followed (ADR-006)


# ---- findings ----


@dataclass(frozen=True, slots=True)
class Finding:
    id: str  # stable slug: "<category>:<method>:<url>#<param|''>"
    stage: StageName
    severity: Severity
    category: FindingCategory
    title: str  # short human sentence, no target data required
    url: str
    method: Literal["GET", "POST"]
    param: str | None
    payload: str | None  # exact payload sent, None for read-only findings
    context: str | None  # XSS context / header name / field, stage-specific
    evidence: str  # proof snippet, truncated to 500 chars
    poc: str  # copy-paste PoC URL or request line
    notes: str | None


def finding_id(
    category: FindingCategory | str,
    method: Literal["GET", "POST"],
    url: str,
    param: str | None,
) -> str:
    """Stable finding slug: ``<category>:<method>:<url>#<param|''>``."""
    return f"{category}:{method}:{url}#{param or ''}"


@dataclass(frozen=True, slots=True)
class CleanupEntry:
    marker: str  # "XSSTEST_<epoch>_<rand>"
    url: str
    field: str
    method: Literal["GET", "POST"]
    status: Literal["cleaned", "needs_manual"]
    detail: str


# ---- audit trail (OWASP A09) ----


@dataclass(frozen=True, slots=True)
class AuditRecord:
    ts: str  # ISO-8601 UTC
    stage: StageName  # set via contextvar by pipeline (architecture §3)
    method: Literal["GET", "POST"]
    url: str  # full URL incl. query (payload visible in query)
    param: str | None  # injected field name, if any
    payload: str | None  # exact injected value, None for plain requests
    body: str | None  # serialized POST body (truncated 500), None for GET
    status: int | None  # response status, None on transport error
    error: str | None
    response_snippet: str  # first 500 chars of body, control chars stripped


class AuditLog:
    """Mutable audit container; ``record`` is asyncio-safe (single-threaded)."""

    __slots__ = ("_records",)

    def __init__(self) -> None:
        self._records: list[AuditRecord] = []

    def record(self, rec: AuditRecord) -> None:
        self._records.append(rec)

    @property
    def records(self) -> tuple[AuditRecord, ...]:
        return tuple(self._records)


# ---- stage contract ----


@dataclass
class PriorResults:  # upstream outputs, filled by pipeline between stages
    primary: FetchResult | None = None  # the single primary fetch (ADR-012)
    status: StatusResult | None = None
    tech: tuple[TechMatch, ...] = ()
    cves: tuple[CveFinding, ...] = ()
    crawl: CrawlResult | None = None


@dataclass
class StageContext:  # per-target shared run state (no config/fetcher —
    prior: PriorResults  # those are constructor-injected, architecture §3)


@dataclass(frozen=True, slots=True)
class ProbeResult:  # payload for exposure/audit/xss/sqli/lfi/cmdinj
    notes: tuple[str, ...]  # e.g. "WAF present, results may be inconclusive"
    untested: tuple[str, ...]  # "POST url#field — skipped, needs --post" (ADR-018b)


type StagePayload = StatusResult | TechResult | CveResult | CrawlResult | ProbeResult | None


@dataclass(frozen=True, slots=True)
class StageResult:
    stage: StageName
    ok: bool  # False → error is why (target down, lookup failed…)
    error: str | None
    findings: tuple[Finding, ...]
    cleanup: tuple[CleanupEntry, ...]  # non-empty only from xss (ADR-005)
    payload: StagePayload
    duration_ms: float


# ---- run configuration & report ----


@dataclass(frozen=True, slots=True)
class RunConfig:
    mode: RunMode
    timeout: float = 10.0
    threads: int = 10  # global async request concurrency (ADR-018e)
    crawl_depth: int = 5
    max_pages: int = 300
    max_params: int = 1000
    time_based: bool = True  # --no-time-based turns off sqli-time + cmdinj
    allow_post: bool = False  # --post
    allow_prod: bool = False
    unsafe_destructive: bool = False  # parsed + banner only; no payload data (ADR-004)
    cve_only: bool = False
    disabled: frozenset[StageName] = frozenset()  # from --no-xss/--no-sqli/--no-cve/--no-crawl
    out_dir: Path = Path("reports/out")
    user_agent: str = "webprobe/<version>"
    boolean_length_delta: float = 0.10  # spec §7 defaults, RunConfig-only (ADR-018d)
    boolean_similarity: float = 0.90


@dataclass(frozen=True, slots=True)
class TargetReport:
    target: Target
    status: StatusResult | None
    tech: tuple[TechMatch, ...]
    cves: tuple[CveFinding, ...]
    crawl: CrawlResult | None
    stages: tuple[StageResult, ...]  # in execution order
    findings: tuple[Finding, ...]  # flattened, severity desc then stage order
    cleanup: tuple[CleanupEntry, ...]
    skipped: tuple[tuple[StageName, str], ...]  # (stage, reason)


@dataclass(frozen=True, slots=True)
class Report:
    tool: Literal["webprobe"]
    version: str  # from webprobe.__version__
    mode: RunMode
    started_at: str  # ISO-8601 UTC
    finished_at: str
    config: RunConfig
    targets: tuple[TargetReport, ...]
    audit: tuple[AuditRecord, ...]  # every request made, in order (A09)
    exit_code: ExitCode
