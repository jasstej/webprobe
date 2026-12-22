# webprobe — Architecture (buildable design)

Status: authored by Architecture role, 2026-12-22. Development implements **exactly** this
contract. Deviations require a new ADR in `DECISIONS.md` before code lands.

Behavior source of truth: `references/spec.md`. Standards: `AGENTS.md`. Process: `WORKFLOWS.md` §2.
All design choices below cite their ADR (`DECISIONS.md`).

Stack constraint (ADR-001): Python 3.14, `httpx[http2]` async, `beautifulsoup4`+`lxml`. **No new
dependencies** — everything else uses the stdlib (`json`, `html`, `re`, `difflib`, `ipaddress`,
`ssl`, `socket`, `base64`, `asyncio`, `pathlib`, `enum`, `dataclasses`, `typing`).

---

## 1. Module list

One pipeline stage per module (SOLID-S). Payloads/fingerprints/signatures are pure data (SOLID-O,
ADR-010/016). Constructor injection everywhere; only `fetcher.py` constructs `httpx.AsyncClient`.

| # | Module | Responsibility (one line) |
|---|---|---|
| 1 | `webprobe/models.py` | All shared typed data shapes + enums (below) — stdlib only, zero project imports. |
| 2 | `webprobe/fetcher.py` | Sole `httpx.AsyncClient` owner: async GET/POST-form/POST-JSON, manual redirects (cap 10, hop recording, origin policy), global `--threads` semaphore, timeout, UA, and **audit logging of every request** (A09). |
| 3 | `webprobe/pipeline.py` | Stage ordering, mode gating (`enabled_stages()`), skip rules, prod-guard hook, per-target `StageContext` wiring, `Report` assembly. |
| 4 | `webprobe/status.py` | Stage: primary fetch with dual-scheme fallback, redirect-chain recording, classification LIVE/REDIRECT/DOWN/TIMEOUT/BLOCKED/ERROR (ADR-019), TTFB/total latency, title, `Server`/`X-Powered-By`, content-length/type, IP resolution. |
| 5 | `webprobe/techdetect.py` | Stage: fingerprint matching over headers/cookies/body/path/favicon-hash → `TechMatch` list (rules imported from `data/fingerprints.py`). |
| 6 | `webprobe/exposure.py` | Stage (both modes, ADR-015): read-only path-existence probes (`EXPOSED` findings) + info-leak content scan (stack traces, comments, API-key shapes, `Server` disclosure) → findings. |
| 7 | `webprobe/cve.py` | Stage: OSV-batch primary → NVD keyword fallback (ADR-008), product+version relevance filter, dedupe by CVE id, `version unknown — CVE check skipped` list. |
| 8 | `webprobe/osv_client.py` | OSV `POST /v1/querybatch` client (via injected `Fetcher`), in-memory per-run cache. |
| 9 | `webprobe/nvd_client.py` | NVD CVE 2.0 keyword client (via injected `Fetcher`) owning the **mandatory ≤5 req/30 s sliding-window limiter** (ADR-008) + response cache. |
| 10 | `webprobe/crawl.py` | Stage: breadth-first, depth-tagged, same-origin crawl (ADR-006): canonicalize + dedupe, caps 300 pages / 1000 params, redirect cap 10, every request logged. |
| 11 | `webprobe/extract.py` | Pure parsing (bs4 + regex, no network): links, forms (GET+POST, all fields), URL params, JS-discovered endpoints, common param patterns. Shared by crawl/xss/sqli. |
| 12 | `webprobe/audit.py` | Stage (both modes): security headers, cookie flags, CORS probes, open-redirect param check → findings. Uses `sslprobe.py` for TLS. |
| 13 | `webprobe/sslprobe.py` | Helper (not a stage): stdlib `ssl`/`socket` handshake in `asyncio.to_thread` — cert expiry, negotiated protocol, chain flags (ADR-014). |
| 14 | `webprobe/xss.py` | Stage (full): reflected XSS (marker → reflection → encoding → context classify) + stored XSS markers, persistence check, auto-cleanup of own markers, `NEEDS_MANUAL_CLEANUP` entries (ADR-005). |
| 15 | `webprobe/sqli.py` | Stage (full): error/boolean/time/UNION detection + WAF-present flag (never silently passes) (ADR-004: no destructive payloads). |
| 16 | `webprobe/lfi.py` | Stage (full): benign `../` reads + encoded/null-byte variants, `/etc/passwd` marker match. |
| 17 | `webprobe/cmdinj.py` | Stage (full, time-based only): `sleep`-based timing confirmation; skipped with reason when `--no-time-based` (ADR-018c). |
| 18 | `webprobe/hashutil.py` | Pure-Python MurmurHash3 x86_32 for favicon hashing — no `mmh3` dependency (ADR-017). |
| 19 | `webprobe/cli.py` | argparse, targets-file parsing, `Target` normalization, mode/flag validation, prod-guard interaction (ADR-013), exit codes, invokes pipeline + writers. |
| 20 | `webprobe/__main__.py` | `python -m webprobe` → `cli.main()`. |
| 21 | `webprobe/report/__init__.py` | `write_all(report, out_dir)` — dispatch to the three writers; output path constrained under `reports/` (A08). |
| 22 | `webprobe/report/terminal.py` | Colored terminal writer: per-target table + findings summary + cleanup reminders; sanitizes control chars from target-derived strings (CWE-150). |
| 23 | `webprobe/report/json_writer.py` | `report.json`: full machine-readable report incl. audit trail, mode, timestamps, version (A09). |
| 24 | `webprobe/report/html_writer.py` | Self-contained `report.html`: inline CSS, `<details>` PoC expansion, a11y per checklist; **single HTML-escaping choke point** (A03, §7 below). |
| 25 | `webprobe/data/fingerprints.py` | ~120 fingerprint rules as data (ADR-010/016). |
| 26 | `webprobe/data/payloads.py` | XSS/SQLi/LFI/cmd-injection payload classes + stored marker template + open-redirect probe origin as data (ADR-004/005/016). |
| 27 | `webprobe/data/signatures.py` | SQLi error signatures (~50), WAF/BLOCKED signatures, info-leak regexes, JS-endpoint patterns, common param patterns as data (ADR-016). |
| 28 | `webprobe/data/exposure_paths.py` | Probe paths + expected-body matchers + backup variants (`.bak`, `~`, `.swp`, `.old`) as data (ADR-016). |

Stage modules (4–17) are stateless during `run()` — all per-run state lives in injected
dependencies (fetcher/audit/clients) or per-target `StageContext` (ADR-012), so one stage instance
may serve concurrently many targets.

## 2. Data shapes (mypy-strict — Development implements exactly these)

All dataclasses: `@dataclass(frozen=True, slots=True)` unless noted. Enums are `enum.StrEnum`
except `ExitCode` (`enum.IntEnum`). `models.py` imports stdlib only.

```python
# ---- enums ----
RunMode = Literal["safe", "full"]
StageName = Literal[
    "status", "techdetect", "exposure", "cve", "crawl", "audit", "xss", "sqli", "lfi", "cmdinj"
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
    def authority(self) -> str: ...  # "host" or "host:port"
    def url(self, scheme: str) -> str: ...  # scheme://authority/path[?query]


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
    def ok(self) -> bool: ...  # error is None and status_code is not None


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
    stage: StageName  # set via contextvar by pipeline (§7)
    method: Literal["GET", "POST"]
    url: str  # full URL incl. query (payload visible in query)
    param: str | None  # injected field name, if any
    payload: str | None  # exact injected value, None for plain requests
    body: str | None  # serialized POST body (truncated 500), None for GET
    status: int | None  # response status, None on transport error
    error: str | None
    response_snippet: str  # first 500 chars of body, control chars stripped


class AuditLog:  # mutable container; append is asyncio-safe (GIL)
    def record(self, rec: AuditRecord) -> None: ...
    @property
    def records(self) -> tuple[AuditRecord, ...]: ...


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
    prior: PriorResults  # those are constructor-injected, §3)


StagePayload = StatusResult | TechResult | CveResult | CrawlResult | ProbeResult | None


@dataclass(frozen=True, slots=True)
class ProbeResult:  # payload for exposure/audit/xss/sqli/lfi/cmdinj
    notes: tuple[str, ...]  # e.g. "WAF present, results may be inconclusive"
    untested: tuple[str, ...]  # "POST url#field — skipped, needs --post" (ADR-018b)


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
```

`report.json` top-level keys map 1:1 to `Report` fields (explicit `to_dict()` functions in
`json_writer.py` — no serialization framework, no `Any` leakage; `mypy --strict` clean).

## 3. Interfaces: Fetcher protocol and stage contract

```python
# fetcher.py — the ONLY module allowed to construct httpx.AsyncClient (AGENTS.md, DIP)
class Fetcher(Protocol):
    async def get(
        self,
        url: str,
        *,
        origin_policy: OriginPolicy = OriginPolicy.ANY,
        max_redirects: int = 10,
        param: str | None = None,   # audit metadata (ADR-020, A09): injected field name
        payload: str | None = None, # exact injected value; None for plain requests
        body: str | None = None,    # serialized POST body for audit; None for GET
    ) -> FetchResult: ...

    async def post_form(
        self,
        url: str,
        data: Mapping[str, str],
        *,
        origin_policy: OriginPolicy = OriginPolicy.ANY,
        max_redirects: int = 10,
        param: str | None = None,
        payload: str | None = None,
        body: str | None = None,
    ) -> FetchResult: ...

    async def post_json(
        self,
        url: str,
        payload: Mapping[str, object],
        *,
        max_redirects: int = 10,
        param: str | None = None,
        payload_audit: str | None = None,  # ADR-020: named to avoid shadowing the body param
        body: str | None = None,
    ) -> FetchResult: ...

# ADR-020 (2026-12-22): audit-metadata params default to None — M1 behavior byte-identical.
# Every request threads them into its AuditRecord so payload stages satisfy A09.
# The status stage writes ctx.prior.primary as its first action (ADR-012 channel).


class HttpClientFetcher:  # concrete, constructed once per run
    def __init__(
        self,
        *,
        audit: AuditLog,
        timeout: float,
        concurrency: int,  # → asyncio.Semaphore
        user_agent: str,
        transport: httpx.AsyncBaseTransport | None = None,  # test injection (MockTransport)
    ) -> None: ...

    # implements Fetcher
```

Behavioural requirements of the concrete fetcher (all tested):

- `follow_redirects=False`; manual loop: record every `RedirectHop`, resolve `Location`
  (absolute or relative), stop at `max_redirects` → `FetchError.TOO_MANY_REDIRECTS` with hops
  preserved; `OriginPolicy.SAME_ORIGIN` stops *before* following an off-origin hop →
  `FetchError.OFF_ORIGIN`, off-origin URL recorded as `final_url` (ADR-006).
- Global `asyncio.Semaphore(concurrency)` around every request (ADR-012 / ADR-018e).
- TTFB/total measured manually around `client.send(..., stream=True)` + `await response.aread()`.
- Transport exceptions mapped to `FetchError` (`dns`/`conn`/`timeout`/`tls`/`other`).
- **Every** completed request appends one `AuditRecord` (A09) — stage attribution read from the
  `CURRENT_STAGE` contextvar set by `pipeline.py` (§7).
- Response bodies are *not* size-capped here; consumers truncate what they store (crawl scans
  streaming, keeps no body; snippets truncated to 500 chars at audit time).

```python
# stage contract — every stage module exposes this (Liskov, AGENTS.md SOLID-L)
class Stage(Protocol):
    name: StageName

    async def run(self, target: Target, ctx: StageContext) -> StageResult: ...


# canonical shape of a stage module (constructor injection; no httpx, no globals):
class XssStage:
    name: StageName = "xss"

    def __init__(self, fetcher: Fetcher, config: RunConfig) -> None: ...
    async def run(self, target: Target, ctx: StageContext) -> StageResult: ...
```

Rules:

- Stages never import `httpx` — only `Fetcher` (interface segregation, AGENTS.md).
- Stages never mutate `self` inside `run()` — instances are shared across concurrent targets.
- Stage-local timing: `time.monotonic()` delta → `StageResult.duration_ms`.
- `cve.py` additionally receives `osv_client`/`nvd_client` (constructor-injected, themselves
  `Fetcher`-based). Clients are constructed **once per run** so the NVD 5 req/30 s window and
  OSV/NVD caches are global (ADR-008).

## 4. Pipeline: order, mode gating, skip rules

`pipeline.enabled_stages(config: RunConfig) -> tuple[StageName, ...]` is a pure function
(the single place mode gating lives — unit-tested exhaustively):

| Stage | `safe` | `full` | extra gates |
|---|---|---|---|
| `status` | ✓ | ✓ | always first |
| `techdetect` | ✓ | ✓ | needs `prior.primary` |
| `exposure` | ✓ | ✓ | ADR-015 (read-only, both modes) |
| `cve` | ✓ | ✓ | `--no-cve` off; skipped when no tech matches |
| `crawl` | ✓ | ✓ | `--no-crawl` off; not with `--cve-only` |
| `audit` | ✓ | ✓ | needs `prior.primary` |
| `xss` | ✗ | ✓ | `--no-xss` off; prod-guard passed |
| `sqli` | ✗ | ✓ | `--no-sqli` off; prod-guard passed |
| `lfi` | ✗ | ✓ | prod-guard passed |
| `cmdinj` | ✗ | ✓ | prod-guard passed **and** `config.time_based` (else skipped with reason, ADR-018c) |

- **`--cve-only`** → only `status`, `techdetect`, `cve` (ADR-012). Combined with `--no-cve` →
  usage error, exit 2.
- **Skip rules** (ADR-012): if status classifies `DOWN` or `TIMEOUT` for a scheme attempt set,
  all remaining stages for that target are skipped and recorded in `TargetReport.skipped`
  ("target unreachable"). `BLOCKED` and `ERROR` do **not** short-circuit — later stages run and
  may report WAF/blocked evidence.
- **Unregistered stages** (contract amended 2026-12-22, QA M1 finding 2): a stage in the enabled
  set with no registered factory is recorded in `TargetReport.skipped` as
  `"stage not implemented (no factory registered)"` — never silently dropped. If zero stages
  execute for every target, the CLI prints a stderr warning; exit semantics unchanged.
- **Prod-guard** (ADR-013): in `full` mode, after `status`, before the first payload stage:
  if target is prod-looking (`final_status` 2xx **and** `ip` passes `ipaddress.ip_address(ip)
  .is_global` **and** host is not `localhost`/`*.local`) and `--allow-prod` absent → prompt on
  TTY (default **N**); non-TTY → print message, exit 2. Denial stops the whole run.
- **Scheme fallback** (spec §2): `Target.scheme is None` → try `https`, then `http` on transport
  failure; explicit scheme that fails → still try the other scheme; keep best result by
  preference success(2xx) > blocked > error, prefer https among equals; record both in
  `schemes_attempted`.
- **Target concurrency**: `asyncio.gather` over targets, each with its own `StageContext`;
  shared across all: one `HttpClientFetcher` (semaphore), one `AuditLog`, one OSV/NVD client
  pair, one `CURRENT_STAGE` contextvar scope per stage (ADR-012).

## 5. Data-flow diagram (text)

```
targets (-t file / CLI args)
   │  cli.py: parse lines (# comments), normalize → tuple[Target]
   │          build RunConfig, validate (-o under reports/, flag conflicts → exit 2)
   ▼
pipeline.run_all(targets, config)
   │
   ├── HttpClientFetcher ──────────────────────────────── single instance per run
   │     · httpx.AsyncClient (ONLY construction site), HTTP/2, UA, timeout
   │     · manual redirects: cap 10, hops recorded, origin policy
   │     · Semaphore(config.threads) global concurrency
   │     · every request → AuditLog.record(AuditRecord)          [OWASP A09]
   ├── osv_client + nvd_client (Fetcher-injected; NVD ≤5 req/30s window, ADR-008)
   │
   └── for each target (concurrent; StageContext{prior} fresh per target):
         │
         ▼
      [status]  primary GET (+scheme fallback) ──► StatusResult + prior.primary (FetchResult)
         │  classification per ADR-019
         ├─ DOWN/TIMEOUT ──► skip remaining stages (recorded) ──► next target
         ▼
      [full only] prod-guard check (ADR-013) ── deny (non-TTY) ──► exit 2
         ▼
      [techdetect]  prior.primary headers/cookies/body/path + favicon fetch (same-origin,
         │           hashutil mmh3, ADR-017) ──► TechResult → prior.tech
         ▼
      [exposure]    GET data/exposure_paths.py paths (non-404 + body match → EXPOSED)
         │           + info-leak scan over primary & probe bodies ──► Findings   (safe+full)
         ▼
      [cve]         prior.tech with version → OSV querybatch → NVD keyword (throttled)
         │           version-relevance filter, dedupe by CVE id ──► CveResult → prior.cves
         ▼
      [crawl]       BFS, depth-tagged, SAME_ORIGIN, canonicalize+dedupe,
         │           caps 300 pages/1000 params, redirect cap 10, extract via extract.py
         │           ──► CrawlResult → prior.crawl (surface for payload stages)
         ▼
      [audit]       headers/cookie flags/CORS/open-redirect findings; sslprobe handshake
         │           (stdlib, ADR-014) ──► Findings                             (safe+full)
         │
         ├────────── SAFE MODE ENDS HERE ───────────┐
         ▼ full only                                │
      [xss]  reflected (marker→reflection→encoding→context) + stored markers,
      [sqli] error/boolean/time/UNION + WAF flag    │ surface = prior.crawl.params
      [lfi]  benign ../ reads                       │ (+ prior.primary URL params;
      [cmdinj] sleep timing (needs time_based)      │  POST needs --post, ADR-018b)
         │                                          │
         └──────────────────────────────────────────┘
         ▼
   assemble Report{targets' StageResults, audit, cleanup, exit_code (ADR-013)}
         ▼
   report.write_all(report, out_dir)                # out_dir constrained under reports/ (A08)
     ├─ terminal.py  → stdout (ANSI colors, control-char sanitized)
     ├─ json_writer  → <out>/report.json  (audit trail, mode, timestamps, version)
     └─ html_writer  → <out>/report.html  (self-contained; escaping via _e() only, §7)
         ▼
   exit code: 0 clean · 1 findings · 2 usage/config · 3 runtime failure (ADR-013)
```

## 6. Cross-cutting rules (binding on Development)

1. **HTML escaping choke point (OWASP A03)**: all interpolation in `report/html_writer.py`
   goes through a module-private `_e(value: str) -> str` = `html.escape(value, quote=True)`.
   No variable may appear in a template string without `_e(...)` — static markup only otherwise.
   Evidence, titles, headers, payloads, URLs, PoC strings are all target-controlled → all `_e`d.
   Enforced by QA fixture test (checklist A03: `<script>` in title/param renders inert).
2. **Terminal sanitization**: `report/terminal.py` strips C0/C1 control chars (except none are
   needed) and neutralizes `ESC` from any target-derived string before printing (CWE-150).
   JSON escaping is stdlib `json` by construction.
3. **Audit trail (A09)**: the fetcher is the single choke point — a request that is not logged
   cannot be sent, because stages have no other HTTP path. `report.json` embeds the full
   `audit` array. Payload-bearing requests additionally set `param`/`payload`/`body`.
4. **Caps (ADR-006)**: redirect cap 10 enforced in fetcher; crawl same-origin enforced by
   `OriginPolicy.SAME_ORIGIN` on crawl fetches (root origin = `prior.primary.final_url`
   origin); page/param caps enforced in `crawl.py` with `truncated_*` flags; crawl is GET-only
   (read-only recon) — form *submission* happens only in xss/sqli with `--post`.
5. **NVD throttle (ADR-008)**: sliding-window limiter inside `nvd_client.py`
   (5 requests / 30 s, injectable `clock: Callable[[], float]` for tests); OSV batch calls
   serialized. API failure → `CveResult.lookup_error` set, rendered as
   "CVE lookup failed: <reason>" — never "no vulnerabilities" (apis.md).
6. **Payload safety (ADR-004)**: destructive SQL absent from `data/payloads.py` entirely
   (QA greps it). `--unsafe-destructive` is parsed, prints the warning banner, and is recorded
   in `RunConfig` — **no destructive payload data ships in v0.1** (spec §11 non-goal; deferred
   per ADR-004). No `eval`/`exec`/`shell=True`/f-string SQL anywhere (bandit + grep gate).
7. **No third-party contact beyond targets + OSV/NVD**: open-redirect probe uses
   `https://webprobe.invalid/` (RFC 2606 `.invalid`, never resolves); favicon fetch restricted
   to same-origin (skip cross-origin icon with a note); no other outbound hosts.
8. **Report paths (A08)**: writers only write under `<cwd>/reports/…`; `cli.py` rejects `-o`
   resolving outside `reports/` with exit 2. `reports/` is git-ignored (verified `.gitignore`).
9. **Time-based confirmation**: SQLi time finding requires `payload_time > 3 × baseline` **and**
   `payload_time > 4 s` (spec §7 wording, both conditions); baseline = median of 3 measured
   GETs. Boolean differential: length delta > 10% **or** `difflib.SequenceMatcher` ratio <
   0.90 → different (spec §7).
10. **Stored XSS writable fields** (ADR-018a): `text|search|email|url|tel` inputs, `<textarea>`,
    `<select>` — not password/file/hidden/button/checkbox/radio. Marker `XSSTEST_<epoch>_<rand>`;
    cleanup only ever targets its own marker (ADR-005).

## 7. Spec → module traceability (handoff checklist)

| Spec § | Behavior | Module(s) | ADR |
|---|---|---|---|
| 1 | Input file/args, normalization, scheme fallback | `cli.py` (`parse_targets`), `models.Target` | — |
| 1 | no-scheme → https then http, lowercase host, port preserved | `status.py` + `models.Target.url()` | — |
| 2 | GET, redirects cap 10, every hop recorded | `fetcher.py` | 006 |
| 2 | status/title/headers/latency/IP recording | `status.py` | — |
| 2 | classification incl. gap fill (4xx, cap-hit) | `status.py` | **019** |
| 2 | both-schemes attempt + best result + note | `status.py` | **012** |
| 3 | ~120 fingerprints as data over 5 sources | `techdetect.py` + `data/fingerprints.py` | 010, **016** |
| 3 | favicon mmh3 | `techdetect.py` + `hashutil.py` | **017** |
| 3 | exposure path probes (read-only) | `exposure.py` + `data/exposure_paths.py` | **015** |
| 4 | OSV batch primary, NVD fallback throttled | `cve.py`, `osv_client.py`, `nvd_client.py` | 008 |
| 4 | version relevance, dedupe, versionless list | `cve.py` | — |
| 5 | BFS depth 5, same-origin, caps, canonicalize | `crawl.py` | 006 |
| 5 | link/form/param/JS extraction | `extract.py` | — |
| 5 | every request logged | `fetcher.py` audit | 006, A09 |
| 6 | reflected XSS pipeline + payload classes | `xss.py` + `data/payloads.py` | — |
| 6 | stored XSS marker + cleanup + manual list | `xss.py` | 005 |
| 6 | finding record fields (URL/param/method/context/payload/PoC/evidence) | `models.Finding` | — |
| 7 | error/boolean/time/UNION + thresholds | `sqli.py` + `data/signatures.py`, `data/payloads.py` | 004 |
| 7 | WAF detection flag (never silent pass) | `sqli.py` (status-side WAF sig in `status.py`) | — |
| 8 | headers, CORS, open redirect | `audit.py` | — |
| 8 | SSL/TLS cert/protocol/chain | `sslprobe.py` (via `audit.py`) | **014** |
| 8 | info leaks | `exposure.py` + `data/signatures.py` | **015** |
| 8 | LFI/traversal (full) | `lfi.py` + `data/payloads.py` | 004 |
| 8 | command injection time-based (full) | `cmdinj.py` + `data/payloads.py` | **018c** |
| 9 | terminal / report.json / report.html | `report/terminal.py`, `report/json_writer.py`, `report/html_writer.py` | A03/A08/A09 |
| 9 | severity taxonomy | `models.Severity` (Design-owned values) | — |
| 10 | CLI surface, exit codes | `cli.py` | **013** |
| 10 | prod-guard / `--allow-prod` / interactive confirm | `pipeline.py` + `cli.py` | **013** |
| 11 | non-goals (no destructive SQL, no cross-origin, no DoS) | data modules + fetcher caps | 004, 006 |
| — | **`--unsafe-destructive` payload data** | **DEFERRED** — flag parses + banner only; no destructive payloads ship until explicit user request | 004 |
| — | **subdomain-takeover hints** (in `references/original-plan.md` only) | **NOT IN SCOPE** — spec.md supersedes original plan; excluded deliberately | — |
| — | coverage `--cov` gate in `check.sh` | **DEFERRED** until first release (MEMORY known gap) | 007 |

## 8. Test plan

Unit tests: **no network** — a `FakeFetcher` (Protocol implementation with scripted
`FetchResult`s) lives in `tests/conftest.py`; concrete fetcher tests use
`httpx.MockTransport` (still no sockets). Integration tests marked
`@pytest.mark.integration` (pyproject marker already registered). Every bug fix ships a
regression test (AGENTS.md).

| Module | Test file | Key cases |
|---|---|---|
| `models` | `tests/test_models.py` | construction/defaults, `Target.url()`, slug ids, severity ordering |
| `fetcher` | `tests/test_fetcher.py` | redirect cap→`TOO_MANY_REDIRECTS` w/ hops, off-origin stop, relative `Location`, semaphore concurrency (MockTransport counter), error mapping, **audit record per request** |
| `pipeline` | `tests/test_pipeline.py` | `enabled_stages` full mode matrix, `--cve-only`, skip rules (DOWN/TIMEOUT), stage order, Report assembly, contextvar stage attribution |
| `status` | `tests/test_status.py` | all 6 classifications (ADR-019), scheme fallback both directions, best-result preference, hop recording, title/IP extraction |
| `techdetect` | `tests/test_techdetect.py` | header/cookie/body/path/hash sources, version extraction, no-match case, favicon same-origin skip |
| `hashutil` | `tests/test_hashutil.py` | published MurmurHash3 x86_32 vectors (empty input, seed 0 → 0; standard SMHasher strings) |
| `exposure` | `tests/test_exposure.py` | non-404+body-match→EXPOSED, 404→none, leak regexes vs `fixtures/leaks.html`, both-modes gating |
| `cve` | `tests/test_cve.py` | OSV batch parse, NVD keyword parse, dedupe (OSV preferred), version-relevance filter, versionless list, lookup-failure→`lookup_error`, throttle window with fake clock (5th/6th request timing) |
| `osv_client` / `nvd_client` | (folded into `test_cve.py`) | cache hit, serialized batch, limiter boundary |
| `crawl` | `tests/test_crawl.py` | BFS order, depth tagging, same-origin enforcement (external link not fetched, counted), canonicalize/dedupe, page+param caps & truncation flags, redirect-cap interaction |
| `extract` | `tests/test_extract.py` | anchors, GET/POST forms + all inputs, URL params, inline+external same-origin JS endpoints, common param patterns — vs `fixtures/forms.html`, `fixtures/inline_js.html` |
| `audit` | `tests/test_audit.py` | missing-header findings, cookie flags, CORS origin-reflection/`null`/wildcard+creds, open-redirect param detection; `sslprobe` with canned `getpeercert()` dicts (expired, mismatch, ok) |
| `xss` | `tests/test_xss.py` | reflection yes/no, encoding detection, all 5 contexts, payload class coverage, stored marker flow, cleanup success/failure→`CleanupEntry`, `--post` gating→`untested` |
| `sqli` | `tests/test_sqli.py` | each error signature family, boolean differential (both thresholds), time confirmation (3×baseline AND >4s via scripted `total_ms`), UNION bisection logic, WAF flag on consistent 403/406/429, `--no-time-based` branch |
| `lfi` / `cmdinj` | `tests/test_lfi.py`, `tests/test_cmdinj.py` | marker match, encoded/null-byte variants, cmdinj skipped without `time_based`; **payload-data safety grep test**: no `DROP\|DELETE FROM\|UPDATE .* SET\|TRUNCATE` in `data/` |
| `cli` | `tests/test_cli.py` | arg parsing, targets-file `#` comments/blank lines, exit codes 0/1/2/3, `-o` outside `reports/`→2, `--cve-only --no-cve`→2, prod-guard non-TTY→2, banner on `--unsafe-destructive` |
| `report/terminal` | `tests/test_report_terminal.py` | table rows, cleanup reminders, control-char sanitization |
| `report/json_writer` | `tests/test_report_json_writer.py` | schema keys, audit array complete (A09), mode/timestamps/version present, round-trip `json.loads` |
| `report/html_writer` | `tests/test_report_html_writer.py` | **`<script>` in title/param renders escaped** (A03), no external `src/href/@import` (self-contained), `<details>` PoC blocks, `lang`, landmarks, one `h1`, `<th scope>`, severity text+icon, cleanup section pinned when non-empty, viewport meta |

Fixtures (`tests/fixtures/`): `xss_reflected.html` (raw echo in body/attr/JS/URL contexts),
`xss_stored.html` (persisted marker), `forms.html` (GET+POST forms, writable + excluded field
types), `links.html` (same/external links, redirect params), `inline_js.html` (fetch/XHR
endpoints), `leaks.html` (stack trace, comments, API-key shapes), `sqli_errors.html` (one error
string per DB family), `non_utf8.bin` (latin-1 body), canned header sets for techdetect/audit,
favicon bytes with a precomputed hash.

Integration (`tests/integration/`, `@pytest.mark.integration`): stdlib
`http.server.ThreadingHTTPServer` serving fixtures on loopback — E2E pipeline run, redirect
loop, non-UTF8 page, 404/500 pages; live OSV + NVD calls (rate-limit respected), one handshake
against the local TLS socket for `sslprobe`.

## 9. ADR index for this design

| Choice | ADR |
|---|---|
| Stack: Python 3.14 + httpx + bs4/lxml, no other deps | 001, 007 |
| safe/full mode split; payload stages full-only | 003 |
| No destructive SQL; `--unsafe-destructive` deferred (no payload data v0.1) | 004 |
| Stored XSS markers + auto-cleanup + manual list | 005 |
| Crawl: same-origin, depth 5, caps 300/1000, redirect cap 10 | 006 |
| OSV primary / NVD fallback; NVD ≤5 req/30 s mandatory | 008 |
| Fingerprints/payloads/signatures embedded as data | 010 |
| Pipeline order, shared primary fetch, skip rules, concurrency, `--cve-only` | **012 (new)** |
| Exit-code thresholds + prod-guard non-TTY behavior | **013 (new)** |
| SSL audit via stdlib socket (no `cryptography`/`mmh3` deps) | **014 (new)** |
| Exposure + info-leak probes run in both modes (spec §3 vs ADR-003 reconciliation) | **015 (new)** |
| Data lives in `webprobe/data/` subpackage (amends ADR-010 location only) | **016 (new)** |
| Pure-Python mmh3-32, Shodan-compatible hash convention | **017 (new)** |
| Spec §6/§7/§10 interpretation details (writable fields, `--post`, time-based→cmdinj, thresholds not CLI, threads=semaphore, leak-scan surface, probe origin) | **018 (new)** |
| `ERROR` classification for reachable non-blocked 4xx / redirect-cap | **019 (new)** |

No new runtime dependencies were introduced by any of the above (all choices use stdlib or the
fixed stack) — therefore no dependency ADR beyond what exists was required.

## 10. Build notes for Development (non-behavioral)

- Add `[project.scripts] webprobe = "webprobe.cli:main"` to `pyproject.toml` (spec §10 shows a
  `webprobe` command; currently missing).
- Extend `tool.ruff.lint.per-file-ignores` for print-allowed modules: `webprobe/report/terminal.py`
  (and remove/replace the now-stale `"webprobe/report.py"` entry when the package lands).
- Register new pytest markers only if used (`integration` already registered); keep
  `--strict-markers` passing.
- Coverage `--cov` gate: deferred (ADR-007 / MEMORY gap) — do not add to `check.sh` yet.
- `webprobe/__init__.py` version string is the single source for `Report.version`.
