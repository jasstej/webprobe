"""Audit stage (both modes): security headers, cookie flags, CORS, open
redirect, TLS/weak-protocol checks.

Uses the ADR-021 explicit-header capability for ``Origin`` probes and
``https://webprobe.invalid/`` (RFC 2606, never resolved) as the controlled
origin/redirect target (ADR-018g). All requests are logged by the fetcher.
"""

from __future__ import annotations

import asyncio
import time
from urllib.parse import urlsplit

from webprobe.data.payloads import OPEN_REDIRECT_ORIGIN, OPEN_REDIRECT_PAYLOADS
from webprobe.extract import url_with_param
from webprobe.fetcher import Fetcher
from webprobe.models import (
    FetchResult,
    Finding,
    FindingCategory,
    OriginPolicy,
    ProbeResult,
    RunConfig,
    Severity,
    StageContext,
    StageName,
    StageResult,
    Target,
    finding_id,
)
from webprobe.sslprobe import probe_tls, supports_protocol, weak_protocols

_SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    ("content-security-policy", "Content-Security-Policy"),
    ("strict-transport-security", "Strict-Transport-Security"),
    ("x-frame-options", "X-Frame-Options"),
    ("x-content-type-options", "X-Content-Type-Options"),
    ("referrer-policy", "Referrer-Policy"),
    ("permissions-policy", "Permissions-Policy"),
)

_REDIRECT_PARAMS: frozenset[str] = frozenset(
    {
        "url",
        "redirect",
        "redirect_uri",
        "next",
        "return",
        "returnurl",
        "return_url",
        "continue",
        "dest",
        "target",
        "out",
        "callback",
    }
)
_EVIDENCE_LIMIT = 500
_PROBE_PARAMS = 8
_PROBE_PAYLOADS = 2


class AuditStage:
    """Stage: configuration/header/TLS audits on the primary response."""

    name: StageName = "audit"

    def __init__(self, fetcher: Fetcher, config: RunConfig) -> None:
        self._fetcher = fetcher
        self._config = config

    async def run(self, target: Target, ctx: StageContext) -> StageResult:
        started = time.monotonic()
        primary = ctx.prior.primary
        if primary is None:
            return StageResult(
                stage="audit",
                ok=False,
                error="no primary fetch result",
                findings=(),
                cleanup=(),
                payload=None,
                duration_ms=(time.monotonic() - started) * 1000.0,
            )

        findings: list[Finding] = []
        findings.extend(self._header_findings(primary))
        findings.extend(self._cookie_findings(primary))
        findings.extend(await self._cors_findings(primary))
        findings.extend(await self._redirect_findings(primary, ctx))
        findings.extend(await self._tls_findings(primary))

        return StageResult(
            stage="audit",
            ok=True,
            error=None,
            findings=tuple(findings),
            cleanup=(),
            payload=ProbeResult(notes=(), untested=()),
            duration_ms=(time.monotonic() - started) * 1000.0,
        )

    # ---- headers / cookies -----------------------------------------------------

    @staticmethod
    def _header_findings(primary: FetchResult) -> list[Finding]:
        result = primary
        findings: list[Finding] = []
        for header, label in _SECURITY_HEADERS:
            if header not in result.headers:
                findings.append(
                    Finding(
                        id=finding_id(
                            FindingCategory.HEADER_MISSING, "GET", result.final_url, None
                        ),
                        stage="audit",
                        severity=Severity.LOW,
                        category=FindingCategory.HEADER_MISSING,
                        title=f"Missing security header: {label}",
                        url=result.final_url,
                        method="GET",
                        param=None,
                        payload=None,
                        context=label,
                        evidence="",
                        poc=result.final_url,
                        notes="hardening gap (spec §8)",
                    )
                )
        return findings

    @staticmethod
    def _cookie_findings(primary: FetchResult) -> list[Finding]:
        result = primary
        findings: list[Finding] = []
        set_cookie = result.headers.get("set-cookie")
        if not set_cookie:
            return findings
        for raw_cookie in _split_cookies(set_cookie):
            lowered = raw_cookie.lower()
            missing: list[str] = []
            if "secure" not in lowered:
                missing.append("Secure")
            if "httponly" not in lowered:
                missing.append("HttpOnly")
            if "samesite" not in lowered:
                missing.append("SameSite")
            if not missing:
                continue
            name = raw_cookie.split("=", 1)[0].strip()[:100]
            severity = Severity.MEDIUM if {"Secure", "HttpOnly"} & set(missing) else Severity.LOW
            findings.append(
                Finding(
                    id=finding_id(
                        FindingCategory.COOKIE_FLAGS,
                        "GET",
                        result.final_url,
                        name or None,
                    ),
                    stage="audit",
                    severity=severity,
                    category=FindingCategory.COOKIE_FLAGS,
                    title=f"Cookie without {'/'.join(missing)}: {name}",
                    url=result.final_url,
                    method="GET",
                    param=None,
                    payload=None,
                    context=name,
                    evidence=raw_cookie[:_EVIDENCE_LIMIT],
                    poc=result.final_url,
                    notes="Set-Cookie flag audit (spec §8)",
                )
            )
        return findings

    # ---- CORS ------------------------------------------------------------------

    async def _cors_findings(self, primary: FetchResult) -> list[Finding]:
        result = primary
        findings: list[Finding] = []
        for origin in (OPEN_REDIRECT_ORIGIN, "null"):
            probe = await self._fetcher.get(
                result.final_url,
                headers={"Origin": origin},
                origin_policy=OriginPolicy.SAME_ORIGIN,
            )
            allow_origin = probe.headers.get("access-control-allow-origin")
            if not allow_origin:
                continue
            credentials = (
                probe.headers.get("access-control-allow-credentials", "").lower() == "true"
            )
            reflected = allow_origin == origin
            wildcard = allow_origin == "*"
            if wildcard and credentials:
                severity = Severity.MEDIUM
                title = "CORS wildcard with credentials allowed"
            elif reflected and credentials:
                severity = Severity.HIGH
                title = f"CORS reflects origin with credentials ({origin})"
            elif reflected or wildcard:
                severity = Severity.MEDIUM
                title = f"CORS misconfiguration for origin {origin}"
            else:
                continue
            findings.append(
                Finding(
                    id=finding_id(
                        FindingCategory.CORS,
                        "GET",
                        result.final_url,
                        None,
                    ),
                    stage="audit",
                    severity=severity,
                    category=FindingCategory.CORS,
                    title=title,
                    url=result.final_url,
                    method="GET",
                    param=None,
                    payload=None,
                    context=f"Origin: {origin}",
                    evidence=f"Access-Control-Allow-Origin: {allow_origin}",
                    poc=result.final_url,
                    notes="CORS probe with a non-browser .invalid origin (ADR-018g)",
                )
            )
        return findings

    # ---- open redirect ---------------------------------------------------------

    async def _redirect_findings(
        self,
        primary: FetchResult,
        ctx: StageContext,
    ) -> list[Finding]:
        from webprobe.models import CrawlResult

        result = primary
        candidates: set[str] = set()
        for name in _query_params(result.final_url):
            if name.lower() in _REDIRECT_PARAMS:
                candidates.add(name)
        crawl = ctx.prior.crawl
        if isinstance(crawl, CrawlResult):
            for param in crawl.params:
                if param.name.lower() in _REDIRECT_PARAMS:
                    candidates.add(param.name)
        findings: list[Finding] = []
        for name in list(candidates)[:_PROBE_PARAMS]:
            for payload in OPEN_REDIRECT_PAYLOADS[:_PROBE_PAYLOADS]:
                url = url_with_param(result.final_url, name, payload)
                probe = await self._fetcher.get(
                    url,
                    origin_policy=OriginPolicy.ANY,
                    max_redirects=1,
                )
                if probe.final_url == url:
                    continue
                if _url_origin(probe.final_url) == _url_origin(url):
                    continue
                findings.append(
                    Finding(
                        id=finding_id(
                            FindingCategory.OPEN_REDIRECT,
                            "GET",
                            url,
                            name,
                        ),
                        stage="audit",
                        severity=Severity.MEDIUM,
                        category=FindingCategory.OPEN_REDIRECT,
                        title=f"Open redirect via '{name}' parameter",
                        url=url,
                        method="GET",
                        param=name,
                        payload=payload,
                        context="redirect parameter",
                        evidence=f"redirects to {probe.final_url}",
                        poc=url,
                        notes="controlled probe origin is .invalid (ADR-018g)",
                    )
                )
        return findings

    # ---- TLS -------------------------------------------------------------------

    async def _tls_findings(self, primary: FetchResult) -> list[Finding]:
        result = primary
        parts = urlsplit(result.final_url)
        if parts.scheme != "https" or not parts.hostname:
            return []
        port = parts.port or (443 if parts.scheme == "https" else 80)
        info = await asyncio.to_thread(probe_tls, parts.hostname, port, self._config.timeout)
        findings: list[Finding] = []
        if info.verification_error:
            findings.append(
                Finding(
                    id=finding_id(FindingCategory.SSL, "GET", result.final_url, None),
                    stage="audit",
                    severity=_tls_severity(info.verification_error),
                    category=FindingCategory.SSL,
                    title="TLS certificate verification failed",
                    url=result.final_url,
                    method="GET",
                    param=None,
                    payload=None,
                    context="TLS",
                    evidence=info.verification_error[:_EVIDENCE_LIMIT],
                    poc=result.final_url,
                    notes="stdlib handshake (ADR-014)",
                )
            )
        else:
            expiry = _parse_ssl_time(info.not_after)
            if expiry is not None:
                days = int((expiry - _now()) / 86400)
                if days <= 30:
                    findings.append(
                        Finding(
                            id=finding_id(FindingCategory.SSL, "GET", result.final_url, None),
                            stage="audit",
                            severity=Severity.MEDIUM,
                            category=FindingCategory.SSL,
                            title="TLS certificate expiring soon",
                            url=result.final_url,
                            method="GET",
                            param=None,
                            payload=None,
                            context="TLS",
                            evidence=f"notAfter={info.not_after}",
                            poc=result.final_url,
                            notes=f"{days} day(s) to expiry",
                        )
                    )
        for version, label in weak_protocols():
            if await asyncio.to_thread(
                supports_protocol, parts.hostname, port, self._config.timeout, version
            ):
                findings.append(
                    Finding(
                        id=finding_id(FindingCategory.SSL, "GET", result.final_url, None),
                        stage="audit",
                        severity=Severity.MEDIUM,
                        category=FindingCategory.SSL,
                        title=f"Obsolete TLS version supported: {label}",
                        url=result.final_url,
                        method="GET",
                        param=None,
                        payload=None,
                        context="TLS",
                        evidence=f"handshake succeeded with {label}",
                        poc=result.final_url,
                        notes="deprecated protocol (ADR-014)",
                    )
                )
        return findings


def _query_params(url: str) -> tuple[str, ...]:
    from webprobe.extract import extract_url_params

    return extract_url_params(url)


def _url_origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


def _split_cookies(set_cookie: str) -> list[str]:
    """Split Set-Cookie without tripping on Expires commas."""
    parts = [part.strip() for part in set_cookie.split(",") if part.strip()]
    cookies: list[str] = []
    current = ""
    for part in parts:
        if "=" in part and (";" in part or current == ""):
            if current:
                cookies.append(current)
            current = part
        else:
            current = f"{current}, {part}" if current else part
    if current:
        cookies.append(current)
    return cookies or [set_cookie]


def _tls_severity(error: str) -> Severity:
    lowered = error.lower()
    if "expired" in lowered or "not yet valid" in lowered:
        return Severity.HIGH
    if "hostname mismatch" in lowered or "does not match" in lowered:
        return Severity.HIGH
    return Severity.MEDIUM


def _parse_ssl_time(value: str | None) -> float | None:
    if not value:
        return None
    import ssl

    try:
        return float(ssl.cert_time_to_seconds(value))
    except ValueError, TypeError:
        return None


def _now() -> float:
    import time

    return time.time()
