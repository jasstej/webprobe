"""Read-only exposure + info-leak stage (ADR-015, both run modes).

Probes every path in ``data/exposure_paths.py`` with a plain GET (same-origin,
redirect cap applies). A non-404, non-blocked response whose body matches the
probe's expected matcher is an EXPOSED_PATH finding (MEDIUM). The same response
bodies plus the primary page are scanned for info-leak patterns (stack traces,
secret-shaped strings, debug output); server-banner version disclosure is an
INFO observation. No payloads are injected in this stage.
"""

from __future__ import annotations

import re
import time

from webprobe.data.exposure_paths import EXPOSURE_PROBES, ExposureProbe
from webprobe.data.signatures import INFO_LEAK_PATTERNS
from webprobe.extract import decode_body
from webprobe.fetcher import Fetcher
from webprobe.models import (
    FetchResult,
    Finding,
    FindingCategory,
    ProbeResult,
    RunConfig,
    Severity,
    StageContext,
    StageName,
    StageResult,
    Target,
    finding_id,
)
from webprobe.status import url_origin

_BODY_LIMIT = 1_000_000
_EVIDENCE_LIMIT = 500
_BLOCKED_STATUSES = frozenset({401, 403, 429})
_SERVER_VERSION_RE = re.compile(r"^\S*/\d")


class ExposureStage:
    """Stage: read-only path exposure and content-based info leaks."""

    name: StageName = "exposure"

    def __init__(self, fetcher: Fetcher, config: RunConfig) -> None:
        self._fetcher = fetcher
        self._config = config

    async def run(self, target: Target, ctx: StageContext) -> StageResult:
        started = time.monotonic()
        primary = ctx.prior.primary
        if primary is None:
            return StageResult(
                stage="exposure",
                ok=False,
                error="no primary fetch result",
                findings=(),
                cleanup=(),
                payload=None,
                duration_ms=(time.monotonic() - started) * 1000.0,
            )

        origin = url_origin(primary.final_url)
        findings: list[Finding] = []
        responses: list[tuple[str, FetchResult]] = [(primary.final_url, primary)]

        for probe in EXPOSURE_PROBES:
            url = f"{origin}/{probe.path.lstrip('/')}"
            result = await self._fetcher.get(url)
            responses.append((url, result))
            if self._is_exposed(result, probe):
                findings.append(self._exposure_finding(probe, result))

        findings.extend(self._leak_findings(primary, responses))

        payload = ProbeResult(notes=(), untested=())
        return StageResult(
            stage="exposure",
            ok=True,
            error=None,
            findings=tuple(findings),
            cleanup=(),
            payload=payload,
            duration_ms=(time.monotonic() - started) * 1000.0,
        )

    # ---- exposure -------------------------------------------------------------

    @staticmethod
    def _is_exposed(result: FetchResult, probe: ExposureProbe) -> bool:
        if result.error is not None or result.status_code is None:
            return False
        if result.status_code in _BLOCKED_STATUSES:
            return False
        if not 200 <= result.status_code < 300:
            return False
        if not probe.matcher:
            return True
        body = decode_body(result.body[:_BODY_LIMIT], result.headers.get("content-type"))
        return re.search(probe.matcher, body) is not None

    @staticmethod
    def _exposure_finding(probe: ExposureProbe, result: FetchResult) -> Finding:
        return Finding(
            id=finding_id(FindingCategory.EXPOSED_PATH, "GET", result.final_url, None),
            stage="exposure",
            severity=Severity.MEDIUM,
            category=FindingCategory.EXPOSED_PATH,
            title=f"Exposed path: {probe.name}",
            url=result.final_url,
            method="GET",
            param=None,
            payload=None,
            context=probe.path,
            evidence=_snippet(result.body),
            poc=result.final_url,
            notes="read-only exposure probe (ADR-015); body matched expected content",
        )

    # ---- info leaks ------------------------------------------------------------

    def _leak_findings(
        self,
        primary: FetchResult,
        responses: list[tuple[str, FetchResult]],
    ) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[tuple[str, str]] = set()

        banner = primary.headers.get("server") or primary.headers.get("x-powered-by")
        if banner and _SERVER_VERSION_RE.match(banner):
            key = ("server-banner", primary.final_url)
            if key not in seen:
                seen.add(key)
                findings.append(
                    Finding(
                        id=finding_id(FindingCategory.INFO_LEAK, "GET", primary.final_url, None),
                        stage="exposure",
                        severity=Severity.INFO,
                        category=FindingCategory.INFO_LEAK,
                        title="Server banner version disclosure",
                        url=primary.final_url,
                        method="GET",
                        param=None,
                        payload=None,
                        context="Server" if primary.headers.get("server") else "X-Powered-By",
                        evidence=banner[:_EVIDENCE_LIMIT],
                        poc=primary.final_url,
                        notes="version in Server/X-Powered-By banner",
                    )
                )

        for url, result in responses:
            content_type = result.headers.get("content-type")
            body = decode_body(result.body[:_BODY_LIMIT], content_type)
            for pattern in INFO_LEAK_PATTERNS:
                match = re.search(pattern.pattern, body)
                if match is None:
                    continue
                key = (pattern.leak_id, url)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    Finding(
                        id=finding_id(FindingCategory.INFO_LEAK, "GET", url, None),
                        stage="exposure",
                        severity=(
                            Severity.MEDIUM if pattern.severity == "medium" else Severity.LOW
                        ),
                        category=FindingCategory.INFO_LEAK,
                        title=f"Information leak: {pattern.leak_id}",
                        url=url,
                        method="GET",
                        param=None,
                        payload=None,
                        context=pattern.leak_id,
                        evidence=match.group(0)[:_EVIDENCE_LIMIT],
                        poc=url,
                        notes="content-based info-leak scan (ADR-015/018f)",
                    )
                )
        return findings


def _snippet(body: bytes) -> str:
    text = decode_body(body[:_BODY_LIMIT])[:_EVIDENCE_LIMIT]
    return "".join(ch for ch in text if ch.isprintable())
