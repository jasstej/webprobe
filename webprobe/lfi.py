"""LFI/traversal stage (full mode): benign ``../`` reads (spec §8).

Tests URL params and form fields with non-destructive traversal payloads and
looks for well-known file markers (``/etc/passwd``, ``win.ini``). No file writes,
no destructive operations.
"""

from __future__ import annotations

import time

from webprobe.data.payloads import LFI_PAYLOADS
from webprobe.extract import decode_body
from webprobe.fetcher import Fetcher
from webprobe.models import (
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
from webprobe.probe import collect_surface, send_probe

_MARKERS: tuple[str, ...] = (
    "root:x:0:0:",
    "[extensions]",
    "[boot loader]",
)
_MAX_PAYLOADS = 8
_REQUEST_BUDGET = 200
_BODY_LIMIT = 1_000_000


class LfiStage:
    """Stage: local file inclusion / path traversal (full mode)."""

    name: StageName = "lfi"

    def __init__(self, fetcher: Fetcher, config: RunConfig) -> None:
        self._fetcher = fetcher
        self._config = config
        self._requests = 0

    async def run(self, target: Target, ctx: StageContext) -> StageResult:
        del target
        started = time.monotonic()
        primary = ctx.prior.primary
        if primary is None:
            return StageResult(
                stage="lfi",
                ok=False,
                error="no primary fetch result",
                findings=(),
                cleanup=(),
                payload=None,
                duration_ms=(time.monotonic() - started) * 1000.0,
            )

        surface = collect_surface(primary, ctx.prior.crawl, self._config.max_params)
        findings: list[Finding] = []
        budget = _REQUEST_BUDGET
        for url, method, param in surface:
            if budget <= 0:
                break
            for payload in LFI_PAYLOADS[:_MAX_PAYLOADS]:
                if budget <= 0:
                    break
                result = await send_probe(self._fetcher, url, method, param, payload)
                self._requests += 1
                budget -= 1
                if result.error is not None:
                    continue
                body = decode_body(result.body[:_BODY_LIMIT], result.headers.get("content-type"))
                marker = next((m for m in _MARKERS if m in body), None)
                if marker is None:
                    continue
                findings.append(
                    Finding(
                        id=finding_id(FindingCategory.LFI, method, url, param),
                        stage="lfi",
                        severity=Severity.HIGH,
                        category=FindingCategory.LFI,
                        title=f"Possible LFI in '{param}' via {method}",
                        url=url,
                        method=method,
                        param=param,
                        payload=payload,
                        context="file read",
                        evidence=body[:500],
                        poc=url,
                        notes=f"file marker matched: {marker}",
                    )
                )
                break

        return StageResult(
            stage="lfi",
            ok=True,
            error=None,
            findings=tuple(findings),
            cleanup=(),
            payload=ProbeResult(notes=(), untested=()),
            duration_ms=(time.monotonic() - started) * 1000.0,
        )
