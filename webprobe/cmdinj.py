"""Command-injection stage (full, time-based only; ADR-018c).

Sends ``sleep``-based payloads and requires a measured delay greater than both
3x the request baseline and 4 s, so noise or slow endpoints do not produce
findings. Skipped (with a reason) when ``--no-time-based`` is set.
"""

from __future__ import annotations

import time
from statistics import median

from webprobe.data.payloads import CMDINJ_TIME_PAYLOADS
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
from webprobe.probe import collect_surface, send_probe

_BASELINE_REQUESTS = 3
_MAX_SURFACE = 60
_MAX_PAYLOADS = 3
_REQUEST_BUDGET = 150
_BODY_LIMIT = 200_000


class CmdInjectionStage:
    """Stage: time-based command injection (full mode)."""

    name: StageName = "cmdinj"

    def __init__(self, fetcher: Fetcher, config: RunConfig) -> None:
        self._fetcher = fetcher
        self._config = config
        self._requests = 0

    async def run(self, target: Target, ctx: StageContext) -> StageResult:
        del target
        started = time.monotonic()
        if not self._config.time_based:
            return StageResult(
                stage="cmdinj",
                ok=True,
                error=None,
                findings=(),
                cleanup=(),
                payload=ProbeResult(
                    notes=("command injection skipped: --no-time-based (ADR-018c)",),
                    untested=(),
                ),
                duration_ms=(time.monotonic() - started) * 1000.0,
            )

        primary = ctx.prior.primary
        if primary is None:
            return StageResult(
                stage="cmdinj",
                ok=False,
                error="no primary fetch result",
                findings=(),
                cleanup=(),
                payload=None,
                duration_ms=(time.monotonic() - started) * 1000.0,
            )

        baseline = await self._baseline(primary)
        surface = collect_surface(primary, ctx.prior.crawl, _MAX_SURFACE)
        findings: list[Finding] = []
        budget = _REQUEST_BUDGET
        for url, method, param in surface:
            if budget <= 0:
                break
            for payload in CMDINJ_TIME_PAYLOADS[:_MAX_PAYLOADS]:
                if budget <= 0:
                    break
                result = await send_probe(self._fetcher, url, method, param, payload)
                self._requests += 1
                budget -= 1
                if result.error is not None:
                    continue
                if result.total_ms > max(4_000.0, baseline * 3):
                    findings.append(
                        Finding(
                            id=finding_id(FindingCategory.CMD_INJECTION, method, url, param),
                            stage="cmdinj",
                            severity=Severity.HIGH,
                            category=FindingCategory.CMD_INJECTION,
                            title=f"Possible command injection in '{param}' via {method}",
                            url=url,
                            method=method,
                            param=param,
                            payload=payload,
                            context="time-based",
                            evidence=(
                                f"response {result.total_ms:.0f}ms vs baseline {baseline:.0f}ms"
                            ),
                            poc=url,
                            notes="time-based confirmation (>3x baseline and >4s)",
                        )
                    )
                    break

        return StageResult(
            stage="cmdinj",
            ok=True,
            error=None,
            findings=tuple(findings),
            cleanup=(),
            payload=ProbeResult(
                notes=(
                    "time-based confirmation: response > 3x baseline "
                    f"({baseline:.0f}ms) and > 4000ms",
                ),
                untested=(),
            ),
            duration_ms=(time.monotonic() - started) * 1000.0,
        )

    async def _baseline(self, primary: FetchResult) -> float:
        samples: list[float] = []
        for _ in range(_BASELINE_REQUESTS):
            result = await self._fetcher.get(primary.final_url)
            self._requests += 1
            samples.append(result.total_ms)
        return median(samples) if samples else 0.0
