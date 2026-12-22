"""SQL injection stage (full mode): error/boolean/time/UNION + WAF flag (ADR-004).

Non-destructive payloads only. Error-based matches ~50 DBMS signatures;
boolean-based compares `AND 1=1` vs `AND 1=2` with length/similarity
thresholds (RunConfig, ADR-018d); time-based requires >3x baseline AND >4 s;
UNION uses ORDER BY bisection for DB-error signatures. A consistent
403/406/429 rate adds a WAF note and an INFO finding so results are never
silently treated as clean.
"""

from __future__ import annotations

import re
import time
from difflib import SequenceMatcher
from statistics import median

from webprobe.data.payloads import (
    SQLI_ERROR_PAYLOADS,
    SQLI_TIME_PAYLOADS,
)
from webprobe.data.signatures import SQLI_ERROR_SIGNATURES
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
from webprobe.probe import collect_surface, send_probe

_MAX_SURFACE = 60
_BOOLEAN_SURFACE = 25
_UNION_SURFACE = 10
_REQUEST_BUDGET = 400
_BODY_LIMIT = 1_000_000
_WAF_BLOCKED = frozenset({403, 406, 429})


class SqlmapStage:
    """Stage: SQL injection detection (full mode)."""

    name: StageName = "sqli"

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
                stage="sqli",
                ok=False,
                error="no primary fetch result",
                findings=(),
                cleanup=(),
                payload=None,
                duration_ms=(time.monotonic() - started) * 1000.0,
            )

        surface = collect_surface(primary, ctx.prior.crawl, _MAX_SURFACE)
        findings: list[Finding] = []
        notes: list[str] = []
        blocked = 0
        probes = 0

        # --- error-based -----------------------------------------------------
        for url, method, param in surface:
            for payload in SQLI_ERROR_PAYLOADS[:6]:
                if self._requests >= _REQUEST_BUDGET:
                    break
                result = await send_probe(self._fetcher, url, method, param, payload)
                self._requests += 1
                probes += 1
                if result.status_code in _WAF_BLOCKED:
                    blocked += 1
                if result.error is not None:
                    continue
                body = decode_body(result.body[:_BODY_LIMIT], result.headers.get("content-type"))
                match = _match_error(body)
                if match is None:
                    continue
                family, evidence = match
                findings.append(
                    Finding(
                        id=finding_id(FindingCategory.SQLI_ERROR, method, url, param),
                        stage="sqli",
                        severity=Severity.CRITICAL,
                        category=FindingCategory.SQLI_ERROR,
                        title=f"SQL injection (error-based, {family}) in '{param}' via {method}",
                        url=url,
                        method=method,
                        param=param,
                        payload=payload,
                        context="database error",
                        evidence=evidence,
                        poc=url,
                        notes="database error signature matched",
                    )
                )
                break

        # --- boolean-based ----------------------------------------------------
        for url, method, param in surface[:_BOOLEAN_SURFACE]:
            if self._requests >= _REQUEST_BUDGET:
                break
            true_result = await send_probe(self._fetcher, url, method, param, "' AND 1=1-- -")
            false_result = await send_probe(self._fetcher, url, method, param, "' AND 1=2-- -")
            self._requests += 2
            probes += 2
            if true_result.error is not None or false_result.error is not None:
                continue
            true_body = decode_body(
                true_result.body[:_BODY_LIMIT], true_result.headers.get("content-type")
            )
            false_body = decode_body(
                false_result.body[:_BODY_LIMIT], false_result.headers.get("content-type")
            )
            if _differs(
                true_body,
                false_body,
                self._config.boolean_length_delta,
                self._config.boolean_similarity,
            ):
                findings.append(
                    Finding(
                        id=finding_id(FindingCategory.SQLI_BOOLEAN, method, url, param),
                        stage="sqli",
                        severity=Severity.HIGH,
                        category=FindingCategory.SQLI_BOOLEAN,
                        title=f"SQL injection (boolean-based) in '{param}' via {method}",
                        url=url,
                        method=method,
                        param=param,
                        payload="' AND 1=1-- - / ' AND 1=2-- -",
                        context="boolean differential",
                        evidence=(
                            f"true len={len(true_body)}, false len={len(false_body)}; "
                            f"similarity={SequenceMatcher(None, true_body, false_body).ratio():.3f}"
                        ),
                        poc=url,
                        notes="true/false responses differ beyond configured thresholds",
                    )
                )

        # --- time-based -------------------------------------------------------
        if self._config.time_based:
            baseline = await self._baseline(primary)
            for url, method, param in surface[:20]:
                if self._requests >= _REQUEST_BUDGET:
                    break
                for payload in SQLI_TIME_PAYLOADS[:2]:
                    if self._requests >= _REQUEST_BUDGET:
                        break
                    result = await send_probe(self._fetcher, url, method, param, payload)
                    self._requests += 1
                    probes += 1
                    if result.error is not None:
                        continue
                    if result.total_ms > max(4_000.0, baseline * 3):
                        findings.append(
                            Finding(
                                id=finding_id(FindingCategory.SQLI_TIME, method, url, param),
                                stage="sqli",
                                severity=Severity.HIGH,
                                category=FindingCategory.SQLI_TIME,
                                title=f"SQL injection (time-based) in '{param}' via {method}",
                                url=url,
                                method=method,
                                param=param,
                                payload=payload,
                                context="time-based",
                                evidence=(
                                    f"response {result.total_ms:.0f}ms vs baseline {baseline:.0f}ms"
                                ),
                                poc=url,
                                notes="time confirmation (>3x baseline and >4s)",
                            )
                        )
                        break

        # --- UNION / ORDER BY bisection ---------------------------------------
        for url, method, param in surface[:_UNION_SURFACE]:
            if self._requests >= _REQUEST_BUDGET:
                break
            for column in range(1, 21):
                if self._requests >= _REQUEST_BUDGET:
                    break
                result = await send_probe(self._fetcher, url, method, param, f"ORDER BY {column}")
                self._requests += 1
                probes += 1
                if result.error is not None:
                    continue
                body = decode_body(result.body[:_BODY_LIMIT], result.headers.get("content-type"))
                match = _match_error(body)
                if match is not None:
                    family, evidence = match
                    findings.append(
                        Finding(
                            id=finding_id(FindingCategory.SQLI_UNION, method, url, param),
                            stage="sqli",
                            severity=Severity.HIGH,
                            category=FindingCategory.SQLI_UNION,
                            title=f"SQL injection (ORDER BY {column}, {family}) in '{param}' via {method}",
                            url=url,
                            method=method,
                            param=param,
                            payload=f"ORDER BY {column}",
                            context="ORDER BY bisection",
                            evidence=evidence,
                            poc=url,
                            notes="column-count bisection produced a DBMS error",
                        )
                    )
                    break

        if probes and blocked >= max(3, probes // 4):
            notes.append("WAF present, results may be inconclusive")
            findings.append(
                Finding(
                    id=finding_id(FindingCategory.WAF_DETECTED, "GET", primary.final_url, None),
                    stage="sqli",
                    severity=Severity.INFO,
                    category=FindingCategory.WAF_DETECTED,
                    title="WAF/blocking middleware present",
                    url=primary.final_url,
                    method="GET",
                    param=None,
                    payload=None,
                    context="response codes",
                    evidence=f"{blocked}/{probes} injected probes returned 403/406/429",
                    poc=primary.final_url,
                    notes="results may be inconclusive; WAF is not a clean signal",
                )
            )

        return StageResult(
            stage="sqli",
            ok=True,
            error=None,
            findings=tuple(findings),
            cleanup=(),
            payload=ProbeResult(notes=tuple(notes), untested=()),
            duration_ms=(time.monotonic() - started) * 1000.0,
        )

    async def _baseline(self, primary: FetchResult) -> float:
        samples: list[float] = []
        for _ in range(3):
            result = await self._fetcher.get(primary.final_url)
            self._requests += 1
            samples.append(result.total_ms)
        return median(samples) if samples else 0.0


# ---- helpers ------------------------------------------------------------------


def _match_error(body: str) -> tuple[str, str] | None:
    for signature in SQLI_ERROR_SIGNATURES:
        match = re.search(signature.pattern, body, re.IGNORECASE)
        if match is not None:
            return signature.family, match.group(0)[:500]
    return None


def _differs(
    true_body: str,
    false_body: str,
    length_delta: float,
    similarity: float,
) -> bool:
    if not true_body and not false_body:
        return False
    denominator = max(1, len(true_body))
    if abs(len(true_body) - len(false_body)) / denominator > length_delta:
        return True
    return SequenceMatcher(None, true_body, false_body).ratio() < similarity
