"""Pipeline skeleton: stage ordering, mode gating, skip rules, prod-guard,
report assembly, exit codes (architecture §4, ADR-012/013/015).

The stage *gating* logic (:func:`enabled_stages`) is a pure function — the
single place mode gating lives. Stage modules that do not exist yet are simply
absent from ``stage_factories`` and are recorded per target in
``TargetReport.skipped`` (never silent — QA M1 finding 2); M2 slots them in
without touching this logic. The "no stages ran" stderr warning is emitted by
``cli.main`` (prints live in cli/report modules per pyproject T20 policy).
"""

from __future__ import annotations

import asyncio
import ipaddress
import sys
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from typing import Final, Protocol

import httpx

from webprobe import __version__
from webprobe.fetcher import CURRENT_STAGE, Fetcher, HttpClientFetcher
from webprobe.models import (
    SEVERITY_RANK,
    AuditLog,
    Classification,
    CrawlResult,
    CveResult,
    ExitCode,
    PriorResults,
    Report,
    RunConfig,
    Severity,
    StageContext,
    StageName,
    StageResult,
    StatusResult,
    Target,
    TargetReport,
    TechResult,
)

# ---- stage contract (Liskov; architecture §3) -------------------------------


class Stage(Protocol):
    """Every pipeline stage exposes this contract."""

    name: StageName

    async def run(self, target: Target, ctx: StageContext) -> StageResult: ...


type StageFactory = Callable[[Fetcher, RunConfig], Stage]
type ConfirmFn = Callable[[str], bool]

# Canonical stage order (ADR-012): status → techdetect → exposure → cve →
# crawl → audit → (full only) xss → sqli → lfi → cmdinj.
STAGE_ORDER: Final[tuple[StageName, ...]] = (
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
)
_SAFE_STAGES: Final[tuple[StageName, ...]] = STAGE_ORDER[:6]  # both modes (ADR-015)
_PAYLOAD_STAGES: Final[frozenset[StageName]] = frozenset({"xss", "sqli", "lfi", "cmdinj"})
_STAGE_INDEX: Final[Mapping[StageName, int]] = {
    name: index for index, name in enumerate(STAGE_ORDER)
}


class UsageError(Exception):
    """Usage/configuration problem → exit code 2 (ADR-013)."""


# ---- gating (pure function; architecture §4) --------------------------------


def enabled_stages(config: RunConfig) -> tuple[StageName, ...]:
    """Mode gating matrix — safe/full, --no-*, --cve-only (ADR-012/015)."""
    if config.cve_only:
        if "cve" in config.disabled:
            raise UsageError("--cve-only cannot be combined with --no-cve")
        return ("status", "techdetect", "cve")
    stages: list[StageName] = [name for name in _SAFE_STAGES if name not in config.disabled]
    if config.mode == "full":
        stages += [name for name in STAGE_ORDER[6:] if name not in config.disabled]
    return tuple(stages)


# ---- exit codes (ADR-013) ---------------------------------------------------


def compute_exit_code(targets: Sequence[TargetReport]) -> ExitCode:
    """Exit 1 iff a non-info finding, any CVE, or manual cleanup is present."""
    for report in targets:
        if any(finding.severity != Severity.INFO for finding in report.findings):
            return ExitCode.FINDINGS
        if report.cves:
            return ExitCode.FINDINGS
        if any(entry.status == "needs_manual" for entry in report.cleanup):
            return ExitCode.FINDINGS
    return ExitCode.OK


# ---- run --------------------------------------------------------------------


async def run_all(
    targets: Sequence[Target],
    config: RunConfig,
    *,
    stage_factories: Mapping[StageName, StageFactory] | None = None,
    transport: httpx.AsyncBaseTransport | None = None,  # test injection (MockTransport)
    is_tty: bool | None = None,  # None → sys.stdin.isatty(); test injection point
    confirm: ConfirmFn | None = None,  # None → input()-based y/N prompt
) -> Report:
    """Run every enabled stage per target concurrently; assemble the Report.

    One ``HttpClientFetcher`` (semaphore), one ``AuditLog``, and one stage
    instance set per run (ADR-012). Targets run via ``asyncio.gather``-style
    tasks, each with its own ``StageContext`` and ``CURRENT_STAGE`` scope.
    """
    enabled = enabled_stages(config)  # may raise UsageError (cve-only conflict)
    audit = AuditLog()
    fetcher = HttpClientFetcher(
        audit=audit,
        timeout=config.timeout,
        concurrency=config.threads,
        user_agent=config.user_agent,
        transport=transport,
    )
    factories = stage_factories if stage_factories is not None else {}
    instances: dict[StageName, Stage] = {
        name: factories[name](fetcher, config) for name in enabled if name in factories
    }
    tty = sys.stdin.isatty() if is_tty is None else is_tty
    started_at = _utcnow()

    tasks = [
        asyncio.create_task(
            _run_target(target, config, enabled, instances, tty, confirm),
            name=f"webprobe:{target.authority}",
        )
        for target in targets
    ]
    try:
        target_reports = await asyncio.gather(*tasks)
    except BaseException:
        for task in tasks:
            task.cancel()
        raise
    finally:
        await fetcher.aclose()

    return Report(
        tool="webprobe",
        version=__version__,
        mode=config.mode,
        started_at=started_at,
        finished_at=_utcnow(),
        config=config,
        targets=tuple(target_reports),
        audit=audit.records,
        exit_code=compute_exit_code(target_reports),
    )


async def _run_target(
    target: Target,
    config: RunConfig,
    enabled: Sequence[StageName],
    instances: Mapping[StageName, Stage],
    is_tty: bool,
    confirm: ConfirmFn | None,
) -> TargetReport:
    ctx = StageContext(prior=PriorResults())
    results: list[StageResult] = []
    skipped: list[tuple[StageName, str]] = []
    unreachable = False
    guard_checked = False

    for name in enabled:
        if unreachable:
            # ADR-012: DOWN/TIMEOUT short-circuits every remaining stage
            skipped.append((name, "target unreachable"))
            continue
        stage = instances.get(name)
        if stage is None:
            # QA M1 finding 2: an unregistered stage is recorded, never silent —
            # the CLI additionally warns when a run executes zero stages.
            skipped.append((name, "stage not implemented (no factory registered)"))
            continue
        if config.mode == "full" and name in _PAYLOAD_STAGES and not guard_checked:
            guard_checked = True
            # ADR-013: prod-guard after status, before the first payload stage
            _prod_guard(config, target, ctx.prior, is_tty=is_tty, confirm=confirm)
        token = CURRENT_STAGE.set(name)  # audit attribution for this stage (A09)
        try:
            result = await stage.run(target, ctx)
        finally:
            CURRENT_STAGE.reset(token)
        results.append(result)
        _update_prior(ctx.prior, result)
        if (
            name == "status"
            and isinstance(result.payload, StatusResult)
            and result.payload.classification in (Classification.DOWN, Classification.TIMEOUT)
        ):
            unreachable = True

    findings = [finding for result in results for finding in result.findings]
    findings.sort(key=lambda f: (SEVERITY_RANK[f.severity], _STAGE_INDEX[f.stage]))
    cleanup = [entry for result in results for entry in result.cleanup]

    return TargetReport(
        target=target,
        status=ctx.prior.status,
        tech=ctx.prior.tech,
        cves=ctx.prior.cves,
        crawl=ctx.prior.crawl,
        stages=tuple(results),
        findings=tuple(findings),
        cleanup=tuple(cleanup),
        skipped=tuple(skipped),
    )


def _update_prior(prior: PriorResults, result: StageResult) -> None:
    """Fill shared per-target state from a stage payload between stages.

    ``prior.primary`` (the raw primary ``FetchResult``) has no channel through
    ``StageResult`` — the status stage, which owns that snapshot, writes it
    directly into ``ctx.prior`` when it runs (M2).
    """
    payload = result.payload
    if isinstance(payload, StatusResult):
        prior.status = payload
    elif isinstance(payload, TechResult):
        prior.tech = payload.matches
    elif isinstance(payload, CveResult):
        prior.cves = payload.cves
    elif isinstance(payload, CrawlResult):
        prior.crawl = payload


# ---- prod-guard (ADR-013) ---------------------------------------------------


def _prod_guard(
    config: RunConfig,
    target: Target,
    prior: PriorResults,
    *,
    is_tty: bool,
    confirm: ConfirmFn | None,
) -> None:
    """Full-mode guard: deny prod-looking targets unless explicitly allowed."""
    if config.mode != "full" or config.allow_prod:
        return
    status = prior.status
    if status is None or not _is_prod_looking(target, status):
        return
    message = (
        f"target looks like production: {target.host} → {status.ip} "
        f"(HTTP {status.final_status}); full-mode payload testing may affect real users"
    )
    if not is_tty:
        raise UsageError(
            f"{message}; non-interactive run — pass --allow-prod to proceed (fail closed)"
        )
    approved = confirm(message) if confirm is not None else _prompt_default_n(message)
    if not approved:
        raise UsageError("production testing declined by user — run aborted")


def _is_prod_looking(target: Target, status: StatusResult) -> bool:
    """2xx final **and** globally routable IP **and** host not localhost/*.local."""
    host = target.host.lower()
    if host == "localhost" or host.endswith(".local"):
        return False
    if status.final_status is None or not 200 <= status.final_status < 300:
        return False
    if not status.ip:
        return False
    try:
        return ipaddress.ip_address(status.ip).is_global
    except ValueError:
        return False


def _prompt_default_n(message: str) -> bool:
    answer = input(f"{message} — proceed? [y/N] ")
    return answer.strip().lower() in {"y", "yes"}


def _utcnow() -> str:
    return datetime.now(UTC).isoformat()
