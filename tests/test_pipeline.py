"""pipeline: enabled_stages matrix, stage order, skip rules (ADR-012),
prod-guard (ADR-013), Report assembly, exit codes, contextvar attribution."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Sequence
from datetime import datetime
from typing import Literal

import httpx
import pytest

from webprobe import __version__
from webprobe.cli import parse_target
from webprobe.fetcher import Fetcher
from webprobe.models import (
    Classification,
    CleanupEntry,
    CrawlPage,
    CrawlResult,
    CveFinding,
    CveResult,
    ExitCode,
    Finding,
    FindingCategory,
    Report,
    RunConfig,
    RunMode,
    Severity,
    StageContext,
    StageName,
    StagePayload,
    StageResult,
    StatusResult,
    Target,
    TargetReport,
    TechCategory,
    TechMatch,
    TechResult,
)
from webprobe.pipeline import (
    STAGE_ORDER,
    Stage,
    StageFactory,
    UsageError,
    compute_exit_code,
    enabled_stages,
    run_all,
)

ALL_STAGES: tuple[StageName, ...] = STAGE_ORDER
SAFE_STAGES: tuple[StageName, ...] = STAGE_ORDER[:6]


# ---- helpers -----------------------------------------------------------------


class FakeStage:
    """Scripted stage (test double — the no-self-mutation rule binds real stages).

    Doubles as its own stage factory: ``stage_factories={"xss": stage}`` works
    because ``__call__(fetcher, config)`` returns the stage itself.
    """

    def __init__(
        self,
        name: StageName,
        payload: StagePayload = None,
        findings: Sequence[Finding] = (),
        on_run: Callable[[], Awaitable[None]] | None = None,
    ) -> None:
        self.name = name
        self._payload = payload
        self._findings = tuple(findings)
        self._on_run = on_run
        self.runs = 0

    def __call__(self, fetcher: Fetcher, config: RunConfig) -> Stage:
        del fetcher, config
        return self

    async def run(self, target: Target, ctx: StageContext) -> StageResult:
        del target, ctx
        self.runs += 1
        if self._on_run is not None:
            await self._on_run()
        return StageResult(
            stage=self.name,
            ok=True,
            error=None,
            findings=self._findings,
            cleanup=(),
            payload=self._payload,
            duration_ms=1.0,
        )


def status_payload(
    classification: Classification = Classification.LIVE,
    *,
    ip: str = "93.184.216.34",
    final_status: int | None = 200,
) -> StatusResult:
    return StatusResult(
        classification=classification,
        final_url="https://example.com/",
        final_status=final_status,
        hops=(),
        ttfb_ms=1.0,
        total_ms=2.0,
        title="Home",
        server="nginx",
        x_powered_by=None,
        content_length=None,
        content_type="text/html",
        ip=ip,
        schemes_attempted=("https",),
        note=None,
    )


def make_finding(
    severity: Severity,
    stage: StageName = "status",
    category: FindingCategory = FindingCategory.HEADER_MISSING,
) -> Finding:
    return Finding(
        id=f"{category}:{stage}",
        stage=stage,
        severity=severity,
        category=category,
        title="test finding",
        url="https://example.com/",
        method="GET",
        param=None,
        payload=None,
        context=None,
        evidence="evidence",
        poc="https://example.com/",
        notes=None,
    )


def make_target_report(
    *,
    findings: Sequence[Finding] = (),
    cves: Sequence[CveFinding] = (),
    cleanup: Sequence[CleanupEntry] = (),
) -> TargetReport:
    return TargetReport(
        target=parse_target("example.com"),
        status=None,
        tech=(),
        cves=tuple(cves),
        crawl=None,
        stages=(),
        findings=tuple(findings),
        cleanup=tuple(cleanup),
        skipped=(),
    )


def cve_finding() -> CveFinding:
    return CveFinding(
        cve_id="CVE-2026-12345",
        severity="HIGH",
        cvss=7.5,
        summary="test cve",
        source="osv",
        product="nginx",
        version="1.0.0",
        url=None,
    )


def cleanup_entry(status: Literal["cleaned", "needs_manual"]) -> CleanupEntry:
    return CleanupEntry(
        marker="XSSTEST_1_2",
        url="https://example.com/",
        field="q",
        method="GET",
        status=status,
        detail="test",
    )


def target() -> Target:
    return parse_target("example.com")


# ---- enabled_stages: mode gating matrix --------------------------------------


@pytest.mark.parametrize("stage", ALL_STAGES)
def test_safe_mode_matrix(stage: StageName) -> None:
    enabled = enabled_stages(RunConfig(mode="safe"))
    assert (stage in enabled) == (stage in SAFE_STAGES), f"{stage} gating wrong in safe mode"


@pytest.mark.parametrize("stage", ALL_STAGES)
def test_full_mode_matrix(stage: StageName) -> None:
    enabled = enabled_stages(RunConfig(mode="full"))
    assert stage in enabled, f"{stage} must run in full mode"


def test_full_mode_order_is_contract_order() -> None:
    assert enabled_stages(RunConfig(mode="full")) == STAGE_ORDER


def test_safe_mode_order_is_contract_order_prefix() -> None:
    assert enabled_stages(RunConfig(mode="safe")) == SAFE_STAGES


@pytest.mark.parametrize("mode", ["safe", "full"])
def test_cve_only_path(mode: RunMode) -> None:
    config = RunConfig(mode=mode, cve_only=True)
    assert enabled_stages(config) == ("status", "techdetect", "cve")


def test_disabled_stages_removed() -> None:
    config = RunConfig(mode="full", disabled=frozenset({"xss", "cve", "crawl"}))
    enabled = enabled_stages(config)
    assert "xss" not in enabled
    assert "cve" not in enabled
    assert "crawl" not in enabled
    assert "sqli" in enabled
    assert "status" in enabled
    assert len(enabled) == 7


def test_cve_only_with_no_cve_is_usage_error() -> None:
    config = RunConfig(mode="safe", cve_only=True, disabled=frozenset({"cve"}))
    with pytest.raises(UsageError):
        enabled_stages(config)


# ---- compute_exit_code (ADR-013) ----------------------------------------------


def test_exit_ok_when_no_findings() -> None:
    assert compute_exit_code([]) == ExitCode.OK
    assert compute_exit_code([make_target_report()]) == ExitCode.OK


def test_exit_ok_for_info_only_findings() -> None:
    report = make_target_report(findings=[make_finding(Severity.INFO)])
    assert compute_exit_code([report]) == ExitCode.OK


@pytest.mark.parametrize(
    "severity", [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]
)
def test_exit_findings_for_non_info_severity(severity: Severity) -> None:
    report = make_target_report(findings=[make_finding(severity)])
    assert compute_exit_code([report]) == ExitCode.FINDINGS


def test_exit_findings_for_cves() -> None:
    report = make_target_report(cves=[cve_finding()])
    assert compute_exit_code([report]) == ExitCode.FINDINGS


def test_exit_findings_for_manual_cleanup() -> None:
    report = make_target_report(cleanup=[cleanup_entry("needs_manual")])
    assert compute_exit_code([report]) == ExitCode.FINDINGS


def test_exit_ok_for_auto_cleaned_cleanup() -> None:
    report = make_target_report(cleanup=[cleanup_entry("cleaned")])
    assert compute_exit_code([report]) == ExitCode.OK


def test_exit_scans_all_targets() -> None:
    clean = make_target_report()
    dirty = make_target_report(findings=[make_finding(Severity.LOW)])
    assert compute_exit_code([clean, clean]) == ExitCode.OK
    assert compute_exit_code([clean, dirty]) == ExitCode.FINDINGS


# ---- run_all: stage order, prior wiring, report assembly -----------------------


def test_stage_execution_order_regardless_of_factory_order() -> None:
    payload_by_name: dict[StageName, StagePayload] = {
        "status": status_payload(),
        "techdetect": TechResult(matches=(_tech_match(),), favicon_hash=None),
        "cve": CveResult(cves=(cve_finding(),), versionless=(), lookup_error=None),
        "crawl": CrawlResult(
            pages=(
                CrawlPage(
                    url="https://example.com/",
                    depth=0,
                    status_code=200,
                    title="Home",
                    content_type="text/html",
                    link_count=1,
                    param_count=0,
                ),
            ),
            params=(),
            truncated_pages=False,
            truncated_params=False,
            skipped_external=0,
        ),
        "audit": None,
        "cmdinj": None,
    }
    scrambled: list[StageName] = ["cmdinj", "audit", "status", "cve", "techdetect", "crawl"]
    factories: dict[StageName, StageFactory] = {
        name: FakeStage(name, payload_by_name[name]) for name in scrambled
    }
    config = RunConfig(mode="full", allow_prod=True)  # status payload is prod-looking

    report = asyncio.run(run_all([target()], config, stage_factories=factories))
    executed = [result.stage for result in report.targets[0].stages]
    expected = [name for name in STAGE_ORDER if name in scrambled]
    assert executed == expected
    # prior wiring: stage payloads propagated into TargetReport
    assert report.targets[0].status is not None
    assert report.targets[0].tech == (_tech_match(),)
    assert len(report.targets[0].cves) == 1
    assert report.targets[0].crawl is not None


def _tech_match() -> TechMatch:
    return TechMatch(
        product="nginx",
        version="1.25.0",
        category=TechCategory.SERVER,
        source="header",
        evidence="Server: nginx",
        rule_id="nginx-header",
    )


# ---- skip rules (ADR-012) ------------------------------------------------------


@pytest.mark.parametrize("classification", [Classification.DOWN, Classification.TIMEOUT])
def test_down_or_timeout_skips_remaining_stages(classification: Classification) -> None:
    status_stage = FakeStage("status", payload=status_payload(classification))
    tech_stage = FakeStage("techdetect", payload=TechResult(matches=(), favicon_hash=None))
    xss_stage = FakeStage("xss")
    config = RunConfig(mode="full")
    factories: dict[StageName, StageFactory] = {
        "status": status_stage,
        "techdetect": tech_stage,
        "xss": xss_stage,
    }

    report: Report = asyncio.run(run_all([target()], config, stage_factories=factories))
    target_report = report.targets[0]
    assert status_stage.runs == 1
    assert tech_stage.runs == 0
    assert xss_stage.runs == 0
    skipped_names = [name for name, _reason in target_report.skipped]
    assert skipped_names == list(STAGE_ORDER[1:])
    assert all(reason == "target unreachable" for _name, reason in target_report.skipped)
    assert len(target_report.stages) == 1


@pytest.mark.parametrize("classification", [Classification.BLOCKED, Classification.ERROR])
def test_blocked_or_error_does_not_short_circuit(classification: Classification) -> None:
    status_stage = FakeStage("status", payload=status_payload(classification))
    tech_stage = FakeStage("techdetect", payload=TechResult(matches=(), favicon_hash=None))
    config = RunConfig(mode="safe")
    factories: dict[StageName, StageFactory] = {"status": status_stage, "techdetect": tech_stage}

    report: Report = asyncio.run(run_all([target()], config, stage_factories=factories))
    assert status_stage.runs == 1
    assert tech_stage.runs == 1
    # QA M1 finding 2: safe stages with no factory are recorded, never silent
    skipped_names = [name for name, _reason in report.targets[0].skipped]
    assert skipped_names == ["exposure", "cve", "crawl", "audit"]
    assert all(
        reason == "stage not implemented (no factory registered)"
        for _name, reason in report.targets[0].skipped
    )


def test_stages_absent_from_factories_are_recorded_as_skipped() -> None:
    """QA M1 finding 2: unregistered stages must be visible, not silent."""
    status_stage = FakeStage("status", payload=status_payload())
    config = RunConfig(mode="safe")

    report: Report = asyncio.run(
        run_all([target()], config, stage_factories={"status": status_stage})
    )
    assert [result.stage for result in report.targets[0].stages] == ["status"]
    skipped_names = [name for name, _reason in report.targets[0].skipped]
    assert skipped_names == ["techdetect", "exposure", "cve", "crawl", "audit"]
    assert all(
        reason == "stage not implemented (no factory registered)"
        for _name, reason in report.targets[0].skipped
    )


# ---- prod-guard (ADR-013) ------------------------------------------------------


def _prod_factories() -> dict[StageName, StageFactory]:
    return {
        "status": FakeStage("status", payload=status_payload()),
        "xss": FakeStage("xss"),
    }


def test_prod_guard_denies_non_tty_full_mode() -> None:
    config = RunConfig(mode="full")
    with pytest.raises(UsageError, match="non-interactive"):
        asyncio.run(run_all([target()], config, stage_factories=_prod_factories(), is_tty=False))


def test_prod_guard_allow_prod_skips_prompt() -> None:
    config = RunConfig(mode="full", allow_prod=True)

    report: Report = asyncio.run(
        run_all([target()], config, stage_factories=_prod_factories(), is_tty=False)
    )
    assert report.exit_code == ExitCode.OK


def test_prod_guard_tty_denial_aborts() -> None:
    config = RunConfig(mode="full")
    with pytest.raises(UsageError, match="declined"):
        asyncio.run(
            run_all(
                [target()],
                config,
                stage_factories=_prod_factories(),
                is_tty=True,
                confirm=lambda _msg: False,
            )
        )


def test_prod_guard_tty_approval_proceeds() -> None:
    config = RunConfig(mode="full")

    report: Report = asyncio.run(
        run_all(
            [target()],
            config,
            stage_factories=_prod_factories(),
            is_tty=True,
            confirm=lambda _msg: True,
        )
    )
    assert [result.stage for result in report.targets[0].stages] == ["status", "xss"]


@pytest.mark.parametrize(
    ("ip", "final_status"),
    [
        ("10.0.0.1", 200),  # private IP → not prod-looking
        ("192.168.1.5", 200),  # private
        ("93.184.216.34", 404),  # not 2xx
        ("93.184.216.34", None),  # no final status
    ],
)
def test_prod_guard_passes_non_prod_looking(ip: str, final_status: int | None) -> None:
    config = RunConfig(mode="full")
    factories: dict[StageName, StageFactory] = {
        "status": FakeStage("status", payload=status_payload(ip=ip, final_status=final_status)),
        "xss": FakeStage("xss"),
    }

    report: Report = asyncio.run(
        run_all([target()], config, stage_factories=factories, is_tty=False)
    )
    assert [result.stage for result in report.targets[0].stages] == ["status", "xss"]


def test_prod_guard_skips_localhost() -> None:
    config = RunConfig(mode="full")
    local = parse_target("localhost:8000")
    factories: dict[StageName, StageFactory] = {
        "status": FakeStage("status", payload=status_payload()),
        "xss": FakeStage("xss"),
    }

    report: Report = asyncio.run(run_all([local], config, stage_factories=factories, is_tty=False))
    assert [result.stage for result in report.targets[0].stages] == ["status", "xss"]


def test_prod_guard_not_applied_in_safe_mode() -> None:
    config = RunConfig(mode="safe")
    factories: dict[StageName, StageFactory] = {
        "status": FakeStage("status", payload=status_payload())
    }

    report: Report = asyncio.run(
        run_all([target()], config, stage_factories=factories, is_tty=False)
    )
    assert report.exit_code == ExitCode.OK


def test_prod_guard_not_evaluated_without_payload_stages() -> None:
    """No payload stage instance → nothing to guard (M1 has no stage modules)."""
    config = RunConfig(mode="full")
    factories: dict[StageName, StageFactory] = {
        "status": FakeStage("status", payload=status_payload())
    }

    report: Report = asyncio.run(
        run_all([target()], config, stage_factories=factories, is_tty=False)
    )
    assert [result.stage for result in report.targets[0].stages] == ["status"]


# ---- contextvar stage attribution (A09) ----------------------------------------


def test_stage_contextvar_attribution_for_audit_records() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"probe")

    def make_stage(fetcher: Fetcher, config: RunConfig) -> Stage:
        del config

        async def on_run() -> None:
            await fetcher.get("https://example.com/probe")

        return FakeStage("techdetect", on_run=on_run)

    config = RunConfig(mode="safe")

    report: Report = asyncio.run(
        run_all(
            [target()],
            config,
            stage_factories={"techdetect": make_stage},
            transport=httpx.MockTransport(handler),
        )
    )
    assert len(report.audit) == 1
    assert report.audit[0].stage == "techdetect"
    assert report.audit[0].url == "https://example.com/probe"


# ---- findings ordering ----------------------------------------------------------


def test_findings_sorted_by_severity_then_stage_order() -> None:
    info_finding = make_finding(Severity.INFO, stage="status")
    critical_finding = make_finding(Severity.CRITICAL, stage="status")
    high_finding = make_finding(Severity.HIGH, stage="techdetect")
    factories: dict[StageName, StageFactory] = {
        "status": FakeStage(
            "status",
            payload=status_payload(),
            findings=[info_finding, critical_finding],
        ),
        "techdetect": FakeStage(
            "techdetect",
            payload=TechResult(matches=(), favicon_hash=None),
            findings=[high_finding],
        ),
    }
    config = RunConfig(mode="safe")

    report: Report = asyncio.run(run_all([target()], config, stage_factories=factories))
    severities = [finding.severity for finding in report.targets[0].findings]
    assert severities == [Severity.CRITICAL, Severity.HIGH, Severity.INFO]


# ---- Report assembly ------------------------------------------------------------


def test_report_assembly_fields() -> None:
    config = RunConfig(mode="safe")

    report: Report = asyncio.run(run_all([target()], config))
    assert report.tool == "webprobe"
    assert report.version == __version__
    assert report.mode == "safe"
    assert report.config is config
    assert len(report.targets) == 1
    assert report.audit == ()
    assert report.exit_code == ExitCode.OK
    started = datetime.fromisoformat(report.started_at)
    finished = datetime.fromisoformat(report.finished_at)
    assert started <= finished


def test_report_exit_code_end_to_end_findings() -> None:
    finding = make_finding(Severity.HIGH)
    factories: dict[StageName, StageFactory] = {
        "status": FakeStage("status", payload=status_payload(), findings=[finding])
    }
    config = RunConfig(mode="safe")

    report: Report = asyncio.run(run_all([target()], config, stage_factories=factories))
    assert report.exit_code == ExitCode.FINDINGS


def test_cve_only_end_to_end_excludes_payload_stages() -> None:
    status_stage = FakeStage("status", payload=status_payload())
    xss_stage = FakeStage("xss")
    config = RunConfig(mode="full", cve_only=True)
    factories: dict[StageName, StageFactory] = {"status": status_stage, "xss": xss_stage}

    report: Report = asyncio.run(run_all([target()], config, stage_factories=factories))
    assert status_stage.runs == 1
    assert xss_stage.runs == 0
    assert [result.stage for result in report.targets[0].stages] == ["status"]


def test_multiple_targets_each_get_own_context() -> None:
    config = RunConfig(mode="safe")
    status_stage = FakeStage("status", payload=status_payload())
    factories: dict[StageName, StageFactory] = {"status": status_stage}

    report: Report = asyncio.run(
        run_all(
            [parse_target("a.example.com"), parse_target("b.example.com")],
            config,
            stage_factories=factories,
        )
    )
    assert len(report.targets) == 2
    assert status_stage.runs == 2, "one shared stage instance serves all targets (ADR-012)"
    assert report.targets[0].target.host == "a.example.com"
    assert report.targets[1].target.host == "b.example.com"
