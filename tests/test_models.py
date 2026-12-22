"""models.py: construction/invariants, Target helpers, slug ids, severity rank."""

from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest

from webprobe.models import (
    SEVERITY_RANK,
    AuditLog,
    AuditRecord,
    Classification,
    ExitCode,
    FetchError,
    FetchResult,
    FindingCategory,
    PriorResults,
    RunConfig,
    Severity,
    StageContext,
    Target,
    TechCategory,
    finding_id,
)


def _target(**overrides: object) -> Target:
    base: dict[str, object] = {
        "raw": "example.com",
        "scheme": None,
        "host": "example.com",
        "port": None,
        "path": "",
        "query": "",
        "fragment": "",
    }
    base.update(overrides)
    return Target(**base)  # type: ignore[arg-type]  # helper spreads typed literal defaults


def _fetch_result(**overrides: object) -> FetchResult:
    base: dict[str, object] = {
        "request_url": "https://example.com/",
        "final_url": "https://example.com/",
        "status_code": 200,
        "headers": {},
        "body": b"",
        "ttfb_ms": 1.0,
        "total_ms": 2.0,
        "hops": (),
        "error": None,
        "error_detail": None,
    }
    base.update(overrides)
    return FetchResult(**base)  # type: ignore[arg-type]  # helper spreads typed literal defaults


# ---- Target -----------------------------------------------------------------


def test_target_authority_bare() -> None:
    assert _target().authority == "example.com"


def test_target_authority_with_port() -> None:
    assert _target(port=8080).authority == "example.com:8080"


def test_target_url_empty_path_becomes_slash() -> None:
    assert _target(scheme="https").url("https") == "https://example.com/"


def test_target_url_with_port_path_query() -> None:
    target = _target(scheme="http", port=8080, path="/a/b", query="x=1&y=2")
    assert target.url("http") == "http://example.com:8080/a/b?x=1&y=2"


def test_target_url_never_contains_fragment() -> None:
    """Fragment is display-only — never sent on the wire (spec §1)."""
    target = _target(scheme="https", path="/p", fragment="section-2")
    assert "section-2" not in target.url("https")


def test_target_is_frozen_with_slots() -> None:
    target = _target()
    with pytest.raises(dataclasses.FrozenInstanceError):
        target.host = "evil.example"  # type: ignore[misc]  # verifying frozen enforcement
    assert not hasattr(target, "__dict__")  # slots=True per contract §2


# ---- FetchResult -------------------------------------------------------------


def test_fetch_result_ok_true_when_response_without_error() -> None:
    assert _fetch_result().ok


def test_fetch_result_not_ok_without_response() -> None:
    assert not _fetch_result(status_code=None).ok


def test_fetch_result_not_ok_with_error() -> None:
    assert not _fetch_result(error=FetchError.TIMEOUT, status_code=None).ok


# ---- enums -------------------------------------------------------------------


def test_enum_values_match_contract() -> None:
    assert [member.value for member in Severity] == [
        "critical",
        "high",
        "medium",
        "low",
        "info",
    ]
    assert [member.value for member in Classification] == [
        "LIVE",
        "REDIRECT",
        "DOWN",
        "TIMEOUT",
        "BLOCKED",
        "ERROR",
    ]
    assert int(ExitCode.OK) == 0
    assert int(ExitCode.FINDINGS) == 1
    assert int(ExitCode.USAGE) == 2
    assert int(ExitCode.FAILURE) == 3
    assert TechCategory.CDN_WAF.value == "cdn_waf"


def test_severity_rank_orders_descending() -> None:
    assert len(SEVERITY_RANK) == len(Severity)
    assert SEVERITY_RANK[Severity.CRITICAL] < SEVERITY_RANK[Severity.INFO]
    ranks = sorted(SEVERITY_RANK.values())
    assert ranks == [0, 1, 2, 3, 4]


# ---- finding id slug ----------------------------------------------------------


def test_finding_id_slug_format() -> None:
    slug = finding_id(FindingCategory.XSS_REFLECTED, "GET", "https://a.test/?q=1", "q")
    assert slug == "xss_reflected:GET:https://a.test/?q=1#q"


def test_finding_id_without_param_ends_with_hash() -> None:
    slug = finding_id(FindingCategory.INFO_LEAK, "GET", "https://a.test/", None)
    assert slug == "info_leak:GET:https://a.test/#"


def test_finding_id_is_stable() -> None:
    first = finding_id(FindingCategory.CORS, "GET", "https://a.test/x", "origin")
    second = finding_id(FindingCategory.CORS, "GET", "https://a.test/x", "origin")
    assert first == second


# ---- AuditLog ----------------------------------------------------------------


def test_audit_log_appends_and_returns_tuple() -> None:
    log = AuditLog()
    assert log.records == ()
    first = AuditRecord(
        ts="2026-12-22T00:00:00+00:00",
        stage="status",
        method="GET",
        url="https://a.test/",
        param=None,
        payload=None,
        body=None,
        status=200,
        error=None,
        response_snippet="",
    )
    second = dataclasses.replace(first, url="https://a.test/b")
    log.record(first)
    log.record(second)
    records: tuple[AuditRecord, ...] = log.records
    assert isinstance(records, tuple)
    assert [rec.url for rec in records] == ["https://a.test/", "https://a.test/b"]


# ---- PriorResults / StageContext ----------------------------------------------


def test_prior_results_defaults() -> None:
    prior = PriorResults()
    assert prior.primary is None
    assert prior.status is None
    assert prior.tech == ()
    assert prior.cves == ()
    assert prior.crawl is None


def test_stage_context_requires_prior() -> None:
    with pytest.raises(TypeError):
        StageContext()  # type: ignore[call-arg]  # contract §2: prior is required
    ctx = StageContext(prior=PriorResults())
    assert ctx.prior.primary is None


# ---- RunConfig ----------------------------------------------------------------


def test_run_config_defaults_match_contract() -> None:
    config = RunConfig(mode="safe")
    assert config.timeout == 10.0
    assert config.threads == 10
    assert config.crawl_depth == 5
    assert config.max_pages == 300
    assert config.max_params == 1000
    assert config.time_based is True
    assert config.allow_post is False
    assert config.allow_prod is False
    assert config.unsafe_destructive is False
    assert config.cve_only is False
    assert config.disabled == frozenset()
    assert config.out_dir == Path("reports/out")
    assert config.user_agent == "webprobe/<version>"
    assert config.boolean_length_delta == 0.10
    assert config.boolean_similarity == 0.90


def test_run_config_frozen() -> None:
    config = RunConfig(mode="safe")
    with pytest.raises(dataclasses.FrozenInstanceError):
        config.mode = "full"  # type: ignore[misc]  # verifying frozen enforcement
