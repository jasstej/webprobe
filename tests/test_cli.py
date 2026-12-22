"""cli: target parsing table (spec §1), flag parsing/defaults (spec §10),
exit codes 0/1/2/3 (ADR-013), unsafe banner (ADR-004), report paths (A08)."""

from __future__ import annotations

import io
import json
import subprocess
import sys
from pathlib import Path

import pytest
from test_pipeline import FakeStage, make_finding, status_payload

from webprobe import __version__
from webprobe.cli import build_config, build_parser, load_targets, main, parse_target
from webprobe.fetcher import Fetcher
from webprobe.models import ExitCode, Report, RunConfig, Severity, StageName, Target, TechResult
from webprobe.pipeline import StageFactory, UsageError

ROOT = Path(__file__).resolve().parent.parent


# ---- parse_target: normalization table (spec §1) ------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (
            "example.com",
            Target(
                raw="example.com",
                scheme=None,
                host="example.com",
                port=None,
                path="",
                query="",
                fragment="",
            ),
        ),
        (
            "api.example.com",
            Target(
                raw="api.example.com",
                scheme=None,
                host="api.example.com",
                port=None,
                path="",
                query="",
                fragment="",
            ),
        ),
        (
            "https://Example.COM/Path?x=1#frag",
            Target(
                raw="https://Example.COM/Path?x=1#frag",
                scheme="https",
                host="example.com",
                port=None,
                path="/Path",
                query="x=1",
                fragment="frag",
            ),
        ),
        (
            "http://example.com:8080/a/b",
            Target(
                raw="http://example.com:8080/a/b",
                scheme="http",
                host="example.com",
                port=8080,
                path="/a/b",
                query="",
                fragment="",
            ),
        ),
        (
            "example.com:9090/p",
            Target(
                raw="example.com:9090/p",
                scheme=None,
                host="example.com",
                port=9090,
                path="/p",
                query="",
                fragment="",
            ),
        ),
        (
            "example.com/a?b=1",
            Target(
                raw="example.com/a?b=1",
                scheme=None,
                host="example.com",
                port=None,
                path="/a",
                query="b=1",
                fragment="",
            ),
        ),
        (
            "localhost:8000",
            Target(
                raw="localhost:8000",
                scheme=None,
                host="localhost",
                port=8000,
                path="",
                query="",
                fragment="",
            ),
        ),
        (
            "  example.com  ",
            Target(
                raw="example.com",
                scheme=None,
                host="example.com",
                port=None,
                path="",
                query="",
                fragment="",
            ),
        ),
        (
            "//example.com/x",
            Target(
                raw="//example.com/x",
                scheme=None,
                host="example.com",
                port=None,
                path="/x",
                query="",
                fragment="",
            ),
        ),
    ],
)
def test_parse_target_table(raw: str, expected: Target) -> None:
    assert parse_target(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "http://",  # no host
        "://x",  # no host
        "not a domain",  # whitespace in host
        "ht tp://x",  # whitespace in host
        "example.com:99999",  # invalid port
        "example.com:notaport",  # invalid port
    ],
)
def test_parse_target_rejects_garbage(raw: str) -> None:
    with pytest.raises(ValueError):
        parse_target(raw)


# ---- load_targets: file + positional ------------------------------------------


def test_load_targets_combines_file_and_positional(tmp_path: Path) -> None:
    targets_file = tmp_path / "targets.txt"
    targets_file.write_text(
        "# comment line\n\na.example.com\nhttps://b.example.com/p?q=1#frag\n",
        encoding="utf-8",
    )
    loaded = load_targets(targets_file, ["pos.example.com"])
    assert [t.host for t in loaded] == ["pos.example.com", "a.example.com", "b.example.com"]
    # full-line comments only — a "#" inside a URL line is kept as the fragment
    assert loaded[2].query == "q=1"
    assert loaded[2].fragment == "frag"


def test_load_targets_missing_file_is_usage_error(tmp_path: Path) -> None:
    with pytest.raises(UsageError, match="cannot read targets file"):
        load_targets(tmp_path / "nope.txt", [])


def test_load_targets_empty_is_usage_error() -> None:
    with pytest.raises(UsageError, match="no targets"):
        load_targets(None, [])


def test_load_targets_bad_line_is_usage_error(tmp_path: Path) -> None:
    targets_file = tmp_path / "targets.txt"
    targets_file.write_text("example.com\nnot a domain\n", encoding="utf-8")
    with pytest.raises(UsageError, match="invalid host"):
        load_targets(targets_file, [])


# ---- load_targets: dedupe (QA M1 finding 4) ------------------------------------


def test_load_targets_dedupes_exact_duplicates() -> None:
    loaded = load_targets(None, ["example.com", "example.com", "example.com"])
    assert len(loaded) == 1
    assert loaded[0].raw == "example.com"  # first occurrence wins


def test_load_targets_dedupes_scheme_variant_duplicates() -> None:
    # bare (scheme=None → https-first) and explicit https are the same target
    loaded = load_targets(None, ["example.com", "https://example.com"])
    assert len(loaded) == 1
    assert loaded[0].raw == "example.com"  # first occurrence wins
    reversed_order = load_targets(None, ["https://example.com", "example.com"])
    assert len(reversed_order) == 1
    assert reversed_order[0].raw == "https://example.com"  # first occurrence wins


def test_load_targets_dedupe_preserves_first_occurrence_order() -> None:
    loaded = load_targets(
        None, ["b.example.com", "a.example.com", "b.example.com", "c.example.com"]
    )
    assert [t.host for t in loaded] == ["b.example.com", "a.example.com", "c.example.com"]


def test_load_targets_dedupes_across_file_and_positional(tmp_path: Path) -> None:
    targets_file = tmp_path / "targets.txt"
    targets_file.write_text("example.com\nother.example.com\n", encoding="utf-8")
    loaded = load_targets(targets_file, ["https://example.com", "pos.example.com"])
    assert [t.host for t in loaded] == ["example.com", "pos.example.com", "other.example.com"]
    assert loaded[0].raw == "https://example.com"  # positional merged first, then deduped


def test_load_targets_keeps_explicit_http_distinct() -> None:
    # explicit http probes a different scheme than https-first — not a duplicate
    loaded = load_targets(None, ["http://example.com", "https://example.com"])
    assert len(loaded) == 2


# ---- build_config: defaults + flags --------------------------------------------


def test_flag_defaults() -> None:
    args = build_parser().parse_args([])
    config = build_config(args)
    assert config == RunConfig(mode="safe", user_agent=f"webprobe/{__version__}")


def test_all_flags_parse_and_map_to_config() -> None:
    args = build_parser().parse_args(
        [
            "-t",
            "targets.txt",
            "-o",
            "reports/custom",
            "--mode",
            "full",
            "--allow-prod",
            "--crawl-depth",
            "2",
            "--max-pages",
            "10",
            "--max-params",
            "20",
            "--threads",
            "4",
            "--timeout",
            "3.5",
            "--no-time-based",
            "--unsafe-destructive",
            "--no-xss",
            "--no-sqli",
            "--no-cve",
            "--no-crawl",
            "--post",
            "example.com",
        ]
    )
    assert args.targets_file == Path("targets.txt")
    assert args.targets == ["example.com"]
    config = build_config(args)
    assert config.mode == "full"
    assert config.allow_prod is True
    assert config.crawl_depth == 2
    assert config.max_pages == 10
    assert config.max_params == 20
    assert config.threads == 4
    assert config.timeout == 3.5
    assert config.time_based is False
    assert config.unsafe_destructive is True
    assert config.allow_post is True
    assert config.disabled == frozenset({"xss", "sqli", "cve", "crawl"})
    assert config.out_dir == Path("reports/custom")
    assert config.user_agent == f"webprobe/{__version__}"


def test_time_based_defaults_on() -> None:
    args = build_parser().parse_args(["--time-based"])
    assert build_config(args).time_based is True


@pytest.mark.parametrize(
    ("flag", "match"),
    [
        (["--threads", "0"], "threads"),
        (["--timeout", "0"], "timeout"),
        (["--crawl-depth", "-1"], "crawl-depth"),
        (["--max-pages", "0"], "max-pages"),
        (["--max-params", "0"], "max-params"),
    ],
)
def test_invalid_numeric_flags_are_usage_errors(flag: list[str], match: str) -> None:
    args = build_parser().parse_args(flag)
    with pytest.raises(UsageError, match=match):
        build_config(args)


def test_cve_only_with_no_cve_conflict() -> None:
    args = build_parser().parse_args(["--cve-only", "--no-cve"])
    with pytest.raises(UsageError, match="cve-only"):
        build_config(args)


def test_out_dir_outside_reports_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    args = build_parser().parse_args(["-o", str(tmp_path / "elsewhere")])
    with pytest.raises(UsageError, match="reports/"):
        build_config(args)
    args_relative = build_parser().parse_args(["-o", "../outside"])
    with pytest.raises(UsageError, match="reports/"):
        build_config(args_relative)


def test_out_dir_under_reports_accepted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    args = build_parser().parse_args(["-o", "reports/nested/out"])
    assert build_config(args).out_dir == Path("reports/nested/out")


# ---- main: exit codes and banners ------------------------------------------------


def test_unknown_flag_exits_2() -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--bogus"])
    assert excinfo.value.code == 2


def test_invalid_mode_exits_2() -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--mode", "turbo"])
    assert excinfo.value.code == 2


def test_no_targets_exits_2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    assert main([]) == int(ExitCode.USAGE)


def test_cve_only_no_cve_via_main_exits_2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    assert main(["example.com", "--cve-only", "--no-cve"]) == int(ExitCode.USAGE)


def test_out_dir_outside_reports_via_main_exits_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    assert main(["example.com", "-o", str(tmp_path / "elsewhere")]) == int(ExitCode.USAGE)


def _no_findings_factories() -> dict[StageName, StageFactory]:
    """Fake stages for clean-run assertions: no network, no findings."""
    return {
        "status": FakeStage("status", payload=status_payload()),
        "techdetect": FakeStage("techdetect", payload=TechResult(matches=(), favicon_hash=None)),
        "exposure": FakeStage("exposure"),
        "crawl": FakeStage("crawl"),
        "audit": FakeStage("audit"),
    }


def test_clean_run_exits_0_and_writes_json(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    exit_code = main(["example.com"], stage_factories=_no_findings_factories())
    assert exit_code == int(ExitCode.OK)
    report_path = tmp_path / "reports" / "out" / "report.json"
    assert report_path.is_file()
    data = json.loads(report_path.read_text(encoding="utf-8"))
    # report.json top-level keys map 1:1 to Report fields (contract §2)
    assert set(data) == {
        "tool",
        "version",
        "mode",
        "started_at",
        "finished_at",
        "config",
        "targets",
        "audit",
        "exit_code",
    }
    assert data["tool"] == "webprobe"
    assert data["version"] == __version__
    assert data["mode"] == "safe"
    assert data["audit"] == []


def test_findings_run_exits_1(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    stage = FakeStage("status", payload=status_payload(), findings=[make_finding(Severity.HIGH)])
    exit_code = main(["example.com"], stage_factories={"status": stage})
    assert exit_code == int(ExitCode.FINDINGS)


def test_unsafe_destructive_banner_printed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    exit_code = main(
        ["example.com", "--unsafe-destructive"],
        stage_factories=_no_findings_factories(),
    )
    captured = capsys.readouterr()
    assert "WARNING" in captured.err
    assert "ADR-004" in captured.err
    assert "NO destructive payloads" in captured.err
    assert exit_code == int(ExitCode.OK)


def test_banner_absent_without_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    main(["example.com"])
    captured = capsys.readouterr()
    assert "ADR-004" not in captured.err


def test_targets_file_via_main(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    targets_file = tmp_path / "t.txt"
    targets_file.write_text("# probe list\nexample.com\n\n", encoding="utf-8")
    exit_code = main(["-t", str(targets_file)], stage_factories=_no_findings_factories())
    assert exit_code == int(ExitCode.OK)
    data = json.loads((tmp_path / "reports" / "out" / "report.json").read_text(encoding="utf-8"))
    assert len(data["targets"]) == 1
    assert data["targets"][0]["target"]["host"] == "example.com"


def test_prod_guard_non_tty_exits_2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    factories: dict[StageName, StageFactory] = {
        "status": FakeStage("status", payload=status_payload()),
        "xss": FakeStage("xss"),
    }
    exit_code = main(["example.com", "--mode", "full"], stage_factories=factories, is_tty=False)
    assert exit_code == int(ExitCode.USAGE)


def test_prod_guard_allow_prod_exits_0(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    factories: dict[StageName, StageFactory] = {
        "status": FakeStage("status", payload=status_payload()),
        "xss": FakeStage("xss"),
    }
    exit_code = main(
        ["example.com", "--mode", "full", "--allow-prod"],
        stage_factories=factories,
        is_tty=False,
    )
    assert exit_code == int(ExitCode.OK)


def test_report_write_failure_exits_3(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "reports").mkdir()
    (tmp_path / "reports" / "out").write_text("occupied by a file", encoding="utf-8")
    exit_code = main(["example.com"])
    assert exit_code == int(ExitCode.FAILURE)
    assert "report write failed" in capsys.readouterr().err


# ---- report output robustness (QA M1 finding 1) ---------------------------------


def test_terminal_output_is_encoding_robust(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Non-UTF-8 stdout must not raise; exit code must match report.json.

    In-process reproduction of QA's ``LC_ALL=C PYTHONUTF8=0`` repro: swap in an
    ascii-only stdout. The terminal writer replaces unencodable characters
    (em-dash → ``?``) instead of raising ``UnicodeEncodeError``, which used to
    escape as a traceback with exit 1 while report.json embedded exit 0.
    """
    monkeypatch.chdir(tmp_path)
    raw_out = io.BytesIO()
    ascii_stdout = io.TextIOWrapper(raw_out, encoding="ascii", newline="", write_through=True)
    monkeypatch.setattr(sys, "stdout", ascii_stdout)
    exit_code = main(["example.com"], stage_factories=_no_findings_factories())
    assert exit_code == int(ExitCode.OK)
    output = raw_out.getvalue().decode("ascii")
    assert "webprobe" in output
    assert "exit code: 0" in output
    data = json.loads((tmp_path / "reports" / "out" / "report.json").read_text(encoding="utf-8"))
    assert data["exit_code"] == exit_code  # artifact and process agree


def test_terminal_report_failure_exits_3_without_traceback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Unexpected terminal-print failure → one stderr line + exit 3, no traceback."""
    monkeypatch.chdir(tmp_path)

    def boom(report: Report, out_dir: Path) -> None:
        raise RuntimeError("terminal exploded")

    monkeypatch.setattr("webprobe.cli.write_all", boom)
    exit_code = main(["example.com"], stage_factories=_no_findings_factories())
    assert exit_code == int(ExitCode.FAILURE)
    err = capsys.readouterr().err
    assert "report write failed" in err
    assert "terminal exploded" in err
    assert "Traceback" not in err
    # write_all is atomic on failure: no report.json, no partial artifacts.
    assert not (tmp_path / "reports" / "out" / "report.json").exists()


def test_json_write_unexpected_failure_exits_3_without_traceback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Non-OSError report-write failure → one stderr line + exit 3, no traceback."""
    monkeypatch.chdir(tmp_path)

    def boom(report: Report, out_dir: Path) -> None:
        raise ValueError("json exploded")

    monkeypatch.setattr("webprobe.cli.write_all", boom)
    exit_code = main(["example.com"], stage_factories=_no_findings_factories())
    assert exit_code == int(ExitCode.FAILURE)
    err = capsys.readouterr().err
    assert "report write failed" in err
    assert "json exploded" in err
    assert "Traceback" not in err


# ---- honest no-op reporting (QA M1 finding 2) ------------------------------------


def test_no_stages_ran_warns_on_stderr(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Zero-stage run must not read as clean."""
    monkeypatch.chdir(tmp_path)
    exit_code = main(["example.com"], stage_factories={})
    assert exit_code == int(ExitCode.OK)  # exit semantics unchanged (ADR-013)
    err = capsys.readouterr().err
    assert "no stages ran" in err
    assert "check stage registration" in err


def test_no_warning_when_a_stage_ran(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    stage = FakeStage("status", payload=status_payload())
    exit_code = main(["example.com"], stage_factories={"status": stage})
    assert exit_code == int(ExitCode.OK)
    assert "no stages ran" not in capsys.readouterr().err


def test_techdetect_factory_runs_without_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """M1 wiring sanity: factories receive (fetcher, config); no sockets used."""
    monkeypatch.chdir(tmp_path)
    seen: dict[str, object] = {}

    def factory(fetcher: Fetcher, config: RunConfig) -> FakeStage:
        seen["fetcher"] = fetcher
        seen["config"] = config
        return FakeStage("techdetect", payload=TechResult(matches=(), favicon_hash=None))

    exit_code = main(["example.com"], stage_factories={"techdetect": factory})
    assert exit_code == int(ExitCode.OK)
    assert seen["fetcher"] is not None
    assert seen["config"] is not None


# ---- python -m entry point -------------------------------------------------------


def test_python_dash_m_webprobe_help() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "webprobe", "--help"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0
    assert "usage: webprobe" in result.stdout
    assert "--unsafe-destructive" in result.stdout
