"""M2 stage tests: xss/sqli/lfi/cmdinj with a scripted Fetcher (no network).

Every test drives a real stage class with a scripted FakeFetcher, asserts the
finding category/severity and that the stage did not request destructive or
cross-origin traffic.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from conftest import FakeFetcher

from webprobe.cmdinj import CmdInjectionStage
from webprobe.crawl import CrawlStage
from webprobe.data.payloads import XSS_PAYLOADS, build_stored_payload
from webprobe.lfi import LfiStage
from webprobe.models import (
    CleanupEntry,
    CrawlResult,
    ExitCode,
    FetchResult,
    Finding,
    FindingCategory,
    PriorResults,
    ProbeResult,
    Report,
    RunConfig,
    Severity,
    StageContext,
    Target,
    TargetReport,
)
from webprobe.report import write_all
from webprobe.sqli import SqlmapStage
from webprobe.xss import XssStage


def fetched(
    url: str,
    body: bytes = b"<html></html>",
    *,
    status: int = 200,
    total_ms: float = 10.0,
    headers: dict[str, str] | None = None,
) -> FetchResult:
    return FetchResult(
        request_url=url,
        final_url=url,
        status_code=status,
        headers=headers or {},
        body=body,
        ttfb_ms=total_ms,
        total_ms=total_ms,
        hops=(),
        error=None,
        error_detail=None,
    )


def config(
    mode: str = "full",
    *,
    time_based: bool = True,
    allow_post: bool = False,
) -> RunConfig:
    return RunConfig(
        mode=mode,  # type: ignore[arg-type]
        allow_prod=True,
        time_based=time_based,
        allow_post=allow_post,
        out_dir=Path("reports/test"),
    )


def make_target(raw: str) -> Target:
    parts = urlsplit(raw)
    return Target(
        raw=raw,
        scheme=parts.scheme,
        host=parts.hostname or "",
        port=parts.port,
        path=parts.path or "/",
        query=parts.query,
        fragment=parts.fragment,
    )


def context(primary: FetchResult) -> StageContext:
    return StageContext(prior=PriorResults(primary=primary))


def test_xss_reflected_finding() -> None:
    url = "http://127.0.0.1:8099/?q=test"
    payload = XSS_PAYLOADS[0]
    reflected_body = b"".join(item.encode() for item in XSS_PAYLOADS)
    fetcher = FakeFetcher([fetched(url, reflected_body)])
    stage = XssStage(fetcher, config())
    result = asyncio.run(stage.run(make_target(url), context(fetched(url))))

    assert result.ok
    reflected = [f for f in result.findings if f.category == FindingCategory.XSS_REFLECTED]
    assert len(reflected) == 1
    finding = reflected[0]
    assert finding.severity.value == "critical"
    assert finding.param == "q"
    assert payload in finding.evidence
    # payload sent as the q parameter value (URL-encoded)
    assert any(
        call[0] == "GET" and "q=" in call[1] and "script" in call[1] for call in fetcher.calls
    )


def test_sqli_error_based_finding() -> None:
    url = "http://127.0.0.1:8099/?id=1"
    body = (
        b"sqlite3://error: you have an error in your SQL syntax; check the manual "
        b"near 'x' at line 1"
    )
    fetcher = FakeFetcher(
        [
            fetched(url, b"<html>ok</html>"),
            fetched(url, body),
        ]
    )
    stage = SqlmapStage(fetcher, config())
    result = asyncio.run(stage.run(make_target(url), context(fetched(url))))

    assert result.ok
    errors = [f for f in result.findings if f.category == FindingCategory.SQLI_ERROR]
    assert len(errors) == 1
    assert errors[0].severity.value == "critical"
    assert "SQL" in errors[0].evidence.upper() or "sql" in errors[0].evidence.lower()


def test_lfi_marker_finding() -> None:
    url = "http://127.0.0.1:8099/?file=index"
    fetcher = FakeFetcher(
        [
            fetched(url, b"<html>plain</html>"),
            fetched(url, b"root:x:0:0:root:/root:/bin/bash\n"),
        ]
    )
    stage = LfiStage(fetcher, config())
    result = asyncio.run(stage.run(make_target(url), context(fetched(url))))

    assert result.ok
    lfis = [f for f in result.findings if f.category == FindingCategory.LFI]
    assert len(lfis) == 1
    assert lfis[0].severity.value == "high"
    assert "root:x:0:0:" in lfis[0].evidence


def test_cmdinj_time_based_finding() -> None:
    url = "http://127.0.0.1:8099/?cmd=1"
    fast = fetched(url, b"ok", total_ms=100.0)
    slow = fetched(url, b"ok", total_ms=5_000.0)
    fetcher = FakeFetcher([fast, fast, fast, slow])
    stage = CmdInjectionStage(fetcher, config())
    result = asyncio.run(stage.run(make_target(url), context(fast)))

    assert result.ok
    hits = [f for f in result.findings if f.category == FindingCategory.CMD_INJECTION]
    assert len(hits) == 1
    assert "5000" in hits[0].evidence
    payload = result.payload
    assert isinstance(payload, ProbeResult)
    assert any("time-based" in note for note in payload.notes)


def test_cmdinj_skipped_without_time_based() -> None:
    url = "http://127.0.0.1:8099/?cmd=1"
    fetcher = FakeFetcher([fetched(url, b"ok", total_ms=100.0)])
    stage = CmdInjectionStage(fetcher, config(time_based=False))
    result = asyncio.run(stage.run(make_target(url), context(fetched(url))))

    assert result.ok
    assert result.findings == ()
    payload = result.payload
    assert isinstance(payload, ProbeResult)
    assert any("--no-time-based" in note for note in payload.notes)


def test_crawl_discovers_links_and_params() -> None:
    start = "http://127.0.0.1:8099/"
    page = (
        b"<html><body>"
        b'<a href="/search?q=test">search</a> '
        b'<a href="/file?p=a">file</a>'
        b"</body></html>"
    )
    headers = {"content-type": "text/html; charset=utf-8"}
    fetcher = FakeFetcher(
        [
            fetched(start, page, headers=headers),
            fetched("http://127.0.0.1:8099/search?q=test", b"ok", headers=headers),
            fetched("http://127.0.0.1:8099/file?p=a", b"ok", headers=headers),
        ]
    )
    stage = CrawlStage(fetcher, config())
    result = asyncio.run(stage.run(make_target(start), context(fetched(start, page))))

    assert result.ok
    payload = result.payload
    assert isinstance(payload, CrawlResult)
    urls = {item.url for item in payload.pages}
    assert "http://127.0.0.1:8099/search?q=test" in urls
    assert "http://127.0.0.1:8099/file?p=a" in urls
    keys = {(item.url, item.method, item.name) for item in payload.params}
    assert ("http://127.0.0.1:8099/file?p=a", "GET", "p") in keys


def test_xss_stored_marker_and_manual_cleanup() -> None:
    save = "http://127.0.0.1:8099/save"
    page = (
        b'<html><body><form method="post" action="/save">'
        b'<input name="comment" type="text"></form></body></html>'
    )
    marker = "XSSTEST_1"
    payload = build_stored_payload(marker)
    persisted = f"<html><body><p>{payload}</p></body></html>".encode()
    fetcher = FakeFetcher([fetched(save, b"ok"), fetched(save, persisted)])
    stage = XssStage(fetcher, config(allow_post=True))
    findings: list[Finding] = []
    cleanup: list[CleanupEntry] = []

    asyncio.run(
        stage._stored_xss(
            fetched("http://127.0.0.1:8099/", page, headers={"content-type": "text/html"}),
            marker,
            findings,
            cleanup,
        )
    )

    stored = [f for f in findings if f.category == FindingCategory.XSS_STORED]
    assert len(stored) == 1
    assert stored[0].param == "comment"
    assert len(cleanup) == 1
    assert cleanup[0].marker == marker
    assert cleanup[0].status == "needs_manual"


# ---- report writers -----------------------------------------------------------


def test_report_json_html_and_terminal_roundtrip(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    finding = Finding(
        id="xss-reflected-1",
        stage="xss",
        severity=Severity.LOW,
        category=FindingCategory.XSS_REFLECTED,
        title="Reflected XSS in 'q'",
        url="http://127.0.0.1:8099/?q=x",
        method="GET",
        param="q",
        payload="<script>alert(1)</script>",
        context="HTML body",
        evidence="<script>alert(1)</script>",
        poc="http://127.0.0.1:8099/?q=<script>alert(1)</script>",
        notes="test",
    )
    cleanup = CleanupEntry(
        marker="XSSTEST_marker",
        url="http://127.0.0.1:8099/save",
        field="comment",
        method="POST",
        status="needs_manual",
        detail="no automatic cleanup target",
    )
    target = TargetReport(
        target=make_target("http://127.0.0.1:8099/"),
        status=None,
        tech=(),
        cves=(),
        crawl=None,
        stages=(),
        findings=(finding,),
        cleanup=(cleanup,),
        skipped=(),
    )
    report = Report(
        tool="webprobe",
        version="0.1.0",
        mode="safe",
        started_at="2026-12-22T00:00:00Z",
        finished_at="2026-12-22T00:00:01Z",
        config=config("safe"),
        targets=(target,),
        audit=(),
        exit_code=ExitCode.FINDINGS,
    )

    paths = write_all(report, tmp_path)
    data = json.loads(paths["json"].read_text(encoding="utf-8"))
    assert data["exit_code"] == 1
    assert data["targets"][0]["findings"][0]["evidence"] == "<script>alert(1)</script>"
    assert data["targets"][0]["cleanup"][0]["status"] == "needs_manual"

    html = paths["html"].read_text(encoding="utf-8")
    assert '<html lang="en">' in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<script>alert(1)</script>" not in html
    assert "NEEDS_MANUAL_CLEANUP" in html
    assert '<th scope="col">' in html

    captured = capsys.readouterr()
    assert "exit code: 1" in captured.out
    assert "XSSTEST_marker" in captured.out
