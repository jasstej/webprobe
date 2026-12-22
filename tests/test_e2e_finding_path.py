"""End-to-end finding-path test: a local fixture triggers XSS/SQLi/LFI.

The fixture is a tiny HTTP server on an ephemeral localhost port (no external
network). It reflects a query parameter, returns a DBMS error for an ``id``
parameter, and serves ``/etc/passwd`` markers for a ``p`` parameter, so the
full-mode stages produce real findings and the CLI writes a report with exit 1.
"""

from __future__ import annotations

import http.server
import json
import threading
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

from webprobe.cli import main

INDEX = (
    '<!doctype html><html lang="en"><head><title>Fixture</title></head><body>'
    "<h1>Fixture</h1>"
    '<form method="get" action="/search"><input name="q"><input name="id"></form>'
    '<a href="/search?q=test">search</a> '
    '<a href="/file?p=a">file</a>'
    "</body></html>"
)

SQL_ERROR = (
    b"sqlite3://error: you have an error in your SQL syntax; check the manual near 'x' at line 1"
)
PASSWD = b"root:x:0:0:root:/root:/bin/bash\n"


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)
        if parsed.path == "/":
            body = INDEX.encode()
        elif parsed.path == "/search":
            if "id" in params:
                body = SQL_ERROR
            elif "q" in params:
                body = f"<html><body><h1>{params['q'][0]}</h1></body></html>".encode()
            else:
                body = INDEX.encode()
        elif parsed.path == "/file":
            body = PASSWD if "p" in params else INDEX.encode()
        else:
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"not found")
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        del format, args


@pytest.mark.integration
def test_e2e_finding_path_writes_reports_and_exits_1(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.chdir(tmp_path)
    try:
        code = main(
            [
                "-o",
                "reports/out",
                f"http://127.0.0.1:{port}",
                "--mode",
                "full",
                "--allow-prod",
                "--no-cve",
                "--threads",
                "4",
            ]
        )
    finally:
        server.shutdown()

    captured = capsys.readouterr()
    assert code == 1
    assert "exit code: 1" in captured.out

    report_path = tmp_path / "reports" / "out" / "report.json"
    assert report_path.is_file()
    data = json.loads(report_path.read_text(encoding="utf-8"))
    findings = [finding for target in data["targets"] for finding in target["findings"]]
    categories = {finding["category"] for finding in findings}
    assert {"xss_reflected", "sqli_error", "lfi"} <= categories

    target = data["targets"][0]
    assert all(stage["ok"] for stage in target["stages"])
    assert "cve" not in {stage["stage"] for stage in target["stages"]}

    html = (tmp_path / "reports" / "out" / "report.html").read_text(encoding="utf-8")
    assert '<html lang="en">' in html
    assert "&lt;script&gt;" in html
    assert "SQL injection" in html
