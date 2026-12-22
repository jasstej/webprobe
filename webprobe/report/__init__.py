"""Report writers: terminal (stdout), report.json, self-contained report.html."""

from __future__ import annotations

from pathlib import Path
from typing import Final

from webprobe.models import Report

from .html_writer import write_html
from .json_writer import write_json
from .terminal import write_terminal

__all__: Final = ["write_all"]


def write_all(report: Report, out_dir: Path) -> dict[str, Path]:
    """Write all three artifacts; returns the paths actually written.

    ``out_dir`` is already constrained under ``reports/`` by the CLI (A08).
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "report.json"
    html_path = out_dir / "report.html"
    write_json(report, json_path)
    write_html(report, html_path)
    write_terminal(report)
    return {"json": json_path, "html": html_path}
