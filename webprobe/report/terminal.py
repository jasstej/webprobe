"""Terminal writer: per-target table, findings summary, cleanup reminders.

All target-derived strings are control-char sanitized before printing
(CWE-150). ANSI colors are used only when stdout is a TTY.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Sequence

from webprobe.models import (
    Finding,
    Report,
    Severity,
)

_RANK = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}
_COLORS = {
    Severity.CRITICAL: "\033[97;41m",
    Severity.HIGH: "\033[97;41m",
    Severity.MEDIUM: "\033[93;41m",
    Severity.LOW: "\033[96m",
    Severity.INFO: "\033[90m",
}
_RESET = "\033[0m"


def write_terminal(report: Report) -> None:
    color = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
    print(f"webprobe {report.version} - mode: {report.mode} - started {report.started_at}")
    print(f"{'TARGET':<40} {'STATUS':<10} {'TECH':>4} {'CVE':>4} {'FINDINGS':>8}")
    for target_report in report.targets:
        host = _sanitize(target_report.target.authority)[:40]
        status = (
            str(target_report.status.classification) if target_report.status is not None else "-"
        )
        print(
            f"{host:<40} {status:<10} {len(target_report.tech):>4} "
            f"{len(target_report.cves):>4} {len(target_report.findings):>8}"
        )

    findings: Sequence[Finding] = [
        finding for target_report in report.targets for finding in target_report.findings
    ]
    if findings:
        print("\nFindings:")
        for finding in sorted(findings, key=lambda f: (_RANK[f.severity], f.stage, f.id)):
            label = _severity_label(finding.severity, color)
            print(f"  {label:<24} {finding.stage:<8} {_sanitize(finding.title)[:100]}")
            print(f"    {finding.method} {_sanitize(finding.url)}")
            if finding.param:
                print(
                    f"    param: {_sanitize(finding.param)}  context: {_sanitize(finding.context or '-')}"
                )

    manual = [
        entry
        for target_report in report.targets
        for entry in target_report.cleanup
        if entry.status == "needs_manual"
    ]
    if manual:
        print("\nNEEDS_MANUAL_CLEANUP:")
        for entry in manual:
            print(
                f"  {_sanitize(entry.marker)} — {_sanitize(entry.url)} "
                f"field={_sanitize(entry.field)} ({entry.method})"
            )
            print(f"    detail: {_sanitize(entry.detail)}")

    print(f"\nexit code: {int(report.exit_code)}")


def _severity_label(severity: Severity, color: bool) -> str:
    text = f"{severity.value.upper()}"
    return f"{_COLORS.get(severity, '')}{text}{_RESET}" if color else text


def _sanitize(text: str) -> str:
    """Strip C0/C1 controls (CWE-150) for terminal output."""
    return "".join(ch for ch in text if ch.isprintable())
