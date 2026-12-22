"""Self-contained report.html writer (OWASP A03/A08, WCAG 2.2 AA).

Every interpolated value goes through the single ``_e`` choke point
(``html.escape(..., quote=True)``); the template has static markup only.
No external assets, no inline event handlers, core content readable without JS.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from webprobe.models import (
    CleanupEntry,
    Finding,
    Report,
    Severity,
    TargetReport,
)

_SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}
_ICONS = {
    Severity.CRITICAL: "▲",
    Severity.HIGH: "🔴",
    Severity.MEDIUM: "⚠",
    Severity.LOW: "i",
    Severity.INFO: "i",
}


def write_html(report: Report, path: Path) -> None:
    path.write_text(_render(report), encoding="utf-8")


def _e(value: str) -> str:
    """The only HTML-escaping choke point (A03)."""
    import html

    return html.escape(value, quote=True)


def _render(report: Report) -> str:
    manual = [
        entry
        for target in report.targets
        for entry in target.cleanup
        if entry.status == "needs_manual"
    ]
    sections: list[str] = []
    if manual:
        sections.append(_cleanup_section(manual))
    sections.append(_overview_section(report))
    for index, target in enumerate(report.targets):
        sections.append(_target_section(index, target))
    return (
        "<!doctype html>\n"
        '<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>webprobe report — {_e(report.mode)}</title>\n"
        "<style>\n"
        ":root{color-scheme:light dark}\n"
        "body{font-family:system-ui,sans-serif;line-height:1.5;margin:0;padding:2rem;max-width:72rem}\n"
        "nav a{margin-right:1rem}\n"
        ".skip{position:absolute;left:-9999px}\n"
        ".skip:focus{left:1rem;top:1rem;z-index:10;background:#fff;padding:.5rem 1rem;"
        "border:2px solid #2563eb;border-radius:8px}\n"
        "table{border-collapse:collapse;width:100%;margin:1rem 0}\n"
        "th,td{border:1px solid #8888;padding:.5rem;text-align:left;vertical-align:top}\n"
        "th{background:rgba(128,128,128,.15)}\n"
        "caption{text-align:left;font-weight:600;padding-bottom:.5rem}\n"
        ".severity{font-weight:700}\n"
        "details{margin:.5rem 0}\n"
        "pre{white-space:pre-wrap;word-break:break-word;background:rgba(128,128,128,.12);padding:.75rem}\n"
        "table,table{margin-block:1rem}\n"
        "@media print{th{background:none;border-color:#666}}\n"
        "</style>\n</head>\n<body>\n"
        '<a href="#main">Skip to content</a>\n'
        f"<header><h1>webprobe report</h1>\n"
        f"<p>Mode: {_e(report.mode)} · Version: {_e(report.version)} · "
        f"Started: {_e(report.started_at)} · Finished: {_e(report.finished_at)} · "
        f"Exit code: {int(report.exit_code)}</p></header>\n"
        '<main id="main">\n' + "\n".join(sections) + "\n</main>\n"
        "<footer><p>webprobe "
        f"{_e(report.version)} — mode {_e(report.mode)} — "
        f"{len(report.targets)} target(s), {len(report.audit)} audited request(s)</p></footer>\n"
        "</body>\n</html>\n"
    )


def _cleanup_section(manual: list[CleanupEntry]) -> str:
    rows = "\n".join(
        "<tr>"
        f'<th scope="row">{_e(entry.marker)}</th>'
        f"<td>{_e(entry.url)}</td>"
        f"<td>{_e(entry.field)}</td>"
        f"<td>{_e(entry.method)}</td>"
        f"<td>{_e(entry.detail)}</td>"
        "</tr>"
        for entry in manual
    )
    return (
        '<section aria-labelledby="cleanup-heading">\n'
        '<h2 id="cleanup-heading">NEEDS_MANUAL_CLEANUP</h2>\n'
        "<p>The following stored-XSS markers could not be auto-cleaned. "
        "Grep your datastore for each exact marker and remove the record.</p>\n"
        "<table>\n<caption>Manual cleanup required</caption>\n"
        '<thead><tr><th scope="col">Marker</th><th scope="col">URL</th>'
        '<th scope="col">Field</th><th scope="col">Method</th>'
        '<th scope="col">Detail</th></tr></thead>\n'
        f"<tbody>\n{rows}\n</tbody>\n</table>\n</section>\n"
    )


def _overview_section(report: Report) -> str:
    rows = "\n".join(
        "<tr>"
        f'<th scope="row">{_e(target.target.authority)}</th>'
        f"<td>{_e(str(target.status.classification) if target.status else '-')}</td>"
        f"<td>{len(target.tech)}</td>"
        f"<td>{len(target.cves)}</td>"
        f"<td>{len(target.findings)}</td>"
        f"<td>{len(target.cleanup)}</td>"
        "</tr>"
        for target in report.targets
    )
    return (
        '<section aria-labelledby="overview-heading">\n'
        '<h2 id="overview-heading">Overview</h2>\n'
        "<table>\n<caption>Targets and summary counts</caption>\n"
        '<thead><tr><th scope="col">Target</th><th scope="col">Status</th>'
        '<th scope="col">Tech</th><th scope="col">CVEs</th>'
        '<th scope="col">Findings</th><th scope="col">Cleanup</th></tr></thead>\n'
        f"<tbody>\n{rows}\n</tbody>\n</table>\n</section>\n"
    )


def _target_section(index: int, target: TargetReport) -> str:
    heading = f"target-{index}"
    parts: list[str] = [
        f'<section aria-labelledby="{heading}">\n'
        f'<h2 id="{heading}">{_e(target.target.authority)}</h2>\n'
    ]
    status = target.status
    if status is not None:
        latency = "-" if status.total_ms is None else f"{status.total_ms:.0f} ms total"
        ttfb = "-" if status.ttfb_ms is None else f"{status.ttfb_ms:.0f} ms TTFB"
        parts.append(
            "<dl>\n"
            f"<dt>Status</dt><dd>{_e(str(status.classification))} "
            f"(HTTP {status.final_status if status.final_status is not None else '-'})</dd>\n"
            f"<dt>Final URL</dt><dd>{_e(status.final_url)}</dd>\n"
            f"<dt>Latency</dt><dd>{latency} / {ttfb}</dd>\n"
            f"<dt>IP</dt><dd>{_e(status.ip or '-')}</dd>\n"
            f"<dt>Note</dt><dd>{_e(status.note or '-')}</dd>\n"
            "</dl>\n"
        )
    if target.tech:
        rows = "\n".join(
            "<tr>"
            f'<th scope="row">{_e(match.product)}</th>'
            f"<td>{_e(match.version or '-')}</td>"
            f"<td>{_e(match.category)}</td>"
            f"<td>{_e(match.source)}</td>"
            f"<td><code>{_e(match.evidence)}</code></td>"
            f"<td><code>{_e(match.rule_id)}</code></td>"
            "</tr>"
            for match in target.tech
        )
        parts.append(
            "<table>\n<caption>Detected technology</caption>\n"
            '<thead><tr><th scope="col">Product</th><th scope="col">Version</th>'
            '<th scope="col">Category</th><th scope="col">Source</th>'
            '<th scope="col">Evidence</th><th scope="col">Rule</th></tr></thead>\n'
            f"<tbody>\n{rows}\n</tbody>\n</table>\n"
        )
    if target.cves:
        rows = "\n".join(
            "<tr>"
            f'<th scope="row">{_e(cve.cve_id)}</th>'
            f"<td>{_e(cve.severity)}</td>"
            f"<td>{_e('' if cve.cvss is None else f'{cve.cvss:.1f}')}</td>"
            f"<td>{_e(cve.summary)}</td>"
            f"<td>{_e(cve.source)}</td>"
            f"<td>{_e(cve.product)} {_e(cve.version or '-')}</td>"
            "</tr>"
            for cve in target.cves
        )
        parts.append(
            "<table>\n<caption>Known vulnerabilities</caption>\n"
            '<thead><tr><th scope="col">CVE</th><th scope="col">Severity</th>'
            '<th scope="col">CVSS</th><th scope="col">Summary</th>'
            '<th scope="col">Source</th><th scope="col">Product</th></tr></thead>\n'
            f"<tbody>\n{rows}\n</tbody>\n</table>\n"
        )
    if target.findings:
        by_severity = _group_findings(target.findings)
        for severity, findings in by_severity:
            parts.append(_findings_block(severity, findings))
    if target.cleanup:
        cleaned = [e for e in target.cleanup if e.status == "cleaned"]
        if cleaned:
            items = "; ".join(f"{_e(entry.marker)} ({_e(entry.field)})" for entry in cleaned)
            parts.append(f"<p>Auto-cleaned markers: {items}</p>\n")
    parts.append("</section>\n")
    return "".join(parts)


def _group_findings(
    findings: Sequence[Finding],
) -> list[tuple[Severity, list[Finding]]]:
    ordered = sorted(
        findings,
        key=lambda f: (_SEVERITY_ORDER.get(f.severity, 99), f.stage, f.id),
    )
    groups: list[tuple[Severity, list[Finding]]] = []
    for finding in ordered:
        if groups and groups[-1][0] == finding.severity:
            groups[-1][1].append(finding)
        else:
            groups.append((finding.severity, [finding]))
    return groups


def _findings_block(severity: Severity, findings: list[Finding]) -> str:
    icon = _ICONS.get(severity, "")
    rows = "\n".join(
        "<details>\n"
        f'<summary><span class="severity">{_e(icon)} {_e(severity.value.upper())}</span> '
        f"— {_e(finding.title)}</summary>\n"
        f"<p>{_e(finding.method)} {_e(finding.url)}"
        f"{' param=' + _e(finding.param) if finding.param else ''}</p>\n"
        f"<p>Context: {_e(finding.context or '-')}</p>\n"
        f"<p>Evidence: <code>{_e(finding.evidence)}</code></p>\n"
        f"<p>PoC: <code>{_e(finding.poc)}</code></p>\n"
        f"<p>Payload: <code>{_e(finding.payload or '-')}</code></p>\n"
        f"<p>Notes: {_e(finding.notes or '-')}</p>\n"
        "</details>"
        for finding in findings
    )
    return (
        f'<section aria-labelledby="sev-{severity.value}">\n'
        f'<h3 id="sev-{severity.value}">{_e(icon)} '
        f"{_e(severity.value.upper())} ({len(findings)})</h3>\n"
        f"<div>\n{rows}\n</div>\n</section>\n"
    )
