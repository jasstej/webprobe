"""CVE stage: OSV batch primary → NVD keyword fallback (ADR-008).

Version-matched products go to OSV with their ecosystem; products without an
OSV ecosystem (servers, third-party services) use the throttled NVD keyword
search. Results merge and dedupe by CVE id (OSV preferred). Lookup failures
surface as ``CveResult.lookup_error`` and are never rendered as "no
vulnerabilities".
"""

from __future__ import annotations

import time
from collections.abc import Mapping
from typing import Final

from webprobe.data.cve_ecosystems import ecosystem_for
from webprobe.models import (
    CveFinding,
    CveResult,
    RunConfig,
    StageContext,
    StageName,
    StageResult,
    Target,
)
from webprobe.nvd_client import NvdClient
from webprobe.osv_client import OsvClient, OsvQuery

_SEVERITY_MAP: Final[dict[str, str]] = {
    "CRITICAL": "CRITICAL",
    "HIGH": "HIGH",
    "MODERATE": "MEDIUM",
    "MEDIUM": "MEDIUM",
    "LOW": "LOW",
    "UNKNOWN": "NONE",
    "NONE": "NONE",
}
_SUMMARY_LIMIT: Final[int] = 500


class CveStage:
    """Stage: known vulnerabilities for detected product+version pairs."""

    name: StageName = "cve"

    def __init__(
        self,
        config: RunConfig,
        osv: OsvClient,
        nvd: NvdClient,
    ) -> None:
        self._config = config
        self._osv = osv
        self._nvd = nvd

    async def run(self, target: Target, ctx: StageContext) -> StageResult:
        del target  # CVE lookup is per-detected-tech, not per-URL
        started = time.monotonic()
        tech = ctx.prior.tech
        if not tech:
            # A clean no-op: nothing to look up is not a failure, and must not
            # read as a stage error in report.json (QA M2 review).
            return StageResult(
                stage="cve",
                ok=True,
                error=None,
                findings=(),
                cleanup=(),
                payload=CveResult(cves=(), versionless=(), lookup_error=None),
                duration_ms=(time.monotonic() - started) * 1000.0,
            )

        osv_queries: list[OsvQuery] = []
        nvd_queries: list[tuple[str, str]] = []
        versionless: list[str] = []
        seen_queries: set[OsvQuery] = set()
        seen_nvd: set[tuple[str, str]] = set()

        for match in tech:
            if match.version is None:
                versionless.append(f"{match.product} — version unknown, CVE check skipped")
                continue
            ecosystem = ecosystem_for(match.product)
            if ecosystem is None:
                key = (match.product, match.version)
                if key not in seen_nvd:
                    seen_nvd.add(key)
                    nvd_queries.append(key)
                continue
            query = OsvQuery(match.product, match.version, ecosystem)
            if query not in seen_queries:
                seen_queries.add(query)
                osv_queries.append(query)

        findings: list[CveFinding] = []
        seen_cves: set[str] = set()
        errors: list[str] = []

        osv_map, osv_error = await self._osv.query_batch(osv_queries) if osv_queries else ({}, None)
        if osv_error:
            errors.append(osv_error)
        ids = [vuln_id for ids in osv_map.values() for vuln_id in ids]
        details, details_error = await self._osv.get_vulns(ids) if ids else ({}, None)
        if details_error:
            errors.append(details_error)

        for query in osv_queries:
            for vuln_id in osv_map.get(query.key, ()):
                vuln = details.get(vuln_id)
                finding = _parse_osv(vuln, query) if vuln is not None else None
                if finding is not None and finding.cve_id not in seen_cves:
                    seen_cves.add(finding.cve_id)
                    findings.append(finding)

        for package, version in nvd_queries:
            items, nvd_error = await self._nvd.search(f"{package} {version}")
            if nvd_error:
                errors.append(nvd_error)
            for item in items:
                finding = _parse_nvd(item, package, version)
                if finding is not None and finding.cve_id not in seen_cves:
                    seen_cves.add(finding.cve_id)
                    findings.append(finding)

        lookup_error: str | None = None
        if not findings and errors:
            lookup_error = "; ".join(errors)

        return StageResult(
            stage="cve",
            ok=True,
            error=None,
            findings=(),
            cleanup=(),
            payload=CveResult(
                cves=tuple(findings),
                versionless=tuple(versionless),
                lookup_error=lookup_error,
            ),
            duration_ms=(time.monotonic() - started) * 1000.0,
        )


# ---- parsers (module-private, pure) ------------------------------------------


def _mapping(value: object) -> Mapping[str, object]:
    return value if isinstance(value, dict) else {}


def _string(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _string_list(value: object) -> list[str]:
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str)]


def _normalise_severity(raw: str | None) -> str:
    return _SEVERITY_MAP.get((raw or "").strip().upper(), "NONE")


def _parse_osv(vuln: Mapping[str, object], query: OsvQuery) -> CveFinding | None:
    vuln_id = _string(vuln.get("id"))
    if vuln_id is None:
        return None
    aliases = [alias for alias in _string_list(vuln.get("aliases")) if alias.startswith("CVE-")]
    cve_id = aliases[0] if aliases else vuln_id
    summary = _string(vuln.get("summary")) or ""
    if not summary:
        details = _string(vuln.get("details")) or ""
        summary = details.splitlines()[0] if details else ""
    severity = _normalise_severity(_string(_mapping(vuln.get("database_specific")).get("severity")))
    url = ""
    for reference in _string_list(vuln.get("references")):
        reference_url = _string(_mapping(reference).get("url"))
        if reference_url:
            url = reference_url
            break
    return CveFinding(
        cve_id=cve_id,
        severity=severity,
        cvss=None,
        summary=summary[:_SUMMARY_LIMIT],
        source="osv",
        product=query.package,
        version=query.version,
        url=url,
    )


def _parse_nvd(item: Mapping[str, object], package: str, version: str) -> CveFinding | None:
    cve = _mapping(item.get("cve"))
    cve_id = _string(cve.get("id"))
    if cve_id is None:
        return None
    summary = ""
    raw_descriptions = cve.get("descriptions")
    if isinstance(raw_descriptions, list):
        for entry in raw_descriptions:
            if isinstance(entry, dict) and entry.get("lang") == "en":
                value = _string(entry.get("value"))
                if value:
                    summary = value
                    break
    cvss, severity = _nvd_cvss(cve)
    url = ""
    raw_references = cve.get("references")
    if isinstance(raw_references, list):
        for entry in raw_references:
            if isinstance(entry, dict):
                candidate = _string(entry.get("url"))
                if candidate:
                    url = candidate
                    break
    return CveFinding(
        cve_id=cve_id,
        severity=severity,
        cvss=cvss,
        summary=summary[:_SUMMARY_LIMIT],
        source="nvd",
        product=package,
        version=version,
        url=url,
    )


def _nvd_cvss(cve: Mapping[str, object]) -> tuple[float | None, str]:
    metrics = _mapping(cve.get("metrics"))
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key)
        if not isinstance(entries, list) or not entries:
            continue
        entry = entries[0]
        if not isinstance(entry, dict):
            continue
        data = _mapping(entry.get("cvssData"))
        score = data.get("baseScore")
        cvss = (
            float(score)
            if isinstance(score, (int, float)) and not isinstance(score, bool)
            else None
        )
        severity = _string(data.get("baseSeverity")) or _string(entry.get("baseSeverity")) or "NONE"
        return cvss, _normalise_severity(severity)
    return None, "NONE"
