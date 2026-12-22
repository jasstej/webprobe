"""report.json writer: explicit schema mapping (1:1 with Report, A09 audit trail).

No serialization framework and no ``Any`` leakage: every field is converted
explicitly, enums to their wire values, Paths to strings, frozensets to sorted
lists.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Final

from webprobe.models import (
    AuditRecord,
    CleanupEntry,
    CrawlResult,
    CveFinding,
    CveResult,
    Finding,
    ProbeResult,
    Report,
    RunConfig,
    StageResult,
    StatusResult,
    TargetReport,
    TechMatch,
    TechResult,
)

_JSON_LIMIT: Final[int] = 500


def write_json(report: Report, path: Path) -> None:
    path.write_text(
        json.dumps(_report_to_dict(report), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def _report_to_dict(report: Report) -> dict[str, object]:
    return {
        "tool": report.tool,
        "version": report.version,
        "mode": report.mode,
        "started_at": report.started_at,
        "finished_at": report.finished_at,
        "config": _config_to_dict(report.config),
        "targets": [_target_to_dict(t) for t in report.targets],
        "audit": [_audit_to_dict(record) for record in report.audit],
        "exit_code": int(report.exit_code),
    }


def _config_to_dict(config: RunConfig) -> dict[str, object]:
    return {
        "mode": config.mode,
        "timeout": config.timeout,
        "threads": config.threads,
        "crawl_depth": config.crawl_depth,
        "max_pages": config.max_pages,
        "max_params": config.max_params,
        "time_based": config.time_based,
        "allow_post": config.allow_post,
        "allow_prod": config.allow_prod,
        "unsafe_destructive": config.unsafe_destructive,
        "cve_only": config.cve_only,
        "disabled": sorted(config.disabled),
        "out_dir": str(config.out_dir),
        "user_agent": config.user_agent,
        "boolean_length_delta": config.boolean_length_delta,
        "boolean_similarity": config.boolean_similarity,
    }


def _target_to_dict(target: TargetReport) -> dict[str, object]:
    return {
        "target": {
            "raw": target.target.raw,
            "scheme": target.target.scheme,
            "host": target.target.host,
            "port": target.target.port,
            "path": target.target.path,
            "query": target.target.query,
            "fragment": target.target.fragment,
        },
        "status": _status_to_dict(target.status) if target.status else None,
        "tech": [_tech_to_dict(match) for match in target.tech],
        "cves": [_cve_to_dict(cve) for cve in target.cves],
        "crawl": _crawl_to_dict(target.crawl) if target.crawl else None,
        "stages": [_stage_to_dict(stage) for stage in target.stages],
        "findings": [_finding_to_dict(finding) for finding in target.findings],
        "cleanup": [_cleanup_to_dict(entry) for entry in target.cleanup],
        "skipped": [[stage, reason] for stage, reason in target.skipped],
    }


def _status_to_dict(status: StatusResult) -> dict[str, object]:
    return {
        "classification": str(status.classification),
        "final_url": status.final_url,
        "final_status": status.final_status,
        "hops": [{"url": hop.url, "status_code": hop.status_code} for hop in status.hops],
        "ttfb_ms": status.ttfb_ms,
        "total_ms": status.total_ms,
        "title": status.title,
        "server": status.server,
        "x_powered_by": status.x_powered_by,
        "content_length": status.content_length,
        "content_type": status.content_type,
        "ip": status.ip,
        "schemes_attempted": list(status.schemes_attempted),
        "note": status.note,
    }


def _tech_to_dict(match: TechMatch) -> dict[str, object]:
    return {
        "product": match.product,
        "version": match.version,
        "category": str(match.category),
        "source": match.source,
        "evidence": match.evidence,
        "rule_id": match.rule_id,
    }


def _cve_to_dict(cve: CveFinding) -> dict[str, object]:
    return {
        "cve_id": cve.cve_id,
        "severity": cve.severity,
        "cvss": cve.cvss,
        "summary": cve.summary,
        "source": cve.source,
        "product": cve.product,
        "version": cve.version,
        "url": cve.url,
    }


def _crawl_to_dict(crawl: CrawlResult) -> dict[str, object]:
    return {
        "pages": [
            {
                "url": page.url,
                "depth": page.depth,
                "status_code": page.status_code,
                "title": page.title,
                "content_type": page.content_type,
                "link_count": page.link_count,
                "param_count": page.param_count,
            }
            for page in crawl.pages
        ],
        "params": [{"url": p.url, "method": p.method, "name": p.name} for p in crawl.params],
        "truncated_pages": crawl.truncated_pages,
        "truncated_params": crawl.truncated_params,
        "skipped_external": crawl.skipped_external,
    }


def _stage_to_dict(stage: StageResult) -> dict[str, object]:
    return {
        "stage": stage.stage,
        "ok": stage.ok,
        "error": stage.error,
        "findings": [_finding_to_dict(finding) for finding in stage.findings],
        "cleanup": [_cleanup_to_dict(entry) for entry in stage.cleanup],
        "payload": _payload_to_dict(stage.payload),
        "duration_ms": stage.duration_ms,
    }


def _payload_to_dict(payload: object) -> dict[str, object] | None:
    if payload is None:
        return None
    if isinstance(payload, StatusResult):
        return _status_to_dict(payload)
    if isinstance(payload, TechResult):
        return {
            "matches": [_tech_to_dict(match) for match in payload.matches],
            "favicon_hash": payload.favicon_hash,
        }
    if isinstance(payload, CveResult):
        return {
            "cves": [_cve_to_dict(cve) for cve in payload.cves],
            "versionless": list(payload.versionless),
            "lookup_error": payload.lookup_error,
        }
    if isinstance(payload, CrawlResult):
        return _crawl_to_dict(payload)
    if isinstance(payload, ProbeResult):
        return {"notes": list(payload.notes), "untested": list(payload.untested)}
    return {}


def _finding_to_dict(finding: Finding) -> dict[str, object]:
    return {
        "id": finding.id,
        "stage": finding.stage,
        "severity": str(finding.severity),
        "category": str(finding.category),
        "title": finding.title,
        "url": finding.url,
        "method": finding.method,
        "param": finding.param,
        "payload": finding.payload,
        "context": finding.context,
        "evidence": finding.evidence[:_JSON_LIMIT],
        "poc": finding.poc,
        "notes": finding.notes,
    }


def _cleanup_to_dict(entry: CleanupEntry) -> dict[str, object]:
    return {
        "marker": entry.marker,
        "url": entry.url,
        "field": entry.field,
        "method": entry.method,
        "status": entry.status,
        "detail": entry.detail,
    }


def _audit_to_dict(record: AuditRecord) -> dict[str, object]:
    return {
        "ts": record.ts,
        "stage": record.stage,
        "method": record.method,
        "url": record.url,
        "param": record.param,
        "payload": record.payload,
        "body": record.body,
        "status": record.status,
        "error": record.error,
        "response_snippet": record.response_snippet[:_JSON_LIMIT],
    }
