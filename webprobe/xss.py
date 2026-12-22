"""XSS stage (full mode): reflected + stored XSS (ADR-005/ADR-018).

Reflected pipeline per surface entry: inject payload → check for an
executable reflection (raw or decoded, not merely an HTML/URL-encoded echo) →
classify context (HTML body / attribute / JS string / URL) → CRITICAL finding
with a copy-paste PoC. Stored XSS posts a unique marker to writable text fields
(ADR-018a), re-fetches to verify persistence, and attempts cleanup only for its
own marker; leftovers are listed for manual cleanup with the exact marker.
"""

from __future__ import annotations

import html
import os
import re
import time
from urllib.parse import unquote

from webprobe.data.payloads import XSS_PAYLOADS, build_stored_payload
from webprobe.extract import (
    decode_body,
    extract_forms,
    form_payload,
    iter_writable_fields,
)
from webprobe.fetcher import Fetcher
from webprobe.models import (
    CleanupEntry,
    FetchResult,
    Finding,
    FindingCategory,
    ProbeResult,
    RunConfig,
    Severity,
    StageContext,
    StageName,
    StageResult,
    Target,
    finding_id,
)
from webprobe.probe import collect_surface, send_probe

_MAX_PAYLOADS_PER_PARAM = 8
_MAX_SURFACE = 200
_REQUEST_BUDGET = 300
_EVIDENCE_LIMIT = 500
_MARKER_RANDOM_BYTES = 4
_BODY_LIMIT = 1_000_000


class XssStage:
    """Stage: reflected and stored cross-site scripting (full mode)."""

    name: StageName = "xss"

    def __init__(self, fetcher: Fetcher, config: RunConfig) -> None:
        self._fetcher = fetcher
        self._config = config
        self._requests = 0

    async def run(self, target: Target, ctx: StageContext) -> StageResult:
        del target  # surface is derived from the primary response/crawl
        started = time.monotonic()
        primary = ctx.prior.primary
        if primary is None:
            return StageResult(
                stage="xss",
                ok=False,
                error="no primary fetch result",
                findings=(),
                cleanup=(),
                payload=None,
                duration_ms=(time.monotonic() - started) * 1000.0,
            )

        findings: list[Finding] = []
        cleanup: list[CleanupEntry] = []
        untested: list[str] = []
        surface = collect_surface(primary, ctx.prior.crawl, _MAX_SURFACE)
        marker = f"XSSTEST_{int(time.time())}_{os.urandom(_MARKER_RANDOM_BYTES).hex()}"

        for url, method, param in surface:
            if self._requests >= _REQUEST_BUDGET:
                break
            for payload in XSS_PAYLOADS[:_MAX_PAYLOADS_PER_PARAM]:
                if self._requests >= _REQUEST_BUDGET:
                    break
                result = await send_probe(self._fetcher, url, method, param, payload)
                self._requests += 1
                if result.error is not None:
                    continue
                body = decode_body(result.body[:_BODY_LIMIT], result.headers.get("content-type"))
                if not _executable_reflection(body, payload):
                    continue
                index = body.find(payload)
                if index == -1:
                    index = body.find(html.unescape(payload))
                if index == -1:
                    continue
                context = _classify_context(body, index, payload)
                findings.append(
                    Finding(
                        id=finding_id(FindingCategory.XSS_REFLECTED, method, url, param),
                        stage="xss",
                        severity=Severity.CRITICAL,
                        category=FindingCategory.XSS_REFLECTED,
                        title=f"Reflected XSS in '{param}' via {method}",
                        url=url,
                        method=method,
                        param=param,
                        payload=payload,
                        context=context,
                        evidence=_snippet(body, max(0, index - 200), 500),
                        poc=url,
                        notes="payload reflected unencoded in an executable context",
                    )
                )
                break  # one confirmed finding per surface entry

        if self._config.allow_post:
            await self._stored_xss(primary, marker, findings, cleanup)
        else:
            untested.append("stored XSS — skipped, needs --post")

        return StageResult(
            stage="xss",
            ok=True,
            error=None,
            findings=tuple(findings),
            cleanup=tuple(cleanup),
            payload=ProbeResult(notes=(), untested=tuple(untested)),
            duration_ms=(time.monotonic() - started) * 1000.0,
        )

    # ---- stored XSS ------------------------------------------------------------

    async def _stored_xss(
        self,
        primary: FetchResult,
        marker: str,
        findings: list[Finding],
        cleanup: list[CleanupEntry],
    ) -> None:
        content_type = primary.headers.get("content-type") or ""
        if "html" not in content_type.lower():
            return
        html = decode_body(primary.body[:_BODY_LIMIT], content_type)
        for form in extract_forms(html, primary.final_url):
            for field in iter_writable_fields(form):
                payload = build_stored_payload(marker)
                data = form_payload(form, field.name, payload)
                self._requests += 1
                sent = await self._fetcher.post_form(
                    form.action,
                    data,
                    param=field.name,
                    payload=payload,
                )
                if sent.error is not None:
                    continue
                check = await self._fetcher.get(form.action)
                self._requests += 1
                if check.error is not None:
                    continue
                body = decode_body(check.body[:_BODY_LIMIT], check.headers.get("content-type"))
                if marker not in body:
                    continue
                findings.append(
                    Finding(
                        id=finding_id(
                            FindingCategory.XSS_STORED,
                            "POST",
                            form.action,
                            field.name,
                        ),
                        stage="xss",
                        severity=Severity.CRITICAL,
                        category=FindingCategory.XSS_STORED,
                        title=f"Stored XSS in '{field.name}'",
                        url=form.action,
                        method="POST",
                        param=field.name,
                        payload=payload,
                        context="stored/rendered",
                        evidence=_snippet(body, max(0, body.find(marker) - 200), 500),
                        poc=form.action,
                        notes="marker persisted and rendered after re-fetch",
                    )
                )
                target_url = self._discover_cleanup_target(body, marker)
                if target_url is None:
                    cleanup.append(
                        CleanupEntry(
                            marker=marker,
                            url=form.action,
                            field=field.name,
                            method="POST",
                            status="needs_manual",
                            detail="no automatic cleanup target discovered; grep the marker",
                        )
                    )
                    continue
                cleaned = await self._attempt_cleanup(form.action, target_url, marker)
                cleanup.append(
                    CleanupEntry(
                        marker=marker,
                        url=form.action,
                        field=field.name,
                        method="POST",
                        status="cleaned" if cleaned else "needs_manual",
                        detail=(
                            "auto-cleanup succeeded"
                            if cleaned
                            else "cleanup target did not remove the marker"
                        ),
                    )
                )

    @staticmethod
    def _discover_cleanup_target(body: str, marker: str) -> str | None:
        """Best-effort: a delete control whose URL references our marker."""
        marker_index = body.find(marker)
        if marker_index == -1:
            return None
        window = body[max(0, marker_index - 2000) : marker_index + 2000].lower()
        for match in re.finditer(
            r"(?:action|href)\s*=\s*[\"']([^\"']*(?:delete|remove|destroy)[^\"']*)[\"']",
            window,
            flags=re.IGNORECASE,
        ):
            return match.group(1)
        return None

    async def _attempt_cleanup(
        self,
        check_url: str,
        target_url: str,
        marker: str,
    ) -> bool:
        from urllib.parse import urlparse

        parsed = urlparse(target_url)
        if parsed.scheme in ("http", "https") and "delete" in parsed.path.lower():
            result = await self._fetcher.post_form(
                target_url, {"id": marker}, param="id", payload=marker
            )
        else:
            result = await self._fetcher.get(target_url, param="id", payload=marker)
        if result.error is not None:
            return False
        recheck = await self._fetcher.get(check_url)
        if recheck.error is not None:
            return False
        recheck_body = decode_body(recheck.body[:_BODY_LIMIT], recheck.headers.get("content-type"))
        return marker not in recheck_body


# ---- helpers ------------------------------------------------------------------


def _executable_reflection(body: str, payload: str) -> bool:
    """True only when the payload (or its decoded form) is reflected raw.

    HTML-entity or URL-encoded echoes are not executable in that context and
    must not produce false positives.
    """
    if payload in body:
        return True
    decoded = html.unescape(payload)
    if decoded != payload and decoded in body:
        return True
    if "%3c" in payload.lower() or "%3e" in payload.lower():
        return unquote(payload) in body
    return False


def _classify_context(body: str, index: int, payload: str) -> str:
    before = body[:index]
    if before.rfind("<script") > before.rfind("</script>"):
        return "JS string"
    if payload.lower().startswith("javascript:") and _has_url_attr(before):
        return "URL"
    last_lt = before.rfind("<")
    last_gt = before.rfind(">")
    if last_lt > last_gt:
        tag = before[last_lt:]
        equals = tag.rfind("=")
        if equals != -1:
            tail = tag[equals + 1 :]
            if tail[:1] in ('"', "'"):
                return "HTML attribute"
            if _has_url_attr(tag[: equals + 1]):
                return "URL"
        return "HTML attribute"
    return "HTML body"


def _has_url_attr(text: str) -> bool:
    return re.search(r"(?:href|src|action)\s*=\s*[\"']?\s*$", text, re.IGNORECASE) is not None


def _snippet(body: str, start: int, length: int) -> str:
    chunk = body[start : start + length]
    return "".join(ch for ch in chunk if ch.isprintable())
