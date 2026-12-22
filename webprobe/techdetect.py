"""Tech-detection stage: ~130 embedded fingerprint rules over five sources.

Sources: response headers, cookies, HTML/JS body, URL path, favicon mmh3 hash
(spec §3). Favicon fetch is same-origin only (ADR-018g); a missing/soft-404
icon yields ``favicon_hash=None`` and no match.
"""

from __future__ import annotations

import re
import time
from urllib.parse import urlsplit

from webprobe.data.fingerprints import ALL_RULES
from webprobe.extract import decode_body
from webprobe.fetcher import Fetcher
from webprobe.hashutil import favicon_hash
from webprobe.models import (
    FetchResult,
    RunConfig,
    StageContext,
    StageName,
    StageResult,
    Target,
    TechCategory,
    TechMatch,
    TechResult,
)
from webprobe.status import url_origin

_BODY_LIMIT = 2_000_000
_EVIDENCE_LIMIT = 200
_CATEGORY_ORDER: dict[TechCategory, int] = {
    TechCategory.SERVER: 0,
    TechCategory.LANGUAGE: 1,
    TechCategory.CMS: 2,
    TechCategory.FRAMEWORK: 3,
    TechCategory.JS_LIB: 4,
    TechCategory.CDN_WAF: 5,
    TechCategory.ANALYTICS: 6,
    TechCategory.PANEL: 7,
    TechCategory.CACHING: 8,
    TechCategory.MISC: 9,
}


class TechDetectStage:
    """Stage: product/version fingerprinting for the primary response."""

    name: StageName = "techdetect"

    def __init__(self, fetcher: Fetcher, config: RunConfig) -> None:
        self._fetcher = fetcher
        self._config = config

    async def run(self, target: Target, ctx: StageContext) -> StageResult:
        started = time.monotonic()
        primary = ctx.prior.primary
        if primary is None:
            return StageResult(
                stage="techdetect",
                ok=False,
                error="no primary fetch result",
                findings=(),
                cleanup=(),
                payload=None,
                duration_ms=(time.monotonic() - started) * 1000.0,
            )

        favicon = await self._favicon_hash(primary)
        sources = self._source_texts(primary, favicon)
        matches = self._match(sources)

        payload = TechResult(matches=tuple(matches), favicon_hash=favicon)
        return StageResult(
            stage="techdetect",
            ok=True,
            error=None,
            findings=(),
            cleanup=(),
            payload=payload,
            duration_ms=(time.monotonic() - started) * 1000.0,
        )

    # ---- sources -------------------------------------------------------------

    def _source_texts(self, primary: FetchResult, favicon: str | None) -> dict[str, str]:
        headers = "\n".join(f"{key}: {value}" for key, value in primary.headers.items())
        cookie = primary.headers.get("cookie", "")
        body = decode_body(primary.body, primary.headers.get("content-type"))[:_BODY_LIMIT]
        path = urlsplit(primary.final_url).path or "/"
        return {
            "header": headers,
            "cookie": cookie,
            "body": body,
            "path": path,
            "hash": favicon or "",
        }

    async def _favicon_hash(self, primary: FetchResult) -> str | None:
        origin = url_origin(primary.final_url)
        result = await self._fetcher.get(f"{origin}/favicon.ico")
        if not result.ok or result.status_code != 200 or not result.body:
            return None
        content_type = (result.headers.get("content-type") or "").lower()
        if "image" not in content_type and not self._looks_like_image(result.body):
            return None
        return favicon_hash(result.body)

    @staticmethod
    def _looks_like_image(body: bytes) -> bool:
        return body.startswith((b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF87a", b"GIF89a"))

    # ---- matching -------------------------------------------------------------

    def _match(self, sources: dict[str, str]) -> list[TechMatch]:
        found: dict[tuple[str, str | None, TechCategory], TechMatch] = {}
        for rule in ALL_RULES:
            text = sources[rule.source]
            if not text:
                continue
            match = re.search(rule.pattern, text)
            if match is None:
                continue
            version = match.group(rule.version_group) if rule.version_group else None
            key = (rule.product, version, rule.category)
            if key in found:
                continue
            found[key] = TechMatch(
                product=rule.product,
                version=version,
                category=rule.category,
                source=rule.source,
                evidence=match.group(0)[:_EVIDENCE_LIMIT],
                rule_id=rule.rule_id,
            )
        return sorted(
            found.values(),
            key=lambda m: (
                _CATEGORY_ORDER.get(m.category, 99),
                m.product,
                m.version or "",
            ),
        )
