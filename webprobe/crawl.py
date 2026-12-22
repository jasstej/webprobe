"""Crawl stage: BFS, depth-tagged, same-origin (ADR-006), caps 300/1000.

Only GET requests; forms are enumerated (fields surfaced as params) but never
submitted here — submission happens only in xss/sqli with ``--post``
(ADR-018b). Off-origin links are counted, not followed (A10). Requests carry
the full audit record (A09).
"""

from __future__ import annotations

import time
from collections import deque
from typing import Literal, cast

from webprobe.extract import (
    decode_body,
    extract_script_urls,
    extract_title,
    iter_all_fields,
    normalize_url,
    parse_page,
)
from webprobe.fetcher import Fetcher
from webprobe.models import (
    CrawlPage,
    CrawlResult,
    FetchError,
    OriginPolicy,
    ParamRef,
    RunConfig,
    StageContext,
    StageName,
    StageResult,
    Target,
)
from webprobe.status import url_origin

ParamKey = tuple[str, Literal["GET", "POST"], str]
_MAX_BODY = 2_000_000


class CrawlStage:
    """Stage: bounded same-origin crawl and parameter discovery."""

    name: StageName = "crawl"

    def __init__(self, fetcher: Fetcher, config: RunConfig) -> None:
        self._fetcher = fetcher
        self._config = config

    async def run(self, target: Target, ctx: StageContext) -> StageResult:
        started = time.monotonic()
        primary = ctx.prior.primary
        if primary is None:
            return StageResult(
                stage="crawl",
                ok=False,
                error="no primary fetch result",
                findings=(),
                cleanup=(),
                payload=None,
                duration_ms=(time.monotonic() - started) * 1000.0,
            )

        root = url_origin(primary.final_url)
        start = normalize_url(primary.final_url)
        # Do not pre-seed `seen`: the primary must be fetched and parsed so its
        # links/params are discovered (regression: pre-seeding skipped the first
        # page and produced an empty crawl).
        seen: set[str] = set()
        queued: set[str] = {start}
        queue: deque[tuple[str, int]] = deque([(start, 0)])
        pages: list[CrawlPage] = []
        params: list[ParamRef] = []
        param_keys: set[ParamKey] = set()
        truncated_pages = False
        truncated_params = False
        skipped_external = 0

        while queue:
            if len(pages) >= self._config.max_pages:
                truncated_pages = True
                break
            url, depth = queue.popleft()
            result = await self._fetcher.get(url, origin_policy=OriginPolicy.SAME_ORIGIN)
            if result.error is FetchError.OFF_ORIGIN:
                skipped_external += 1
                continue
            final_url = normalize_url(result.final_url)
            if result.error is None and final_url in seen:
                continue
            seen.add(final_url)

            content_type = result.headers.get("content-type") or ""
            is_scannable = "html" in content_type.lower() or "javascript" in content_type.lower()
            link_count = 0
            param_count = 0
            title: str | None = None
            if result.error is None and is_scannable:
                body = result.body[:_MAX_BODY]
                html = decode_body(body, content_type)
                title = extract_title(html)
                parsed = parse_page(html, final_url)
                link_count = len(parsed.links)

                page_keys: set[ParamKey] = {(final_url, "GET", name) for name in parsed.params}
                for form in parsed.forms:
                    for field in iter_all_fields(form):
                        page_keys.add(
                            (form.action, cast(Literal["GET", "POST"], form.method), field.name)
                        )
                for key in sorted(page_keys):
                    if self._remember_param(params, param_keys, key, self._config.max_params):
                        truncated_params = True
                param_count = len(page_keys)

                for link in (*parsed.links, *extract_script_urls(html, final_url)):
                    if url_origin(link) != root:
                        skipped_external += 1
                        continue
                    normalized = normalize_url(link)
                    if (
                        normalized in seen
                        or normalized in queued
                        or depth + 1 > self._config.crawl_depth
                    ):
                        continue
                    queued.add(normalized)
                    queue.append((normalized, depth + 1))

            pages.append(
                CrawlPage(
                    url=final_url,
                    depth=depth,
                    status_code=result.status_code,
                    title=title,
                    content_type=content_type or None,
                    link_count=link_count,
                    param_count=param_count,
                )
            )

        payload = CrawlResult(
            pages=tuple(pages),
            params=tuple(params),
            truncated_pages=truncated_pages,
            truncated_params=truncated_params,
            skipped_external=skipped_external,
        )
        return StageResult(
            stage="crawl",
            ok=True,
            error=None,
            findings=(),
            cleanup=(),
            payload=payload,
            duration_ms=(time.monotonic() - started) * 1000.0,
        )

    @staticmethod
    def _remember_param(
        params: list[ParamRef],
        seen: set[ParamKey],
        key: ParamKey,
        cap: int,
    ) -> bool:
        """Add a unique (url, method, name); return True when the cap is hit."""
        if key in seen:
            return False
        if len(seen) >= cap:
            return True
        seen.add(key)
        params.append(ParamRef(url=key[0], method=key[1], name=key[2]))
        return False
