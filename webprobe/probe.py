"""Shared probe surface and request helper for payload stages.

One implementation of "what to test" (URL params, crawled params, primary-page
form fields) and "how to inject" (GET query vs POST form) so xss/lfi/sqli/cmdinj
cannot drift apart (ADR-018b: GET always, POST only with --post).
"""

from __future__ import annotations

from typing import Literal, cast

from webprobe.extract import (
    decode_body,
    extract_forms,
    extract_url_params,
    iter_all_fields,
    url_with_param,
)
from webprobe.fetcher import Fetcher
from webprobe.models import CrawlResult, FetchResult

SurfaceEntry = tuple[str, Literal["GET", "POST"], str]  # (url, method, param)


def collect_surface(
    primary: FetchResult,
    crawl: CrawlResult | None,
    limit: int,
) -> tuple[SurfaceEntry, ...]:
    """Deduplicated (url, method, param) entries, first-seen order, capped."""
    entries: dict[tuple[str, Literal["GET", "POST"], str], None] = {}
    for name in extract_url_params(primary.final_url):
        entries.setdefault((primary.final_url, "GET", name), None)
    if crawl is not None:
        for param in crawl.params:
            entries.setdefault((param.url, param.method, param.name), None)
    content_type = primary.headers.get("content-type") or ""
    if "html" in content_type.lower():
        html = decode_body(primary.body[:1_000_000], content_type)
        for form in extract_forms(html, primary.final_url):
            for field in iter_all_fields(form):
                entries.setdefault(
                    (form.action, cast(Literal["GET", "POST"], form.method), field.name),
                    None,
                )
    return tuple(list(entries)[:limit])


async def send_probe(
    fetcher: Fetcher,
    url: str,
    method: str,
    param: str,
    payload: str,
) -> FetchResult:
    if method == "POST":
        return await fetcher.post_form(url, {param: payload}, param=param, payload=payload)
    return await fetcher.get(url_with_param(url, param, payload))
