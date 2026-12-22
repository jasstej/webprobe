"""Shared test doubles (architecture §8): FakeFetcher — scripted, no network."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from webprobe.models import FetchResult, OriginPolicy


def ok_fetch_result(url: str = "https://example.com/") -> FetchResult:
    """Minimal successful FetchResult for tests."""
    return FetchResult(
        request_url=url,
        final_url=url,
        status_code=200,
        headers={},
        body=b"<html></html>",
        ttfb_ms=1.0,
        total_ms=2.0,
        hops=(),
        error=None,
        error_detail=None,
    )


class FakeFetcher:
    """Protocol implementation returning scripted FetchResults (no network).

    Stage tests (M2) script responses via ``results``; ``calls`` records every
    (method, url) so tests can assert what a stage actually requested.
    """

    def __init__(self, results: Sequence[FetchResult] | None = None) -> None:
        self._results: list[FetchResult] = list(results) if results else []
        self.calls: list[tuple[str, str]] = []
        self.last_meta: dict[str, str | None] = {}

    async def get(
        self,
        url: str,
        *,
        origin_policy: OriginPolicy = OriginPolicy.ANY,
        max_redirects: int = 10,
        param: str | None = None,
        payload: str | None = None,
        body: str | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> FetchResult:
        del origin_policy, max_redirects
        self.calls.append(("GET", url))
        self.last_meta = {"param": param, "payload": payload, "body": body}
        return self._next(url)

    async def post_form(
        self,
        url: str,
        data: Mapping[str, str],
        *,
        origin_policy: OriginPolicy = OriginPolicy.ANY,
        max_redirects: int = 10,
        param: str | None = None,
        payload: str | None = None,
        body: str | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> FetchResult:
        del data, origin_policy, max_redirects
        self.calls.append(("POST", url))
        self.last_meta = {"param": param, "payload": payload, "body": body}
        return self._next(url)

    async def post_json(
        self,
        url: str,
        payload: Mapping[str, object],
        *,
        max_redirects: int = 10,
        param: str | None = None,
        payload_audit: str | None = None,
        body: str | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> FetchResult:
        del payload, max_redirects
        self.calls.append(("POST", url))
        self.last_meta = {"param": param, "payload": payload_audit, "body": body}
        return self._next(url)

    def _next(self, url: str) -> FetchResult:
        if self._results:
            return self._results.pop(0)
        return ok_fetch_result(url)
