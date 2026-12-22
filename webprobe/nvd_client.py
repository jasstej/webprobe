"""NVD CVE 2.0 keyword client (ADR-008): fallback + mandatory throttle.

Unauthenticated NVD allows ~5 requests / 30 s; this client owns a sliding-window
limiter with injectable ``clock``/``sleep`` so tests can exercise the boundary
without waiting. Responses are cached per keyword for the run.
"""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from typing import Final
from urllib.parse import urlencode

from webprobe.fetcher import Fetcher

_API_URL: Final[str] = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_DEFAULT_LIMIT: Final[int] = 5
_DEFAULT_WINDOW: Final[float] = 30.0


class NvdClient:
    """Keyword search with a 5 req/30 s sliding-window limiter."""

    def __init__(
        self,
        fetcher: Fetcher,
        *,
        limit: int = _DEFAULT_LIMIT,
        window: float = _DEFAULT_WINDOW,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        cache: dict[str, tuple[Mapping[str, object], ...]] | None = None,
    ) -> None:
        self._fetcher = fetcher
        self._limit = limit
        self._window = window
        self._clock = clock
        self._sleep = sleep
        self._cache = cache if cache is not None else {}
        self._timestamps: list[float] = []

    async def search(
        self,
        keyword: str,
    ) -> tuple[tuple[Mapping[str, object], ...], str | None]:
        if keyword in self._cache:
            return self._cache[keyword], None
        await self._throttle()
        params = urlencode(
            {
                "keywordSearch": keyword,
                "resultsPerPage": 20,
            }
        )
        result = await self._fetcher.get(f"{_API_URL}?{params}")
        if result.error is not None or result.status_code != 200:
            reason = result.error.value if result.error is not None else str(result.status_code)
            return (), f"NVD query failed: {reason}"
        data = _json_object(result.body)
        if data is None:
            return (), "NVD returned invalid JSON"
        vulnerabilities = data.get("vulnerabilities")
        if not isinstance(vulnerabilities, list):
            return (), "NVD response shape unexpected"
        items = tuple(vuln for vuln in vulnerabilities if isinstance(vuln, dict))
        self._cache[keyword] = items
        return items, None

    async def _throttle(self) -> None:
        while True:
            now = self._clock()
            self._timestamps = [ts for ts in self._timestamps if now - ts < self._window]
            if len(self._timestamps) < self._limit:
                self._timestamps.append(now)
                return
            delay = self._window - (now - self._timestamps[0])
            if delay <= 0:
                self._timestamps.pop(0)
                continue
            await self._sleep(delay)


def _json_object(body: bytes) -> Mapping[str, object] | None:
    try:
        data: object = json.loads(body)
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def dedupe_items(items: Sequence[Mapping[str, object]]) -> tuple[Mapping[str, object], ...]:
    """Stable dedupe by CVE id (used before merging OSV/NVD results)."""
    seen: set[str] = set()
    unique: list[Mapping[str, object]] = []
    for item in items:
        cve = item.get("cve")
        key = cve.get("id") if isinstance(cve, dict) and isinstance(cve.get("id"), str) else ""
        if key in seen:
            continue
        if key:
            seen.add(key)
        unique.append(item)
    return tuple(unique)
