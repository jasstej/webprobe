"""OSV.dev querybatch client (ADR-008): primary lookup, per-run cache.

The batch endpoint returns vulnerability IDs only; details are fetched per ID
through GET /v1/vulns/{id} and cached for the run. Both calls go through the
injected :class:`~webprobe.fetcher.Fetcher` (no httpx in stages/clients).
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from webprobe.fetcher import Fetcher

_API_URL: Final[str] = "https://api.osv.dev/v1"
QueryKey = tuple[str, str, str]  # package, version, ecosystem


@dataclass(frozen=True, slots=True)
class OsvQuery:
    package: str
    version: str
    ecosystem: str

    @property
    def key(self) -> QueryKey:
        return (self.package, self.version, self.ecosystem)


class OsvClient:
    """OSV batch + detail client with per-run caches."""

    def __init__(
        self,
        fetcher: Fetcher,
        *,
        query_cache: dict[QueryKey, tuple[str, ...]] | None = None,
        detail_cache: dict[str, Mapping[str, object]] | None = None,
    ) -> None:
        self._fetcher = fetcher
        self._query_cache = query_cache if query_cache is not None else {}
        self._detail_cache = detail_cache if detail_cache is not None else {}

    async def query_batch(
        self,
        queries: Sequence[OsvQuery],
    ) -> tuple[dict[QueryKey, tuple[str, ...]], str | None]:
        """Return IDs per unique query; ``None`` error means a complete response."""
        unique = list({q.key: q for q in queries}.values())
        pending = [q for q in unique if q.key not in self._query_cache]
        if pending:
            payload = {
                "queries": [
                    {
                        "package": {"name": q.package, "ecosystem": q.ecosystem},
                        "version": q.version,
                    }
                    for q in pending
                ]
            }
            result = await self._fetcher.post_json(
                f"{_API_URL}/querybatch",
                payload,
                param="osv-querybatch",
                payload_audit="osv querybatch",
            )
            if result.error is not None or result.status_code != 200:
                reason = result.error.value if result.error is not None else str(result.status_code)
                return dict(self._query_cache), f"OSV querybatch failed: {reason}"
            data = _json_object(result.body)
            if data is None:
                return dict(self._query_cache), "OSV returned invalid JSON"
            results = data.get("results")
            if not isinstance(results, list) or len(results) != len(pending):
                return dict(self._query_cache), "OSV batch response shape unexpected"
            for query, item in zip(pending, results, strict=True):
                self._query_cache[query.key] = _osv_ids(item)
        return {q.key: self._query_cache[q.key] for q in unique}, None

    async def get_vulns(
        self,
        ids: Sequence[str],
    ) -> tuple[dict[str, Mapping[str, object]], str | None]:
        """Fetch full vulnerability records (cached); partial failures are skipped."""
        pending = [vuln_id for vuln_id in dict.fromkeys(ids) if vuln_id not in self._detail_cache]
        failures = 0
        for vuln_id in pending:
            result = await self._fetcher.get(f"{_API_URL}/vulns/{vuln_id}")
            if result.error is not None or result.status_code != 200:
                failures += 1
                continue
            data = _json_object(result.body)
            if data is None:
                failures += 1
                continue
            self._detail_cache[vuln_id] = data
        if pending and failures == len(pending):
            return dict(self._detail_cache), "OSV vulnerability detail fetch failed"
        return dict(self._detail_cache), None


def _json_object(body: bytes) -> Mapping[str, object] | None:
    try:
        data: object = json.loads(body)
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def _osv_ids(item: object) -> tuple[str, ...]:
    if not isinstance(item, dict):
        return ()
    vulns = item.get("vulns")
    if not isinstance(vulns, list):
        return ()
    ids: list[str] = []
    for vuln in vulns:
        if isinstance(vuln, dict) and isinstance(vuln.get("id"), str):
            ids.append(vuln["id"])
    return tuple(ids)
