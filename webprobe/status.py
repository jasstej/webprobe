"""Status stage: primary fetch with scheme fallback, redirect recording,
classification (ADR-019), latency/title/headers/IP (spec §2).

Writes ``ctx.prior.primary`` (the raw FetchResult) as its first observable
action — the channel ADR-012/ADR-020 reserve for the single primary fetch.
"""

from __future__ import annotations

import asyncio
import re
import socket
import time
from urllib.parse import urlsplit

from bs4 import BeautifulSoup

from webprobe.data.signatures import WAF_SIGNATURES
from webprobe.extract import decode_body
from webprobe.fetcher import Fetcher
from webprobe.models import (
    Classification,
    FetchError,
    FetchResult,
    RunConfig,
    StageContext,
    StageName,
    StageResult,
    StatusResult,
    Target,
)

_BLOCKED_STATUSES: frozenset[int] = frozenset({401, 403, 429, 999})
_TITLE_LIMIT: int = 200
_BODY_SCAN_LIMIT: int = 200_000

_WAF_RE = re.compile("|".join(WAF_SIGNATURES), re.IGNORECASE)


class StatusStage:
    """Stage: reachability and baseline facts for one target."""

    name: StageName = "status"

    def __init__(self, fetcher: Fetcher, config: RunConfig) -> None:
        self._fetcher = fetcher
        self._config = config

    async def run(self, target: Target, ctx: StageContext) -> StageResult:
        started = time.monotonic()
        candidates = self._scheme_candidates(target)
        attempts: list[tuple[str, FetchResult]] = []
        best: tuple[str, FetchResult] | None = None

        for index, scheme in enumerate(candidates):
            result = await self._fetcher.get(target.url(scheme))
            attempts.append((scheme, result))
            if best is None or self._better(scheme, result, best[0], best[1]):
                best = (scheme, result)
            if index == 0 and result.status_code is not None and 200 <= result.status_code < 300:
                break
            if len(candidates) == 1:
                break

        if best is None:
            return StageResult(
                stage="status",
                ok=False,
                error="no scheme candidate produced a fetch attempt",
                findings=(),
                cleanup=(),
                payload=None,
                duration_ms=0.0,
            )
        scheme, result = best
        ctx.prior.primary = result  # ADR-012/ADR-020: primary snapshot owned here

        classification = self._classify(result)
        status = StatusResult(
            classification=classification,
            final_url=result.final_url,
            final_status=result.status_code,
            hops=result.hops,
            ttfb_ms=result.ttfb_ms if result.ok else None,
            total_ms=result.total_ms if result.ok else None,
            title=self._title(result),
            server=result.headers.get("server"),
            x_powered_by=result.headers.get("x-powered-by"),
            content_length=result.headers.get("content-length"),
            content_type=result.headers.get("content-type"),
            ip=await self._resolve_ip_async(target),
            schemes_attempted=tuple(scheme for scheme, _ in attempts),
            note=self._note(result, classification),
        )
        return StageResult(
            stage="status",
            ok=True,
            error=None,
            findings=(),
            cleanup=(),
            payload=status,
            duration_ms=(time.monotonic() - started) * 1000.0,
        )

    # ---- helpers ------------------------------------------------------------

    def _scheme_candidates(self, target: Target) -> tuple[str, ...]:
        if target.scheme is None:
            return ("https", "http")
        other = "http" if target.scheme == "https" else "https"
        return (target.scheme, other)

    @staticmethod
    def _better(
        scheme: str,
        candidate: FetchResult,
        best_scheme: str,
        best: FetchResult,
    ) -> bool:
        """2xx > BLOCKED > everything else; https preferred among equals."""
        return (
            StatusStage._tier(candidate),
            0 if scheme == "https" else 1,
        ) > (
            StatusStage._tier(best),
            0 if best_scheme == "https" else 1,
        )

    @staticmethod
    def _tier(result: FetchResult) -> int:
        if result.status_code is not None and 200 <= result.status_code < 300:
            return 0
        if result.status_code is not None and result.status_code in _BLOCKED_STATUSES:
            return 1
        return 2

    def _classify(self, result: FetchResult) -> Classification:
        if result.error is not None:
            if result.error is FetchError.TIMEOUT:
                return Classification.TIMEOUT
            if result.error in (FetchError.DNS, FetchError.CONN, FetchError.TLS):
                return Classification.DOWN
            return Classification.ERROR
        status = result.status_code
        if status is None:
            return Classification.ERROR
        if status in _BLOCKED_STATUSES or _WAF_RE.search(_body_text(result)):
            return Classification.BLOCKED
        if 500 <= status < 600:
            return Classification.DOWN
        if 200 <= status < 300:
            return Classification.REDIRECT if result.hops else Classification.LIVE
        return Classification.ERROR  # 3xx without terminal, other 4xx (ADR-019)

    @staticmethod
    def _note(result: FetchResult, classification: Classification) -> str | None:
        if result.error is not None and result.error is FetchError.TOO_MANY_REDIRECTS:
            return "redirect cap exceeded at hop 10"
        if classification is Classification.ERROR and result.status_code is not None:
            if 300 <= result.status_code < 400:
                return "no terminal response after redirects"
            if result.status_code >= 400:
                return f"reachable with HTTP {result.status_code}"
        return None

    @staticmethod
    def _title(result: FetchResult) -> str | None:
        content_type = result.headers.get("content-type")
        if not content_type or "html" not in content_type.lower():
            return None
        soup = BeautifulSoup(decode_body(result.body, content_type), "lxml")
        tag = soup.find("title")
        if tag is None or not tag.get_text(strip=True):
            return None
        return " ".join(tag.get_text(" ", strip=True).split())[:_TITLE_LIMIT]

    async def _resolve_ip_async(self, target: Target) -> str | None:
        port = target.port or (443 if target.scheme in (None, "https") else 80)
        try:
            infos = await asyncio.to_thread(socket.getaddrinfo, target.host, port, type=0)
        except OSError:
            return None
        return infos[0][4][0] if infos and isinstance(infos[0][4][0], str) else None


def _body_text(result: FetchResult) -> str:
    """Bounded body text used for WAF sniffing (never stored in the report)."""
    content_type = result.headers.get("content-type")
    return decode_body(result.body[:_BODY_SCAN_LIMIT], content_type)[:_BODY_SCAN_LIMIT]


def url_origin(url: str) -> str:
    """``scheme://netloc`` for same-origin builds (used by crawl/techdetect)."""
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"
