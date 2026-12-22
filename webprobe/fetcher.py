"""Sole ``httpx.AsyncClient`` owner: fetch protocol + concrete fetcher (contract §3).

Responsibilities (all tested in ``tests/test_fetcher.py``):

- async GET / POST-form / POST-JSON with **manual** redirect handling:
  every hop recorded, cap ``max_redirects`` (default 10, ADR-006), origin
  policy enforced *before* following an off-origin hop (ADR-006 / A10).
- global ``asyncio.Semaphore`` around every request (ADR-012 / ADR-018e).
- TTFB/total timing measured manually around ``send(stream=True)`` + ``aread()``.
- transport exceptions mapped to :class:`FetchError` (dns/conn/timeout/tls/other).
- **every** request appends one :class:`AuditRecord` to the injected
  :class:`AuditLog` (OWASP A09); stage attribution comes from the
  ``CURRENT_STAGE`` contextvar which ``pipeline.py`` sets around each stage run.
"""

from __future__ import annotations

import asyncio
import json
import socket
import ssl
import time
from collections.abc import Mapping
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import Final, Literal, Protocol
from urllib.parse import urlencode, urljoin, urlsplit

import httpx

from webprobe.models import (
    AuditLog,
    AuditRecord,
    FetchError,
    FetchResult,
    OriginPolicy,
    RedirectHop,
    StageName,
)

DEFAULT_MAX_REDIRECTS: Final[int] = 10
_AUDIT_BODY_LIMIT: Final[int] = 500
_ERROR_DETAIL_LIMIT: Final[int] = 500
_SNIPPET_RAW_LIMIT: Final[int] = 2000

# Stage attribution for the audit trail (OWASP A09). pipeline.py sets this
# contextvar around each stage run; requests outside any stage scope (direct
# fetcher use, tests) attribute to the primary "status" fetch.
CURRENT_STAGE: ContextVar[StageName] = ContextVar("current_stage", default="status")

_REDIRECT_STATUSES: Final[frozenset[int]] = frozenset({301, 302, 303, 307, 308})
_DEFAULT_PORTS: Final[Mapping[str, int]] = {"http": 80, "https": 443}


class Fetcher(Protocol):
    """Narrow async HTTP interface stages depend on (interface segregation)."""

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
    ) -> FetchResult: ...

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
    ) -> FetchResult: ...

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
    ) -> FetchResult: ...


class HttpClientFetcher:
    """Concrete fetcher; constructed once per run (ADR-012)."""

    def __init__(
        self,
        *,
        audit: AuditLog,
        timeout: float,
        concurrency: int,
        user_agent: str,
        transport: httpx.AsyncBaseTransport | None = None,  # test injection
    ) -> None:
        self._audit = audit
        self._sem = asyncio.Semaphore(concurrency)
        self._client = httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=False,  # manual loop below (contract §3)
            http2=True,
            headers={"user-agent": user_agent},
            transport=transport,
        )

    async def aclose(self) -> None:
        await self._client.aclose()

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
        return await self._request(
            "GET",
            url,
            origin_policy=origin_policy,
            max_redirects=max_redirects,
            param=param,
            payload=payload,
            body_override=body,
            headers=headers,
        )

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
        return await self._request(
            "POST",
            url,
            origin_policy=origin_policy,
            max_redirects=max_redirects,
            data=data,
            param=param,
            payload=payload,
            body_override=body,
            headers=headers,
        )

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
        return await self._request(
            "POST",
            url,
            origin_policy=OriginPolicy.ANY,
            max_redirects=max_redirects,
            json_payload=payload,
            param=param,
            payload=payload_audit,
            body_override=body,
            headers=headers,
        )

    # ---- core request loop -------------------------------------------------

    async def _request(
        self,
        method: Literal["GET", "POST"],
        url: str,
        *,
        origin_policy: OriginPolicy,
        max_redirects: int,
        data: Mapping[str, str] | None = None,
        json_payload: Mapping[str, object] | None = None,
        param: str | None = None,
        payload: str | None = None,
        body_override: str | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> FetchResult:
        current_url = url
        current_method = method
        current_data = data
        current_json = json_payload
        root_origin = _origin(url)
        hops: list[RedirectHop] = []
        followed = 0

        anchor: float | None = None  # first request-sent moment (chain timing)
        ttfb_ms = 0.0
        total_ms = 0.0
        response: httpx.Response | None = None
        final_status: int | None = None
        final_headers: Mapping[str, str] = {}
        final_body: bytes = b""
        final_url = url
        error: FetchError | None = None
        error_detail: str | None = None

        while True:
            response = None
            final_status = None
            final_headers = {}
            final_body = b""
            async with self._sem:
                if anchor is None:
                    anchor = time.perf_counter()
                body = b""
                caught: Exception | None = None
                try:
                    request = self._client.build_request(
                        current_method,
                        current_url,
                        data=current_data,
                        json=current_json,
                        headers=headers,
                    )
                    response = await self._client.send(request, stream=True)
                    ttfb_ms = (time.perf_counter() - anchor) * 1000.0
                    final_status = response.status_code  # headers arrived
                    body = await response.aread()
                    total_ms = (time.perf_counter() - anchor) * 1000.0
                except Exception as exc:  # transport/serialization failure → mapped below
                    caught = exc
                finally:
                    if response is not None:
                        await response.aclose()

            # --- transport failure on this hop -------------------------------
            if caught is not None:
                error, error_detail = _map_exception(caught)
                now = time.perf_counter()
                elapsed = (now - anchor) * 1000.0 if anchor is not None else 0.0
                ttfb_ms = total_ms = elapsed
                self._audit.record(
                    _audit_record(
                        method=current_method,
                        url=current_url,
                        data=current_data,
                        json_payload=current_json,
                        status=final_status,
                        error=error_detail,
                        snippet=b"",
                        param=param,
                        payload=payload,
                        audit_body=body_override,
                    )
                )
                final_url = current_url
                break

            if response is None:  # unreachable: no exception implies a response
                error, error_detail = FetchError.OTHER, "no response object"
                final_url = current_url
                break
            final_status = response.status_code
            final_headers = _lower_headers(response)
            final_body = body
            self._audit.record(
                _audit_record(
                    method=current_method,
                    url=current_url,
                    data=current_data,
                    json_payload=current_json,
                    status=final_status,
                    error=None,
                    snippet=body,
                    param=param,
                    payload=payload,
                    audit_body=body_override,
                )
            )

            # --- redirect handling (manual, contract §3) ---------------------
            location = final_headers.get("location")
            if final_status in _REDIRECT_STATUSES and location:
                next_url = urljoin(current_url, location)
                if followed >= max_redirects:
                    # cap reached: the excess redirect is NOT recorded (hops <= cap)
                    error = FetchError.TOO_MANY_REDIRECTS
                    error_detail = f"redirect cap exceeded after {max_redirects} hops"
                    final_url = current_url
                    break
                if origin_policy is OriginPolicy.SAME_ORIGIN and _origin(next_url) != root_origin:
                    # stop BEFORE following; off-origin URL becomes final_url (ADR-006)
                    hops.append(RedirectHop(url=current_url, status_code=final_status))
                    error = FetchError.OFF_ORIGIN
                    error_detail = f"off-origin redirect refused: {next_url}"
                    final_url = next_url
                    break
                hops.append(RedirectHop(url=current_url, status_code=final_status))
                followed += 1
                if final_status in (301, 302, 303) and current_method == "POST":
                    current_method = "GET"
                    current_data = None
                    current_json = None
                current_url = next_url
                continue

            # --- final response (non-redirect, or redirect without Location) --
            final_url = current_url
            break

        return FetchResult(
            request_url=url,
            final_url=final_url,
            status_code=final_status,
            headers=final_headers,
            body=final_body,
            ttfb_ms=ttfb_ms,
            total_ms=total_ms,
            hops=tuple(hops),
            error=error,
            error_detail=error_detail,
        )


# ---- helpers (module-private) ----------------------------------------------


def _origin(url: str) -> tuple[str, str, int | None]:
    """(scheme, host, effective-port) origin triple for same-origin checks."""
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    try:
        port = parts.port
    except ValueError:
        port = -1  # malformed port never matches a valid origin
    if port is None:
        port = _DEFAULT_PORTS.get(scheme)
    return scheme, host, port


def _lower_headers(response: httpx.Response) -> dict[str, str]:
    """Lowercased keys, last-wins on duplicates (contract §2)."""
    headers: dict[str, str] = {}
    for key, value in response.headers.multi_items():
        headers[key.lower()] = value
    return headers


def _strip_control(text: str) -> str:
    """Remove C0/C1/DEL control characters (CWE-150-safe snippets)."""
    return "".join(ch for ch in text if ch.isprintable())


def _snippet(body: bytes) -> str:
    """First 500 chars of body, control chars stripped (contract §2)."""
    text = body[:_SNIPPET_RAW_LIMIT].decode("utf-8", errors="replace")[:500]
    return _strip_control(text)


def _audit_body(
    data: Mapping[str, str] | None, json_payload: Mapping[str, object] | None
) -> str | None:
    """Serialized POST body for the audit trail, truncated to 500 chars."""
    if json_payload is not None:
        try:
            raw = json.dumps(dict(json_payload))
        except TypeError, ValueError:
            raw = repr(dict(json_payload))
    elif data is not None:
        raw = urlencode(dict(data))
    else:
        return None
    return _strip_control(raw)[:_AUDIT_BODY_LIMIT]


def _audit_record(
    *,
    method: Literal["GET", "POST"],
    url: str,
    data: Mapping[str, str] | None,
    json_payload: Mapping[str, object] | None,
    status: int | None,
    error: str | None,
    snippet: bytes,
    param: str | None = None,
    payload: str | None = None,
    audit_body: str | None = None,
) -> AuditRecord:
    return AuditRecord(
        ts=datetime.now(UTC).isoformat(),
        stage=CURRENT_STAGE.get(),
        method=method,
        url=url,
        param=param,
        payload=payload if payload is not None else audit_body,
        body=(
            _strip_control(audit_body)[:_AUDIT_BODY_LIMIT]
            if audit_body is not None
            else _audit_body(data, json_payload)
        ),
        status=status,
        error=error,
        response_snippet=_snippet(snippet),
    )


def _root_cause_error(exc: BaseException) -> FetchError:
    """Walk the exception chain of a ConnectError for DNS/TLS evidence."""
    current: BaseException | None = exc.__cause__ or exc.__context__
    depth = 0
    while current is not None and depth < 5:
        if isinstance(current, socket.gaierror):
            return FetchError.DNS
        if isinstance(current, ssl.SSLError):
            return FetchError.TLS
        current = current.__cause__ or current.__context__
        depth += 1
    return FetchError.CONN


def _map_exception(exc: BaseException) -> tuple[FetchError, str]:
    """Transport exception → (FetchError, truncated detail) (contract §3)."""
    detail = _strip_control(str(exc))[:_ERROR_DETAIL_LIMIT] or type(exc).__name__
    if isinstance(exc, httpx.TimeoutException):
        return FetchError.TIMEOUT, detail
    if isinstance(exc, httpx.ConnectError):
        return _root_cause_error(exc), detail
    if isinstance(exc, httpx.NetworkError):
        return FetchError.CONN, detail
    if isinstance(exc, httpx.HTTPError):
        return FetchError.OTHER, detail
    if isinstance(exc, ssl.SSLError):
        return FetchError.TLS, detail
    if isinstance(exc, OSError):
        return FetchError.CONN, detail
    return FetchError.OTHER, detail
