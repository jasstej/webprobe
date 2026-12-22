"""fetcher: redirect chains + cap 10, origin policy, error mapping, headers,
audit records (A09), timing — all via MockTransport/custom transport (no sockets)."""

from __future__ import annotations

import asyncio
import socket
from collections.abc import Callable, Iterator

import httpx
import pytest
from conftest import FakeFetcher

from webprobe.fetcher import CURRENT_STAGE, Fetcher, HttpClientFetcher
from webprobe.models import AuditLog, FetchError, OriginPolicy, RedirectHop

Handler = Callable[[httpx.Request], httpx.Response]


@pytest.fixture
def make_fetcher() -> Iterator[Callable[..., tuple[HttpClientFetcher, AuditLog]]]:
    """Factory for fetchers bound to a transport; closes them after the test."""
    created: list[HttpClientFetcher] = []

    def factory(
        handler: Handler | None = None,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        concurrency: int = 5,
        audit: AuditLog | None = None,
    ) -> tuple[HttpClientFetcher, AuditLog]:
        log = audit if audit is not None else AuditLog()
        if transport is None:
            if handler is None:
                raise ValueError("handler or transport required")
            transport = httpx.MockTransport(handler)
        fetcher = HttpClientFetcher(
            audit=log,
            timeout=5.0,
            concurrency=concurrency,
            user_agent="webprobe-test/0.1",
            transport=transport,
        )
        created.append(fetcher)
        return fetcher, log

    yield factory

    async def close_all() -> None:
        for fetcher in created:
            await fetcher.aclose()

    asyncio.run(close_all())


# ---- success shape, headers, timing, audit -----------------------------------


def test_get_success_shape_and_audit(
    make_fetcher: Callable[..., tuple[HttpClientFetcher, AuditLog]],
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers=[
                ("X-Powered-By", "PHP/8.3"),
                ("X-Test", "first"),
                ("x-test", "second"),
            ],
            content=b"hello world",
        )

    fetcher, audit = make_fetcher(handler)

    async def scenario() -> None:
        result = await fetcher.get("https://example.com/page")
        assert result.ok
        assert result.request_url == "https://example.com/page"
        assert result.final_url == "https://example.com/page"
        assert result.status_code == 200
        assert result.hops == ()
        assert result.error is None and result.error_detail is None
        assert result.body == b"hello world"
        # lowercased keys, last-wins on duplicates (contract §2)
        assert result.headers["x-powered-by"] == "PHP/8.3"
        assert result.headers["x-test"] == "second"
        assert "X-Test" not in result.headers
        # timing fields present and ordered (contract §2)
        assert result.ttfb_ms >= 0.0
        assert result.total_ms >= result.ttfb_ms

    asyncio.run(scenario())

    records = audit.records
    assert len(records) == 1, "every request must produce one audit record (A09)"
    record = records[0]
    assert record.method == "GET"
    assert record.url == "https://example.com/page"
    assert record.status == 200
    assert record.error is None
    assert record.body is None  # GET has no body
    assert record.payload is None and record.param is None
    assert record.stage == "status"  # default contextvar attribution
    assert record.response_snippet == "hello world"
    assert record.ts  # ISO-8601 timestamp present


# ---- redirect handling --------------------------------------------------------


def test_redirect_chain_records_every_hop(
    make_fetcher: Callable[..., tuple[HttpClientFetcher, AuditLog]],
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/a":
            return httpx.Response(301, headers={"Location": "/b"})
        if request.url.path == "/b":
            return httpx.Response(302, headers={"Location": "https://example.com/c"})
        return httpx.Response(200, content=b"final")

    fetcher, audit = make_fetcher(handler)

    async def scenario() -> None:
        result = await fetcher.get("https://example.com/a")
        assert result.ok
        assert result.status_code == 200
        assert result.final_url == "https://example.com/c"
        assert result.hops == (
            RedirectHop(url="https://example.com/a", status_code=301),
            RedirectHop(url="https://example.com/b", status_code=302),
        )

    asyncio.run(scenario())
    # A09: one audit record per request in the chain (3 requests)
    assert [rec.status for rec in audit.records] == [301, 302, 200]
    assert [rec.url for rec in audit.records] == [
        "https://example.com/a",
        "https://example.com/b",
        "https://example.com/c",
    ]


def test_redirect_relative_location_resolved(
    make_fetcher: Callable[..., tuple[HttpClientFetcher, AuditLog]],
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/dir/a":
            return httpx.Response(302, headers={"Location": "b"})
        return httpx.Response(200, content=b"ok")

    fetcher, _ = make_fetcher(handler)

    async def scenario() -> None:
        result = await fetcher.get("https://example.com/dir/a")
        assert result.ok
        assert result.final_url == "https://example.com/dir/b"
        assert result.hops == (RedirectHop(url="https://example.com/dir/a", status_code=302),)

    asyncio.run(scenario())


def test_redirect_cap_ten_yields_too_many_redirects(
    make_fetcher: Callable[..., tuple[HttpClientFetcher, AuditLog]],
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        current = int(request.url.path.strip("/") or "0")
        return httpx.Response(301, headers={"Location": f"/{current + 1}"})

    fetcher, audit = make_fetcher(handler)

    async def scenario() -> None:
        result = await fetcher.get("https://cap.test/0")
        assert not result.ok
        assert result.error == FetchError.TOO_MANY_REDIRECTS
        assert "cap exceeded" in (result.error_detail or "")
        assert len(result.hops) == 10, "hops must be capped at 10 (ADR-006)"
        assert all(hop.status_code == 301 for hop in result.hops)
        assert result.status_code == 301  # the excess redirect response
        assert result.final_url == "https://cap.test/10"

    asyncio.run(scenario())
    assert len(audit.records) == 11, "all 11 requests logged (A09)"


def test_same_origin_policy_stops_before_off_origin_hop(
    make_fetcher: Callable[..., tuple[HttpClientFetcher, AuditLog]],
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "same.test":
            return httpx.Response(302, headers={"Location": "https://evil.test/steal"})
        return httpx.Response(200, content=b"evil page")

    fetcher, audit = make_fetcher(handler)

    async def scenario() -> None:
        result = await fetcher.get(
            "https://same.test/start", origin_policy=OriginPolicy.SAME_ORIGIN
        )
        assert not result.ok
        assert result.error == FetchError.OFF_ORIGIN
        assert result.final_url == "https://evil.test/steal", "off-origin URL recorded"
        assert result.status_code == 302
        assert result.hops == (RedirectHop(url="https://same.test/start", status_code=302),)
        assert result.body == b"", "off-origin body must not be fetched"

    asyncio.run(scenario())
    assert len(audit.records) == 1, "refused hop was never sent (A10)"


def test_origin_policy_any_follows_off_origin(
    make_fetcher: Callable[..., tuple[HttpClientFetcher, AuditLog]],
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "same.test":
            return httpx.Response(302, headers={"Location": "https://evil.test/next"})
        return httpx.Response(200, content=b"cross-origin reached")

    fetcher, _ = make_fetcher(handler)

    async def scenario() -> None:
        result = await fetcher.get("https://same.test/start", origin_policy=OriginPolicy.ANY)
        assert result.ok
        assert result.final_url == "https://evil.test/next"
        assert len(result.hops) == 1

    asyncio.run(scenario())


def test_post_303_redirect_becomes_get(
    make_fetcher: Callable[..., tuple[HttpClientFetcher, AuditLog]],
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/submit":
            return httpx.Response(303, headers={"Location": "/result"})
        return httpx.Response(200, content=b"done")

    fetcher, audit = make_fetcher(handler)

    async def scenario() -> None:
        result = await fetcher.post_form("https://example.com/submit", {"a": "1"})
        assert result.ok
        assert result.status_code == 200
        assert result.final_url == "https://example.com/result"

    asyncio.run(scenario())
    assert [(rec.method, rec.url) for rec in audit.records] == [
        ("POST", "https://example.com/submit"),
        ("GET", "https://example.com/result"),
    ]


# ---- POST bodies in the audit trail (A09) -------------------------------------


def test_post_form_body_recorded_in_audit(
    make_fetcher: Callable[..., tuple[HttpClientFetcher, AuditLog]],
) -> None:
    fetcher, audit = make_fetcher(lambda req: httpx.Response(200, content=b"ok"))

    async def scenario() -> None:
        result = await fetcher.post_form("https://example.com/form", {"user": "a", "q": "b"})
        assert result.ok

    asyncio.run(scenario())
    record = audit.records[0]
    assert record.method == "POST"
    assert record.body == "user=a&q=b"
    assert record.status == 200


def test_post_json_body_recorded_in_audit(
    make_fetcher: Callable[..., tuple[HttpClientFetcher, AuditLog]],
) -> None:
    fetcher, audit = make_fetcher(lambda req: httpx.Response(200, content=b"ok"))

    async def scenario() -> None:
        result = await fetcher.post_json("https://example.com/api", {"k": "v", "n": 1})
        assert result.ok

    asyncio.run(scenario())
    record = audit.records[0]
    assert record.method == "POST"
    assert record.body is not None
    assert '"k": "v"' in record.body
    assert record.status == 200


# ---- error mapping ------------------------------------------------------------


def test_connect_error_with_gaicause_maps_to_dns(
    make_fetcher: Callable[..., tuple[HttpClientFetcher, AuditLog]],
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        try:
            raise socket.gaierror(-2, "Name or service not known")
        except socket.gaierror as exc:
            raise httpx.ConnectError("All connection attempts failed") from exc

    fetcher, audit = make_fetcher(handler)

    async def scenario() -> None:
        result = await fetcher.get("https://nope.invalid/")
        assert not result.ok
        assert result.error == FetchError.DNS
        assert result.status_code is None
        assert result.error_detail is not None

    asyncio.run(scenario())
    record = audit.records[0]
    assert record.status is None
    assert record.error is not None, "failed requests still logged (A09)"


def test_plain_connect_error_maps_to_conn(
    make_fetcher: Callable[..., tuple[HttpClientFetcher, AuditLog]],
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    fetcher, _ = make_fetcher(handler)

    async def scenario() -> None:
        result = await fetcher.get("https://example.com/")
        assert result.error == FetchError.CONN
        assert not result.ok
        assert result.ttfb_ms >= 0.0 and result.total_ms >= 0.0

    asyncio.run(scenario())


def test_connect_timeout_maps_to_timeout(
    make_fetcher: Callable[..., tuple[HttpClientFetcher, AuditLog]],
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("timed out")

    fetcher, _ = make_fetcher(handler)

    async def scenario() -> None:
        result = await fetcher.get("https://example.com/")
        assert result.error == FetchError.TIMEOUT
        assert not result.ok

    asyncio.run(scenario())


def test_error_detail_is_truncated(
    make_fetcher: Callable[..., tuple[HttpClientFetcher, AuditLog]],
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("E" * 1000)

    fetcher, _ = make_fetcher(handler)

    async def scenario() -> None:
        result = await fetcher.get("https://example.com/")
        assert result.error_detail is not None
        assert len(result.error_detail) <= 500

    asyncio.run(scenario())


# ---- audit stage attribution (contextvar, set by pipeline) ---------------------


def test_stage_attribution_via_contextvar(
    make_fetcher: Callable[..., tuple[HttpClientFetcher, AuditLog]],
) -> None:
    fetcher, audit = make_fetcher(lambda req: httpx.Response(200, content=b"x"))

    async def get_once() -> None:
        await fetcher.get("https://example.com/")

    token = CURRENT_STAGE.set("xss")
    try:
        asyncio.run(get_once())
    finally:
        CURRENT_STAGE.reset(token)
    asyncio.run(get_once())

    assert [rec.stage for rec in audit.records] == ["xss", "status"]


# ---- global concurrency semaphore (ADR-012/018e) ------------------------------


class _CountingTransport(httpx.AsyncBaseTransport):
    """Async transport that tracks peak in-flight requests (no network)."""

    def __init__(self) -> None:
        self.in_flight = 0
        self.peak = 0

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.in_flight += 1
        self.peak = max(self.peak, self.in_flight)
        await asyncio.sleep(0.01)
        self.in_flight -= 1
        return httpx.Response(200, content=b"ok")


def test_semaphore_bounds_concurrent_requests(
    make_fetcher: Callable[..., tuple[HttpClientFetcher, AuditLog]],
) -> None:
    transport = _CountingTransport()
    fetcher, _ = make_fetcher(transport=transport, concurrency=1)

    async def scenario() -> None:
        await asyncio.gather(*(fetcher.get(f"https://x.test/{i}") for i in range(4)))

    asyncio.run(scenario())
    assert transport.peak == 1, "concurrency=1 must serialize every request"


# ---- protocol conformance ------------------------------------------------------


def test_fakes_satisfy_fetcher_protocol() -> None:
    fake: Fetcher = FakeFetcher()
    assert isinstance(fake, FakeFetcher)

    async def scenario() -> None:
        fetcher, _ = make_fetcher_direct()
        real: Fetcher = fetcher
        result = await real.get("https://example.com/")
        assert result.ok
        await fetcher.aclose()

    asyncio.run(scenario())


def make_fetcher_direct() -> tuple[HttpClientFetcher, AuditLog]:
    """Standalone fetcher for the protocol-conformance test (closed inline)."""
    log = AuditLog()
    fetcher = HttpClientFetcher(
        audit=log,
        timeout=5.0,
        concurrency=2,
        user_agent="webprobe-test/0.1",
        transport=httpx.MockTransport(lambda req: httpx.Response(200, content=b"ok")),
    )
    return fetcher, log
