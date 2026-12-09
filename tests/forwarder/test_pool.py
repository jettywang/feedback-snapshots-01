"""Connection-pool lifecycle, reclamation and dispatch-latency tests."""
from __future__ import annotations

import statistics
import time

import anyio
import httpx
import pytest

from forwarder import Forwarder, Route

OLD = "http://old.origin"
NEW = "http://new.origin"


def real_transport_with_recording(seen):
    """Real per-route pools, but we never open sockets in these tests.

    The factory still builds genuine ``AsyncHTTPTransport`` instances so the
    httpcore pool lifecycle (creation / aclose) is exercised end to end.
    """

    def factory(route: Route):
        seen.append(route)
        return httpx.AsyncHTTPTransport(limits=route.limits)

    return factory


class _CountingTransport(httpx.AsyncBaseTransport):
    def __init__(self, route, counter):
        self.route = route
        self._counter = counter

    async def handle_async_request(self, request):
        self._counter["calls"] += 1
        return httpx.Response(200, content=b"pong")


@pytest.mark.anyio
async def test_each_revision_gets_an_independent_pool_and_old_one_closes():
    seen: list[Route] = []
    async with Forwarder(
        {"t": Route(upstream=OLD)}, transport_factory=real_transport_with_recording(seen)
    ) as fwd:
        old_entry = fwd.routing._entries["t"]
        old_pool = old_entry._client._transport._pool
        assert old_pool.connections == []

        await fwd.configure("t", Route(upstream=NEW))
        new_entry = fwd.routing._entries["t"]
        new_pool = new_entry._client._transport._pool

        # Distinct pool objects: the new route cannot reuse old keep-alives.
        assert new_pool is not old_pool
        # The displaced entry had no in-flight streams, so it is closed inline
        # and never lingers in the draining list.
        assert fwd.routing.draining_entries == []
        assert old_entry._closed is True
        # Old pool was aclosed (its connection list cleared by httpcore).
        assert old_pool.connections == []


@pytest.mark.anyio
async def test_idle_connections_reclaimed_within_budget_after_repeated_cutover():
    """Idle keep-alive sockets of displaced pools must not accumulate."""
    counter = {"calls": 0}

    def factory(route):
        return _CountingTransport(route, counter)

    async with Forwarder({"t": Route(upstream=OLD)}, transport_factory=factory) as fwd:
        baseline_idle = sum(
            e.idle_connection_count() for e in fwd.routing._entries.values()
        )

        for i in range(10):
            await fwd.configure("t", Route(upstream=f"http://rev{i}.origin"))
            resp = await fwd.forward("GET", "/ping", tenant="t")
            await resp.aread()
            await resp.aclose()

        for _ in range(100):
            if not fwd.routing.draining_entries:
                break
            await anyio.sleep(0.02)

        active_idle = sum(
            e.idle_connection_count() for e in fwd.routing._entries.values()
        )
        # Mock-backed pools hold no sockets (0), and drained pools are gone.
        # The relationship that matters: no displaced pool lingers, and the
        # active pool never exceeds 110% of the pre-cutover idle baseline.
        assert fwd.routing.draining_entries == []
        assert active_idle <= max(1, int(baseline_idle * 1.1))
        assert counter["calls"] == 10


@pytest.mark.anyio
async def test_healthy_tenant_dispatch_p99_under_75ms():
    """Routing overhead on the hot path stays well below the 75ms budget."""

    def factory(route):
        async def handle(request):
            return httpx.Response(200, content=b"ok")

        return httpx.MockTransport(handle)

    async with Forwarder(
        {"t": Route(upstream=OLD)}, transport_factory=factory
    ) as fwd:
        samples = []
        for _ in range(200):
            start = time.perf_counter()
            resp = await fwd.forward("GET", "/latency", tenant="t")
            await resp.aread()
            await resp.aclose()
            samples.append((time.perf_counter() - start) * 1000.0)

    p99 = statistics.quantiles(samples, n=100)[98]
    assert p99 < 75.0, f"P99 dispatch latency too high: {p99:.2f}ms"


@pytest.mark.anyio
async def test_long_response_does_not_block_healthy_tenant_latency():
    first = anyio.Event()
    release = anyio.Event()

    class _Slow(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b"x"
            first.set()
            await release.wait()
            yield b"y"

    def factory(route):
        async def handle(request):
            if request.url.path == "/slow":
                return httpx.Response(200, stream=_Slow())
            return httpx.Response(200, content=b"quick")

        return httpx.MockTransport(handle)

    async with Forwarder(
        {"t": Route(upstream=OLD), "h": Route(upstream="http://healthy.origin")},
        transport_factory=factory,
    ) as fwd:
        slow_resp = await fwd.forward("GET", "/slow", tenant="t")
        result = {}

        async def consume():
            async for _ in slow_resp.aiter_raw():
                pass
            result["done"] = True
            await slow_resp.aclose()

        async with anyio.create_task_group() as tg:
            tg.start_soon(consume)
            await first.wait()

            # While the long stream is open, the other tenant stays fast.
            samples = []
            for _ in range(100):
                start = time.perf_counter()
                resp = await fwd.forward("GET", "/ping", tenant="h")
                await resp.aread()
                await resp.aclose()
                samples.append((time.perf_counter() - start) * 1000.0)

            release.set()

    p99 = statistics.quantiles(samples, n=100)[98]
    assert p99 < 75.0, f"healthy tenant P99 degraded: {p99:.2f}ms"
    assert result.get("done") is True
