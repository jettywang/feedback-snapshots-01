"""Cancellation safety: in-flight tokens and pools must not leak."""
from __future__ import annotations

import anyio
import httpx
import pytest

from forwarder import Forwarder, Route

OLD = "http://old.origin"
NEW = "http://new.origin"


@pytest.mark.anyio
async def test_cancelled_stream_releases_token_and_drains_pool():
    first = anyio.Event()
    release = anyio.Event()

    class _Slow(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b"chunk-0"
            first.set()
            await release.wait()
            yield b"chunk-1"

    def factory(route):
        async def handle(request):
            return httpx.Response(200, stream=_Slow())

        return httpx.MockTransport(handle)

    async with Forwarder({"t": Route(upstream=OLD)}, transport_factory=factory) as fwd:
        resp = await fwd.forward("GET", "/slow", tenant="t")

        async def consume_then_cancel():
            with anyio.CancelScope() as scope:
                async for chunk in resp.aiter_raw():
                    assert chunk == b"chunk-0"
                    scope.cancel()

        async with anyio.create_task_group() as tg:
            tg.start_soon(consume_then_cancel)
            await first.wait()

            await fwd.configure("t", Route(upstream=NEW))
            displaced = fwd.routing.draining_entries[0]
            assert displaced.inflight == 1
            release.set()

        # Cancelling consumption still closes the response and frees the token.
        for _ in range(50):
            if displaced.inflight == 0:
                break
            await anyio.sleep(0.02)
        assert displaced.inflight == 0

        # The drainer can now finish; no pool is left behind.
        for _ in range(50):
            if not fwd.routing.draining_entries:
                break
            await anyio.sleep(0.02)
        assert fwd.routing.draining_entries == []


@pytest.mark.anyio
async def test_send_failure_releases_inflight_token():
    def factory(route):
        async def handle(request):
            raise httpx.ConnectError("upstream unreachable")

        return httpx.MockTransport(handle)

    async with Forwarder({"t": Route(upstream=OLD)}, transport_factory=factory) as fwd:
        entry = fwd.routing._entries["t"]
        with pytest.raises(httpx.ConnectError):
            await fwd.forward("GET", "/boom", tenant="t")
        assert entry.inflight == 0
