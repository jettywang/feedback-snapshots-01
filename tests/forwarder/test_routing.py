"""Behavioral tests for per-tenant routing, hot cutover and pool draining."""
from __future__ import annotations

import anyio
import httpx
import pytest

from forwarder import Forwarder, Route, TenantNotFound
from forwarder.routing import TENANT_EXTENSION_KEY

OLD = "http://old.origin"
NEW = "http://new.origin"
PROXY = "http://proxy.forwarder:3128"


def direct(url=OLD):
    return Route(upstream=url)


def proxied(url=OLD):
    return Route(upstream=url, proxy=PROXY)


@pytest.mark.anyio
async def test_direct_and_proxy_uplinks_record_distinct_kinds(make_factory, events):
    async with Forwarder(
        {"a": direct(), "b": proxied()}, transport_factory=make_factory
    ) as fwd:
        ra = await fwd.forward("GET", "/x", tenant="a")
        rb = await fwd.forward("GET", "/y", tenant="b")
        assert (await ra.aread()) and (await rb.aread())
        await ra.aclose()
        await rb.aclose()

    kinds = {(e["tenant"], e["kind"], e["proxy"]) for e in events}
    assert ("a", "direct", None) in kinds
    assert ("b", "proxy", PROXY) in kinds


@pytest.mark.anyio
async def test_confirmed_new_requests_use_the_active_route(make_factory, events):
    async with Forwarder({"t": direct(OLD)}, transport_factory=make_factory) as fwd:
        r1 = await fwd.forward("GET", "/one", tenant="t")
        await r1.aread()
        await r1.aclose()
        assert events[-1]["upstream"] == OLD

        await fwd.configure("t", direct(NEW))

        r2 = await fwd.forward("GET", "/two", tenant="t")
        await r2.aread()
        await r2.aclose()
        assert events[-1]["upstream"] == NEW
        assert fwd.current_route("t").upstream == NEW


@pytest.mark.anyio
async def test_cutover_direct_to_proxy_swaps_uplink(make_factory, events):
    async with Forwarder({"t": direct(OLD)}, transport_factory=make_factory) as fwd:
        await fwd.configure("t", proxied(NEW))
        resp = await fwd.forward("GET", "/z", tenant="t")
        await resp.aread()
        await resp.aclose()

    assert events[-1] == {
        "upstream": NEW,
        "proxy": PROXY,
        "kind": "proxy",
        "path": "/z",
        "tenant": "t",
    }


@pytest.mark.anyio
async def test_old_stream_keeps_using_old_pool_until_it_finishes(
    make_factory, events, streamers
):
    first_chunk = anyio.Event()
    release = anyio.Event()

    async def slow_stream():
        yield b"chunk-1\n"
        first_chunk.set()
        await release.wait()
        yield b"chunk-2\n"

    streamers["/slow"] = slow_stream

    async with Forwarder({"t": direct(OLD)}, transport_factory=make_factory) as fwd:
        old_resp = await fwd.forward("GET", "/slow", tenant="t")
        result: dict[str, bytes] = {}

        async def consume_old():
            chunks = []
            async for chunk in old_resp.aiter_raw():
                chunks.append(chunk)
            result["body"] = b"".join(chunks)

        # Drive the generator up to its first chunk, then leave it open.
        async with anyio.create_task_group() as tg:
            tg.start_soon(consume_old)
            await first_chunk.wait()

            # Cut over while the long response is still open.
            await fwd.configure("t", direct(NEW))
            snap = fwd.snapshot()
            assert len(snap["draining"]) == 1
            assert snap["draining"][0]["inflight"] == 1

            # A fresh, confirmed request already follows the new route.
            new_resp = await fwd.forward("GET", "/fast", tenant="t")
            await new_resp.aread()
            await new_resp.aclose()
            assert events[-1]["upstream"] == NEW

            # The in-flight stream is still bound to the old upstream.
            assert old_resp.headers["x-served-by"] == OLD
            release.set()

        await old_resp.aclose()
        assert result["body"] == b"chunk-1\nchunk-2\n"

    # Old stream's request was recorded against OLD; new request against NEW.
    upstreams = [e["upstream"] for e in events]
    assert upstreams[0] == OLD
    assert NEW in upstreams


@pytest.mark.anyio
async def test_drained_entry_closes_after_inflight_completes(make_factory, streamers):
    started = anyio.Event()
    release = anyio.Event()

    async def slow_stream():
        yield b"start\n"
        started.set()
        await release.wait()
        yield b"end\n"

    streamers["/slow"] = slow_stream

    async with Forwarder({"t": direct(OLD)}, transport_factory=make_factory) as fwd:
        resp = await fwd.forward("GET", "/slow", tenant="t")

        async def consume():
            await resp.aread()
            await resp.aclose()

        async with anyio.create_task_group() as tg:
            tg.start_soon(consume)
            await started.wait()

            await fwd.configure("t", direct(NEW))
            draining = fwd.routing.draining_entries
            assert draining and draining[0].inflight == 1

            release.set()

        # The background drainer reclaims the displaced pool once idle.
        for _ in range(50):
            if not fwd.routing.draining_entries:
                break
            await anyio.sleep(0.02)
        assert fwd.routing.draining_entries == []


@pytest.mark.anyio
async def test_unknown_tenant_is_rejected(make_factory):
    async with Forwarder({"t": direct()}, transport_factory=make_factory) as fwd:
        with pytest.raises(TenantNotFound):
            await fwd.forward("GET", "/x", tenant="ghost")


@pytest.mark.anyio
async def test_tenant_resolved_from_extension_on_raw_send(make_factory, events):
    async with Forwarder({"t": direct(OLD)}, transport_factory=make_factory) as fwd:
        req = httpx.Request("GET", f"{OLD}/raw")
        req.extensions[TENANT_EXTENSION_KEY] = "t"
        resp = await fwd.send(req)
        await resp.aread()
        await resp.aclose()
    assert events[-1]["path"] == "/raw" and events[-1]["tenant"] == "t"


@pytest.mark.anyio
async def test_repeated_reconfigures_drain_every_displaced_pool(make_factory, events):
    async with Forwarder({"t": direct(OLD)}, transport_factory=make_factory) as fwd:
        for i in range(1, 6):
            await fwd.configure("t", direct(f"http://rev{i}.origin"))
            resp = await fwd.forward("GET", f"/r{i}", tenant="t")
            await resp.aread()
            await resp.aclose()

        # All displaced revisions eventually drain; only the last stays active.
        for _ in range(100):
            if not fwd.routing.draining_entries:
                break
            await anyio.sleep(0.02)
        assert fwd.routing.draining_entries == []
        assert fwd.current_route("t").upstream == "http://rev5.origin"
        assert fwd.snapshot()["active"]["t"]["inflight"] == 0
