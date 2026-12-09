"""End-to-end tests through the ASGI adapter using in-process ASGITransport."""
from __future__ import annotations

import anyio
import httpx
import pytest

from forwarder import ASGIForwarder, Forwarder, Route
from forwarder.routing import TENANT_HEADER

OLD = "http://old.origin"
NEW = "http://new.origin"


class _RecordingTransport(httpx.AsyncBaseTransport):
    def __init__(self, route, seen):
        self.route = route
        self._seen = seen

    async def handle_async_request(self, request):
        body = b"".join([chunk async for chunk in request.stream])
        self._seen.append(
            {
                "upstream": self.route.upstream,
                "path": request.url.path,
                "method": request.method,
                "body": body,
            }
        )
        return httpx.Response(
            200,
            headers={"x-served-by": self.route.upstream},
            content=f"{self.route.upstream}{request.url.path}".encode(),
        )


@pytest.mark.anyio
async def test_asgi_forwards_to_active_route():
    seen = []
    factory = lambda route: _RecordingTransport(route, seen)
    async with Forwarder({"t": Route(upstream=OLD)}, transport_factory=factory) as fwd:
        app = ASGIForwarder(fwd)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://gateway"
        ) as client:
            r = await client.get("/hello", headers={TENANT_HEADER.decode(): "t"})
            assert r.status_code == 200
            assert r.text == f"{OLD}/hello"
            assert r.headers["x-served-by"] == OLD
    assert seen == [
        {"upstream": OLD, "path": "/hello", "method": "GET", "body": b""}
    ]


@pytest.mark.anyio
async def test_asgi_streams_request_body_to_upstream():
    seen = []
    factory = lambda route: _RecordingTransport(route, seen)
    async with Forwarder({"t": Route(upstream=OLD)}, transport_factory=factory) as fwd:
        app = ASGIForwarder(fwd)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://gateway"
        ) as client:
            r = await client.post(
                "/upload",
                content=b"chunk-a,chunk-b",
                headers={TENANT_HEADER.decode(): "t"},
            )
            assert r.status_code == 200
    assert seen[0]["method"] == "POST"
    assert seen[0]["body"] == b"chunk-a,chunk-b"


@pytest.mark.anyio
async def test_asgi_unknown_tenant_returns_404():
    factory = lambda route: _RecordingTransport(route, [])
    async with Forwarder({"t": Route(upstream=OLD)}, transport_factory=factory) as fwd:
        app = ASGIForwarder(fwd)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://gateway"
        ) as client:
            r = await client.get("/hello", headers={TENANT_HEADER.decode(): "nope"})
            assert r.status_code == 404


@pytest.mark.anyio
async def test_asgi_streams_long_response_across_cutover():
    first = anyio.Event()
    release = anyio.Event()

    class _Slow(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b"part-1|"
            first.set()
            await release.wait()
            yield b"part-2"

    def factory(route):
        async def handle(request):
            if request.url.path == "/slow":
                return httpx.Response(200, stream=_Slow())
            return httpx.Response(200, content=b"fast")

        return httpx.MockTransport(handle)

    async with Forwarder({"t": Route(upstream=OLD)}, transport_factory=factory) as fwd:
        app = ASGIForwarder(fwd)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://gateway"
        ) as client:
            collected = []

            async def drain():
                async with client.stream(
                    "GET", "/slow", headers={TENANT_HEADER.decode(): "t"}
                ) as resp:
                    async for chunk in resp.aiter_raw():
                        collected.append(chunk)

            async with anyio.create_task_group() as tg:
                tg.start_soon(drain)
                await first.wait()
                await fwd.configure("t", Route(upstream=NEW))
                fast = await client.get(
                    "/fast", headers={TENANT_HEADER.decode(): "t"}
                )
                assert fast.status_code == 200
                release.set()

            assert b"".join(collected) == b"part-1|part-2"
