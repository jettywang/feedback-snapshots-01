"""Shared fixtures: a mock transport factory that records which route served
each request, plus controllable streaming upstreams."""
from __future__ import annotations

import httpx
import pytest

from forwarder.config import Route
from forwarder.routing import TENANT_EXTENSION_KEY


class _AsyncGenStream(httpx.AsyncByteStream):
    """Wrap an async chunk generator as a proper httpx async byte stream."""

    def __init__(self, agen):
        self._agen = agen

    async def __aiter__(self):
        async for chunk in self._agen:
            yield chunk


class RecordingTransport(httpx.AsyncBaseTransport):
    """Stands in for a real per-route network pool.

    Every request is tagged with the upstream base URL and proxy of the
    :class:`Route` that owns this transport, so tests can assert which tenant
    revision actually handled a given request.
    """

    def __init__(self, route: Route, events: list, streamers: dict | None) -> None:
        self.route = route
        self._events = events
        self._streamers = streamers or {}

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        record = {
            "upstream": self.route.upstream,
            "proxy": self.route.proxy,
            "kind": self.route.kind,
            "path": request.url.path,
            "tenant": request.extensions.get(TENANT_EXTENSION_KEY),
        }
        self._events.append(record)

        if request.url.path in self._streamers:
            stream = self._streamers[request.url.path]
            return httpx.Response(
                200,
                headers={"x-served-by": self.route.upstream},
                stream=_AsyncGenStream(stream()),
            )

        return httpx.Response(
            200,
            headers={"x-served-by": self.route.upstream},
            content=f"{self.route.kind}:{self.route.upstream}{request.url.path}".encode(),
        )


@pytest.fixture
def events():
    return []


@pytest.fixture
def streamers():
    return {}


@pytest.fixture
def make_factory(events, streamers):
    def factory(route: Route) -> httpx.AsyncBaseTransport:
        return RecordingTransport(route, events, streamers)

    return factory


@pytest.fixture
def anyio_backend():
    return "asyncio"
