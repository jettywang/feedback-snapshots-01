"""High-level forwarding service facade.

Wraps :class:`~forwarder.routing.RoutingTransport` in an ``httpx.AsyncClient``.

Connection-pool draining is self-contained: a displaced tenant entry keeps
serving its in-flight (including streaming) responses and closes its own pool
on the request task once the last borrowed stream finishes. No background task
group is therefore required, which keeps every cancel scope on the task that
owns it. Use the service as an async context manager.
"""
from __future__ import annotations

from contextlib import suppress
from types import TracebackType
from typing import Any

import httpx

from .config import Route, TransportFactory
from .errors import ForwarderClosed
from .routing import RoutingTransport, TENANT_EXTENSION_KEY

__all__ = ["Forwarder"]


class Forwarder:
    def __init__(
        self,
        routes: dict[str, Route] | None = None,
        transport_factory: TransportFactory | None = None,
    ) -> None:
        self.routing = RoutingTransport(routes, transport_factory=transport_factory)
        self._client = httpx.AsyncClient(
            transport=self.routing, follow_redirects=True
        )
        self._open = False

    async def __aenter__(self) -> "Forwarder":
        await self.start()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def start(self) -> None:
        self._open = True

    async def aclose(self) -> None:
        if not self._open:
            return
        self._open = False
        await self.routing.aclose()
        with suppress(Exception):
            await self._client.aclose()

    def _require_started(self) -> None:
        if not self._open:
            raise ForwarderClosed("Call Forwarder.start() before sending requests")

    # -- configuration -----------------------------------------------------

    async def configure(self, tenant: str, route: Route) -> int:
        self._require_started()
        return await self.routing.configure(tenant, route)

    async def remove(self, tenant: str) -> None:
        self._require_started()
        await self.routing.remove(tenant)

    def current_route(self, tenant: str) -> Route:
        return self.routing.current_route(tenant)

    # -- dispatch ----------------------------------------------------------

    async def forward(
        self,
        method: str,
        target: httpx.URL | str,
        *,
        tenant: str,
        headers: httpx.Headers | dict[str, str] | None = None,
        content: httpx._types.RequestContent | None = None,
    ) -> httpx.Response:
        """Send one request for ``tenant`` and stream the response.

        ``target`` is the path (and query) on the tenant origin. The active
        route's upstream base URL is resolved *at dispatch time*, so a request
        confirmed after a cutover always targets the new origin.
        """
        self._require_started()
        route = self.routing.current_route(tenant)
        url = httpx.URL(route.upstream).copy_with(
            raw_path=httpx.URL(target).raw_path
        )
        if isinstance(content, httpx.AsyncByteStream):
            # Forward an existing async byte stream untouched; using content=
            # would re-encode it as a synchronous iterable.
            request = httpx.Request(method, url, headers=headers, stream=content)
        else:
            request = self._client.build_request(
                method, url, headers=headers, content=content
            )
        request.extensions[TENANT_EXTENSION_KEY] = tenant
        return await self._client.send(request, stream=True)

    async def send(self, request: httpx.Request) -> httpx.Response:
        """Dispatch an already-built absolute request (tenant via extensions)."""
        self._require_started()
        return await self._client.send(request, stream=True)

    def snapshot(self) -> dict[str, Any]:
        return self.routing.snapshot()
