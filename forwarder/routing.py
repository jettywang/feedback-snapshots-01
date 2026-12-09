"""Tenant-aware routing transport with hot route switching and pool draining.

The design keeps one connection pool per *tenant revision*:

* :class:`RouteEntry` owns an ``httpx.AsyncClient`` (and therefore its own
  httpcore pool) for a single immutable :class:`~forwarder.config.Route`.
* Reconfiguring a tenant atomically swaps its active entry. New requests are
  resolved against the current table, so a confirmed request always uses the
  route that was in force when it was dispatched.
* The displaced entry is *drained*, not closed immediately. In-flight
  responses keep reading over the old pool. Once every borrowed stream is
  closed the entry's client is closed, which releases its idle keep-alive
  connections back to the OS.

In-flight accounting covers the whole response lifetime. The counter is
released from the outbound response stream's ``aclose`` so a long-lived
streaming response keeps the old pool alive until it genuinely finishes.
"""
from __future__ import annotations

import contextlib
import inspect
import logging
from typing import Any

import anyio
import httpx

from .config import Route, TransportFactory, default_transport_factory
from .errors import ForwarderClosed, TenantNotFound

logger = logging.getLogger("forwarder.routing")

TENANT_EXTENSION_KEY = "forwarder.tenant_id"
TENANT_HEADER = b"x-tenant-id"


class _TrackedAsyncStream(httpx.AsyncByteStream):
    """Wrap an outbound stream and guarantee the in-flight token is released.

    The release runs in a shielded cancel scope so that a consumer whose
    iteration is cancelled mid-response still returns its token; otherwise the
    displaced connection pool could never finish draining.
    """

    def __init__(self, stream: httpx.AsyncByteStream, on_release: Any) -> None:
        self._stream = stream
        self._on_release = on_release
        self._released = False

    async def __aiter__(self):
        try:
            async for chunk in self._stream:
                yield chunk
        finally:
            # On cancellation the generator is torn down without a separate
            # aclose call, so close the inner stream here as well to return the
            # underlying connection, then release the in-flight token.
            with contextlib.suppress(Exception):
                await self._stream.aclose()
            await self._release()

    async def aclose(self) -> None:
        try:
            await self._stream.aclose()
        finally:
            await self._release()

    async def _release(self) -> None:
        if self._released:
            return
        self._released = True
        result = self._on_release()
        if inspect.isawaitable(result):
            await result


class RouteEntry:
    """One active or draining tenant uplink: a route plus its owned client."""

    def __init__(
        self,
        route: Route,
        factory: TransportFactory,
        revision: int,
    ) -> None:
        self.route = route
        self.revision = revision
        transport = factory(route)
        self._client = httpx.AsyncClient(
            base_url=route.upstream,
            transport=transport,
            timeout=route.timeout,
            follow_redirects=True,
        )
        self._inflight = 0
        self._condition = anyio.Condition()
        self._closed = False
        self._draining = False
        self._on_drained: Any = None

    @property
    def inflight(self) -> int:
        return self._inflight

    @property
    def is_draining(self) -> bool:
        return self._draining

    def mark_draining(self, on_drained: Any = None) -> None:
        """Detach this entry from active routing; close it once idle."""
        self._draining = True
        self._on_drained = on_drained

    async def _acquire(self) -> None:
        async with self._condition:
            self._inflight += 1

    async def _release(self) -> None:
        should_close = False
        # Shield the bookkeeping: a consumer cancelled mid-stream must still
        # decrement the in-flight count, otherwise a draining pool leaks.
        with anyio.CancelScope(shield=True):
            async with self._condition:
                self._inflight -= 1
                if self._inflight == 0:
                    self._condition.notify_all()
                    if self._draining:
                        should_close = True
            if should_close:
                # Run outside the condition lock so aclose never blocks other
                # waiters, and guarantee the drained callback fires once.
                await self.aclose()
                if self._on_drained is not None:
                    callback = self._on_drained
                    self._on_drained = None
                    result = callback()
                    if inspect.isawaitable(result):
                        await result

    async def send(self, request: httpx.Request) -> httpx.Response:
        """Dispatch one request and account for it until the stream closes.

        A buffered response is already fully read (and closed) by the time the
        inner client returns it, so the token is released immediately. A
        streaming response is wrapped so its token is released on close *or*
        when a consumer's iteration is cancelled, guaranteeing the displaced
        pool can always drain.
        """
        await self._acquire()
        try:
            response = await self._client.send(request, stream=True)
        except BaseException:
            # The request never produced a borrowable stream, so free the token.
            await self._release()
            raise

        if response.is_closed:
            await self._release()
            return response

        response.stream = _TrackedAsyncStream(response.stream, self._release)
        return response

    async def aclose(self) -> None:
        """Close the underlying client and its connection pool."""
        if self._closed:
            return
        self._closed = True
        await self._client.aclose()

    def idle_connection_count(self) -> int:
        """Best-effort count of idle keep-alive sockets in the owned pool."""
        transport = getattr(self._client, "_transport", None)
        pool = getattr(transport, "_pool", None)
        connections = getattr(pool, "connections", None)
        if connections is None:
            return 0
        if callable(connections):
            connections = connections()
        try:
            return sum(1 for conn in connections if conn.is_idle())
        except Exception:  # pragma: no cover - defensive introspection
            return 0


class RoutingTransport(httpx.AsyncBaseTransport):
    """An httpx transport that dispatches per tenant and supports cutover."""

    def __init__(
        self,
        routes: dict[str, Route] | None = None,
        transport_factory: TransportFactory | None = None,
    ) -> None:
        self._factory = transport_factory or default_transport_factory
        self._entries: dict[str, RouteEntry] = {}
        self._revisions: dict[str, int] = {}
        # Entries displaced by cutover, retained until their streams finish.
        self._draining_entries: list[RouteEntry] = []
        self._closed = False
        if routes:
            for tenant, route in routes.items():
                revision = self._revisions.get(tenant, 0) + 1
                self._entries[tenant] = RouteEntry(route, self._factory, revision)
                self._revisions[tenant] = revision

    # -- tenant resolution -------------------------------------------------

    @staticmethod
    def resolve_tenant(request: httpx.Request) -> str | None:
        tenant = request.extensions.get(TENANT_EXTENSION_KEY)
        if tenant is not None:
            return str(tenant)
        header = request.headers.get(TENANT_HEADER)
        return header if header is None else str(header)

    def _retire(self, entry: RouteEntry) -> None:
        """Drop a fully drained entry from the draining list."""
        if entry in self._draining_entries:
            self._draining_entries.remove(entry)

    async def _begin_draining(self, entry: RouteEntry) -> None:
        entry.mark_draining(on_drained=lambda: self._retire(entry))
        if entry.inflight == 0:
            # No borrowed streams, so the self-release path will never run.
            # Close the idle pool now; the callback keeps bookkeeping tidy.
            await entry.aclose()
            self._retire(entry)
            return
        self._draining_entries.append(entry)
        logger.info(
            "draining revision %d (%s)", entry.revision, entry.route.kind
        )

    # -- configuration -----------------------------------------------------

    async def configure(self, tenant: str, route: Route) -> int:
        """Register or replace a tenant route. Returns the new revision."""
        if self._closed:
            raise ForwarderClosed("Cannot configure a closed forwarder")

        revision = self._revisions.get(tenant, 0) + 1
        entry = RouteEntry(route, self._factory, revision)
        old: RouteEntry | None = self._entries.pop(tenant, None)
        self._entries[tenant] = entry
        self._revisions[tenant] = revision
        if old is not None:
            await self._begin_draining(old)
            logger.info(
                "tenant %r switched to revision %d; draining revision %d",
                tenant,
                revision,
                old.revision,
            )
        else:
            logger.info("tenant %r registered at revision %d", tenant, revision)
        return revision

    async def remove(self, tenant: str) -> None:
        """Stop serving a tenant and drain its current entry."""
        if tenant not in self._entries:
            raise TenantNotFound(tenant)
        old = self._entries.pop(tenant)
        await self._begin_draining(old)
        self._revisions.pop(tenant, None)

    def current_route(self, tenant: str) -> Route:
        if tenant not in self._entries:
            raise TenantNotFound(tenant)
        return self._entries[tenant].route

    # -- request dispatch --------------------------------------------------

    def resolve_entry(self, request: httpx.Request) -> RouteEntry:
        """Return the active entry for the request's tenant."""
        if self._closed:
            raise ForwarderClosed("Forwarder is shut down")
        tenant = self.resolve_tenant(request)
        if tenant is None or tenant not in self._entries:
            raise TenantNotFound(tenant or "<unknown>")
        return self._entries[tenant]

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        entry = self.resolve_entry(request)
        outbound = self._build_outbound(request, entry.route)
        return await entry.send(outbound)

    @staticmethod
    def _build_outbound(request: httpx.Request, route: Route) -> httpx.Request:
        # Re-target the request at the route origin while preserving method,
        # headers and the (possibly streaming) request body. Passing the body
        # via ``stream=`` forwards the existing byte stream untouched instead
        # of re-encoding it as a synchronous iterable.
        extensions: dict[str, Any] = {
            key: value
            for key, value in request.extensions.items()
            if key in ("timeout", TENANT_EXTENSION_KEY)
        }
        return httpx.Request(
            request.method,
            httpx.URL(route.upstream).copy_with(raw_path=request.url.raw_path),
            headers=request.headers,
            stream=request.stream,
            extensions=extensions,
        )

    # -- lifecycle ---------------------------------------------------------

    async def aclose(self) -> None:
        if self._closed:
            return
        self._closed = True
        active = list(self._entries.values())
        draining = list(self._draining_entries)
        for entry in active + draining:
            with contextlib.suppress(Exception):
                await entry.aclose()
        self._draining_entries.clear()

    # -- introspection (tests / metrics) -----------------------------------

    def snapshot(self) -> dict[str, Any]:
        """Return a point-in-time view of active and draining entries."""
        return {
            "active": {
                tenant: {
                    "revision": entry.revision,
                    "upstream": entry.route.upstream,
                    "kind": entry.route.kind,
                    "inflight": entry.inflight,
                    "idle_connections": entry.idle_connection_count(),
                }
                for tenant, entry in self._entries.items()
            },
            "draining": [
                {
                    "revision": entry.revision,
                    "upstream": entry.route.upstream,
                    "kind": entry.route.kind,
                    "inflight": entry.inflight,
                    "idle_connections": entry.idle_connection_count(),
                }
                for entry in self._draining_entries
            ],
        }

    @property
    def draining_entries(self) -> list[RouteEntry]:
        """Entries displaced by cutover that are still draining."""
        return list(self._draining_entries)

    @property
    def active_tenants(self) -> list[str]:
        return list(self._entries)
