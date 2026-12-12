"""Tornado application wiring the proxy, control API and observability."""

from __future__ import annotations

import contextlib
import socket
import uuid
from typing import Optional

from tornado import httputil, web
from tornado.iostream import StreamClosedError

from .metrics import (
    CLIENT_WRITE_BUFFER_MAX,
    KERNEL_SEND_BUFFER,
    StreamMetrics,
    StreamPhase,
)
from .ratelimit import RouteLimiterRegistry
from .registry import StreamRegistry
from .sla import SLAExceeded
from .upstream import HOP_BY_HOP_HEADERS, OriginPool, ProxyPump, _clean_headers
from .workorder import WorkOrderRegistry

#: Routes are keyed by the first path segment; anything else lands here.
DEFAULT_ROUTE = "default"
SLA_HEADER = "X-Max-Seconds"
WORK_ORDER_HEADER = "X-Work-Order-Id"


def route_for_path(path: str) -> str:
    parts = [part for part in path.split("/") if part]
    return parts[0] if parts else DEFAULT_ROUTE


class ProxyHandler(web.RequestHandler):
    def initialize(
        self,
        upstream_host: str,
        upstream_port: int,
        limiters: RouteLimiterRegistry,
        streams: StreamRegistry,
        work_orders: WorkOrderRegistry,
        origin_pool: OriginPool,
        buffer_cap: int,
    ) -> None:
        self._upstream_host = upstream_host
        self._upstream_port = upstream_port
        self._limiters = limiters
        self._streams = streams
        self._work_orders = work_orders
        self._origin_pool = origin_pool
        self._buffer_cap = buffer_cap

    def set_default_headers(self) -> None:
        # The proxy forwards the origin headers verbatim; do not let the
        # framework inject Server/Content-Type/Date/Etag of its own.
        pass

    def compute_etag(self) -> Optional[str]:
        return None

    async def _handle(self) -> None:
        route = route_for_path(self.request.path)
        stream_id = uuid.uuid4().hex[:12]
        metrics = StreamMetrics(
            stream_id=stream_id,
            route=route,
            method=self.request.method,
            path=self.request.path,
            buffer_cap=self._buffer_cap,
        )
        sla_seconds = _parse_float_header(self.request.headers.get(SLA_HEADER))
        metrics.sla_seconds = sla_seconds
        work_order_id = self.request.headers.get(WORK_ORDER_HEADER)
        if work_order_id:
            with contextlib.suppress(KeyError):
                order = self._work_orders.get(work_order_id)
                order.affected_stream_ids.add(stream_id)
                metrics.work_order_id = work_order_id
        self._streams.add(metrics)
        metrics.event("request", f"{self.request.method} {self.request.path}")

        client_stream = self.request.connection.stream
        # Tighten the kernel send buffer so a non-reading client produces
        # write back-pressure quickly instead of being hidden by megabytes of
        # default TCP buffering. The bounded Tornado write buffer then catches
        # the remainder; together they stay far under the 12 MiB ceiling.
        try:
            client_stream.socket.setsockopt(
                socket.SOL_SOCKET,
                socket.SO_SNDBUF,
                KERNEL_SEND_BUFFER,
            )
        except OSError:
            pass
        client_stream.max_write_buffer_size = CLIENT_WRITE_BUFFER_MAX

        async def sink(chunk: bytes) -> None:
            self.write(chunk)
            await self.flush()

        pump = ProxyPump(
            metrics=metrics,
            bucket=self._limiters.get(route),
            origin_pool=self._origin_pool,
            upstream_host=self._upstream_host,
            upstream_port=self._upstream_port,
            method=self.request.method,
            path=self.request.uri,
            request_headers=_clean_headers(self.request.headers, None),
            request_body=self.request.body if self.request.body else None,
            sink=sink,
            client_stream=self.request.connection.stream,
            sla_seconds=sla_seconds,
        )
        try:
            response = await pump.start()
            # clear() re-seeds framework defaults; empty the container so the
            # origin headers are forwarded verbatim without duplicates.
            self.clear()
            self._headers = httputil.HTTPHeaders()
            self.set_status(response.start_line.code, response.start_line.reason)
            self._copy_response_headers(response.headers)
            if "Content-Length" in response.headers:
                self.set_header("Content-Length", response.headers["Content-Length"])
            # Streaming through raw writes: always close after the body so the
            # client can detect the end even without a length.
            self.set_header("Connection", "close")
            # Send headers before any sink() body writes frame the response.
            await self.flush()
            await pump.stream_body()
        except SLAExceeded as exc:
            metrics.finish(StreamPhase.ABORTED, str(exc))
            pump.abort(str(exc))
            self._streams.remove(stream_id)
            with contextlib.suppress(Exception):
                self.request.connection.stream.close()
            return
        except Exception as exc:  # origin unavailable, reset stream, etc.
            metrics.finish(StreamPhase.ERROR, repr(exc))
            self._streams.remove(stream_id)
            stream = self.request.connection.stream
            if not stream.closed():
                self.set_status(502)
                self.set_header("Content-Type", "text/plain")
                await self.finish(f"upstream error: {exc}")
            return

        with contextlib.suppress(StreamClosedError):
            await self.finish()
        with contextlib.suppress(StreamClosedError):
            self.request.connection.stream.close()
        metrics.finish(StreamPhase.DONE)
        self._streams.remove(stream_id)

    def _copy_response_headers(self, headers: httputil.HTTPHeaders) -> None:
        for name, value in headers.get_all():
            lowered = name.lower()
            if lowered in HOP_BY_HOP_HEADERS or lowered == "content-length":
                continue
            self.add_header(name, value)

    async def get(self) -> None:
        await self._handle()

    async def post(self) -> None:
        await self._handle()

    async def put(self) -> None:
        await self._handle()

    async def delete(self) -> None:
        await self._handle()

    async def patch(self) -> None:
        await self._handle()

    async def head(self) -> None:
        await self._handle()


def _parse_float_header(value: Optional[str]) -> Optional[float]:
    if value is None:
        return None
    try:
        return float(value)
    except ValueError:
        return None


def make_app(
    upstream_host: str,
    upstream_port: int,
    buffer_cap: int,
    limiters: Optional[RouteLimiterRegistry] = None,
    streams: Optional[StreamRegistry] = None,
    work_orders: Optional[WorkOrderRegistry] = None,
) -> tuple[web.Application, OriginPool]:
    limiters = limiters or RouteLimiterRegistry()
    streams = streams or StreamRegistry()
    work_orders = work_orders or WorkOrderRegistry()
    origin_pool = OriginPool()
    from .control import ControlHandler, MetricsHandler, WorkOrderHandler

    proxy_kwargs = {
        "upstream_host": upstream_host,
        "upstream_port": upstream_port,
        "limiters": limiters,
        "streams": streams,
        "work_orders": work_orders,
        "origin_pool": origin_pool,
        "buffer_cap": buffer_cap,
    }
    app = web.Application(
        [
            (r"/__proxy__/control", ControlHandler),
            (r"/__proxy__/metrics", MetricsHandler),
            (r"/__proxy__/workorder(/.*)?", WorkOrderHandler),
            (r"/.*", ProxyHandler, proxy_kwargs),
        ],
        limiters=limiters,
        streams=streams,
        work_orders=work_orders,
    )
    return app, origin_pool
