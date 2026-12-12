"""Upstream HTTP/1.1 connections and the delivery pump.

The pump is where back-pressure is enforced end to end:

* ``_UpstreamDelegate.data_received`` only admits a chunk when the combined
  internal queue and in-flight data is below
  :data:`~delivery_proxy.metrics.DEFAULT_BUFFER_CAP`; otherwise the returned
  future stays pending and the origin socket stops being read.
* Each admitted chunk first waits on the per-route token bucket, so temporary
  throttling slows delivery without ever blocking the origin read on stale
  rate estimates.
* A stall watcher polls the kernel's ``tcpi_bytes_acked`` counter. It only
  advances when the downstream client actually reads, so a flat counter flips
  the stream into the paused phase and the pump parks, freezing both delivery
  and origin supply until the client resumes.
"""

from __future__ import annotations

import asyncio
import contextlib
import time
from dataclasses import dataclass
from typing import Awaitable, Callable, Optional

from tornado import httputil, iostream, tcpclient
from tornado.http1connection import HTTP1Connection, HTTP1ConnectionParameters

from . import tcpinfo
from .metrics import STALE_POLL_THRESHOLD, StreamMetrics
from .ratelimit import TokenBucket
from .sla import SLAGuard

HOP_BY_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "host",
}


def _clean_headers(headers: httputil.HTTPHeaders, host: Optional[str]) -> httputil.HTTPHeaders:
    cleaned = httputil.HTTPHeaders()
    for name, value in headers.get_all():
        if name.lower() in HOP_BY_HOP_HEADERS:
            continue
        cleaned.add(name, value)
    if host and "Host" not in cleaned:
        cleaned["Host"] = host
    return cleaned


@dataclass
class UpstreamResponse:
    start_line: httputil.ResponseStartLine
    headers: httputil.HTTPHeaders


class _UpstreamDelegate(httputil.HTTPMessageDelegate):
    """Feeds origin bytes into the pump queue with hard back-pressure."""

    def __init__(self, pump: "ProxyPump") -> None:
        self._pump = pump

    def headers_received(self, start_line, headers):
        self._pump._on_upstream_headers(start_line, headers)
        return None

    def data_received(self, chunk: bytes):
        return self._pump._admit(chunk)

    def finish(self) -> None:
        self._pump._on_upstream_finish()

    def on_connection_close(self) -> None:
        self._pump._on_upstream_close()


class OriginPool:
    """Reuses keep-alive upstream connections to keep short-response latency low.

    A client-mode ``read_response`` coroutine keeps waiting for a next message
    after a keep-alive response body ends, so the pump cancels that read once
    ``finish`` fires and returns the connection here.  Connections that errored
    or were closed by the origin are dropped instead.
    """

    def __init__(self, max_idle_seconds: float = 30.0) -> None:
        self._tcp_client = tcpclient.TCPClient()
        self._params = HTTP1ConnectionParameters(max_body_size=None)
        self._idle: dict[str, list[HTTP1Connection]] = {}
        self._idle_since: dict[HTTP1Connection, float] = {}
        self._max_idle = max_idle_seconds

    def _key(self, host: str, port: int) -> str:
        return f"{host}:{port}"

    async def connect(self, host: str, port: int) -> HTTP1Connection:
        idle = self._idle.setdefault(self._key(host, port), [])
        while idle:
            conn = idle.pop()
            self._idle_since.pop(conn, None)
            stale = time.monotonic() - getattr(conn, "_pooled_at", 0.0) > self._max_idle
            if conn.stream.closed() or stale:
                with contextlib.suppress(Exception):
                    conn.stream.close()
                continue
            return conn
        stream = await self._tcp_client.connect(host, port)
        return HTTP1Connection(stream, True, self._params)

    def release(self, conn: HTTP1Connection, reusable: bool) -> None:
        if not reusable or conn.stream.closed():
            with contextlib.suppress(Exception):
                conn.stream.close()
            return
        conn.set_close_callback(None)
        conn._pooled_at = time.monotonic()
        peer = conn.stream.socket.getpeername()
        key = f"{peer[0]}:{peer[1]}"
        self._idle_since[conn] = time.monotonic()
        self._idle.setdefault(key, []).append(conn)

    def close(self) -> None:
        for conns in self._idle.values():
            for conn in conns:
                with contextlib.suppress(Exception):
                    conn.stream.close()
        self._idle.clear()
        self._idle_since.clear()


class ProxyPump:
    """Drives one proxied response from origin supply to client delivery."""

    def __init__(
        self,
        metrics: StreamMetrics,
        bucket: TokenBucket,
        origin_pool: OriginPool,
        upstream_host: str,
        upstream_port: int,
        method: str,
        path: str,
        request_headers: httputil.HTTPHeaders,
        request_body: Optional[bytes],
        sink: Callable[[bytes], Awaitable[None]],
        client_stream: iostream.IOStream,
        sla_seconds: Optional[float] = None,
    ) -> None:
        self.metrics = metrics
        self._bucket = bucket
        self._pool = origin_pool
        self._host = upstream_host
        self._port = upstream_port
        self._method = method
        self._path = path
        self._request_headers = request_headers
        self._request_body = request_body
        self._sink = sink
        self._client_stream = client_stream
        self._sla_seconds = sla_seconds

        self._queue: asyncio.Queue[Optional[bytes]] = asyncio.Queue()
        self._admit_futures: list[asyncio.Future] = []
        self._headers_ready = asyncio.Event()
        self._upstream_response: Optional[UpstreamResponse] = None
        self._upstream_done = False
        self._upstream_error: Optional[Exception] = None
        self._conn: Optional[HTTP1Connection] = None
        self._read_task: Optional[asyncio.Task] = None
        self._aborted = False
        self._sla_guard: Optional[SLAGuard] = None
        # Set while the client is paused; the pump waits on it before sending
        # more, which also holds back the origin read.
        self._drain_event = asyncio.Event()
        self._drain_event.set()

    # -- origin-side delegate hooks -------------------------------------

    def _on_upstream_headers(self, start_line, headers) -> None:
        self._upstream_response = UpstreamResponse(start_line, headers)
        self._headers_ready.set()

    def _admit(self, chunk: bytes) -> asyncio.Future:
        """Queue an origin chunk, applying the 12 MiB buffer ceiling."""
        future: asyncio.Future = asyncio.Future()
        if self.metrics.buffer_cap_reached(len(chunk)):
            self.metrics.event(
                "buffer_full",
                f"holding {len(chunk)} bytes at {self.metrics.buffered_bytes} buffered",
            )
            self._admit_futures.append(future)
            # Retry admission once the pump drains enough queued data.
            future.add_done_callback(lambda _: self._retry_admit(chunk, future))
        else:
            self.metrics.note_source(chunk)
            self._queue.put_nowait(chunk)
            future.set_result(None)
        return future

    def _retry_admit(self, chunk: bytes, original: asyncio.Future) -> None:
        if original.done() and not original.cancelled():
            return
        if self.metrics.buffer_cap_reached(len(chunk)):
            return
        self.metrics.note_source(chunk)
        self._queue.put_nowait(chunk)
        if not original.done():
            original.set_result(None)

    def _release_admissions(self) -> None:
        ready = [future for future in self._admit_futures if not future.done()]
        self._admit_futures = [future for future in self._admit_futures if future.done()]
        for future in ready:
            # The callback re-checks available space and completes the future.
            future.set_result(None)

    def _on_upstream_finish(self) -> None:
        self._upstream_done = True
        self._queue.put_nowait(None)

    def _on_upstream_close(self) -> None:
        if not self._upstream_done:
            self._upstream_error = iostream.StreamClosedError("origin closed early")
        self._upstream_done = True
        self._queue.put_nowait(None)
        self._headers_ready.set()

    # -- main coroutine --------------------------------------------------

    async def start(self) -> UpstreamResponse:
        """Open the origin connection and wait for response headers."""
        try:
            await self._connect_and_request()
            await self._headers_ready.wait()
            if self._upstream_error is not None:
                raise self._upstream_error
            assert self._upstream_response is not None
            self.metrics.status_code = self._upstream_response.start_line.code
            self.metrics.content_length = _content_length(
                self._upstream_response.start_line, self._upstream_response.headers
            )
            self.metrics.note_streaming()
            self.metrics.event(
                "response_headers",
                f"status={self._upstream_response.start_line.code}",
            )
            if self._sla_seconds is not None:
                self._sla_guard = SLAGuard(self.metrics, self._sla_seconds)
                self._sla_guard.start()
            return self._upstream_response
        except Exception:
            self._cleanup()
            raise

    async def stream_body(self) -> None:
        """Pump origin bytes to the client sink until the response ends."""
        try:
            await self._pump_loop()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            if not self._aborted:
                self.metrics.event("error", repr(exc))
            raise
        finally:
            self._cleanup()

    async def _settle_in_flight(self, watcher: asyncio.Task) -> None:
        """Wait for outstanding bytes to be acknowledged, then reconcile."""
        # Reconcile synchronously first so a fully-drained response finishes
        # without paying any fixed polling delay (keeps short responses fast).
        for _ in range(200):
            self._reconcile_acked()
            if self.metrics.in_flight_bytes <= 0 or self._client_stream.closed():
                break
            await asyncio.sleep(0.01)
        self._reconcile_acked()
        self.metrics.tick()

    def _reconcile_acked(self) -> None:
        acked = self._acked_bytes()
        if acked is None:
            return
        last = getattr(self, "_last_acked", None)
        if last is not None and acked > last:
            self.metrics.note_client_drained(acked - last)
        self._last_acked = acked

    async def _connect_and_request(self) -> None:
        conn = await self._pool.connect(self._host, self._port)
        self._conn = conn
        conn.stream.set_close_callback(self._on_connection_lost)
        start_line = httputil.RequestStartLine(self._method, self._path, "HTTP/1.1")
        headers = _clean_headers(self._request_headers, f"{self._host}:{self._port}")
        conn.write_headers(
            start_line, headers, has_body=self._request_body is not None
        )
        if self._request_body is not None:
            await conn.write(self._request_body)
            conn.finish()
        self._read_task = asyncio.ensure_future(conn.read_response(_UpstreamDelegate(self)))

    def _on_connection_lost(self) -> None:
        self._headers_ready.set()
        if not self._upstream_done:
            self._upstream_error = iostream.StreamClosedError("origin connection lost")
            self._queue.put_nowait(None)

    async def _pump_loop(self) -> None:
        # Establish the acknowledged-byte baseline before any body is sent, so
        # header bytes (and, on a reused socket, earlier traffic) are excluded
        # from the client-delivery accounting.
        self._last_acked = self._acked_bytes()
        ticker = asyncio.ensure_future(self._tick_loop())
        watcher = asyncio.ensure_future(self._stall_watcher())
        try:
            while True:
                chunk = await self._queue.get()
                if chunk is None:
                    break
                await self._deliver(chunk)
                self._release_admissions()
            # On a keep-alive connection read_response stays parked waiting for
            # a next message once the body finishes. If it is not already done
            # it is waiting for that next message, so cancel it immediately
            # and return the still-open connection to the pool. There is no
            # point sleeping here: a complete response never needs more bytes.
            if self._read_task is not None and not self._read_task.done():
                self._read_task.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await self._read_task
        finally:
            ticker.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await ticker
            # Let the watcher book any final acknowledgements before stopping.
            await self._settle_in_flight(watcher)
            watcher.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await watcher

    async def _tick_loop(self) -> None:
        while True:
            await asyncio.sleep(0.1)
            self.metrics.tick()

    def _acked_bytes(self) -> Optional[int]:
        if self._client_stream.closed():
            return None
        return tcpinfo.bytes_acked(self._client_stream.socket)

    async def _stall_watcher(self) -> None:
        """Classify client pauses from kernel-acknowledged byte progress.

        ``tcpi_bytes_acked`` advances only when the peer acknowledges data, so
        it directly reflects how much the client has actually read. Two
        consecutive polls without progress mean the client paused; growth
        means it resumed. The same increments feed ``delivered_bytes`` so the
        metric can never count bytes the client has not consumed.
        """
        last_acked = self._acked_bytes()
        self._last_acked = last_acked
        stale_polls = 0
        while True:
            await asyncio.sleep(0.1)
            acked = self._acked_bytes()
            if acked is None or last_acked is None:
                last_acked = acked
                self._last_acked = acked
                continue
            delta = acked - last_acked
            last_acked = acked
            self._last_acked = acked
            if delta > 0:
                self.metrics.note_client_drained(delta)
                stale_polls = 0
                if self.metrics.paused:
                    self.metrics.set_paused(False)
                    self._drain_event.set()
            else:
                # Only treat as a pause once data is actually outstanding and
                # the ack counter has stayed flat across a few polls.
                if self.metrics.in_flight_bytes > 0:
                    stale_polls += 1
                    if stale_polls >= STALE_POLL_THRESHOLD and not self.metrics.paused:
                        self.metrics.set_paused(True)
                        self._drain_event.clear()

    async def _deliver(self, chunk: bytes) -> None:
        # Route throttle first: throttled time must be visible separately.
        waited = await self._bucket.acquire(len(chunk))
        if waited:
            self.metrics.add_throttled(waited)
            self.metrics.event("throttled", f"waited {waited:.3f}s for {len(chunk)} bytes")

        # Application-level back-pressure: while the client is paused, do not
        # hand more data to the framework. Because the upstream read only runs
        # as this coroutine drains the queue, holding here also stops reading
        # from the origin and bounds memory to the in-flight ceiling.
        while self.metrics.paused:
            await self._drain_event.wait()
        in_flight_limit = self._client_stream.max_write_buffer_size
        while self.metrics.in_flight_bytes >= in_flight_limit:
            self._drain_event.clear()
            try:
                await asyncio.wait_for(self._drain_event.wait(), timeout=0.2)
            except asyncio.TimeoutError:
                pass
            if self._client_stream.closed():
                raise iostream.StreamClosedError("client disconnected")

        flush_future = asyncio.ensure_future(self._sink(chunk))
        try:
            await flush_future
        except iostream.StreamBufferFullError:
            # Hard Tornado write-buffer ceiling: wait for the client to drain.
            self.metrics.set_paused(True)
            self._drain_event.clear()
            await self._drain_event.wait()
            self.metrics.set_paused(False)
        self.metrics.note_pumped(len(chunk))
        self.metrics.tick()
        if self._sla_guard is not None:
            self._sla_guard.check()

    # -- teardown --------------------------------------------------------

    def abort(self, reason: str) -> None:
        self._aborted = True
        self.metrics.abort_reason = reason
        self.metrics.event("abort", reason)
        self._cleanup()

    def _cleanup(self) -> None:
        if self._read_task is not None:
            self._read_task.cancel()
            self._read_task = None
        reusable = self._upstream_done and self._upstream_error is None and not self._aborted
        if self._conn is not None:
            self._pool.release(self._conn, reusable)
            self._conn = None
        for future in self._admit_futures:
            if not future.done():
                future.cancel()
        self._admit_futures.clear()

    @property
    def upstream_response(self) -> Optional[UpstreamResponse]:
        return self._upstream_response


def _content_length(
    start_line: httputil.ResponseStartLine, headers: httputil.HTTPHeaders
) -> Optional[int]:
    if start_line.code in (204, 304) or "Content-Length" not in headers:
        return None
    try:
        return int(headers["Content-Length"])
    except ValueError:
        return None
