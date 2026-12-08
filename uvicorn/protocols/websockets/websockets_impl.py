from __future__ import annotations

import asyncio
import http
import logging
import warnings
from collections.abc import Sequence
from typing import Any, Literal, cast
from urllib.parse import unquote

import websockets
import websockets.legacy.handshake
from websockets import __version__ as websockets_version
from websockets.datastructures import Headers
from websockets.exceptions import ConnectionClosed
from websockets.extensions.base import ServerExtensionFactory
from websockets.extensions.permessage_deflate import ServerPerMessageDeflateFactory
from websockets.frames import CloseCode
from websockets.legacy.server import HTTPResponse, WebSocketServerProtocol
from websockets.typing import Subprotocol

from uvicorn._types import (
    ASGI3Application,
    ASGISendEvent,
    WebSocketConnectEvent,
    WebSocketDisconnectEvent,
    WebSocketReceiveEvent,
    WebSocketScope,
)
from uvicorn.config import Config, UvicornDeprecationWarning
from uvicorn.logging import TRACE_LOG_LEVEL
from uvicorn.protocols.utils import (
    ClientDisconnected,
    get_client_addr,
    get_local_addr,
    get_path_with_query_string,
    get_remote_addr,
    is_ssl,
)
from uvicorn.protocols.websockets.keepalive import (
    KEEPALIVE_UNSET,
    KeepaliveConnectionStatus,
    validate_keepalive_delay,
)
from uvicorn.server import ServerState

warnings.warn(
    "The `websockets` implementation is deprecated, and `--ws websockets` will point at the "
    "`websockets-sansio` implementation in a future release. "
    "Use `--ws websockets-sansio` or `--ws auto` to switch now.",
    UvicornDeprecationWarning,
)


class Server:
    closing = False

    def register(self, ws: WebSocketServerProtocol) -> None:
        pass

    def unregister(self, ws: WebSocketServerProtocol) -> None:
        pass

    def is_serving(self) -> bool:
        return not self.closing


class WebSocketProtocol(WebSocketServerProtocol):
    extra_headers: list[tuple[str, str]]
    logger: logging.Logger | logging.LoggerAdapter[Any]

    def __init__(
        self,
        config: Config,
        server_state: ServerState,
        app_state: dict[str, Any],
        _loop: asyncio.AbstractEventLoop | None = None,
    ):
        if not config.loaded:
            config.load()

        self.config = config
        self.app = cast(ASGI3Application, config.loaded_app)
        self.loop = _loop or asyncio.get_event_loop()
        self.root_path = config.root_path
        self.asgi_version = config.asgi_version
        self.app_state = app_state

        # Shared server state
        self.connections = server_state.connections
        self.tasks = server_state.tasks
        self.keepalive_recorder = server_state.keepalive_recorder

        # Runtime-reconfigurable keepalive state. The single keepalive task
        # started by the base class runs the dynamic loop below; a policy
        # update only resolves this signal and mutates the live policy values,
        # so the connection keeps exactly one scheduler resource.
        self._keepalive_signal: asyncio.Future[None] | None = None
        self._keepalive_phase: str = "init"
        self._keepalive_ping_sent_at: float | None = None

        # Connection state
        self.transport: asyncio.Transport = None  # type: ignore[assignment]
        self.server: tuple[str, int | None] | None = None
        self.client: tuple[str, int] | None = None
        self.scheme: Literal["wss", "ws"] = None  # type: ignore[assignment]

        # Connection events
        self.scope: WebSocketScope
        self.handshake_started_event = asyncio.Event()
        self.handshake_completed_event = asyncio.Event()
        self.closed_event = asyncio.Event()
        self.initial_response: HTTPResponse | None = None
        self.connect_sent = False
        self.lost_connection_before_handshake = False
        self.accepted_subprotocol: Subprotocol | None = None

        self.ws_server: Server = Server()  # type: ignore[assignment]

        extensions: list[ServerExtensionFactory] = []
        if self.config.ws_per_message_deflate:
            extensions.append(ServerPerMessageDeflateFactory())

        super().__init__(
            ws_handler=self.ws_handler,
            ws_server=self.ws_server,  # type: ignore[arg-type]
            max_size=self.config.ws_max_size,
            max_queue=self.config.ws_max_queue,
            ping_interval=self.config.ws_ping_interval,
            ping_timeout=self.config.ws_ping_timeout,
            extensions=extensions,
            logger=logging.getLogger("uvicorn.error"),
        )
        self.server_header = None
        self.extra_headers = [
            (name.decode("latin-1"), value.decode("latin-1")) for name, value in server_state.default_headers
        ]

    def connection_made(  # type: ignore[override]
        self, transport: asyncio.Transport
    ) -> None:
        self.connections.add(self)
        self.transport = transport
        self.server = get_local_addr(transport)
        self.client = get_remote_addr(transport)
        self.scheme = "wss" if is_ssl(transport) else "ws"

        if self.logger.isEnabledFor(TRACE_LOG_LEVEL):
            prefix = "%s:%d - " % self.client if self.client else ""
            self.logger.log(TRACE_LOG_LEVEL, "%sWebSocket connection made", prefix)

        super().connection_made(transport)

    def connection_lost(self, exc: Exception | None) -> None:
        self.connections.remove(self)

        if self.logger.isEnabledFor(TRACE_LOG_LEVEL):
            prefix = "%s:%d - " % self.client if self.client else ""
            self.logger.log(TRACE_LOG_LEVEL, "%sWebSocket connection lost", prefix)

        self.lost_connection_before_handshake = not self.handshake_completed_event.is_set()
        self.handshake_completed_event.set()
        super().connection_lost(exc)
        self._keepalive_phase = "closed"
        self._record_keepalive(
            "closed",
            phase="closed",
            detail=repr(exc) if exc is not None else None,
        )
        if exc is None:
            self.transport.close()

    # ------------------------------------------------------------------
    # Runtime-reconfigurable WebSocket keepalive
    #
    # The base class starts exactly one ``keepalive_ping`` task per open
    # connection (see ``WebSocketCommonProtocol.connection_open``). We override
    # that coroutine with a loop whose interval wait and in-flight PONG wait
    # both re-read the live policy. ``update_keepalive`` never cancels or
    # recreates the task: it only mutates ``ping_interval``/``ping_timeout``
    # and resolves a wake-up future, so repeated adjustments leave one
    # scheduler resource per connection.
    # ------------------------------------------------------------------

    def _keepalive_label(self) -> str:
        if self.client is not None:
            return f"{self.client[0]}:{self.client[1]}"
        return f"proto-{id(self):x}"

    def _record_keepalive(self, kind: str, **fields: Any) -> None:
        if self.keepalive_recorder is None:
            return
        self.keepalive_recorder.record(
            kind=kind,
            connection=self._keepalive_label(),
            loop_time=self.loop.time(),
            **fields,
        )

    def _new_keepalive_signal(self) -> asyncio.Future[None]:
        signal: asyncio.Future[None] = self.loop.create_future()
        self._keepalive_signal = signal
        return signal

    def _wake_keepalive(self) -> None:
        signal = self._keepalive_signal
        if signal is not None and not signal.done():
            signal.set_result(None)

    def _latest_ping_payload(self) -> str | None:
        # ``self.pings`` maps the random PING payload to its pending PONG
        # waiter in insertion order; the keepalive PING is the newest entry.
        if self.pings:
            return next(reversed(self.pings)).hex()
        return None

    async def _keepalive_wait_interval(self) -> None:
        """Wait until the next PING is due, re-arming on policy changes."""
        while True:
            interval = self.ping_interval
            if interval is None or interval <= 0:
                # Keepalive interval disabled: park until a positive interval is set.
                self._keepalive_phase = "interval_disabled"
                signal = self._new_keepalive_signal()
                await asyncio.wait({signal})
                continue
            self._keepalive_phase = "interval_wait"
            signal = self._new_keepalive_signal()
            await asyncio.wait({signal}, timeout=interval)
            if signal.done():
                # The policy changed mid-wait: restart the countdown with the
                # new interval instead of keeping the stale deadline.
                continue
            return

    async def _keepalive_wait_pong(self, pong_waiter: Any, sent_at: float) -> bool:
        """Wait for the PONG of an in-flight PING under the live timeout.

        The deadline is anchored at the PING send time and recomputed from the
        current ``ping_timeout`` on every policy change, so a PING that was
        already on the wire when the policy was relaxed is judged by the new
        limit. Returns ``True`` when the current deadline expired and the
        connection must be failed.
        """
        while True:
            timeout = self.ping_timeout
            if timeout is None:
                latency = await pong_waiter
                self._keepalive_phase = "pong_received"
                self._record_keepalive("pong_received", rtt=latency, phase="pong_wait")
                return False

            deadline = sent_at + timeout
            remaining = deadline - self.loop.time()
            if remaining <= 0:
                return True

            self._keepalive_phase = "pong_wait"
            signal = self._new_keepalive_signal()
            await asyncio.wait(
                {pong_waiter, signal},
                timeout=remaining,
                return_when=asyncio.FIRST_COMPLETED,
            )
            if pong_waiter.done():
                latency = pong_waiter.result()
                self._keepalive_phase = "pong_received"
                self._record_keepalive(
                    "pong_received",
                    rtt=latency,
                    phase="pong_wait",
                    payload=self._latest_ping_payload(),
                )
                return False
            if signal.done():
                # Policy changed while the PONG was in flight: recompute the
                # deadline with the new timeout.
                continue
            # The wait timeout elapsed; re-evaluate against the policy that is
            # currently in effect before declaring the PONG lost.

    async def keepalive_ping(self) -> None:
        """Single dynamic keepalive scheduler for this connection."""
        try:
            while True:
                await self._keepalive_wait_interval()

                sent_at = self.loop.time()
                self._keepalive_ping_sent_at = sent_at
                self._keepalive_phase = "pong_wait"
                try:
                    pong_waiter = await self.ping()
                except ConnectionClosed:
                    return

                self._record_keepalive(
                    "ping_sent",
                    phase="pong_wait",
                    payload=self._latest_ping_payload(),
                    ping_interval=self.ping_interval,
                    ping_timeout=self.ping_timeout,
                )

                timed_out = await self._keepalive_wait_pong(pong_waiter, sent_at)
                if timed_out:
                    self._keepalive_phase = "pong_timeout"
                    self._record_keepalive(
                        "pong_timeout",
                        phase="pong_wait",
                        payload=self._latest_ping_payload(),
                        ping_timeout=self.ping_timeout,
                        detail=f"deadline={sent_at + (self.ping_timeout or 0.0):.6f}",
                    )
                    self.fail_connection(CloseCode.INTERNAL_ERROR, "keepalive ping timeout")
                    break
        except ConnectionClosed:
            pass
        except asyncio.CancelledError:
            raise
        except Exception:
            self.logger.error("keepalive ping failed", exc_info=True)

    def update_keepalive(
        self,
        *,
        ping_interval: float | None | Any = KEEPALIVE_UNSET,
        ping_timeout: float | None | Any = KEEPALIVE_UNSET,
    ) -> KeepaliveConnectionStatus:
        """Apply a new keepalive policy to this live connection in place.

        The keepalive task started at connection open is reused; only the
        policy values and the current wait deadline are updated. Safe to call
        repeatedly (for example several consecutive adjustments).
        """
        new_interval = (
            self.ping_interval
            if ping_interval is KEEPALIVE_UNSET
            else validate_keepalive_delay(ping_interval, "ws_ping_interval")
        )
        new_timeout = (
            self.ping_timeout
            if ping_timeout is KEEPALIVE_UNSET
            else validate_keepalive_delay(ping_timeout, "ws_ping_timeout")
        )
        self.ping_interval = new_interval
        self.ping_timeout = new_timeout

        self._wake_keepalive()
        self._record_keepalive(
            "policy_updated",
            ping_interval=new_interval,
            ping_timeout=new_timeout,
            phase=self._keepalive_phase,
            detail=(
                f"interval_changed={ping_interval is not KEEPALIVE_UNSET} "
                f"timeout_changed={ping_timeout is not KEEPALIVE_UNSET}"
            ),
        )
        return self.keepalive_status()

    def keepalive_status(self) -> KeepaliveConnectionStatus:
        """Snapshot of this connection's keepalive scheduler state."""
        task = getattr(self, "keepalive_ping_task", None)
        scheduler_resources = 1 if task is not None and not task.done() else 0
        deadline: float | None = None
        if (
            self._keepalive_phase == "pong_wait"
            and self._keepalive_ping_sent_at is not None
            and self.ping_timeout is not None
        ):
            deadline = self._keepalive_ping_sent_at + self.ping_timeout
        return KeepaliveConnectionStatus(
            connection=self._keepalive_label(),
            implementation=type(self).__name__,
            phase=self._keepalive_phase,
            ping_interval=self.ping_interval,
            ping_timeout=self.ping_timeout,
            scheduler_resources=scheduler_resources,
            ping_sent_at=self._keepalive_ping_sent_at,
            deadline=deadline,
            rtt=getattr(self, "latency", 0.0) or None,
        )

    def shutdown(self) -> None:
        self.ws_server.closing = True
        if self.handshake_completed_event.is_set():
            self.fail_connection(1012)
        else:
            self.send_500_response()
        self.transport.close()

    def on_task_complete(self, task: asyncio.Task[None]) -> None:
        self.tasks.discard(task)

    async def process_request(self, path: str, request_headers: Headers) -> HTTPResponse | None:
        """
        This hook is called to determine if the websocket should return
        an HTTP response and close.

        Our behavior here is to start the ASGI application, and then wait
        for either `accept` or `close` in order to determine if we should
        close the connection.
        """
        path_portion, _, query_string = path.partition("?")

        websockets.legacy.handshake.check_request(request_headers)

        subprotocols: list[str] = []
        for header in request_headers.get_all("Sec-WebSocket-Protocol"):
            subprotocols.extend([token.strip() for token in header.split(",")])

        # websockets 17.0 documents that non-ASCII header values are encoded
        # with ISO-8859-1. Earlier versions didn't document the behavior but
        # we can see in the code that it used surrogate escape encoding.
        # Move the pragma: no cover to the else: branch when 17.0 is released.
        if websockets_version >= "17.0":  # pragma: no cover
            asgi_headers = [
                (name.encode("ascii"), value.encode("latin-1")) for name, value in request_headers.raw_items()
            ]
        else:
            asgi_headers = [
                (name.encode("ascii"), value.encode("ascii", errors="surrogateescape"))
                for name, value in request_headers.raw_items()
            ]
        path = unquote(path_portion)
        full_path = self.root_path + path
        full_raw_path = self.root_path.encode("ascii") + path_portion.encode("ascii")

        self.scope = {
            "type": "websocket",
            "asgi": {"version": self.asgi_version, "spec_version": "2.4"},
            "http_version": "1.1",
            "scheme": self.scheme,
            "server": self.server,
            "client": self.client,
            "root_path": self.root_path,
            "path": full_path,
            "raw_path": full_raw_path,
            "query_string": query_string.encode("ascii"),
            "headers": asgi_headers,
            "subprotocols": subprotocols,
            "state": self.app_state.copy(),
            "extensions": {"websocket.http.response": {}},
        }
        task = self.loop.create_task(self.run_asgi())
        task.add_done_callback(self.on_task_complete)
        self.tasks.add(task)
        await self.handshake_started_event.wait()
        return self.initial_response

    def process_subprotocol(
        self, headers: Headers, available_subprotocols: Sequence[Subprotocol] | None
    ) -> Subprotocol | None:
        """
        We override the standard 'process_subprotocol' behavior here so that
        we return whatever subprotocol is sent in the 'accept' message.
        """
        return self.accepted_subprotocol

    def send_500_response(self) -> None:
        msg = b"Internal Server Error"
        content = [
            b"HTTP/1.1 500 Internal Server Error\r\ncontent-type: text/plain; charset=utf-8\r\n",
            b"content-length: " + str(len(msg)).encode("ascii") + b"\r\n",
            b"connection: close\r\n",
            b"\r\n",
            msg,
        ]
        self.transport.write(b"".join(content))
        # Allow handler task to terminate cleanly, as websockets doesn't cancel it by
        # itself (see https://github.com/Kludex/uvicorn/issues/920)
        self.handshake_started_event.set()

    async def ws_handler(self, protocol: WebSocketServerProtocol, path: str) -> Any:  # type: ignore[override]
        """
        This is the main handler function for the 'websockets' implementation
        to call into. We just wait for close then return, and instead allow
        'send' and 'receive' events to drive the flow.
        """
        self.handshake_completed_event.set()
        await self.wait_closed()

    async def run_asgi(self) -> None:
        """
        Wrapper around the ASGI callable, handling exceptions and unexpected
        termination states.
        """
        try:
            result = await self.app(self.scope, self.asgi_receive, self.asgi_send)  # type: ignore[func-returns-value]
        except ClientDisconnected:  # pragma: full coverage
            self.closed_event.set()
        except BaseException:
            self.closed_event.set()
            self.logger.exception("Exception in ASGI application\n")
            if not self.handshake_started_event.is_set():
                self.send_500_response()
            else:
                await self.handshake_completed_event.wait()
        else:
            self.closed_event.set()
            if not self.handshake_started_event.is_set():
                self.logger.error("ASGI callable returned without sending handshake.")
                self.send_500_response()
            elif result is not None:
                self.logger.error("ASGI callable should return None, but returned '%s'.", result)
            await self.handshake_completed_event.wait()
        self.transport.close()

    async def asgi_send(self, message: ASGISendEvent) -> None:
        if not self.handshake_started_event.is_set():
            if message["type"] == "websocket.accept":
                self.logger.info(
                    '%s - "WebSocket %s" [accepted]',
                    get_client_addr(self.scope),
                    get_path_with_query_string(self.scope),
                )
                self.initial_response = None
                self.accepted_subprotocol = cast(Subprotocol | None, message.get("subprotocol"))
                if "headers" in message:
                    self.extra_headers.extend(
                        # ASGI spec requires bytes
                        # But for compatibility we need to convert it to strings
                        (name.decode("latin-1"), value.decode("latin-1"))
                        for name, value in message["headers"]
                    )
                self.handshake_started_event.set()

            elif message["type"] == "websocket.close":
                self.logger.info(
                    '%s - "WebSocket %s" 403',
                    get_client_addr(self.scope),
                    get_path_with_query_string(self.scope),
                )
                self.initial_response = (http.HTTPStatus.FORBIDDEN, [], b"")
                self.handshake_started_event.set()
                self.closed_event.set()

            elif message["type"] == "websocket.http.response.start":
                self.logger.info(
                    '%s - "WebSocket %s" %d',
                    get_client_addr(self.scope),
                    get_path_with_query_string(self.scope),
                    message["status"],
                )
                # websockets requires the status to be an enum. look it up.
                status = http.HTTPStatus(message["status"])
                headers = [
                    (name.decode("latin-1"), value.decode("latin-1")) for name, value in message.get("headers", [])
                ]
                self.initial_response = (status, headers, b"")
                self.handshake_started_event.set()

            else:
                raise RuntimeError(
                    "Expected ASGI message 'websocket.accept', 'websocket.close', "
                    f"or 'websocket.http.response.start' but got '{message['type']}'."
                )

        elif not self.closed_event.is_set() and self.initial_response is None:
            await self.handshake_completed_event.wait()

            try:
                if message["type"] == "websocket.send":
                    bytes_data = message.get("bytes")
                    text_data = message.get("text")
                    data = text_data if bytes_data is None else bytes_data
                    await self.send(data)  # type: ignore[arg-type]

                elif message["type"] == "websocket.close":
                    code = message.get("code", 1000)
                    reason = message.get("reason", "") or ""
                    await self.close(code, reason)
                    self.closed_event.set()

                else:
                    raise RuntimeError(
                        f"Expected ASGI message 'websocket.send' or 'websocket.close', but got '{message['type']}'."
                    )
            except ConnectionClosed as exc:
                raise ClientDisconnected from exc

        elif self.initial_response is not None:
            if message["type"] == "websocket.http.response.body":
                body = self.initial_response[2] + message["body"]
                self.initial_response = self.initial_response[:2] + (body,)
                if not message.get("more_body", False):
                    self.closed_event.set()
            else:
                raise RuntimeError(f"Expected ASGI message 'websocket.http.response.body' but got '{message['type']}'.")

        else:
            raise RuntimeError(
                f"Unexpected ASGI message '{message['type']}', after sending 'websocket.close' "
                "or response already completed."
            )

    async def asgi_receive(self) -> WebSocketDisconnectEvent | WebSocketConnectEvent | WebSocketReceiveEvent:
        if not self.connect_sent:
            self.connect_sent = True
            return {"type": "websocket.connect"}

        await self.handshake_completed_event.wait()

        if self.lost_connection_before_handshake:
            # If the handshake failed or the app closed before handshake completion,
            # use 1006 Abnormal Closure.
            return {"type": "websocket.disconnect", "code": 1006}

        if self.closed_event.is_set():
            return {"type": "websocket.disconnect", "code": 1005}

        try:
            data = await self.recv()
        except ConnectionClosed:
            self.closed_event.set()
            if self.ws_server.closing:
                return {"type": "websocket.disconnect", "code": 1012}
            return {"type": "websocket.disconnect", "code": self.close_code or 1005, "reason": self.close_reason}

        if isinstance(data, str):
            return {"type": "websocket.receive", "text": data}
        return {"type": "websocket.receive", "bytes": data}
