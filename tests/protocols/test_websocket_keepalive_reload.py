"""Tests for runtime reconfiguration of WebSocket keepalive policy.

These cover the legacy ``websockets`` implementation (``ws="websockets"``),
whose per-connection keepalive scheduler is a single long-lived task. The
hot-reload API must:

* apply a new PONG timeout to a PING that is already in flight (no false kill),
* re-arm the interval wait for connections that have not sent their next PING,
* reuse the same scheduler task across repeated adjustments (one resource),
* still reclaim silently lost connections with close code 1011,
* update ``Config`` defaults so connections accepted afterwards inherit them.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import struct
from typing import Any

import pytest

from tests.utils import run_server
from uvicorn.config import Config

pytestmark = [
    pytest.mark.anyio,
    pytest.mark.filterwarnings("ignore::uvicorn.config.UvicornDeprecationWarning"),
]


async def echo_app(scope: Any, receive: Any, send: Any) -> None:
    await send({"type": "websocket.accept"})
    while True:
        message = await receive()
        if message["type"] == "websocket.disconnect":
            return
        if message["type"] == "websocket.receive" and message.get("text") is not None:
            await send({"type": "websocket.send", "text": message["text"]})


class RawWSClient:
    """Minimal masking WebSocket client with controllable PONG timing."""

    def __init__(self, port: int, *, pong_delay: float | None = None, answer_pings: bool = True) -> None:
        self.port = port
        self.pong_delay = pong_delay
        self.answer_pings = answer_pings
        self.reader: asyncio.StreamReader | None = None
        self.writer: asyncio.StreamWriter | None = None
        self.buf = b""
        self.frames: list[tuple[int, bytes]] = []
        self.pings: list[bytes] = []
        self.close_code: int | None = None
        self.ping_event = asyncio.Event()
        self.close_event = asyncio.Event()
        self._task: asyncio.Task[None] | None = None
        self._lock = asyncio.Lock()

    async def connect(self) -> None:
        self.reader, self.writer = await asyncio.open_connection("127.0.0.1", self.port)
        key = base64.b64encode(b"0123456789abcdef").decode()
        request = (
            f"GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\n"
            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        )
        self.writer.write(request.encode())
        await self.writer.drain()
        head = b""
        while b"\r\n\r\n" not in head:
            head += await self.reader.read(4096)
        _header, leftover = head.split(b"\r\n\r\n", 1)
        self.buf = leftover
        self._task = asyncio.create_task(self._read_loop())

    async def _read_n(self, size: int) -> bytes:
        assert self.reader is not None
        while len(self.buf) < size:
            chunk = await self.reader.read(65536)
            if not chunk:
                raise ConnectionError("eof")
            self.buf += chunk
        data = self.buf[:size]
        self.buf = self.buf[size:]
        return data

    async def _read_frame(self) -> tuple[int, bytes]:
        first, second = await self._read_n(2)
        opcode = first & 0x0F
        length = second & 0x7F
        if length == 126:
            length = struct.unpack("!H", await self._read_n(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", await self._read_n(8))[0]
        if second & 0x80:
            await self._read_n(4)
        payload = await self._read_n(length) if length else b""
        return opcode, payload

    async def send_frame(self, opcode: int, payload: bytes = b"") -> None:
        assert self.writer is not None
        mask = b"\x01\x02\x03\x04"
        masked = bytes(value ^ mask[index % 4] for index, value in enumerate(payload))
        length = len(payload)
        if length < 126:
            header = struct.pack("!BB", 0x80 | opcode, 0x80 | length)
        else:
            header = struct.pack("!BBH", 0x80 | opcode, 0x80 | 126, length)
        async with self._lock:
            self.writer.write(header + mask + masked)
            await self.writer.drain()

    async def _read_loop(self) -> None:
        try:
            while True:
                opcode, payload = await self._read_frame()
                self.frames.append((opcode, payload))
                if opcode == 0x9:  # PING
                    self.pings.append(payload)
                    self.ping_event.set()
                    if self.answer_pings:
                        if self.pong_delay is not None:
                            await asyncio.sleep(self.pong_delay)
                        await self.send_frame(0x0A, payload)
                elif opcode == 0x8:  # CLOSE
                    if len(payload) >= 2:
                        self.close_code = struct.unpack("!H", payload[:2])[0]
                    self.close_event.set()
                    with contextlib.suppress(Exception):
                        await self.send_frame(0x8, payload[:2])
                    return
        except (ConnectionError, OSError, asyncio.IncompleteReadError):
            return

    async def close(self) -> None:
        if self._task is not None:
            self._task.cancel()
        if self.writer is not None:
            self.writer.close()


async def _wait_event(event: asyncio.Event, timeout: float) -> None:
    await asyncio.wait_for(event.wait(), timeout=timeout)


def _labels(server: Any) -> dict[int, str]:
    """Map client ephemeral port -> server connection label."""
    labels: dict[int, str] = {}
    for connection in server.server_state.connections:
        client = getattr(connection, "client", None)
        if client is not None:
            labels[client[1]] = f"{client[0]}:{client[1]}"
    return labels


async def test_relaxed_timeout_rescues_inflight_pong(unused_tcp_port: int) -> None:
    config = Config(
        app=echo_app,
        ws="websockets",
        port=unused_tcp_port,
        log_level="error",
        ws_ping_interval=0.3,
        ws_ping_timeout=0.5,
    )
    async with run_server(config) as server:
        client = RawWSClient(unused_tcp_port, pong_delay=1.2)
        await client.connect()
        await _wait_event(client.ping_event, timeout=5.0)

        # The first PING is already in flight under the tight 0.5 s timeout.
        update = server.update_websocket_keepalive(ping_timeout=4.0)
        assert update.ping_timeout == 4.0
        status = update.connections[0]
        assert status.ping_timeout == 4.0

        # The slow PONG (1.2 s after the PING, past the old 0.5 s deadline)
        # must be accepted and the connection must stay open.
        deadline = asyncio.get_running_loop().time() + 4.0
        while asyncio.get_running_loop().time() < deadline:
            server_events = server.server_state.keepalive_recorder.events
            if any(event.kind == "pong_received" for event in server_events):
                break
            await asyncio.sleep(0.05)
        kinds = [event.kind for event in server.server_state.keepalive_recorder.events]
        assert "pong_received" in kinds
        assert "pong_timeout" not in kinds
        assert client.close_code is None
        await client.close()


async def test_three_adjustments_keep_one_scheduler_task(unused_tcp_port: int) -> None:
    config = Config(
        app=echo_app,
        ws="websockets",
        port=unused_tcp_port,
        log_level="error",
        ws_ping_interval=0.4,
        ws_ping_timeout=1.0,
    )
    async with run_server(config) as server:
        clients = [RawWSClient(unused_tcp_port) for _ in range(3)]
        for client in clients:
            await client.connect()
        await asyncio.sleep(1.2)  # let every connection send at least one PING

        protocols = list(server.server_state.connections)
        assert len(protocols) == 3
        original_tasks = {id(p): p.keepalive_ping_task for p in protocols}
        assert all(task is not None and not task.done() for task in original_tasks.values())

        for interval, timeout in ((0.7, 1.5), (0.35, 0.8), (0.55, 1.2)):
            snapshot = server.update_websocket_keepalive(ping_interval=interval, ping_timeout=timeout)
            assert snapshot.ping_interval == interval
            assert snapshot.ping_timeout == timeout
            for status in snapshot.connections:
                assert status.scheduler_resources == 1
            for protocol in server.server_state.connections:
                assert protocol.keepalive_ping_task is original_tasks[id(protocol)]
                assert not protocol.keepalive_ping_task.done()

        loop = asyncio.get_running_loop()
        keepalive_tasks = [
            task for task in asyncio.all_tasks(loop) if "keepalive_ping" in getattr(task.get_coro(), "__qualname__", "")
        ]
        assert len(keepalive_tasks) == 3

        recorder_events = server.server_state.keepalive_recorder.events
        assert sum(event.kind == "fleet_policy_updated" for event in recorder_events) == 3
        assert sum(event.kind == "policy_updated" for event in recorder_events) == 9
        for client in clients:
            await client.close()


async def test_dead_connection_reclaimed_under_new_timeout(unused_tcp_port: int) -> None:
    config = Config(
        app=echo_app,
        ws="websockets",
        port=unused_tcp_port,
        log_level="error",
        ws_ping_interval=0.3,
        ws_ping_timeout=0.4,
    )
    async with run_server(config) as server:
        client = RawWSClient(unused_tcp_port, answer_pings=False)
        await client.connect()
        await _wait_event(client.ping_event, timeout=5.0)
        server.update_websocket_keepalive(ping_timeout=2.0)

        # The silent client must be reclaimed with 1011 within the new limit.
        await _wait_event(client.close_event, timeout=5.0)
        assert client.close_code == 1011
        kinds = [event.kind for event in server.server_state.keepalive_recorder.events]
        assert "pong_timeout" in kinds
        assert "closed" in kinds
        await client.close()


async def test_config_defaults_apply_to_connections_after_update(unused_tcp_port: int) -> None:
    config = Config(
        app=echo_app,
        ws="websockets",
        port=unused_tcp_port,
        log_level="error",
        ws_ping_interval=1.0,
        ws_ping_timeout=1.0,
    )
    async with run_server(config) as server:
        server.update_websocket_keepalive(ping_interval=2.25, ping_timeout=3.25)
        assert config.ws_ping_interval == 2.25
        assert config.ws_ping_timeout == 3.25

        client = RawWSClient(unused_tcp_port)
        await client.connect()
        await asyncio.sleep(0.3)
        snapshot = server.keepalive_snapshot()
        assert any(status.ping_interval == 2.25 and status.ping_timeout == 3.25 for status in snapshot.connections)
        await client.close()
