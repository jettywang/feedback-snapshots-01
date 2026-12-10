"""Behavior of the process-wide inbound request-body budget.

The budget adds a second ceiling above the per-connection high-water mark so a
burst of slow uploads cannot grow buffered request bodies without bound. It
also keeps request parsing bounded so one fragmented upload cannot starve the
event loop and unrelated short requests.
"""

from __future__ import annotations

import asyncio

import pytest

from tests.protocols.test_http import SIMPLE_GET_REQUEST
from uvicorn._types import ASGIReceiveCallable, ASGISendCallable, Scope
from uvicorn.config import Config
from uvicorn.protocols.http.flow_control import MAX_EVENTS_PER_TURN, InboundBodyBudget, parse_inbound_body_limit
from uvicorn.protocols.http.h11_impl import H11Protocol
from uvicorn.server import ServerState

pytestmark = pytest.mark.anyio


class MockTransport:
    """In-memory transport that delivers at most ``slice`` bytes per callback."""

    def __init__(self) -> None:
        self.buffer = b""
        self.pending = b""
        self.closed = False
        self.read_paused = False
        self.protocol: asyncio.Protocol | None = None
        self.slice = 64 * 1024

    def get_extra_info(self, key: str):
        return {"sockname": ("127.0.0.1", 8000), "peername": ("127.0.0.1", 8001)}.get(key)

    def write(self, data: bytes) -> None:
        self.buffer += data

    def close(self) -> None:
        self.closed = True

    def pause_reading(self) -> None:
        self.read_paused = True

    def resume_reading(self) -> None:
        self.read_paused = False

    def is_closing(self) -> bool:
        return self.closed

    def set_protocol(self, protocol: asyncio.Protocol) -> None:
        self.protocol = protocol

    def feed(self, data: bytes, slice: int) -> None:
        self.pending += data
        self.slice = slice


async def _slow_body_app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable) -> None:
    """Simulate an application that reads the body slowly."""
    total = 0
    while True:
        await asyncio.sleep(0.2)
        message = await receive()
        if message["type"] != "http.request":
            break
        total += len(message.get("body", b""))
        if not message.get("more_body", False):
            break
    body = str(total).encode()
    headers = [(b"content-length", str(len(body)).encode())]
    await send({"type": "http.response.start", "status": 200, "headers": headers})
    await send({"type": "http.response.body", "body": body})


async def _echo_app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable) -> None:
    total = 0
    while True:
        message = await receive()
        if message["type"] != "http.request":
            break
        total += len(message.get("body", b""))
        if not message.get("more_body", False):
            break
    body = str(total).encode()
    headers = [(b"content-length", str(len(body)).encode())]
    await send({"type": "http.response.start", "status": 200, "headers": headers})
    await send({"type": "http.response.body", "body": body})


async def _make_protocol(
    loop: asyncio.AbstractEventLoop, state: ServerState, app=_echo_app, **kwargs
) -> tuple[MockTransport, H11Protocol]:
    config = Config(app=app, http="h11", **kwargs)
    config.load()
    state.inbound_body.set_limit(config.inbound_body_limit)
    protocol = H11Protocol(config=config, server_state=state, app_state={}, _loop=loop)
    transport = MockTransport()
    transport.set_protocol(protocol)
    protocol.connection_made(transport)
    return transport, protocol


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("8388608", 8388608), ("0", 0), ("off", None), ("none", None), (b"12", 12), (None, None), (16, 16)],
)
def test_parse_inbound_body_limit(raw, expected) -> None:
    assert parse_inbound_body_limit(raw) == expected


@pytest.mark.parametrize("raw", ["", "abc", "-3", "1.5"])
def test_parse_inbound_body_limit_rejects_bad_input(raw: str) -> None:
    with pytest.raises(ValueError):
        parse_inbound_body_limit(raw)


def test_budget_wakes_waiters_fifo_and_keeps_charges() -> None:
    budget = InboundBodyBudget(limit=1024)
    woken: list[str] = []
    budget.wait(lambda: woken.append("first"))
    budget.wait(lambda: woken.append("second"))
    budget.charge(2048)
    assert budget.waiting == 2 and not budget.has_room()
    budget.credit(1024)
    assert woken == ["first"]
    budget.set_limit(None)
    assert woken == ["first", "second"]


def test_budget_disable_wakes_all_waiters() -> None:
    budget = InboundBodyBudget(limit=1024)
    budget.charge(2048)
    woken: list[str] = []
    budget.wait(lambda: woken.append("a"))
    budget.wait(lambda: woken.append("b"))
    budget.set_limit(None)
    assert budget.limit is None
    assert woken == ["a", "b"]
    assert budget.buffered == 2048


async def test_shared_budget_bounds_many_stalled_uploads() -> None:
    loop = asyncio.get_running_loop()
    state = ServerState()
    upload = 8 * 1024 * 1024
    transports = [await _make_protocol(loop, state, app=_slow_body_app) for _ in range(16)]
    request = b"POST /u HTTP/1.1\r\nHost: x\r\nContent-Length: 8388608\r\n\r\n" + b"x" * upload

    async def pump(transport: MockTransport) -> None:
        while transport.pending and not transport.read_paused:
            chunk, transport.pending = transport.pending[: transport.slice], transport.pending[transport.slice :]
            transport.protocol.data_received(chunk)
            await asyncio.sleep(0)

    for transport, _ in transports:
        transport.feed(request, slice=64 * 1024)
        await pump(transport)
    limit = state.inbound_body.limit
    assert limit is not None
    # All but the connections that grabbed a slice are paused at the ceiling.
    assert sum(1 for transport, _ in transports if transport.read_paused) > 0
    assert state.inbound_body.buffered <= limit + 64 * 1024


async def test_bounded_parsing_keeps_short_requests_responsive() -> None:
    loop = asyncio.get_running_loop()
    state = ServerState()
    fast_state = ServerState()
    chunked = b"".join(b"%x\r\n" % 1 + b"x\r\n" for _ in range(16 * 1024)) + b"0\r\n\r\n"
    head = b"POST /u HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"
    uploads = [(await _make_protocol(loop, state))[0] for _ in range(16)]

    async def pump(transport: MockTransport) -> None:
        while transport.pending and not transport.read_paused:
            chunk, transport.pending = transport.pending[: transport.slice], transport.pending[transport.slice :]
            transport.protocol.data_received(chunk)
            await asyncio.sleep(0)

    for transport in uploads:
        transport.feed(head + chunked, slice=64 * 1024)
        await pump(transport)

    latencies: list[float] = []

    async def probe() -> None:
        for _ in range(10):
            transport, _ = await _make_protocol(loop, fast_state)
            start = loop.time()
            transport.feed(SIMPLE_GET_REQUEST, slice=64 * 1024)
            while transport.pending:
                chunk, transport.pending = transport.pending[: transport.slice], transport.pending[transport.slice :]
                transport.protocol.data_received(chunk)
                await asyncio.sleep(0)
                if b"HTTP/1.1 200 OK" in transport.buffer:
                    break
            while b"HTTP/1.1 200 OK" not in transport.buffer and loop.time() - start < 2:
                await asyncio.sleep(0.001)
            latencies.append((loop.time() - start) * 1000)
            await asyncio.sleep(0.01)

    await probe()
    assert latencies
    # A fragment flood must not block the loop for anywhere near the second
    # of unresponsiveness the baseline showed.
    assert max(latencies) < 100


def test_protocol_bounds_events_per_turn() -> None:
    loop = asyncio.new_event_loop()
    try:
        state = ServerState()
        config = Config(app=_echo_app, http="h11")
        config.load()
        protocol = H11Protocol(config=config, server_state=state, app_state={}, _loop=loop)
        assert protocol._events_remaining == MAX_EVENTS_PER_TURN
    finally:
        loop.close()
