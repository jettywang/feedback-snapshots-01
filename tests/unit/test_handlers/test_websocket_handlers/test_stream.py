from __future__ import annotations

import asyncio
import contextlib
import dataclasses
from collections.abc import AsyncGenerator, Generator
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock

import pytest

from litestar import Controller, Litestar, WebSocket
from litestar.di import NamedDependency
from litestar.dto import DataclassDTO, dto_field
from litestar.exceptions import ImproperlyConfiguredException, WebSocketDisconnect
from litestar.handlers.websocket_handlers import websocket_stream
from litestar.handlers.websocket_handlers.stream import send_websocket_stream
from litestar.params import FromQuery
from litestar.testing import create_test_client

if TYPE_CHECKING:
    from litestar.connection import ASGIConnection
    from litestar.handlers.base import BaseRouteHandler


def test_websocket_stream() -> None:
    @websocket_stream("/")
    async def handler(socket: WebSocket) -> AsyncGenerator[str, None]:
        yield "foo"
        yield "bar"

    with create_test_client([handler]) as client, client.websocket_connect("/") as ws:
        assert ws.receive_text(timeout=0.1) == "foo"
        assert ws.receive_text(timeout=0.1) == "bar"


def test_websocket_stream_in_controller() -> None:
    class MyController(Controller):
        @websocket_stream("/")
        async def handler(self, socket: WebSocket) -> AsyncGenerator[str, None]:
            yield "foo"

    with create_test_client([MyController]) as client, client.websocket_connect("/") as ws:
        assert ws.receive_text(timeout=0.1) == "foo"


def test_websocket_stream_without_socket() -> None:
    @websocket_stream("/")
    async def handler() -> AsyncGenerator[str, None]:
        yield "foo"

    with create_test_client([handler]) as client, client.websocket_connect("/") as ws:
        assert ws.receive_text(timeout=0.1) == "foo"


def test_websocket_stream_without_socket_declares_socket_in_original_signature() -> None:
    @websocket_stream("/")
    async def handler() -> AsyncGenerator[str, None]:
        yield "foo"

    app = Litestar([handler])
    parsed_signature = app.route_handler_method_map["/"]["websocket"].parsed_fn_signature

    assert (
        list(parsed_signature.original_signature.parameters)
        == list(parsed_signature.parameters)
        == ["__litestar_stream_socket__"]
    )


def test_websocket_stream_socket_declared_under_other_name() -> None:
    @websocket_stream("/")
    async def handler(connection: WebSocket) -> AsyncGenerator[str, None]:
        yield type(connection).__name__

    with create_test_client([handler]) as client, client.websocket_connect("/") as ws:
        assert ws.receive_text(timeout=0.1) == "WebSocket"


def test_websocket_stream_parameter_named_socket_with_query_marker_is_query_parameter() -> None:
    @websocket_stream("/")
    async def handler(socket: FromQuery[str]) -> AsyncGenerator[str, None]:
        yield socket

    with create_test_client([handler]) as client, client.websocket_connect("/?socket=foo") as ws:
        assert ws.receive_text(timeout=0.1) == "foo"


def test_websocket_stream_dependency_injection() -> None:
    async def provide_hello() -> str:
        return "hello"

    # ensure we can inject dependencies
    @websocket_stream("/1", dependencies={"greeting": provide_hello})
    async def handler_one(greeting: NamedDependency[str]) -> AsyncGenerator[str, None]:
        yield greeting

    # ensure dependency injection also works with 'socket' present
    @websocket_stream("/2", dependencies={"greeting": provide_hello})
    async def handler_two(socket: WebSocket, greeting: NamedDependency[str]) -> AsyncGenerator[str, None]:
        yield greeting

    with create_test_client([handler_one, handler_two]) as client:
        with client.websocket_connect("/1") as ws:
            assert ws.receive_text(timeout=0.1) == "hello"

        with client.websocket_connect("/2") as ws:
            assert ws.receive_text(timeout=0.1) == "hello"


def test_websocket_stream_dependencies_cleaned_up_after_stream_close() -> None:
    mock = MagicMock()

    async def dep() -> AsyncGenerator[str, None]:
        yield "foo"
        mock()

    @websocket_stream(
        "/",
        dependencies={"message": dep},
        listen_for_disconnect=False,
    )
    async def handler(socket: WebSocket, message: NamedDependency[str]) -> AsyncGenerator[str, None]:
        yield "one"
        await socket.receive_text()
        yield message

    with create_test_client([handler]) as client, client.websocket_connect("/") as ws:
        assert ws.receive_text(timeout=0.1) == "one"
        assert mock.call_count == 0
        ws.send_text("")
        assert ws.receive_text(timeout=0.1) == "foo"

    assert mock.call_count == 1


def test_websocket_stream_handle_disconnect() -> None:
    @websocket_stream("/")
    async def handler() -> AsyncGenerator[str, None]:
        while True:
            yield "foo"
            # sleep for longer than our read-timeout to ensure we're disconnecting prematurely
            await asyncio.sleep(1)

    with create_test_client([handler]) as client, client.websocket_connect("/") as ws:
        assert ws.receive_text(timeout=0.1) == "foo"

    with create_test_client([handler]) as client, client.websocket_connect("/") as ws:
        # ensure we still disconnect even after receiving some data
        ws.send_text("")
        assert ws.receive_text(timeout=0.1) == "foo"


def test_websocket_stream_send_json() -> None:
    @websocket_stream("/")
    async def handler() -> AsyncGenerator[dict[str, str], None]:
        yield {"hello": "there"}
        yield {"and": "goodbye"}

    with create_test_client([handler]) as client, client.websocket_connect("/") as ws:
        assert ws.receive_json(timeout=0.1) == {"hello": "there"}
        assert ws.receive_json(timeout=0.1) == {"and": "goodbye"}


def test_websocket_stream_send_json_with_dto() -> None:
    @dataclasses.dataclass
    class Event:
        id: int = dataclasses.field(metadata=dto_field("private"))
        content: str

    @websocket_stream("/", return_dto=DataclassDTO[Event])
    async def handler() -> AsyncGenerator[Event, None]:
        yield Event(id=1, content="hello")

    with create_test_client([handler], signature_types=[Event]) as client, client.websocket_connect("/") as ws:
        assert ws.receive_json(timeout=0.1) == {"content": "hello"}


def test_raises_if_stream_fn_does_not_return_async_generator() -> None:
    with pytest.raises(ImproperlyConfiguredException):

        @websocket_stream("/")  # type: ignore[arg-type]
        def foo() -> Generator[bytes, None, None]:
            yield b""

        Litestar([foo])

    with pytest.raises(ImproperlyConfiguredException):

        @websocket_stream("/")  # type: ignore[arg-type]
        def foo() -> bytes:
            return b""

        Litestar([foo])


def test_websocket_stream_applies_guards() -> None:
    guard_called = False

    async def custom_guard(connection: ASGIConnection, _: BaseRouteHandler) -> None:
        nonlocal guard_called
        guard_called = True

    @websocket_stream("/", guards=[custom_guard])
    async def handler() -> AsyncGenerator[dict[str, str], None]:
        yield {"Urfaust": "Gespinnst"}
        yield {"Des": "Verderbens"}

    with create_test_client([handler]) as client, client.websocket_connect("/") as ws:
        assert ws.receive_json(timeout=0.1) == {"Urfaust": "Gespinnst"}
        assert ws.receive_json(timeout=0.1) == {"Des": "Verderbens"}
        assert guard_called is True


class _FakeStreamSocket:
    """Minimal WebSocket stand-in that makes send backpressure/disconnect deterministic."""

    connection_state = "connect"

    def __init__(self, *, block_send: bool = True) -> None:
        self.sent: list[Any] = []
        self.send_entered = asyncio.Event()
        self.release_send = asyncio.Event()
        self.disconnect_requested = asyncio.Event()
        self._block_send = block_send

    async def send_data(self, data: Any, mode: str = "text") -> None:
        self.sent.append(data)
        self.send_entered.set()
        if self._block_send:
            await self.release_send.wait()

    async def receive_data(self, mode: str) -> str:
        await self.disconnect_requested.wait()
        self.connection_state = "disconnect"
        raise WebSocketDisconnect(detail="disconnect event", code=1000)

    async def close(self, code: int = 1000, reason: str | None = None) -> None:
        return None


async def _finite_paced_stream(closed: list[int], *, delay: float = 0.01) -> AsyncGenerator[int, None]:
    try:
        sequence = 0
        while True:
            sequence += 1
            yield sequence
            await asyncio.sleep(delay)
    finally:
        closed[0] += 1


def test_send_websocket_stream_closes_generator_after_disconnect_during_backpressure() -> None:
    async def scenario() -> None:
        closed = [0]
        socket = _FakeStreamSocket()
        runner = asyncio.create_task(
            send_websocket_stream(
                socket,  # type: ignore[arg-type]
                _finite_paced_stream(closed),
                listen_for_disconnect=True,
                send_handler=lambda connection, data: connection.send_data(data),  # type: ignore[arg-type]
            )
        )
        await asyncio.wait_for(socket.send_entered.wait(), timeout=1)
        # Let the sender park on the backpressured send with the generator stopped at ``yield``.
        await asyncio.sleep(0.05)

        socket.disconnect_requested.set()
        await asyncio.wait_for(runner, timeout=2)

        assert closed[0] == 1

    asyncio.run(scenario())


def test_send_websocket_stream_closes_generator_when_handler_task_cancelled() -> None:
    async def scenario() -> None:
        closed = [0]
        socket = _FakeStreamSocket()
        runner = asyncio.create_task(
            send_websocket_stream(
                socket,  # type: ignore[arg-type]
                _finite_paced_stream(closed),
                listen_for_disconnect=True,
                send_handler=lambda connection, data: connection.send_data(data),  # type: ignore[arg-type]
            )
        )
        await asyncio.wait_for(socket.send_entered.wait(), timeout=1)
        await asyncio.sleep(0.05)

        runner.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await asyncio.wait_for(runner, timeout=2)

        assert closed[0] == 1

    asyncio.run(scenario())


def test_send_websocket_stream_cancellation_isolated_between_subscriptions() -> None:
    async def scenario() -> None:
        closed_one = [0]
        closed_two = [0]
        socket_one = _FakeStreamSocket(block_send=False)
        socket_two = _FakeStreamSocket(block_send=False)

        async def send_handler(connection: _FakeStreamSocket, data: Any) -> None:
            await connection.send_data(data)

        runner_one = asyncio.create_task(
            send_websocket_stream(
                socket_one,  # type: ignore[arg-type]
                _finite_paced_stream(closed_one),
                listen_for_disconnect=True,
                send_handler=send_handler,  # type: ignore[arg-type]
            )
        )
        runner_two = asyncio.create_task(
            send_websocket_stream(
                socket_two,  # type: ignore[arg-type]
                _finite_paced_stream(closed_two),
                listen_for_disconnect=True,
                send_handler=send_handler,  # type: ignore[arg-type]
            )
        )

        await asyncio.wait_for(_wait_until(lambda: len(socket_one.sent) >= 3), timeout=2)
        await asyncio.wait_for(_wait_until(lambda: len(socket_two.sent) >= 3), timeout=2)
        messages_two_before = len(socket_two.sent)

        socket_one.disconnect_requested.set()
        await asyncio.wait_for(runner_one, timeout=2)
        assert closed_one[0] == 1

        await asyncio.sleep(0.15)
        assert len(socket_two.sent) > messages_two_before + 3
        assert not runner_two.done()
        assert closed_two[0] == 0

        socket_two.disconnect_requested.set()
        await asyncio.wait_for(runner_two, timeout=2)
        assert closed_two[0] == 1

    asyncio.run(scenario())


async def _wait_until(predicate: Any) -> None:
    while not predicate():
        await asyncio.sleep(0.005)


def test_websocket_stream_generator_cleanup_and_reconnect_sequence() -> None:
    finalized: set[str] = set()

    @websocket_stream("/state")
    async def handler(socket: WebSocket) -> AsyncGenerator[dict[str, Any], None]:
        subscription = socket.query_params.get("sub", "default")
        sequence = 0
        try:
            while True:
                sequence += 1
                yield {"sub": subscription, "seq": sequence}
                await asyncio.sleep(0.01)
        finally:
            finalized.add(subscription)

    with create_test_client([handler]) as client:
        with client.websocket_connect("/state?sub=A") as ws:
            assert ws.receive_json(timeout=0.2) == {"sub": "A", "seq": 1}
            assert ws.receive_json(timeout=0.2) == {"sub": "A", "seq": 2}

        assert "A" in finalized

        with client.websocket_connect("/state?sub=A") as reconnect_ws:
            assert reconnect_ws.receive_json(timeout=0.2) == {"sub": "A", "seq": 1}
            assert reconnect_ws.receive_json(timeout=0.2) == {"sub": "A", "seq": 2}
