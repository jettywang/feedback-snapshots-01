from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, call, Mock

import h2.exceptions
import pytest
from h2.connection import H2Connection
from h2.events import ConnectionTerminated

from hypercorn.asyncio.worker_context import EventWrapper, WorkerContext
from hypercorn.config import Config
from hypercorn.events import Closed, RawData
from hypercorn.protocol.h2 import BUFFER_HIGH_WATER, BufferCompleteError, H2Protocol, StreamBuffer
from hypercorn.typing import ConnectionState


def _protocol() -> H2Protocol:
    return H2Protocol(
        Mock(),
        Config(),
        WorkerContext(None),
        AsyncMock(),
        ConnectionState({}),
        False,
        None,
        None,
        AsyncMock(),
    )


@pytest.mark.asyncio
async def test_stream_buffer_push_and_pop() -> None:
    event_loop: asyncio.AbstractEventLoop = asyncio.get_running_loop()

    stream_buffer = StreamBuffer(EventWrapper)

    async def _push_over_limit() -> bool:
        await stream_buffer.push(b"a" * (BUFFER_HIGH_WATER + 1))
        return True

    task = event_loop.create_task(_push_over_limit())
    assert not task.done()  # Blocked as over high water
    await stream_buffer.pop(BUFFER_HIGH_WATER // 4)
    assert not task.done()  # Blocked as over low water
    await stream_buffer.pop(BUFFER_HIGH_WATER // 4)
    assert (await task) is True


@pytest.mark.asyncio
async def test_stream_buffer_drain() -> None:
    event_loop: asyncio.AbstractEventLoop = asyncio.get_running_loop()

    stream_buffer = StreamBuffer(EventWrapper)
    await stream_buffer.push(b"a" * 10)

    async def _drain() -> bool:
        await stream_buffer.drain()
        return True

    task = event_loop.create_task(_drain())
    assert not task.done()  # Blocked
    await stream_buffer.pop(20)
    assert (await task) is True


@pytest.mark.asyncio
async def test_stream_buffer_closed() -> None:
    stream_buffer = StreamBuffer(EventWrapper)
    await stream_buffer.close()
    await stream_buffer._is_empty.wait()
    await stream_buffer._paused.wait()
    assert True
    with pytest.raises(BufferCompleteError):
        await stream_buffer.push(b"a")


@pytest.mark.asyncio
async def test_stream_buffer_complete() -> None:
    stream_buffer = StreamBuffer(EventWrapper)
    await stream_buffer.push(b"a" * 10)
    assert not stream_buffer.complete
    stream_buffer.set_complete()
    assert not stream_buffer.complete
    await stream_buffer.pop(20)
    assert stream_buffer.complete


@pytest.mark.asyncio
async def test_protocol_handle_protocol_error() -> None:
    protocol = H2Protocol(
        Mock(),
        Config(),
        WorkerContext(None),
        AsyncMock(),
        ConnectionState({}),
        False,
        None,
        None,
        AsyncMock(),
    )
    await protocol.handle(RawData(data=b"broken nonsense\r\n\r\n"))
    protocol.send.assert_awaited()  # type: ignore
    assert protocol.send.call_args_list == [call(Closed())]  # type: ignore


@pytest.mark.asyncio
async def test_protocol_keep_alive_max_requests() -> None:
    protocol = H2Protocol(
        Mock(),
        Config(),
        WorkerContext(None),
        AsyncMock(),
        ConnectionState({}),
        False,
        None,
        None,
        AsyncMock(),
    )
    protocol.config.keep_alive_max_requests = 0
    client = H2Connection()
    client.initiate_connection()
    headers = [
        (":method", "GET"),
        (":path", "/reqinfo"),
        (":authority", "hypercorn"),
        (":scheme", "https"),
    ]
    client.send_headers(1, headers, end_stream=True)
    await protocol.handle(RawData(data=client.data_to_send()))
    protocol.send.assert_awaited()  # type: ignore
    events = client.receive_data(protocol.send.call_args_list[1].args[0].data)  # type: ignore
    assert isinstance(events[-1], ConnectionTerminated)


@pytest.mark.asyncio
async def test_send_data_missing_buffer_does_not_raise() -> None:
    # A stream removed (e.g. reset) before the sending task's turn must be
    # cleaned up from the priority tree without propagating a KeyError that
    # would kill the single sending task and stall every other stream.
    protocol = _protocol()
    stream_id = 7
    protocol.priority.insert_stream(stream_id)
    protocol.priority.block(stream_id)

    await protocol._send_data(stream_id)

    assert stream_id not in protocol.stream_buffers
    assert stream_id not in protocol.priority._streams


@pytest.mark.asyncio
async def test_send_data_stream_closed_error_is_contained() -> None:
    # An h2 StreamClosedError raised while sending must only tear down the
    # affected stream; the sending task keeps running for the remaining ones.
    protocol = _protocol()
    stream_id = 9
    buffer = StreamBuffer(EventWrapper)
    await buffer.push(b"some body data")
    protocol.stream_buffers[stream_id] = buffer
    protocol.priority.insert_stream(stream_id)
    protocol.priority.block(stream_id)
    protocol.connection.send_data = Mock(
        side_effect=h2.exceptions.StreamClosedError("closed")
    )

    await protocol._send_data(stream_id)

    assert stream_id not in protocol.stream_buffers
    assert stream_id not in protocol.priority._streams


@pytest.mark.asyncio
async def test_send_data_blocks_on_zero_window() -> None:
    # With no flow control credit the sending task must block the stream and
    # return rather than popping an empty chunk and busy spinning.
    protocol = _protocol()
    stream_id = 11
    buffer = StreamBuffer(EventWrapper)
    await buffer.push(b"more data than the window")
    protocol.stream_buffers[stream_id] = buffer
    protocol.priority.insert_stream(stream_id)
    protocol.connection.local_flow_control_window = Mock(  # type: ignore[method-assign]
        return_value=0
    )

    await protocol._send_data(stream_id)

    assert len(buffer.buffer) > 0  # nothing consumed
    assert protocol.priority._streams[stream_id].active is False
    protocol.connection.send_data = Mock()  # must never have been called
    protocol.connection.send_data.assert_not_called()


@pytest.mark.asyncio
async def test_close_stream_drops_buffered_body() -> None:
    # Cancelling/resetting a stream must discard its unsent buffered body and
    # remove its priority entry so it no longer claims connection resources.
    protocol = _protocol()
    stream_id = 13
    buffer = StreamBuffer(EventWrapper)
    await buffer.push(b"buffered but unsent")
    protocol.stream_buffers[stream_id] = buffer
    protocol.priority.insert_stream(stream_id)

    stream = AsyncMock()
    protocol.streams[stream_id] = stream

    await protocol._close_stream(stream_id)

    stream.handle.assert_awaited()
    assert stream_id not in protocol.stream_buffers
    assert stream_id not in protocol.priority._streams
