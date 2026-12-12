from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, call, Mock

import h2.config
import h2.connection
import h2.events
import pytest
from h2.connection import H2Connection
from h2.errors import ErrorCodes
from h2.events import ConnectionTerminated
from hyperframe.frame import Frame, RstStreamFrame

from hypercorn.asyncio.worker_context import EventWrapper, WorkerContext
from hypercorn.config import Config
from hypercorn.events import Closed, RawData
from hypercorn.protocol.h2 import BUFFER_HIGH_WATER, BufferCompleteError, H2Protocol, StreamBuffer
from hypercorn.typing import ConnectionState

_REQUEST_HEADERS = [
    (":method", "GET"),
    (":path", "/reqinfo"),
    (":authority", "hypercorn"),
    (":scheme", "https"),
]


def _raw_headers(stream_id: int, end_stream: bool = True) -> bytes:
    # A HEADERS frame produced without consulting h2's client-side stream
    # accounting, i.e. what a client that missed the lowered limit would send.
    client = H2Connection()
    client.initiate_connection()
    client.data_to_send()
    client.send_headers(stream_id, _REQUEST_HEADERS, end_stream=end_stream)
    return client.data_to_send()


def _parse_frames(data: bytes) -> list[Frame]:
    frames: list[Frame] = []
    buffer = bytearray(data)
    while buffer:
        frame, length = Frame.parse_frame_header(memoryview(buffer[:9]))
        frame.parse_body(memoryview(buffer[9 : 9 + length]))
        frames.append(frame)
        del buffer[: 9 + length]
    return frames


def _raw_data(protocol: H2Protocol) -> bytes:
    return b"".join(
        event.args[0].data
        for event in protocol.send.await_args_list  # type: ignore[attr-defined]
        if isinstance(event.args[0], RawData)
    )


def _make_protocol(max_concurrent_streams: int = 2) -> H2Protocol:
    config = Config()
    config.h2_max_concurrent_streams = max_concurrent_streams
    protocol = H2Protocol(
        Mock(),
        config,
        WorkerContext(None),
        AsyncMock(),
        ConnectionState({}),
        False,
        None,
        None,
        AsyncMock(),
    )

    async def _create_stream(request: h2.events.RequestReceived) -> None:
        protocol.streams[request.stream_id] = AsyncMock()
        protocol.streams[request.stream_id].idle = False
        protocol.keep_alive_requests += 1

    protocol._create_stream = _create_stream  # type: ignore[method-assign]
    return protocol


async def _complete_handshake(protocol: H2Protocol) -> H2Connection:
    client = H2Connection(config=h2.config.H2Configuration(header_encoding="utf-16"))
    client.initiate_connection()
    await protocol.handle(RawData(data=client.data_to_send()))
    protocol.send.reset_mock()  # type: ignore[attr-defined]
    return client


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
async def test_update_max_concurrent_streams_takes_effect_on_ack() -> None:
    protocol = _make_protocol(max_concurrent_streams=5)
    client = await _complete_handshake(protocol)

    await protocol.update_max_concurrent_streams(2)

    outgoing = _raw_data(protocol)
    events = client.receive_data(outgoing)
    assert any(isinstance(event, h2.events.RemoteSettingsChanged) for event in events)
    assert client.remote_settings.max_concurrent_streams == 2
    # The peer has not acknowledged yet, so admission still uses the old value.
    assert protocol.admitted_max_concurrent_streams == 5

    await protocol.handle(RawData(data=client.data_to_send()))  # client SETTINGS ACK
    assert protocol.admitted_max_concurrent_streams == 2
    assert not protocol.closed


@pytest.mark.asyncio
async def test_excess_stream_refused_without_closing_connection() -> None:
    protocol = _make_protocol(max_concurrent_streams=1)
    await _complete_handshake(protocol)

    await protocol.handle(RawData(data=_raw_headers(1, end_stream=False)))
    assert set(protocol.streams) == {1}

    # A client that still assumes the old, higher allowance opens another
    # stream; it must be refused individually rather than via GOAWAY.
    await protocol.handle(RawData(data=_raw_headers(3)))
    resets = [
        frame
        for frame in _parse_frames(_raw_data(protocol))
        if isinstance(frame, RstStreamFrame)
    ]
    assert len(resets) == 1
    assert resets[0].stream_id == 3
    assert resets[0].error_code == ErrorCodes.REFUSED_STREAM
    assert 3 not in protocol.streams
    assert not protocol.closed


@pytest.mark.asyncio
async def test_repeated_attempt_on_refused_stream_id() -> None:
    protocol = _make_protocol(max_concurrent_streams=1)
    await _complete_handshake(protocol)
    await protocol.handle(RawData(data=_raw_headers(1, end_stream=False)))

    for _ in range(2):
        protocol.send.reset_mock()  # type: ignore[attr-defined]
        await protocol.handle(RawData(data=_raw_headers(3)))
        resets = [
            frame
            for frame in _parse_frames(_raw_data(protocol))
            if isinstance(frame, RstStreamFrame)
        ]
        assert len(resets) == 1 and resets[0].stream_id == 3
        assert not protocol.closed


@pytest.mark.asyncio
async def test_admitted_streams_survive_limit_reduction_and_finish() -> None:
    protocol = _make_protocol(max_concurrent_streams=3)
    client = await _complete_handshake(protocol)

    for stream_id in (1, 3):
        await protocol.handle(RawData(data=_raw_headers(stream_id, end_stream=False)))
    assert set(protocol.streams) == {1, 3}

    await protocol.update_max_concurrent_streams(1)
    settings_data = _raw_data(protocol)
    client.receive_data(settings_data)
    await protocol.handle(RawData(data=client.data_to_send()))
    assert protocol.admitted_max_concurrent_streams == 1

    # Previously accepted streams remain tracked and are not reset.
    assert set(protocol.streams) == {1, 3}
    assert protocol.connection.open_inbound_streams == 2

    # Closing the old streams frees the slots for new ones.
    await protocol.handle(RawData(data=RstStreamFrame(stream_id=1).serialize()))
    await protocol.handle(RawData(data=RstStreamFrame(stream_id=3).serialize()))
    assert protocol.connection.open_inbound_streams == 0

    await protocol.handle(RawData(data=_raw_headers(5)))
    assert 5 in protocol.streams
    assert not protocol.closed


@pytest.mark.asyncio
async def test_withdrawing_reduction_restores_admission() -> None:
    protocol = _make_protocol(max_concurrent_streams=2)
    client = await _complete_handshake(protocol)

    await protocol.update_max_concurrent_streams(1)
    settings_data = _raw_data(protocol)
    client.receive_data(settings_data)
    await protocol.handle(RawData(data=client.data_to_send()))
    assert protocol.admitted_max_concurrent_streams == 1

    await protocol.update_max_concurrent_streams(2)
    settings_data = _raw_data(protocol)
    client.receive_data(settings_data)
    await protocol.handle(RawData(data=client.data_to_send()))
    assert protocol.admitted_max_concurrent_streams == 2

    await protocol.handle(RawData(data=_raw_headers(1) + _raw_headers(3)))
    assert {1, 3} <= set(protocol.streams)
    assert not protocol.closed


@pytest.mark.asyncio
async def test_excess_stream_refused_on_upgraded_connection() -> None:
    config = Config()
    config.h2_max_concurrent_streams = 1
    protocol = H2Protocol(
        Mock(),
        config,
        WorkerContext(None),
        AsyncMock(),
        ConnectionState({}),
        False,
        None,
        None,
        AsyncMock(),
    )

    async def _create_stream(request: h2.events.RequestReceived) -> None:
        protocol.streams[request.stream_id] = AsyncMock()
        protocol.streams[request.stream_id].idle = False

    protocol._create_stream = _create_stream  # type: ignore[method-assign]

    # h2c upgrade: stream 1 is accepted in the upgrade request, no preamble.
    await protocol.initiate(
        headers=[
            (b":method", b"GET"),
            (b":path", b"/"),
            (b":scheme", b"http"),
            (b":authority", b"hypercorn"),
        ],
        settings=b"",
    )
    assert 1 in protocol.streams
    protocol.send.reset_mock()  # type: ignore[attr-defined]

    # Post-upgrade traffic has no preamble; stream 3 exceeds the limit.
    await protocol.handle(RawData(data=_raw_headers(3)))
    resets = [
        frame
        for frame in _parse_frames(_raw_data(protocol))
        if isinstance(frame, RstStreamFrame)
    ]
    assert len(resets) == 1
    assert resets[0].stream_id == 3
    assert resets[0].error_code == ErrorCodes.REFUSED_STREAM
    assert not protocol.closed
