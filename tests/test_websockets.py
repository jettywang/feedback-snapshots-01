import asyncio
import re

from asyncio import Event, Queue, TimeoutError
from unittest.mock import Mock, call

import pytest

from websockets.frames import CTRL_OPCODES, DATA_OPCODES, Frame, Opcode


try:  # websockets < 14 exposes the OP_* constants directly
    from websockets.frames import OP_TEXT
except ImportError:  # websockets >= 14 uses the Opcode enum
    OP_TEXT = Opcode.TEXT

from sanic.exceptions import ServerError
from sanic.server.websockets.frame import WebsocketFrameAssembler


try:
    from unittest.mock import AsyncMock
except ImportError:
    from tests.asyncmock import AsyncMock  # type: ignore


@pytest.mark.asyncio
async def test_ws_frame_get_message_incomplete_timeout_0():
    assembler = WebsocketFrameAssembler(Mock())
    assembler.message_complete = AsyncMock(spec=Event)
    assembler.message_complete.is_set = Mock(return_value=False)
    data = await assembler.get(0)

    assert data is None
    assembler.message_complete.is_set.assert_called_once()


@pytest.mark.asyncio
async def test_ws_frame_get_message_in_progress():
    assembler = WebsocketFrameAssembler(Mock())
    assembler.get_in_progress = True

    message = re.escape(
        "Called get() on Websocket frame assembler "
        "while asynchronous get is already in progress."
    )

    with pytest.raises(ServerError, match=message):
        await assembler.get()


@pytest.mark.asyncio
async def test_ws_frame_get_message_incomplete():
    assembler = WebsocketFrameAssembler(Mock())
    assembler.message_complete.wait = AsyncMock(return_value=True)
    assembler.message_complete.is_set = Mock(return_value=False)
    data = await assembler.get()

    assert data is None
    assembler.message_complete.wait.assert_awaited_once()


@pytest.mark.asyncio
async def test_ws_frame_get_message():
    assembler = WebsocketFrameAssembler(Mock())
    assembler.message_complete.wait = AsyncMock(return_value=True)
    assembler.message_complete.is_set = Mock(return_value=True)
    data = await assembler.get()

    assert data == b""
    assembler.message_complete.wait.assert_awaited_once()


@pytest.mark.asyncio
async def test_ws_frame_get_message_with_timeout():
    assembler = WebsocketFrameAssembler(Mock())
    assembler.message_complete.wait = AsyncMock(return_value=True)
    assembler.message_complete.is_set = Mock(return_value=True)
    data = await assembler.get(0.1)

    assert data == b""
    assembler.message_complete.wait.assert_awaited_once()
    assert assembler.message_complete.is_set.call_count == 2


@pytest.mark.asyncio
async def test_ws_frame_get_message_with_timeouterror():
    assembler = WebsocketFrameAssembler(Mock())
    assembler.message_complete.wait = AsyncMock(return_value=True)
    assembler.message_complete.is_set = Mock(return_value=True)
    assembler.message_complete.wait.side_effect = TimeoutError("...")
    data = await assembler.get(0.1)

    assert data == b""
    assembler.message_complete.wait.assert_awaited_once()
    assert assembler.message_complete.is_set.call_count == 2


@pytest.mark.asyncio
async def test_ws_frame_get_not_completed():
    assembler = WebsocketFrameAssembler(Mock())
    assembler.message_complete = AsyncMock(spec=Event)
    assembler.message_complete.is_set = Mock(return_value=False)
    data = await assembler.get()

    assert data is None


@pytest.mark.asyncio
async def test_ws_frame_get_not_completed_start():
    assembler = WebsocketFrameAssembler(Mock())
    assembler.message_complete = AsyncMock(spec=Event)
    assembler.message_complete.is_set = Mock(side_effect=[False, True])
    data = await assembler.get(0.1)

    assert data is None


@pytest.mark.asyncio
async def test_ws_frame_get_paused():
    assembler = WebsocketFrameAssembler(Mock())
    assembler.message_complete = AsyncMock(spec=Event)
    assembler.message_complete.is_set = Mock(side_effect=[False, True])
    assembler.paused = True
    data = await assembler.get()

    assert data is None
    assembler.protocol.resume_frames.assert_called_once()


@pytest.mark.asyncio
async def test_ws_frame_get_data():
    assembler = WebsocketFrameAssembler(Mock())
    assembler.message_complete = AsyncMock(spec=Event)
    assembler.message_complete.is_set = Mock(return_value=True)
    assembler.chunks = [b"foo", b"bar"]
    data = await assembler.get()

    assert data == b"foobar"


@pytest.mark.asyncio
async def test_ws_frame_get_iter_in_progress():
    assembler = WebsocketFrameAssembler(Mock())
    assembler.get_in_progress = True

    message = re.escape(
        "Called get_iter on Websocket frame assembler "
        "while asynchronous get is already in progress."
    )

    with pytest.raises(ServerError, match=message):
        [x async for x in assembler.get_iter()]


@pytest.mark.asyncio
async def test_ws_frame_get_iter_none_in_queue():
    assembler = WebsocketFrameAssembler(Mock())
    assembler.message_complete.set()
    assembler.chunks = [b"foo", b"bar"]

    chunks = [x async for x in assembler.get_iter()]

    assert chunks == [b"foo", b"bar"]


@pytest.mark.asyncio
async def test_ws_frame_get_iter_paused():
    assembler = WebsocketFrameAssembler(Mock())
    assembler.message_complete.set()
    assembler.paused = True

    [x async for x in assembler.get_iter()]
    assembler.protocol.resume_frames.assert_called_once()


@pytest.mark.asyncio
@pytest.mark.parametrize("opcode", DATA_OPCODES)
async def test_ws_frame_put_not_fetched(opcode):
    assembler = WebsocketFrameAssembler(Mock())
    assembler.message_fetched.set()

    message = re.escape(
        "Websocket put() got a new message when the previous message was "
        "not yet fetched."
    )
    with pytest.raises(ServerError, match=message):
        await assembler.put(Frame(opcode, b""))


@pytest.mark.asyncio
@pytest.mark.parametrize("opcode", DATA_OPCODES)
async def test_ws_frame_put_fetched(opcode):
    assembler = WebsocketFrameAssembler(Mock())
    assembler.message_fetched = AsyncMock()
    assembler.message_fetched.is_set = Mock(return_value=False)

    await assembler.put(Frame(opcode, b""))
    assembler.message_fetched.wait.assert_awaited_once()
    assembler.message_fetched.clear.assert_called_once()


@pytest.mark.asyncio
@pytest.mark.parametrize("opcode", DATA_OPCODES)
async def test_ws_frame_put_message_complete(opcode):
    assembler = WebsocketFrameAssembler(Mock())
    assembler.message_complete.set()

    message = re.escape(
        "Websocket put() got a new message when a message was "
        "already in its chamber."
    )
    with pytest.raises(ServerError, match=message):
        await assembler.put(Frame(opcode, b""))


@pytest.mark.asyncio
@pytest.mark.parametrize("opcode", DATA_OPCODES)
async def test_ws_frame_put_message_into_queue(opcode):
    foo = "foo" if (opcode == OP_TEXT) else b"foo"
    assembler = WebsocketFrameAssembler(Mock())
    assembler.chunks_queue = AsyncMock(spec=Queue)
    assembler.message_fetched = AsyncMock()
    assembler.message_fetched.is_set = Mock(return_value=False)
    await assembler.put(Frame(opcode, b"foo"))

    assert assembler.chunks_queue.put.call_args_list == [call(foo), call(None)]


@pytest.mark.asyncio
@pytest.mark.parametrize("opcode", DATA_OPCODES)
async def test_ws_frame_put_not_fin(opcode):
    assembler = WebsocketFrameAssembler(Mock())

    retval = await assembler.put(Frame(opcode, b"foo", fin=False))

    assert retval is None


@pytest.mark.asyncio
@pytest.mark.parametrize("opcode", CTRL_OPCODES)
async def test_ws_frame_put_skip_ctrl(opcode):
    assembler = WebsocketFrameAssembler(Mock())

    retval = await assembler.put(Frame(opcode, b""))

    assert retval is None


class _RecordingProtocol:
    """Minimal protocol stand-in tracking pause/resume calls."""

    def __init__(self):
        self.paused = False
        self.pause_calls = 0
        self.resume_calls = 0

    def pause_frames(self):
        if self.paused:
            return False
        self.paused = True
        self.pause_calls += 1
        return True

    def resume_frames(self):
        if not self.paused:
            return False
        self.paused = False
        self.resume_calls += 1
        return True


@pytest.mark.asyncio
async def test_ws_frame_get_cancelled_waiter_can_be_retried():
    assembler = WebsocketFrameAssembler(_RecordingProtocol())

    getter = asyncio.create_task(assembler.get())
    await asyncio.sleep(0.02)
    assert assembler.get_in_progress is True

    getter.cancel()
    with pytest.raises(asyncio.CancelledError):
        await getter
    # The getter slot must be released by the cancellation so a later get()
    # is not rejected with "get already in progress".
    assert assembler.get_in_progress is False

    consumer = asyncio.create_task(assembler.get())
    await asyncio.sleep(0.02)
    feeder = asyncio.create_task(
        assembler.put(Frame(Opcode.BINARY, b"after-cancel"))
    )
    assert await asyncio.wait_for(consumer, timeout=1) == b"after-cancel"
    await asyncio.wait_for(feeder, timeout=1)


@pytest.mark.asyncio
async def test_ws_frame_get_cancel_does_not_lose_fragmented_message():
    assembler = WebsocketFrameAssembler(_RecordingProtocol())

    consumer = asyncio.create_task(assembler.get())
    await asyncio.sleep(0.02)
    await assembler.put(Frame(Opcode.BINARY, b"part-1-", fin=False))
    await assembler.put(Frame(Opcode.BINARY, b"part-2", fin=True))

    assert await asyncio.wait_for(consumer, timeout=1) == b"part-1-part-2"


@pytest.mark.asyncio
async def test_ws_frame_get_iter_abort_releases_getter():
    assembler = WebsocketFrameAssembler(_RecordingProtocol())

    iterator = assembler.get_iter()
    first_chunk = asyncio.create_task(iterator.__anext__())
    await asyncio.sleep(0.02)
    feeder = asyncio.create_task(
        assembler.put(Frame(Opcode.BINARY, b"stream-seg", fin=False))
    )
    assert await asyncio.wait_for(first_chunk, timeout=1) == b"stream-seg"
    await asyncio.wait_for(feeder, timeout=1)

    await asyncio.wait_for(iterator.aclose(), timeout=1)
    assert assembler.get_in_progress is False
    assert assembler.chunks_queue is None

    consumer = asyncio.create_task(assembler.get())
    await asyncio.sleep(0.02)
    feeder = asyncio.create_task(
        assembler.put(Frame(Opcode.BINARY, b"after-stream"))
    )
    assert await asyncio.wait_for(consumer, timeout=1) == b"after-stream"
    await asyncio.wait_for(feeder, timeout=1)


@pytest.mark.asyncio
async def test_ws_impl_recv_cancel_then_ordered_messages():
    from sanic.server.websockets.impl import WebsocketImplProtocol

    impl = WebsocketImplProtocol(Mock(), ping_interval=None)

    waiting = asyncio.create_task(impl.recv())
    await asyncio.sleep(0.02)
    waiting.cancel()
    with pytest.raises(asyncio.CancelledError):
        await waiting

    for payload in (b"message-one", b"message-two"):
        feeder = asyncio.create_task(
            impl.assembler.put(Frame(Opcode.BINARY, payload))
        )
        received = await asyncio.wait_for(impl.recv(timeout=1), timeout=1)
        assert received == payload
        await asyncio.wait_for(feeder, timeout=1)

    assert impl.inbound_tasks == set()


@pytest.mark.asyncio
async def test_ws_impl_connection_lost_cancels_inbound_tasks():
    from sanic.server.websockets.impl import CLOSED, WebsocketImplProtocol

    ws_proto = Mock()
    ws_proto.state = CLOSED
    impl = WebsocketImplProtocol(ws_proto, ping_interval=None)
    impl.connection_lost_waiter = asyncio.get_running_loop().create_future()

    async def stuck_processing():
        await asyncio.Event().wait()

    inbound = impl._spawn_inbound(stuck_processing())
    await asyncio.sleep(0.02)
    assert not inbound.done()

    impl.connection_lost(None)
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(inbound, timeout=1)
    assert inbound.cancelled()
    assert impl.connection_lost_waiter.done()
    await asyncio.sleep(0)
    assert inbound not in impl.inbound_tasks
