from __future__ import annotations

from collections import deque
from collections.abc import Iterable
from dataclasses import InitVar, dataclass, field
from typing import TypeVar

import pytest

from anyio import (
    BrokenResourceError,
    CancelScope,
    ClosedResourceError,
    EndOfStream,
    Event,
    create_memory_object_stream,
    create_task_group,
)
from anyio.abc import (
    ByteReceiveStream,
    ByteSendStream,
    ObjectReceiveStream,
    ObjectSendStream,
)
from anyio.streams.stapled import StapledByteStream, StapledObjectStream


@dataclass
class DummyByteReceiveStream(ByteReceiveStream):
    data: InitVar[bytes]
    buffer: bytearray = field(init=False)
    _closed: bool = field(init=False, default=False)

    def __post_init__(self, data: bytes) -> None:
        self.buffer = bytearray(data)

    async def receive(self, max_bytes: int = 65536) -> bytes:
        if self._closed:
            raise ClosedResourceError

        data = bytes(self.buffer[:max_bytes])
        del self.buffer[:max_bytes]
        return data

    async def aclose(self) -> None:
        self._closed = True


@dataclass
class DummyByteSendStream(ByteSendStream):
    buffer: bytearray = field(init=False, default_factory=bytearray)
    _closed: bool = field(init=False, default=False)

    async def send(self, item: bytes) -> None:
        if self._closed:
            raise ClosedResourceError

        self.buffer.extend(item)

    async def aclose(self) -> None:
        self._closed = True


class TestStapledByteStream:
    @pytest.fixture
    def send_stream(self) -> DummyByteSendStream:
        return DummyByteSendStream()

    @pytest.fixture
    def receive_stream(self) -> DummyByteReceiveStream:
        return DummyByteReceiveStream(b"hello, world")

    @pytest.fixture
    def stapled(
        self, send_stream: DummyByteSendStream, receive_stream: DummyByteReceiveStream
    ) -> StapledByteStream:
        return StapledByteStream(send_stream, receive_stream)

    async def test_receive_send(
        self, stapled: StapledByteStream, send_stream: DummyByteSendStream
    ) -> None:
        assert await stapled.receive(3) == b"hel"
        assert await stapled.receive() == b"lo, world"
        assert await stapled.receive() == b""

        await stapled.send(b"how are you ")
        await stapled.send(b"today?")
        assert stapled.send_stream is send_stream
        assert bytes(send_stream.buffer) == b"how are you today?"

    async def test_send_eof(self, stapled: StapledByteStream) -> None:
        await stapled.send_eof()
        await stapled.send_eof()
        with pytest.raises(ClosedResourceError):
            await stapled.send(b"world")

        assert await stapled.receive() == b"hello, world"

    async def test_aclose(self, stapled: StapledByteStream) -> None:
        await stapled.aclose()
        with pytest.raises(ClosedResourceError):
            await stapled.receive()
        with pytest.raises(ClosedResourceError):
            await stapled.send(b"")

    @pytest.mark.parametrize("max_bytes", [0, -1])
    async def test_receive_invalid_max_bytes(
        self, stapled: StapledByteStream, max_bytes: int
    ) -> None:
        with pytest.raises(ValueError, match="max_bytes must be a positive integer"):
            await stapled.receive(max_bytes)


T_Item = TypeVar("T_Item")


@dataclass
class DummyObjectReceiveStream(ObjectReceiveStream[T_Item]):
    data: InitVar[Iterable[T_Item]]
    buffer: deque[T_Item] = field(init=False)
    _closed: bool = field(init=False, default=False)

    def __post_init__(self, data: Iterable[T_Item]) -> None:
        self.buffer = deque(data)

    async def receive(self) -> T_Item:
        if self._closed:
            raise ClosedResourceError
        if not self.buffer:
            raise EndOfStream

        return self.buffer.popleft()

    async def aclose(self) -> None:
        self._closed = True


@dataclass
class DummyObjectSendStream(ObjectSendStream[T_Item]):
    buffer: list[T_Item] = field(init=False, default_factory=list)
    _closed: bool = field(init=False, default=False)

    async def send(self, item: T_Item) -> None:
        if self._closed:
            raise ClosedResourceError

        self.buffer.append(item)

    async def aclose(self) -> None:
        self._closed = True


class DummyObjectSendStreamWithSendNowait(DummyObjectSendStream[T_Item]):
    def send_nowait(self, item: T_Item) -> None:
        if self._closed:
            raise ClosedResourceError

        self.buffer.append(item)


class DummyObjectSendStreamWithBrokenSendNowait(DummyObjectSendStream[T_Item]):
    def send_nowait(self, item: T_Item) -> None:
        raise AttributeError("no attribute 'nonexistent'")


class TestStapledObjectStream:
    @pytest.fixture
    def receive_stream(self) -> DummyObjectReceiveStream[str]:
        return DummyObjectReceiveStream(["hello", "world"])

    @pytest.fixture
    def send_stream(self) -> DummyObjectSendStream[str]:
        return DummyObjectSendStream[str]()

    @pytest.fixture
    def send_stream_with_send_nowait(self) -> DummyObjectSendStreamWithSendNowait[str]:
        return DummyObjectSendStreamWithSendNowait[str]()

    @pytest.fixture
    def stapled(
        self,
        receive_stream: DummyObjectReceiveStream[str],
        send_stream: DummyObjectSendStream[str],
    ) -> StapledObjectStream[str]:
        return StapledObjectStream(send_stream, receive_stream)

    @pytest.fixture
    def stapled_with_send_nowait(
        self,
        receive_stream: DummyObjectReceiveStream[str],
        send_stream_with_send_nowait: DummyObjectSendStreamWithSendNowait[str],
    ) -> StapledObjectStream[str]:
        return StapledObjectStream(send_stream_with_send_nowait, receive_stream)

    async def test_receive_send(
        self, stapled: StapledObjectStream[str], send_stream: DummyObjectSendStream[str]
    ) -> None:
        assert await stapled.receive() == "hello"
        assert await stapled.receive() == "world"
        with pytest.raises(EndOfStream):
            await stapled.receive()

        await stapled.send("how are you ")
        await stapled.send("today?")
        assert stapled.send_stream is send_stream
        assert send_stream.buffer == ["how are you ", "today?"]

    def test_send_nowait_implemented(
        self,
        stapled_with_send_nowait: StapledObjectStream[str],
        send_stream_with_send_nowait: DummyObjectSendStream[str],
    ) -> None:
        stapled_with_send_nowait.send_nowait("hello")
        assert send_stream_with_send_nowait.buffer == ["hello"]

    def test_send_nowait_not_implemented(
        self, stapled: StapledObjectStream[str], send_stream: DummyObjectSendStream[str]
    ) -> None:
        with pytest.raises(
            NotImplementedError,
            match="'send_nowait' method not implemented in "
            "<class 'tests.streams.test_stapled.DummyObjectSendStream'>",
        ):
            stapled.send_nowait("hello")

    def test_send_nowait_does_not_mask_attribute_error(
        self, receive_stream: DummyObjectReceiveStream[str]
    ) -> None:
        stapled = StapledObjectStream(
            DummyObjectSendStreamWithBrokenSendNowait[str](), receive_stream
        )
        with pytest.raises(AttributeError, match="no attribute 'nonexistent'"):
            stapled.send_nowait("hello")

    async def test_send_eof(self, stapled: StapledObjectStream[str]) -> None:
        await stapled.send_eof()
        await stapled.send_eof()
        with pytest.raises(ClosedResourceError):
            await stapled.send("world")

        assert await stapled.receive() == "hello"
        assert await stapled.receive() == "world"

    async def test_aclose(self, stapled: StapledObjectStream[str]) -> None:
        await stapled.aclose()
        with pytest.raises(ClosedResourceError):
            await stapled.receive()
        with pytest.raises(ClosedResourceError):
            await stapled.send(b"")  # type: ignore[arg-type]


@dataclass
class PausingObjectSendStream(DummyObjectSendStream[str]):
    """A send stream that blocks inside aclose() until released."""

    entered: Event = field(init=False, default_factory=Event)
    release: Event = field(init=False, default_factory=Event)
    close_count: int = field(init=False, default=0)

    async def aclose(self) -> None:
        self.close_count += 1
        self.entered.set()
        await self.release.wait()
        self._closed = True


@dataclass
class PausingByteSendStream(DummyByteSendStream):
    """A byte send stream that blocks inside aclose() until released."""

    entered: Event = field(init=False, default_factory=Event)
    release: Event = field(init=False, default_factory=Event)
    close_count: int = field(init=False, default=0)

    async def aclose(self) -> None:
        self.close_count += 1
        self.entered.set()
        await self.release.wait()
        self._closed = True


@dataclass
class FailingByteSendStream(DummyByteSendStream):
    """A byte send stream whose half-close always reports failure."""

    close_count: int = field(init=False, default=0)

    async def aclose(self) -> None:
        self.close_count += 1
        raise BrokenResourceError


@dataclass
class FailingObjectSendStream(DummyObjectSendStream[str]):
    """A send stream whose half-close always reports failure."""

    close_count: int = field(init=False, default=0)

    async def aclose(self) -> None:
        self.close_count += 1
        raise BrokenResourceError


class TestStapledStreamSendEof:
    async def test_object_send_eof_keeps_receive_half_open(self) -> None:
        send_stream, receive_stream = create_memory_object_stream[str](1)
        async with StapledObjectStream(send_stream, receive_stream) as stapled:
            await stapled.send("record-1")
            await stapled.send_eof()
            await stapled.send_eof()
            assert stapled.send_eof_delivered
            assert send_stream.statistics().open_send_streams == 0
            assert receive_stream.statistics().open_receive_streams == 1
            with pytest.raises(ClosedResourceError):
                await stapled.send("after-eof")

            assert await stapled.receive() == "record-1"
            with pytest.raises(EndOfStream):
                await stapled.receive()

    async def test_byte_send_eof_keeps_receive_half_open(self) -> None:
        send_stream, receive_stream = create_memory_object_stream[bytes](1)
        async with StapledByteStream(send_stream, receive_stream) as stapled:
            await stapled.send(b"record")
            await stapled.send_eof()
            await stapled.send_eof()
            assert stapled.send_eof_delivered
            assert send_stream.statistics().open_send_streams == 0
            assert receive_stream.statistics().open_receive_streams == 1

            assert await receive_stream.receive() == b"record"
            with pytest.raises(EndOfStream):
                await receive_stream.receive()

    async def test_send_eof_cancelled_before_handoff_is_retryable(self) -> None:
        send_stream = DummyObjectSendStream[str]()
        receive_stream = DummyObjectReceiveStream[str](["ack"])
        stapled = StapledObjectStream(send_stream, receive_stream)
        with CancelScope() as scope:
            scope.cancel()
            await stapled.send_eof()

        assert scope.cancelled_caught
        assert not stapled.send_eof_delivered
        assert send_stream.buffer == []
        # The retry delivers the indication, and further calls do not repeat it
        await stapled.send_eof()
        await stapled.send_eof()
        assert stapled.send_eof_delivered
        assert await stapled.receive() == "ack"
        await stapled.aclose()

    async def test_send_eof_cancelled_during_handoff_keeps_delivered(self) -> None:
        send_stream = PausingObjectSendStream()
        async with StapledObjectStream(
            send_stream, DummyObjectReceiveStream[str]([])
        ) as stapled:
            async with create_task_group() as tg:
                tg.start_soon(stapled.send_eof)
                await send_stream.entered.wait()
                tg.cancel_scope.cancel()
                send_stream.release.set()

            assert stapled.send_eof_delivered
            assert send_stream.close_count == 1
            await stapled.send_eof()
            assert send_stream.close_count == 1

    async def test_send_eof_failure_keeps_send_half_reported_unaccepted(self) -> None:
        send_stream = FailingObjectSendStream()
        stapled = StapledObjectStream(send_stream, DummyObjectReceiveStream[str]([]))
        with pytest.raises(BrokenResourceError):
            await stapled.send_eof()

        with pytest.raises(BrokenResourceError):
            await stapled.send_eof()

        # The failed request confirms the send half was not accepted, and a retry
        # reports the same failure instead of silently looking like success
        assert not stapled.send_eof_delivered
        assert send_stream.close_count == 1

    async def test_byte_send_eof_cancelled_during_handoff_keeps_delivered(self) -> None:
        send_stream = PausingByteSendStream()
        async with StapledByteStream(
            send_stream, DummyByteReceiveStream(b"ack")
        ) as stapled:
            async with create_task_group() as tg:
                tg.start_soon(stapled.send_eof)
                await send_stream.entered.wait()
                tg.cancel_scope.cancel()
                send_stream.release.set()

            assert stapled.send_eof_delivered
            assert send_stream.close_count == 1
            await stapled.send_eof()
            assert send_stream.close_count == 1
            assert await stapled.receive() == b"ack"

    async def test_byte_send_eof_failure_keeps_send_half_reported_unaccepted(
        self,
    ) -> None:
        send_stream = FailingByteSendStream()
        stapled = StapledByteStream(send_stream, DummyByteReceiveStream(b"ack"))
        with pytest.raises(BrokenResourceError):
            await stapled.send_eof()

        with pytest.raises(BrokenResourceError):
            await stapled.send_eof()

        assert not stapled.send_eof_delivered
        assert send_stream.close_count == 1

    async def test_aclose_closes_both_halves_after_send_eof(self) -> None:
        send_stream, receive_stream = create_memory_object_stream[str](1)
        stapled = StapledObjectStream(send_stream, receive_stream)
        await stapled.send_eof()
        await stapled.aclose()
        assert send_stream.statistics().open_send_streams == 0
        assert receive_stream.statistics().open_receive_streams == 0
