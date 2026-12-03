"""Controllable send-stream halves used by the half-close drill.

``send()`` forwards to a real memory send stream, while ``aclose()`` is handled here
so the drill can report exactly when the underlying end-of-file was applied and how
many times it happened.

* ``pause_after_handoff`` stops an ``aclose()`` right after the EOF reached the inner
  stream (the caller is still inside ``send_eof()``);
* ``fail_handoff`` makes the first ``aclose()`` raise before applying the EOF;
* ``applied`` fires exactly when the inner stream received the EOF.

A cancellation *before* the hand-off is arranged by the drill cancelling the caller
before it calls ``send_eof()`` at all -- the underlying stream then never sees EOF.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Generic, TypeVar

from anyio import BrokenResourceError, ClosedResourceError, Event
from anyio.abc import ByteReceiveStream, ByteSendStream, ObjectSendStream

T_Item = TypeVar("T_Item")


class _Watcher:
    def __init__(self, pause_after: bool, fail: bool) -> None:
        self.pause_after_handoff = pause_after
        self.fail_handoff = fail
        self.eof_count = 0
        self.close_count = 0
        self.closed = False
        self.applied = Event()
        self.release = Event()

    async def close(self, close_inner) -> None:
        self.close_count += 1
        if self.closed:
            return
        if self.fail_handoff:
            raise BrokenResourceError

        self.closed = True
        self.eof_count += 1
        await close_inner()
        self.applied.set()

        if self.pause_after_handoff:
            self.pause_after_handoff = False
            await self.release.wait()


@dataclass(eq=False)
class WatchfulObjectSendStream(ObjectSendStream[T_Item], Generic[T_Item]):
    inner: ObjectSendStream[T_Item]
    pause_after_handoff: bool = False
    fail_handoff: bool = False
    eof_count: int = field(init=False, default=0)
    close_count: int = field(init=False, default=0)
    closed: bool = field(init=False, default=False)
    applied: Event | None = None
    release: Event | None = None

    def __post_init__(self) -> None:
        self._watcher = _Watcher(self.pause_after_handoff, self.fail_handoff)
        self.applied = self._watcher.applied
        self.release = self._watcher.release

    async def send(self, item: T_Item) -> None:
        await self.inner.send(item)

    async def aclose(self) -> None:
        await self._watcher.close(self.inner.aclose)
        self.eof_count = self._watcher.eof_count
        self.close_count = self._watcher.close_count
        self.closed = self._watcher.closed


@dataclass(eq=False)
class WatchfulByteSendStream(ByteSendStream):
    inner: ByteSendStream
    pause_after_handoff: bool = False
    fail_handoff: bool = False
    eof_count: int = field(init=False, default=0)
    close_count: int = field(init=False, default=0)
    closed: bool = field(init=False, default=False)
    applied: Event | None = None
    release: Event | None = None

    def __post_init__(self) -> None:
        self._watcher = _Watcher(self.pause_after_handoff, self.fail_handoff)
        self.applied = self._watcher.applied
        self.release = self._watcher.release

    async def send(self, item: bytes) -> None:
        await self.inner.send(item)

    async def aclose(self) -> None:
        await self._watcher.close(self.inner.aclose)
        self.eof_count = self._watcher.eof_count
        self.close_count = self._watcher.close_count
        self.closed = self._watcher.closed


@dataclass(eq=False)
class MemoryByteReceiveStream(ByteReceiveStream):
    """Adapts a memory receive stream to ``ByteReceiveStream.receive(max_bytes)``."""

    inner: object
    closed: bool = field(init=False, default=False)

    async def receive(self, max_bytes: int = 65536) -> bytes:
        if self.closed:
            raise ClosedResourceError

        return await self.inner.receive()  # type: ignore[attr-defined]

    async def aclose(self) -> None:
        self.closed = True
        await self.inner.aclose()  # type: ignore[attr-defined]
