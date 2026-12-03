from __future__ import annotations

__all__ = (
    "MultiListener",
    "StapledByteStream",
    "StapledObjectStream",
)

from collections.abc import Callable, Mapping, Sequence
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from typing import Any, Generic, TypeVar

from .. import CancelScope, ClosedResourceError, Lock, get_cancelled_exc_class
from ..abc import (
    ByteReceiveStream,
    ByteSendStream,
    ByteStream,
    Listener,
    ObjectReceiveStream,
    ObjectSendStream,
    ObjectStream,
    TaskGroup,
)
from ..lowlevel import checkpoint_if_cancelled

T_Item = TypeVar("T_Item")
T_Stream = TypeVar("T_Stream")


@dataclass(eq=False)
class StapledByteStream(ByteStream):
    """
    Combines two byte streams into a single, bidirectional byte stream.

    Extra attributes will be provided from both streams, with the receive stream
    providing the values in case of a conflict.

    :param ByteSendStream send_stream: the sending byte stream
    :param ByteReceiveStream receive_stream: the receiving byte stream
    """

    send_stream: ByteSendStream
    receive_stream: ByteReceiveStream
    _send_eof_lock: Lock = field(init=False, default_factory=Lock, repr=False)
    _send_eof_error: BaseException | None = field(init=False, default=None, repr=False)
    _closed: bool = field(init=False, default=False, repr=False)
    #: ``True`` once the end-of-file indication has reached the send stream. A
    #: ``send_eof()`` call cancelled before the indication is handed over leaves this
    #: ``False``, so a later call still delivers it.
    send_eof_delivered: bool = field(init=False, default=False)

    async def receive(self, max_bytes: int = 65536) -> bytes:
        if max_bytes < 1:
            raise ValueError("max_bytes must be a positive integer")

        return await self.receive_stream.receive(max_bytes)

    async def send(self, item: bytes) -> None:
        await self.send_stream.send(item)

    async def send_eof(self) -> None:
        """
        Send an end-of-file indication to the peer, leaving the receive half open.

        The indication reaches the send stream at most once. A cancellation that
        arrives before the hand-off begins leaves the indication unsent, so a later
        call still delivers it; a cancellation that arrives during the hand-off is
        deferred until the indication has been handed over, so later calls neither
        repeat it nor fail. Queued items remain available from :meth:`receive` in
        either case, and :meth:`aclose` stays an independent, full close.

        :raises ~anyio.ClosedResourceError: if the send stream has been explicitly
            closed
        :raises ~anyio.BrokenResourceError: if the send stream has been rendered
            unusable due to external causes

        """
        if self._closed:
            raise ClosedResourceError

        await checkpoint_if_cancelled()
        self._raise_send_eof_error()
        if self.send_eof_delivered:
            return

        async with self._send_eof_lock:
            if self._closed:
                raise ClosedResourceError

            self._raise_send_eof_error()
            if not self.send_eof_delivered:
                # Only the hand-off itself is shielded: a cancellation that arrives
                # while waiting for the lock must stay able to leave the indication
                # undelivered and retryable
                with CancelScope(shield=True):
                    try:
                        await self.send_stream.aclose()
                    except BaseException as exc:
                        if not isinstance(exc, get_cancelled_exc_class()):
                            self._send_eof_error = exc

                        raise
                    else:
                        self.send_eof_delivered = True

        # Let a cancellation that arrived while the hand-off was shielded reach the
        # caller, without disturbing what was already delivered
        await checkpoint_if_cancelled()

    def _raise_send_eof_error(self) -> None:
        if self._send_eof_error is not None:
            raise self._send_eof_error

    async def aclose(self) -> None:
        if self._closed:
            return

        self._closed = True
        try:
            await self.send_stream.aclose()
        finally:
            # The receive half is still closed even if closing the send half failed,
            # so a full close never leaves one side behind
            await self.receive_stream.aclose()

    @property
    def extra_attributes(self) -> Mapping[Any, Callable[[], Any]]:
        return {
            **self.send_stream.extra_attributes,
            **self.receive_stream.extra_attributes,
        }


@dataclass(eq=False)
class StapledObjectStream(ObjectStream[T_Item], Generic[T_Item]):
    """
    Combines two object streams into a single, bidirectional object stream.

    Extra attributes will be provided from both streams, with the receive stream
    providing the values in case of a conflict.

    :param ObjectSendStream send_stream: the sending object stream
    :param ObjectReceiveStream receive_stream: the receiving object stream
    """

    send_stream: ObjectSendStream[T_Item]
    receive_stream: ObjectReceiveStream[T_Item]
    _send_eof_lock: Lock = field(init=False, default_factory=Lock, repr=False)
    _send_eof_error: BaseException | None = field(init=False, default=None, repr=False)
    _closed: bool = field(init=False, default=False, repr=False)
    #: ``True`` once the end-of-file indication has reached the send stream. A
    #: ``send_eof()`` call cancelled before the indication is handed over leaves this
    #: ``False``, so a later call still delivers it.
    send_eof_delivered: bool = field(init=False, default=False)

    async def receive(self) -> T_Item:
        return await self.receive_stream.receive()

    async def send(self, item: T_Item) -> None:
        await self.send_stream.send(item)

    def send_nowait(self, item: T_Item) -> None:
        try:
            send_nowait = self.send_stream.send_nowait  # type: ignore[attr-defined]
        except AttributeError as exc:
            raise NotImplementedError(
                f"'send_nowait' method not implemented in {type(self.send_stream)}"
            ) from exc

        send_nowait(item)

    async def send_eof(self) -> None:
        """
        Send an end-of-file indication to the peer, leaving the receive half open.

        The indication reaches the send stream at most once. A cancellation that
        arrives before the hand-off begins leaves the indication unsent, so a later
        call still delivers it; a cancellation that arrives during the hand-off is
        deferred until the indication has been handed over, so later calls neither
        repeat it nor fail. Queued items remain available from :meth:`receive` in
        either case, and :meth:`aclose` stays an independent, full close.

        :raises ~anyio.ClosedResourceError: if the send stream has been explicitly
            closed
        :raises ~anyio.BrokenResourceError: if the send stream has been rendered
            unusable due to external causes

        """
        if self._closed:
            raise ClosedResourceError

        await checkpoint_if_cancelled()
        self._raise_send_eof_error()
        if self.send_eof_delivered:
            return

        async with self._send_eof_lock:
            if self._closed:
                raise ClosedResourceError

            self._raise_send_eof_error()
            if not self.send_eof_delivered:
                # Only the hand-off itself is shielded: a cancellation that arrives
                # while waiting for the lock must stay able to leave the indication
                # undelivered and retryable
                with CancelScope(shield=True):
                    try:
                        await self.send_stream.aclose()
                    except BaseException as exc:
                        if not isinstance(exc, get_cancelled_exc_class()):
                            self._send_eof_error = exc

                        raise
                    else:
                        self.send_eof_delivered = True

        # Let a cancellation that arrived while the hand-off was shielded reach the
        # caller, without disturbing what was already delivered
        await checkpoint_if_cancelled()

    def _raise_send_eof_error(self) -> None:
        if self._send_eof_error is not None:
            raise self._send_eof_error

    async def aclose(self) -> None:
        if self._closed:
            return

        self._closed = True
        try:
            await self.send_stream.aclose()
        finally:
            # The receive half is still closed even if closing the send half failed,
            # so a full close never leaves one side behind
            await self.receive_stream.aclose()

    @property
    def extra_attributes(self) -> Mapping[Any, Callable[[], Any]]:
        return {
            **self.send_stream.extra_attributes,
            **self.receive_stream.extra_attributes,
        }


@dataclass(eq=False)
class MultiListener(Listener[T_Stream], Generic[T_Stream]):
    """
    Combines multiple listeners into one, serving connections from all of them at once.

    Any MultiListeners in the given collection of listeners will have their listeners
    moved into this one.

    Extra attributes are provided from each listener, with each successive listener
    overriding any conflicting attributes from the previous one.

    :param listeners: listeners to serve
    :type listeners: Sequence[Listener[T_Stream]]
    """

    listeners: Sequence[Listener[T_Stream]]

    def __post_init__(self) -> None:
        listeners: list[Listener[T_Stream]] = []
        for listener in self.listeners:
            if isinstance(listener, MultiListener):
                listeners.extend(listener.listeners)
                del listener.listeners[:]  # type: ignore[attr-defined]
            else:
                listeners.append(listener)

        self.listeners = listeners

    async def serve(
        self, handler: Callable[[T_Stream], Any], task_group: TaskGroup | None = None
    ) -> None:
        from .. import create_task_group

        async with create_task_group() as tg:
            for listener in self.listeners:
                tg.start_soon(listener.serve, handler, task_group)

    async def aclose(self) -> None:
        async with AsyncExitStack() as stack:
            for listener in reversed(self.listeners):
                stack.push_async_callback(listener.aclose)

    @property
    def extra_attributes(self) -> Mapping[Any, Callable[[], Any]]:
        attributes: dict = {}
        for listener in self.listeners:
            attributes.update(listener.extra_attributes)

        return attributes
