"""Bounded outstanding windows and broker-tag bookkeeping.

A publisher that fires messages at a blocked broker keeps accumulating
unconfirmed content unless the client applies back-pressure. ``BoundedWindow``
is that back-pressure: a publish reserves one slot with its encoded size and
the broker confirmation releases it. The cap is chosen so the retained pending
footprint of one publisher process stays far below the 12 MiB acceptance
limit.

``PendingRegistry`` maps the per-channel delivery tags Pika reports through
``on_publish`` and the confirm callback back to the business message id.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass

#: Hard acceptance ceiling for accounted pending content of one process.
PENDING_MEMORY_LIMIT_BYTES = 12 * 1024 * 1024

#: Per-message framing/property overhead charged on top of the body.
MSG_OVERHEAD_BYTES = 256

#: Default per-side caps. At the scenario body size (a few hundred bytes) the
#: message cap binds first and holds the pending payload under ~0.5 MiB.
DEFAULT_MAX_MESSAGES = 512
DEFAULT_MAX_BYTES = 4 * 1024 * 1024


@dataclass(frozen=True)
class PendingItem:
    """One publish awaiting its broker confirmation."""

    msg_id: str
    tag: int
    charged_bytes: int
    enqueued_mono: float
    epoch: int
    peer: int


class BoundedWindow:
    """Counting semaphore with a byte budget and peak accounting."""

    def __init__(
        self,
        max_messages: int = DEFAULT_MAX_MESSAGES,
        max_bytes: int = DEFAULT_MAX_BYTES,
    ) -> None:
        if max_messages <= 0 or max_bytes <= 0:
            raise ValueError('window limits must be positive')
        self._max_messages = max_messages
        self._max_bytes = max_bytes
        self._cond = threading.Condition()
        self._outstanding_messages = 0
        self._outstanding_bytes = 0
        self.peak_messages = 0
        self.peak_bytes = 0
        self._closed = False

    def acquire(self, charged_bytes: int, timeout: float | None = None) -> None:
        """Reserve a slot, blocking while the message or byte cap is reached."""
        deadline = None if timeout is None else time.monotonic() + timeout
        with self._cond:
            while True:
                if self._closed:
                    raise RuntimeError('bounded window is closed')
                if (self._outstanding_messages < self._max_messages and
                        self._outstanding_bytes + charged_bytes
                        <= self._max_bytes):
                    break
                remaining = None
                if deadline is not None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError('outstanding window is full')
                self._cond.wait(remaining)
            self._outstanding_messages += 1
            self._outstanding_bytes += charged_bytes
            if self._outstanding_messages > self.peak_messages:
                self.peak_messages = self._outstanding_messages
            if self._outstanding_bytes > self.peak_bytes:
                self.peak_bytes = self._outstanding_bytes

    def release(self, messages: int = 1, bytes_: int = 0) -> None:
        """Release slots after one or more confirms."""
        with self._cond:
            self._outstanding_messages = max(
                0, self._outstanding_messages - messages)
            self._outstanding_bytes = max(0, self._outstanding_bytes - bytes_)
            self._cond.notify_all()

    def close(self) -> None:
        with self._cond:
            self._closed = True
            self._cond.notify_all()

    @property
    def depth(self) -> int:
        with self._cond:
            return self._outstanding_messages

    @property
    def pending_bytes(self) -> int:
        with self._cond:
            return self._outstanding_bytes

    def snapshot(self) -> dict[str, int]:
        with self._cond:
            return {
                'outstanding_messages': self._outstanding_messages,
                'outstanding_bytes': self._outstanding_bytes,
                'peak_messages': self.peak_messages,
                'peak_bytes': self.peak_bytes,
            }


class PendingRegistry:
    """Tag to ``PendingItem`` mapping for one side's confirm channel."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._by_tag: dict[int, PendingItem] = {}

    def remember(self, item: PendingItem) -> None:
        with self._lock:
            self._by_tag[item.tag] = item

    def resolve(self, tag: int, multiple: bool) -> list[PendingItem]:
        """Return and remove the items confirmed by an ack/nack frame.

        A ``multiple`` confirmation settles every tag up to and including
        ``tag``, matching AMQP semantics.
        """
        with self._lock:
            if multiple:
                items = [
                    item for settled_tag, item in self._by_tag.items()
                    if settled_tag <= tag
                ]
                for item in items:
                    del self._by_tag[item.tag]
                items.sort(key=lambda item: item.tag)
                return items
            item = self._by_tag.pop(tag, None)
            return [item] if item is not None else []

    def discard_all(self) -> list[PendingItem]:
        """Drop every pending item after the connection died."""
        with self._lock:
            items = sorted(self._by_tag.values(), key=lambda item: item.tag)
            self._by_tag.clear()
            return items

    def depth(self) -> int:
        with self._lock:
            return len(self._by_tag)

    def pending_bytes(self) -> int:
        with self._lock:
            return sum(item.charged_bytes for item in self._by_tag.values())
