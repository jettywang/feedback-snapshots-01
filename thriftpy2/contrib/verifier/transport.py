"""Per-record transport used by the offline Compact verifier.

Every verification request owns one of these transports.  The transport
holds the bytes of exactly one recording, so a request that ends (for any
reason) can never leave buffered bytes behind for another request to pick
up.  Reads are cancellation aware: an optional ``is_cancelled`` callback is
polled on every read and turns the read into a ``ReadCancelled`` instead of
returning bytes.
"""

from __future__ import annotations

from collections.abc import Callable

from ...transport.base import TTransportBase, TTransportException


class ReadCancelled(TTransportException):
    """Raised when a verifier read is cancelled mid-message."""

    def __init__(self) -> None:
        super().__init__(TTransportException.UNKNOWN,
                         "Compact record read was cancelled")


class RecordTransport(TTransportBase):
    """Read-only transport backed by an immutable, request-local buffer."""

    def __init__(self, data: bytes,
                 is_cancelled: Callable[[], bool] | None = None,
                 on_read: Callable[[int], None] | None = None) -> None:
        self._buffer = data
        self._pos = 0
        self._is_cancelled = is_cancelled
        self._on_read = on_read
        self._cancelled = False
        self._closed = False

    def is_open(self) -> bool:
        return not self._closed

    def open(self) -> None:
        pass

    def close(self) -> None:
        # Drop the reference promptly so finished requests retain no data.
        self._buffer = b""
        self._closed = True

    def _check_cancelled(self) -> None:
        if self._cancelled:
            raise ReadCancelled()
        if self._is_cancelled is not None and self._is_cancelled():
            self._cancelled = True
            raise ReadCancelled()

    def _read(self, sz: int) -> bytes:
        self._check_cancelled()
        if self._pos >= len(self._buffer):
            raise TTransportException(
                TTransportException.END_OF_FILE,
                "End of file reading from Compact record")
        chunk = self._buffer[self._pos:self._pos + sz]
        self._pos += len(chunk)
        if self._on_read is not None:
            self._on_read(self._pos)
        return chunk

    @property
    def consumed(self) -> int:
        """Number of buffer bytes the protocol has already read."""
        return self._pos

    @property
    def remaining(self) -> int:
        """Bytes still buffered after the current read position."""
        return max(len(self._buffer) - self._pos, 0)

    @property
    def cancelled(self) -> bool:
        return self._cancelled
