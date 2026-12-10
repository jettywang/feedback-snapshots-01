"""Dedicated errors for offline Thrift binary replay.

The replay report has to keep two failure modes apart that the online
processor used to conflate:

* a capture whose bytes simply end before the message body is complete
  (``TruncatedMessageError``), which must never be classified as a call to a
  retired service;
* a capture whose bytes are present but cannot be a valid Thrift binary
  message (``MalformedMessageError``), such as a bad version or an unknown
  wire type.

Every error carries absolute byte offsets into the scanned capture so the
report can point at the exact message and the exact position of the failure.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Optional

if TYPE_CHECKING:  # pragma: no cover
    from .model import MessageHeader


class ReplayError(Exception):
    """Base class for every error raised while replaying a capture."""


class TruncatedMessageError(ReplayError):
    """A captured message ends before its full content was read.

    ``offset`` is the absolute byte position at which the reader ran out of
    bytes (the position of the next expected byte). ``needed`` and
    ``available`` describe the logical read that failed and ``what`` names
    the Thrift element being read (for example ``"field type"`` or
    ``"field 3 payload"``).

    When the message header was already decoded, ``header`` preserves the
    original service, method, message type and sequence id so request
    identity is not lost together with the missing tail.
    """

    def __init__(
        self,
        offset: int,
        needed: int,
        available: int,
        what: str,
        *,
        message_index: Optional[int] = None,
        message_start: Optional[int] = None,
        frame_start: Optional[int] = None,
        header: "Optional[MessageHeader]" = None,
    ) -> None:
        self.offset = offset
        self.needed = needed
        self.available = available
        self.what = what
        self.message_index = message_index
        self.message_start = message_start
        self.frame_start = frame_start
        self.header = header
        super().__init__(str(self))

    def __str__(self) -> str:
        location = f"at byte {self.offset}"
        if self.message_index is not None:
            location = (
                f"in message {self.message_index}"
                + (
                    f" (starts at byte {self.message_start})"
                    if self.message_start is not None
                    else ""
                )
                + f" {location}"
            )
        return (
            f"truncated Thrift message {location}: needed {self.needed} "
            f"byte(s) for {self.what}, only {self.available} available"
        )


class MalformedMessageError(ReplayError):
    """A capture that cannot be interpreted as a valid binary message."""

    UNKNOWN = 0
    INVALID_DATA = 1
    NEGATIVE_SIZE = 2
    SIZE_LIMIT = 3
    BAD_VERSION = 4
    DEPTH_LIMIT = 5

    def __init__(
        self,
        message: str,
        type: int = INVALID_DATA,
        offset: Optional[int] = None,
        *,
        message_index: Optional[int] = None,
        message_start: Optional[int] = None,
        frame_start: Optional[int] = None,
        header: "Optional[MessageHeader]" = None,
    ) -> None:
        self.type = type
        self.offset = offset
        self.message_index = message_index
        self.message_start = message_start
        self.frame_start = frame_start
        self.header = header
        self.message = message
        super().__init__(message)

    def __str__(self) -> str:
        if self.offset is None:
            return self.message
        return f"{self.message} (at byte {self.offset})"
