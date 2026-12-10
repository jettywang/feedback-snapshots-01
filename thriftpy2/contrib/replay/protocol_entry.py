"""Replay through thriftpy2's own binary parsing entry.

The primary scanner in :mod:`thriftpy2.contrib.replay.wire` is a compact,
allocation-light wire walker used by the batch report. This module provides a
second, deliberately faithful path: it feeds captures to the library's real
:class:`thriftpy2.protocol.binary.TBinaryProtocol` (the pure-Python module
anchored by the task) and to :func:`thriftpy2.protocol.binary.skip`, i.e. the
same ``read_message_begin`` + struct-skipping entry the online multiplexed
processor uses.

Raw ``struct.error`` / short reads and ``TProtocolException`` failures are
translated into the package's dedicated located errors so callers get the same
classification contract from either engine.
"""

from __future__ import annotations

import struct
from typing import Iterator, Optional

from ...protocol.binary import (
    DEFAULT_MAX_DEPTH,
    TBinaryProtocol,
    skip as binary_skip,
)
from ...protocol.exc import TProtocolException
from ...thrift import TType
from ...transport.base import TTransportBase
from .errors import MalformedMessageError, ReplayError, TruncatedMessageError
from .model import MessageHeader, ParsedMessage

__all__ = ["CaptureTransport", "iter_stream_via_protocol", "parse_message_with_protocol"]


class _ShortRead(Exception):
    def __init__(self, needed: int, available: int, offset: int):
        self.needed = needed
        self.available = available
        self.offset = offset
        super().__init__(f"short read: wanted {needed}, got {available} at " f"byte {offset}")


class CaptureTransport(TTransportBase):
    """In-memory transport with exact-read semantics and absolute positions.

    Unlike :class:`thriftpy2.transport.memory.TMemoryBuffer`, a logical
    ``read(n)`` that cannot be satisfied from the capture raises
    :class:`_ShortRead` instead of returning a short buffer that later makes
    :mod:`struct` raise an opaque error.
    """

    def __init__(self, data: bytes, *, base: int = 0, length: Optional[int] = None):
        self._data = bytes(data)
        self._base = base
        self._pos = 0
        self._length = len(self._data) - base if length is None else length

    def is_open(self) -> bool:
        return True

    def open(self) -> None:
        pass

    def close(self) -> None:
        pass

    def tell(self) -> int:
        return self._base + self._pos

    def read(self, sz: int) -> bytes:
        if sz < 0:
            raise MalformedMessageError(
                f"negative read length {sz}", MalformedMessageError.NEGATIVE_SIZE, self.tell()
            )
        start = self._pos
        end = min(start + sz, self._length, len(self._data) - self._base)
        chunk = self._data[self._base + start : self._base + end]
        self._pos += len(chunk)
        if len(chunk) < sz:
            raise _ShortRead(sz, len(chunk), self.tell())
        return chunk

    def write(self, buf) -> None:  # pragma: no cover - read-only replay
        raise NotImplementedError("replay transport is read-only")

    def flush(self) -> None:
        pass


def _translate(
    error: Exception, *, index: Optional[int], message_start: Optional[int]
) -> ReplayError:
    if isinstance(error, _ShortRead):
        return TruncatedMessageError(
            offset=error.offset,
            needed=error.needed,
            available=error.available,
            what="binary protocol read",
            message_index=index,
            message_start=message_start,
        )
    if isinstance(error, TProtocolException):
        kind = {
            TProtocolException.BAD_VERSION: MalformedMessageError.BAD_VERSION,
            TProtocolException.NEGATIVE_SIZE: MalformedMessageError.NEGATIVE_SIZE,
            TProtocolException.SIZE_LIMIT: MalformedMessageError.SIZE_LIMIT,
            TProtocolException.INVALID_DATA: MalformedMessageError.INVALID_DATA,
        }.get(error.type, MalformedMessageError.INVALID_DATA)
        return MalformedMessageError(
            error.message or str(error),
            kind,
            None,
            message_index=index,
            message_start=message_start,
        )
    if isinstance(error, struct.error):
        return TruncatedMessageError(
            offset=-1,
            needed=0,
            available=0,
            what="binary protocol struct unpack",
            message_index=index,
            message_start=message_start,
        )
    return MalformedMessageError(
        str(error),
        MalformedMessageError.INVALID_DATA,
        None,
        message_index=index,
        message_start=message_start,
    )


def _parse_one_via_protocol(
    trans: CaptureTransport, strict_read: bool, framed: bool, index: int
) -> ParsedMessage:
    start = trans.tell()
    proto = TBinaryProtocol(trans, strict_read=strict_read)
    header: Optional[MessageHeader] = None
    try:
        name, message_type, seqid = proto.read_message_begin()
        header = MessageHeader.from_wire_name(name, message_type, seqid)
        # Walk the request/response args struct with the library's own skip,
        # which understands every binary wire type and nesting budget.
        binary_skip(trans, TType.STRUCT, DEFAULT_MAX_DEPTH)
    except ReplayError as error:
        if header is not None:
            error.header = header
        raise
    except Exception as error:  # noqa: BLE001 - translated to replay errors
        translated = _translate(error, index=index, message_start=start)
        if header is not None:
            translated.header = header
        if isinstance(translated, TruncatedMessageError) and translated.offset == -1:
            translated.offset = trans.tell()
        raise translated from error

    end = trans.tell()
    return ParsedMessage(
        name=name,
        service=header.service,
        method=header.method,
        message_type=message_type,
        seqid=seqid,
        start=start,
        end=end,
        framed=framed,
        header=header,
    )


def iter_stream_via_protocol(
    data: bytes, *, framed: bool = False, strict_read: bool = True
) -> Iterator[tuple[Optional[ParsedMessage], Optional[ReplayError]]]:
    """Yield ``(message, error)`` using thriftpy2's real binary entry."""
    raw = bytes(data)
    if not framed:
        trans = CaptureTransport(raw)
        index = 0
        while trans._pos < trans._length:  # noqa: SLF001
            try:
                message = _parse_one_via_protocol(trans, strict_read, False, index)
            except ReplayError as error:
                yield None, error
                return
            yield message, None
            index += 1
        return

    offset = 0
    index = 0
    while offset + 4 <= len(raw):
        frame_length = struct.unpack("!i", raw[offset : offset + 4])[0]
        frame_start = offset
        offset += 4
        if frame_length < 0:
            yield (
                None,
                MalformedMessageError(
                    f"negative frame length {frame_length}",
                    MalformedMessageError.NEGATIVE_SIZE,
                    offset - 4,
                    message_index=index,
                    message_start=frame_start,
                    frame_start=frame_start,
                ),
            )
            return
        payload_end = min(offset + frame_length, len(raw))
        trans = CaptureTransport(raw, base=offset, length=payload_end - offset)
        try:
            message = _parse_one_via_protocol(trans, strict_read, True, index)
        except ReplayError as error:
            error.message_index = index
            if error.message_start is None:
                error.message_start = offset
            error.frame_start = frame_start
            yield None, error
        else:
            yield message, None
        offset += frame_length
        index += 1
        if offset >= len(raw):
            break

    if offset < len(raw):
        yield (
            None,
            TruncatedMessageError(
                offset=len(raw),
                needed=4,
                available=len(raw) - offset,
                what="frame length",
                message_index=index,
                message_start=offset,
            ),
        )


def parse_message_with_protocol(
    data: bytes, *, strict_read: bool = True, framed: bool = False
) -> ParsedMessage:
    """Parse one message through the real ``TBinaryProtocol`` entry."""
    for message, error in iter_stream_via_protocol(data, framed=framed, strict_read=strict_read):
        if error is not None:
            raise error
        return message
    raise TruncatedMessageError(0, 1, 0, "empty capture")
