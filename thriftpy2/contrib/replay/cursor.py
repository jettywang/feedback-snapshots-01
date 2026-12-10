"""Fast cursor-based walker for TBinaryProtocol wire bytes.

This is the default parsing engine used by :mod:`thriftpy2.contrib.replay.wire`
when no artificial ``chunk_size`` is requested. It walks the capture with an
integer cursor and :func:`struct.unpack_from`, so the hot batch path avoids
per-read reader object overhead while keeping the exact same error contract
and absolute offsets as the chunk-emulating reader engine.

The walker is IDL-free: it only skips values according to their wire type.
All positions are absolute byte offsets into the original capture; framed
records are scanned inside their declared payload window.
"""

from __future__ import annotations

import struct
from typing import Iterator, Optional

from ...protocol.binary import TYPE_MASK, VERSION_1, VERSION_MASK
from ...thrift import TType
from .errors import MalformedMessageError, ReplayError, TruncatedMessageError
from .model import MessageHeader, ParsedMessage

DEFAULT_MAX_DEPTH = 64

_BIN_TYPES = (TType.STRING, TType.BINARY)
_FIXED_SIZES = {
    TType.BOOL: 1,
    TType.BYTE: 1,
    TType.I16: 2,
    TType.I32: 4,
    TType.I64: 8,
    TType.DOUBLE: 8,
}
_KNOWN_WIRE_TYPES = frozenset(
    set(_FIXED_SIZES) | set(_BIN_TYPES) | {TType.STRUCT, TType.LIST, TType.SET, TType.MAP}
)

_UNPACK_I16 = struct.Struct("!h").unpack_from
_UNPACK_I32 = struct.Struct("!i").unpack_from


def _truncated(limit: int, pos: int, needed: int, what: str) -> TruncatedMessageError:
    return TruncatedMessageError(
        offset=limit,
        needed=needed,
        available=max(0, limit - pos),
        what=what,
    )


def _advance(data: bytes, pos: int, limit: int, size: int, what: str) -> int:
    if pos + size > limit:
        raise _truncated(limit, pos, size, what)
    return pos + size


def _read_i8(data: bytes, pos: int, limit: int, what: str) -> tuple[int, int]:
    if pos + 1 > limit:
        raise _truncated(limit, pos, 1, what)
    return data[pos], pos + 1


def _read_i16(data: bytes, pos: int, limit: int, what: str) -> tuple[int, int]:
    if pos + 2 > limit:
        raise _truncated(limit, pos, 2, what)
    return _UNPACK_I16(data, pos)[0], pos + 2


def _read_i32(data: bytes, pos: int, limit: int, what: str) -> tuple[int, int]:
    if pos + 4 > limit:
        raise _truncated(limit, pos, 4, what)
    return _UNPACK_I32(data, pos)[0], pos + 4


def _check_depth(budget: int, what: str) -> None:
    if budget <= 0:
        raise MalformedMessageError(
            f"maximum nesting depth {DEFAULT_MAX_DEPTH} exceeded while " f"skipping {what}",
            MalformedMessageError.DEPTH_LIMIT,
            None,
        )


def _skip_struct(data: bytes, pos: int, limit: int, budget: int, what: str) -> int:
    _check_depth(budget, what)
    while True:
        field_type, pos = _read_i8(data, pos, limit, "field type")
        if field_type == TType.STOP:
            return pos
        if field_type not in _KNOWN_WIRE_TYPES:
            raise MalformedMessageError(
                f"unknown wire type {field_type} for a struct field",
                MalformedMessageError.INVALID_DATA,
                pos - 1,
            )
        field_id, pos = _read_i16(data, pos, limit, "field id")
        pos = _skip_value(data, pos, limit, field_type, budget - 1, f"{what} field {field_id}")


def _skip_value(data: bytes, pos: int, limit: int, ttype: int, budget: int, what: str) -> int:
    fixed = _FIXED_SIZES.get(ttype)
    if fixed is not None:
        return _advance(data, pos, limit, fixed, what)

    if ttype in _BIN_TYPES:
        size, pos = _read_i32(data, pos, limit, f"{what} length")
        if size < 0:
            raise MalformedMessageError(
                f"negative {what} length {size}", MalformedMessageError.NEGATIVE_SIZE, pos
            )
        return _advance(data, pos, limit, size, f"{what} payload")

    if ttype == TType.STRUCT:
        return _skip_struct(data, pos, limit, budget, what)

    if ttype in (TType.LIST, TType.SET):
        _check_depth(budget, what)
        elem_type, pos = _read_i8(data, pos, limit, f"{what} element type")
        size, pos = _read_i32(data, pos, limit, f"{what} size")
        if size < 0:
            raise MalformedMessageError(
                f"negative {what} size {size}", MalformedMessageError.NEGATIVE_SIZE, pos
            )
        for index in range(size):
            pos = _skip_value(data, pos, limit, elem_type, budget - 1, f"{what}[{index}]")
        return pos

    if ttype == TType.MAP:
        _check_depth(budget, what)
        key_type, pos = _read_i8(data, pos, limit, f"{what} key type")
        val_type, pos = _read_i8(data, pos, limit, f"{what} value type")
        size, pos = _read_i32(data, pos, limit, f"{what} size")
        if size < 0:
            raise MalformedMessageError(
                f"negative {what} size {size}", MalformedMessageError.NEGATIVE_SIZE, pos
            )
        for index in range(size):
            pos = _skip_value(data, pos, limit, key_type, budget - 1, f"{what}[{index}] key")
            pos = _skip_value(data, pos, limit, val_type, budget - 1, f"{what}[{index}] value")
        return pos

    raise MalformedMessageError(
        f"unknown wire type {ttype} while skipping {what}", MalformedMessageError.INVALID_DATA, pos
    )


def _scan_message(
    data: bytes,
    start: int,
    limit: int,
    *,
    strict_read: bool,
    framed: bool,
    index: Optional[int],
    frame_start: Optional[int],
) -> ParsedMessage:
    pos = start
    header: Optional[MessageHeader] = None
    try:
        size_or_version, pos = _read_i32(data, pos, limit, "message header")
        if size_or_version < 0:
            version = size_or_version & VERSION_MASK
            if version != VERSION_1:
                raise MalformedMessageError(
                    f"bad protocol version {size_or_version:#x} in message " f"header",
                    MalformedMessageError.BAD_VERSION,
                    pos - 4,
                )
            name_len, pos = _read_i32(data, pos, limit, "method name length")
            if name_len < 0:
                raise MalformedMessageError(
                    f"negative method name length {name_len}",
                    MalformedMessageError.NEGATIVE_SIZE,
                    pos,
                )
            if pos + name_len > limit:
                raise _truncated(limit, pos, name_len, "method name payload")
            raw_name = data[pos : pos + name_len]
            pos += name_len
            message_type = size_or_version & TYPE_MASK
        else:
            if strict_read:
                raise MalformedMessageError(
                    "missing protocol version header (non-strict binary "
                    "encoding rejected by strict_read)",
                    MalformedMessageError.BAD_VERSION,
                    pos - 4,
                )
            name_len = size_or_version
            if pos + name_len > limit:
                raise _truncated(limit, pos, name_len, "method name payload")
            raw_name = data[pos : pos + name_len]
            pos += name_len
            message_type, pos = _read_i8(data, pos, limit, "message type")

        try:
            name = raw_name.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise MalformedMessageError(
                f"method name is not valid utf-8: {exc}", MalformedMessageError.INVALID_DATA, pos
            ) from exc

        # Identity up to the name is known even if the sequence id tail is
        # missing; keep it on the error so the request stays attributable.
        header = MessageHeader.from_wire_name(name, message_type, None)
        seqid, pos = _read_i32(data, pos, limit, "sequence id")
        header = MessageHeader.from_wire_name(name, message_type, seqid)
        end = _skip_struct(data, pos, limit, DEFAULT_MAX_DEPTH, "struct")
    except ReplayError as error:
        error.header = header
        if error.message_index is None and index is not None:
            error.message_index = index
        if error.message_start is None:
            error.message_start = start
        if error.frame_start is None and frame_start is not None:
            error.frame_start = frame_start
        raise

    return ParsedMessage(
        name=header.name,
        service=header.service,
        method=header.method,
        message_type=header.message_type,
        seqid=header.seqid,
        start=start,
        end=end,
        framed=framed,
        header=header,
    )


def parse_message_fast(data, *, strict_read: bool = True, framed: bool = False) -> ParsedMessage:
    """Parse one message with the fast cursor engine."""
    raw = bytes(data)
    if not framed:
        return _scan_message(
            raw, 0, len(raw), strict_read=strict_read, framed=False, index=None, frame_start=None
        )

    if len(raw) < 4:
        raise TruncatedMessageError(
            offset=len(raw), needed=4, available=len(raw), what="frame length"
        )
    frame_length = _UNPACK_I32(raw, 0)[0]
    if frame_length < 0:
        raise MalformedMessageError(
            f"negative frame length {frame_length}", MalformedMessageError.NEGATIVE_SIZE, 0
        )
    payload_start = 4
    payload_limit = min(payload_start + frame_length, len(raw))
    return _scan_message(
        raw,
        payload_start,
        payload_limit,
        strict_read=strict_read,
        framed=True,
        index=None,
        frame_start=0,
    )


def iter_stream_fast(
    data, *, framed: bool = False, strict_read: bool = True
) -> Iterator[tuple[Optional[ParsedMessage], Optional[ReplayError]]]:
    """Yield ``(message, error)`` for a stream using the cursor engine."""
    raw = bytes(data)
    index = 0

    if not framed:
        pos = 0
        while pos < len(raw):
            try:
                message = _scan_message(
                    raw,
                    pos,
                    len(raw),
                    strict_read=strict_read,
                    framed=False,
                    index=index,
                    frame_start=None,
                )
            except ReplayError as error:
                yield None, error
                return
            yield message, None
            pos = message.end
            index += 1
        return

    offset = 0
    while offset + 4 <= len(raw):
        frame_start = offset
        frame_length = _UNPACK_I32(raw, offset)[0]
        offset += 4
        if frame_length < 0:
            yield (
                None,
                MalformedMessageError(
                    f"negative frame length {frame_length}",
                    MalformedMessageError.NEGATIVE_SIZE,
                    frame_start,
                    message_index=index,
                    message_start=frame_start,
                    frame_start=frame_start,
                ),
            )
            return

        payload_limit = min(offset + frame_length, len(raw))
        try:
            message = _scan_message(
                raw,
                offset,
                payload_limit,
                strict_read=strict_read,
                framed=True,
                index=index,
                frame_start=frame_start,
            )
        except ReplayError as error:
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
