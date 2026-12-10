"""Wire scanners for captured TBinaryProtocol messages.

Two engines share one error contract and one offset convention:

* :mod:`thriftpy2.contrib.replay.cursor` is the default fast cursor walker
  used by ``parse_message``/``iter_stream``; it scans logical bytes with an
  integer cursor and ``struct.unpack_from``.
* :class:`_WireReader` is the position-tracked reader engine used when
  ``chunk_size`` asks for emulated fragmented physical reads. Its logical
  result (identity, completeness and failure offset) is identical to the
  cursor engine; the test suite cross-checks both across chunk sizes.

Both walk the raw binary wire format without an IDL: offline replay has no
IDL and no live registry, and skipping only needs the wire type of every
value, exactly like :func:`thriftpy2.protocol.binary.skip`.

Two capture layouts are supported:

* raw concatenated binary messages (``framed=False``);
* framed records, each prefixed by a signed i32 frame length
  (``framed=True``), matching ``TFramedTransport``.
"""

from __future__ import annotations

from typing import Iterator, Optional

from ...protocol.binary import (
    TYPE_MASK,
    VERSION_1,
    VERSION_MASK,
    unpack_i8,
    unpack_i16,
    unpack_i32,
)
from ...thrift import TType
from .cursor import iter_stream_fast, parse_message_fast
from .errors import MalformedMessageError, ReplayError, TruncatedMessageError
from .model import MessageHeader, ParsedMessage

# Same nesting guard as the online protocol implementation.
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

# Wire types that carry a value the scanner can skip without an IDL.
_KNOWN_WIRE_TYPES = frozenset(
    set(_FIXED_SIZES) | set(_BIN_TYPES) | {TType.STRUCT, TType.LIST, TType.SET, TType.MAP}
)


class _WireReader:
    """Byte reader over a window ``[lo, lo + length)`` of a shared buffer.

    ``_pos`` is relative to the window start; ``_base`` is the absolute
    offset of the window start in the original capture and is used for all
    reported positions. ``chunk_size`` only limits how many bytes a single
    physical step advances; it never changes the bytes returned by a logical
    ``read(n)``.
    """

    __slots__ = ("_data", "_lo", "_length", "_pos", "_base", "_chunk")

    def __init__(self, data, chunk_size=None, base=0, lo=0, length=None):
        self._data = data
        self._lo = lo
        self._length = (len(data) - lo) if length is None else length
        self._pos = 0
        self._base = base
        self._chunk = chunk_size

    @property
    def offset(self) -> int:
        return self._base + self._pos

    def tell(self) -> int:
        """Absolute position of the next byte to read."""
        return self.offset

    def at_eof(self) -> bool:
        return self._pos >= self._length

    def remaining(self) -> int:
        return max(0, self._length - self._pos)

    def sub_window(self, length: int) -> "_WireReader":
        # The declared boundary is honoured even when the capture is shorter:
        # reads past the real end surface as a truncated frame instead of
        # silently spilling into whatever follows in the shared buffer.
        return _WireReader(
            self._data,
            chunk_size=self._chunk,
            base=self.offset,
            lo=self._lo + self._pos,
            length=length,
        )

    def advance(self, length: int) -> None:
        """Move the outer window past a framed payload already scanned."""
        self._pos += length

    def read(self, n: int, what: str) -> bytes:
        if n < 0:
            raise MalformedMessageError(
                f"negative read length {n} for {what}",
                MalformedMessageError.NEGATIVE_SIZE,
                self.offset,
            )
        if n == 0:
            return b""

        start = self._pos
        window_left = self._length - start
        data_left = len(self._data) - self._lo - start
        available = min(window_left, data_left)

        # Fast path for the normal (non-fragmented) scan: one bounded slice.
        if self._chunk is None:
            if n > available:
                raise TruncatedMessageError(
                    offset=self._base + start + max(available, 0),
                    needed=n,
                    available=max(available, 0),
                    what=what,
                )
            self._pos = start + n
            lo = self._lo
            return self._data[lo + start : lo + start + n]

        # Fragmented path: advance in physical steps bounded by chunk_size.
        delivered = 0
        while delivered < n:
            if self._pos >= self._length or data_left <= 0:
                raise TruncatedMessageError(
                    offset=self._base + min(self._length, self._pos),
                    needed=n,
                    available=self._pos - start,
                    what=what,
                )
            step = min(n - delivered, self._chunk, self._length - self._pos, data_left)
            self._pos += step
            data_left -= step
            delivered += step

        lo = self._lo
        return self._data[lo + start : lo + self._pos]

    def read_i8(self, what: str) -> int:
        return unpack_i8(self.read(1, what))

    def read_i16(self, what: str) -> int:
        return unpack_i16(self.read(2, what))

    def read_i32(self, what: str) -> int:
        return unpack_i32(self.read(4, what))


def _check_depth(budget: int, what: str) -> None:
    if budget <= 0:
        raise MalformedMessageError(
            f"maximum nesting depth {DEFAULT_MAX_DEPTH} exceeded while " f"skipping {what}",
            MalformedMessageError.DEPTH_LIMIT,
            None,
        )


def _read_length_prefixed(reader: _WireReader, what: str) -> bytes:
    size = reader.read_i32(what + " length")
    if size < 0:
        raise MalformedMessageError(
            f"negative {what} length {size}",
            MalformedMessageError.NEGATIVE_SIZE,
            reader.offset,
        )
    return reader.read(size, what + " payload")


def _skip_value(reader: _WireReader, ttype: int, budget: int, what: str) -> None:
    fixed = _FIXED_SIZES.get(ttype)
    if fixed is not None:
        reader.read(fixed, what)
        return

    if ttype in _BIN_TYPES:
        _read_length_prefixed(reader, what)
        return

    if ttype == TType.STRUCT:
        _scan_struct(reader, budget, what)
        return

    if ttype in (TType.LIST, TType.SET):
        _check_depth(budget, what)
        elem_type = reader.read_i8(what + " element type")
        size = reader.read_i32(what + " size")
        if size < 0:
            raise MalformedMessageError(
                f"negative {what} size {size}",
                MalformedMessageError.NEGATIVE_SIZE,
                reader.offset,
            )
        for index in range(size):
            _skip_value(reader, elem_type, budget - 1, f"{what}[{index}]")
        return

    if ttype == TType.MAP:
        _check_depth(budget, what)
        key_type = reader.read_i8(what + " key type")
        val_type = reader.read_i8(what + " value type")
        size = reader.read_i32(what + " size")
        if size < 0:
            raise MalformedMessageError(
                f"negative {what} size {size}",
                MalformedMessageError.NEGATIVE_SIZE,
                reader.offset,
            )
        for index in range(size):
            _skip_value(reader, key_type, budget - 1, f"{what}[{index}] key")
            _skip_value(reader, val_type, budget - 1, f"{what}[{index}] value")
        return

    raise MalformedMessageError(
        f"unknown wire type {ttype} while skipping {what}",
        MalformedMessageError.INVALID_DATA,
        reader.offset,
    )


def _scan_struct(
    reader: _WireReader, budget: int = DEFAULT_MAX_DEPTH, what: str = "struct"
) -> None:
    _check_depth(budget, what)
    while True:
        field_type = reader.read_i8("field type")
        if field_type == TType.STOP:
            return
        if field_type not in _KNOWN_WIRE_TYPES:
            raise MalformedMessageError(
                f"unknown wire type {field_type} for a struct field",
                MalformedMessageError.INVALID_DATA,
                reader.offset - 1,
            )
        field_id = reader.read_i16("field id")
        _skip_value(reader, field_type, budget - 1, f"{what} field {field_id}")


def _read_message_begin(reader: _WireReader, strict_read: bool) -> MessageHeader:
    size_or_version = reader.read_i32("message header")
    if size_or_version < 0:
        version = size_or_version & VERSION_MASK
        if version != VERSION_1:
            raise MalformedMessageError(
                f"bad protocol version {size_or_version:#x} in message " f"header",
                MalformedMessageError.BAD_VERSION,
                reader.offset - 4,
            )
        raw_name = _read_length_prefixed(reader, "method name")
        message_type = size_or_version & TYPE_MASK
    else:
        if strict_read:
            raise MalformedMessageError(
                "missing protocol version header (non-strict binary "
                "encoding rejected by strict_read)",
                MalformedMessageError.BAD_VERSION,
                reader.offset - 4,
            )
        raw_name = reader.read(size_or_version, "method name payload")
        message_type = reader.read_i8("message type")

    try:
        name = raw_name.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise MalformedMessageError(
            f"method name is not valid utf-8: {exc}",
            MalformedMessageError.INVALID_DATA,
            reader.offset,
        ) from exc

    try:
        seqid = reader.read_i32("sequence id")
    except ReplayError as error:
        # The service/method name survived even if the seqid tail did not.
        error.header = MessageHeader.from_wire_name(name, message_type, None)
        raise
    return MessageHeader.from_wire_name(name, message_type, seqid)


def parse_message(
    data, *, strict_read: bool = True, chunk_size: Optional[int] = None, framed: bool = False
) -> ParsedMessage:
    """Parse one captured binary protocol message.

    The fast cursor engine is used by default. Pass ``chunk_size`` to drive
    the position-tracked reader engine that emulates arbitrarily fragmented
    physical reads; both engines implement the same wire contract and the
    same located errors.
    """
    if chunk_size is None:
        return parse_message_fast(data, strict_read=strict_read, framed=framed)
    return _parse_message_chunked(
        data, strict_read=strict_read, chunk_size=chunk_size, framed=framed
    )


def _parse_message_chunked(
    data, *, strict_read: bool = True, chunk_size: Optional[int] = None, framed: bool = False
) -> ParsedMessage:
    """Chunk-emulating reader implementation of :func:`parse_message`."""
    reader = _WireReader(bytes(data), chunk_size=chunk_size)
    if not framed:
        return _parse_message_reader(reader, strict_read, framed=False)

    frame_length = reader.read_i32("frame length")
    if frame_length < 0:
        raise MalformedMessageError(
            f"negative frame length {frame_length}",
            MalformedMessageError.NEGATIVE_SIZE,
            reader.offset - 4,
        )
    frame = reader.sub_window(frame_length)
    message = _parse_message_reader(frame, strict_read, framed=True)
    reader.advance(frame_length)
    return message


def _parse_message_reader(
    reader: _WireReader,
    strict_read: bool,
    framed: bool,
    *,
    index: Optional[int] = None,
    frame_start: Optional[int] = None,
) -> ParsedMessage:
    start = reader.offset
    header: Optional[MessageHeader] = None
    try:
        header = _read_message_begin(reader, strict_read)
        _scan_struct(reader)
    except ReplayError as error:
        if error.header is None:
            error.header = header
        if error.message_index is None and index is not None:
            error.message_index = index
        if error.message_start is None:
            error.message_start = start
        if error.frame_start is None and frame_start is not None:
            error.frame_start = frame_start
        raise

    end = reader.offset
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


def iter_stream(
    data, *, framed: bool = False, strict_read: bool = True, chunk_size: Optional[int] = None
) -> Iterator[tuple[Optional[ParsedMessage], Optional[ReplayError]]]:
    """Yield ``(message, error)`` for every record in a capture stream.

    Exactly one of the pair is non-``None`` per record. The fast cursor
    engine is used unless ``chunk_size`` requests fragmented-read emulation.

    Framed records are independently length-delimited: a broken frame is
    reported and scanning resumes at the next frame. Raw (unframed) messages
    share one continuous byte stream with no resynchronisation boundary, so
    the first error terminates the iteration.
    """
    if chunk_size is None:
        return iter_stream_fast(data, framed=framed, strict_read=strict_read)
    return _iter_stream_chunked(data, framed=framed, strict_read=strict_read, chunk_size=chunk_size)


def _iter_stream_chunked(
    data, *, framed: bool = False, strict_read: bool = True, chunk_size: Optional[int] = None
) -> Iterator[tuple[Optional[ParsedMessage], Optional[ReplayError]]]:
    """Fragmented-read reader implementation of :func:`iter_stream`."""
    reader = _WireReader(bytes(data), chunk_size=chunk_size)
    index = 0
    while not reader.at_eof():
        if not framed:
            try:
                message = _parse_message_reader(reader, strict_read, framed=False, index=index)
            except ReplayError as error:
                yield None, error
                return
            yield message, None
            index += 1
            continue

        frame_start = reader.offset
        try:
            frame_length = reader.read_i32("frame length")
        except ReplayError as error:
            error.message_index = index
            error.message_start = frame_start
            error.frame_start = frame_start
            yield None, error
            return

        if frame_length < 0:
            error = MalformedMessageError(
                f"negative frame length {frame_length}",
                MalformedMessageError.NEGATIVE_SIZE,
                reader.offset - 4,
                message_index=index,
                message_start=frame_start,
                frame_start=frame_start,
            )
            yield None, error
            return

        frame = reader.sub_window(frame_length)
        try:
            message = _parse_message_reader(
                frame, strict_read, framed=True, index=index, frame_start=frame_start
            )
        except ReplayError as error:
            yield None, error
        else:
            yield message, None
        reader.advance(frame_length)
        index += 1


def parse_stream(
    data, *, framed: bool = False, strict_read: bool = True, chunk_size: Optional[int] = None
) -> Iterator[ParsedMessage]:
    """Yield every complete message; raise the first replay error."""
    for message, error in iter_stream(
        data, framed=framed, strict_read=strict_read, chunk_size=chunk_size
    ):
        if error is not None:
            raise error
        yield message
