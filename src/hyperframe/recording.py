"""
Streaming, byte-faithful handling of recorded HTTP/2 frame streams.

A protocol recording stores a sequence of independent *sessions* (one per
HTTP/2 connection).  This module provides the reader/writer toolkit used by
the recording tools:

* unknown extension frames are preserved as raw bytes -- including
  zero-length extension bodies -- and a store/read round trip copies every
  wire byte verbatim (headers are copied as bytes, never re-serialized);
* only complete frames are delivered: the 24-bit length in a frame header
  declares the frame extent and every declared byte must be present;
* a frame cut short raises
  :class:`~hyperframe.exceptions.TruncatedFrameError` carrying the exact
  failure boundary (offset, type, declared length, available bytes);
* the default container puts an explicit length-prefixed boundary around
  every session, so a damaged session is abandoned at its outer boundary and
  the legal frames of all later sessions are reported and copied in their
  original order;
* all reads and copies are chunked (64 KiB by default), so a 16 MiB
  recording never needs a multi-megabyte buffer.

Container layout (all multi-byte integers are big-endian)::

    recording := RECORDING_HEADER            # b"HF2REC01" (8 bytes)
    session*  := SESSION_MAGIC               # b"HFS1" (4 bytes)
                 uint32 payload_length       # (4 bytes)
                 payload                     # concatenated HTTP/2 frames

A source that does not start with ``RECORDING_HEADER`` is treated as a single
raw frame stream (one implicit session), which is handy for recordings that
already carry their own outer session boundaries elsewhere.  Callers that
parse their own outer framing can pass the resulting session blobs to
:func:`scan_session_blobs`; each blob is then an independent boundary with
the same recovery and ordering guarantees.

Command line::

    python -m hyperframe.recording pack session1.bin session2.bin -o rec.hfr
    python -m hyperframe.recording inspect rec.hfr
    python -m hyperframe.recording copy rec.hfr -o rec-copy.hfr
    python -m hyperframe.recording verify rec.hfr rec-copy.hfr
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import struct
import sys
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO, Protocol

try:
    import resource
except ImportError:  # pragma: no cover - the resource module is Unix-only
    resource = None  # type: ignore[assignment]

from .exceptions import RecordingError, RecordingFormatError, TruncatedFrameError
from .frame import FRAMES, Frame

#: Number of bytes in an HTTP/2 frame header.
HEADER_SIZE = 9

#: Default chunk size used for every streaming read/copy.
CHUNK_SIZE = 64 * 1024

#: Magic prefix + format version of the recording container.
RECORDING_HEADER = b"HF2REC01"
RECORDING_HEADER_SIZE = len(RECORDING_HEADER)

#: Magic marking the start of one length-prefixed session record.
SESSION_MAGIC = b"HFS1"
SESSION_ENVELOPE_STRUCT = struct.Struct(">4sI")
SESSION_ENVELOPE_SIZE = SESSION_ENVELOPE_STRUCT.size

#: Canonical wire names for the frame types implemented by hyperframe.
TYPE_NAMES: dict[int, str] = {
    0x00: "DATA",
    0x01: "HEADERS",
    0x02: "PRIORITY",
    0x03: "RST_STREAM",
    0x04: "SETTINGS",
    0x05: "PUSH_PROMISE",
    0x06: "PING",
    0x07: "GOAWAY",
    0x08: "WINDOW_UPDATE",
    0x09: "CONTINUATION",
    0x0A: "ALTSVC",
}

RecordingSource = str | os.PathLike[str] | bytes | BinaryIO
RecordingDestination = str | os.PathLike[str] | BinaryIO

FrameCallback = Callable[["FrameBoundary"], None]
SessionStartCallback = Callable[[int, int | None, int], None]
SessionEndCallback = Callable[["SessionReport"], None]
ErrorCallback = Callable[[RecordingError], None]

__all__ = [
    "CHUNK_SIZE",
    "HEADER_SIZE",
    "RECORDING_HEADER",
    "SESSION_MAGIC",
    "FrameBoundary",
    "SessionReport",
    "RecordingSummary",
    "CopyResult",
    "RoundtripResult",
    "PackResult",
    "ChunkedReader",
    "decode_frame_header",
    "type_label",
    "scan_recording",
    "scan_session_blobs",
    "collect_boundaries",
    "iter_frame_boundaries",
    "iter_frames",
    "pack_sessions",
    "copy_recording",
    "verify_files",
    "main",
]


def type_label(frame_type: int) -> str:
    """Return the canonical name for a frame type byte."""
    return TYPE_NAMES.get(frame_type, f"EXTENSION_0x{frame_type:02X}")


def decode_frame_header(header: bytes) -> tuple[int, int, int, int]:
    """
    Decode a nine-byte frame header into ``(length, type, flags, stream_id)``.

    The reserved bit of the stream identifier is masked off, matching
    :meth:`hyperframe.frame.Frame.parse_frame_header`.
    """
    body_length = (header[0] << 16) | (header[1] << 8) | header[2]
    frame_type = header[3]
    flags = header[4]
    stream_id = int.from_bytes(header[5:9], "big") & 0x7FFFFFFF
    return body_length, frame_type, flags, stream_id


@dataclass(frozen=True, slots=True)
class FrameBoundary:
    """The exact byte span of one complete frame in a session payload."""

    #: Zero-based index of the session this frame belongs to.
    session_index: int

    #: Zero-based index of the frame within its session.
    frame_index: int

    #: Offset of the nine-byte header start relative to the session payload.
    offset: int

    #: The frame type byte.
    type: int

    #: The raw flag byte (extension frames keep every bit).
    flags: int

    #: The stream identifier with the reserved bit masked off.
    stream_id: int

    #: The body length declared by the 24-bit length field.
    body_length: int

    #: Absolute offset of the header start in the recording file, when known.
    file_offset: int | None = None

    @property
    def end_offset(self) -> int:
        """Offset immediately after the full frame (header plus declared body)."""
        return self.offset + HEADER_SIZE + self.body_length

    @property
    def known_type(self) -> bool:
        """Whether hyperframe ships a dedicated parser for this type."""
        return self.type in FRAMES

    @property
    def type_name(self) -> str:
        """Human-readable type label."""
        return type_label(self.type)

    @property
    def is_empty(self) -> bool:
        """Whether the frame declares an empty body."""
        return self.body_length == 0


@dataclass(slots=True)
class SessionReport:
    """Outcome of walking one outer session boundary."""

    #: Zero-based session index.
    index: int

    #: ``"ok"`` when every declared frame was complete; otherwise
    #: ``"truncated"`` or ``"format-error"``.
    status: str = "ok"

    #: Number of complete frames delivered in this session.
    frame_count: int = 0

    #: Number of payload bytes consumed while walking the session.
    bytes_walked: int = 0

    #: The boundary error that stopped the session, if any.
    error: RecordingError | None = None


@dataclass(slots=True)
class RecordingSummary:
    """Aggregate counters and outcomes for a whole recording."""

    #: Container mode (``"container"``) or single raw stream (``"raw"``).
    mode: str = "container"

    sessions: int = 0
    sessions_ok: int = 0
    sessions_failed: int = 0
    frames: int = 0
    known_frames: int = 0
    extension_frames: int = 0
    empty_extensions: int = 0
    bytes_total: int = 0
    types: dict[int, int] = field(default_factory=dict)
    sha256: str | None = None
    rss_delta_bytes: int | None = None
    errors: list[RecordingError] = field(default_factory=list)
    session_reports: list[SessionReport] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class CopyResult:
    """Result of :func:`copy_recording`."""

    summary: RecordingSummary
    destination: str | None
    bytes_copied: int
    sha256: str


@dataclass(frozen=True, slots=True)
class RoundtripResult:
    """Byte-by-byte comparison of two recordings."""

    identical: bool
    bytes_compared: int
    sha256_source: str
    sha256_target: str
    mismatch_offset: int | None = None


@dataclass(frozen=True, slots=True)
class PackResult:
    """Result of :func:`pack_sessions`."""

    sessions: int
    bytes_written: int
    destination: str


class _ReadableStream(Protocol):
    """Minimal binary read interface satisfied by files, BytesIO and prefix streams."""

    def read(self, size: int = -1) -> bytes:
        """Read up to ``size`` bytes, returning fewer only at end of input."""


class _PrefixedStream:
    """Binary stream that replays a short prefix before delegating."""

    def __init__(self, stream: BinaryIO, prefix: bytes) -> None:
        self._stream = stream
        self._prefix = prefix

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            prefix, self._prefix = self._prefix, b""
            return prefix + self._stream.read()
        if self._prefix:
            if size >= len(self._prefix):
                head, self._prefix = self._prefix, b""
                rest = self._stream.read(size - len(head)) if size > len(head) else b""
                return head + rest
            head = self._prefix[:size]
            self._prefix = self._prefix[size:]
            return head
        return self._stream.read(size)


class ChunkedReader:
    """Sequential reader with bounded chunking and an optional session limit."""

    def __init__(self, stream: _ReadableStream, *, limit: int | None = None, chunk_size: int = CHUNK_SIZE) -> None:
        self._stream = stream
        self._limit = limit
        self.chunk_size = chunk_size
        #: Bytes served by this reader (session-relative when ``limit`` is set).
        self.position = 0

    @property
    def limit(self) -> int | None:
        """Maximum number of payload bytes this reader may serve."""
        return self._limit

    @property
    def remaining(self) -> int | None:
        """Bytes still available under the limit, or ``None`` without a limit."""
        if self._limit is None:
            return None
        return self._limit - self.position

    def _read_chunk(self, size: int) -> bytes:
        if self._limit is not None:
            size = min(size, self._limit - self.position)
            if size <= 0:
                return b""
        chunk = self._stream.read(size)
        if chunk:
            self.position += len(chunk)
        return chunk

    def read_exact(self, size: int) -> bytes:
        """Read up to ``size`` bytes; returns fewer only at end of boundary."""
        chunks: list[bytes] = []
        got = 0
        while got < size:
            chunk = self._read_chunk(size - got)
            if not chunk:
                break
            chunks.append(chunk)
            got += len(chunk)
        return b"".join(chunks)

    def pump(
        self,
        sink: BinaryIO | None,
        length: int,
        hasher: hashlib._Hash | None = None,
    ) -> int:
        """
        Transfer exactly up to ``length`` bytes to ``sink``/``hasher`` in chunks.

        Returns the number of bytes actually transferred.  A short return means
        the enclosing boundary (EOF or session limit) was reached first.
        """
        remaining = length
        transferred = 0
        while remaining > 0:
            chunk = self._read_chunk(min(self.chunk_size, remaining))
            if not chunk:
                break
            if sink is not None:
                sink.write(chunk)
            if hasher is not None:
                hasher.update(chunk)
            transferred += len(chunk)
            remaining -= len(chunk)
        return transferred

    def drain(self, sink: BinaryIO | None = None, hasher: hashlib._Hash | None = None) -> int:
        """Discard (or tee) every byte still allowed by the session limit."""
        if self._limit is None:
            return 0
        return self.pump(sink, self._limit - self.position, hasher)


@contextmanager
def _open_source(source: RecordingSource) -> Iterator[BinaryIO]:
    if isinstance(source, str | os.PathLike):
        with Path(source).open("rb", buffering=CHUNK_SIZE) as stream:
            yield stream
    elif isinstance(source, bytes):
        yield io.BytesIO(source)
    else:
        yield source


@contextmanager
def _open_destination(destination: RecordingDestination) -> Iterator[BinaryIO]:
    if isinstance(destination, str | os.PathLike):
        with Path(destination).open("wb", buffering=CHUNK_SIZE) as stream:
            yield stream
    else:
        yield destination


def _current_rss_bytes() -> int | None:
    """Return peak resident set size in bytes, or ``None`` on non-POSIX."""
    if resource is None:  # pragma: no cover - Windows has no resource module
        return None
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    if sys.platform == "darwin":
        return int(peak)
    return int(peak) * 1024


_RSS_BASELINE = _current_rss_bytes()


def _truncation_error(  # noqa: PLR0913 - boundary context is naturally one flat record
    *,
    stage: str,
    reader: ChunkedReader,
    session_index: int,
    frame_index: int,
    header_offset: int,
    frame_type: int | None,
    declared_length: int | None,
    available: int,
    file_offset_base: int,
) -> TruncatedFrameError:
    expected_end = None
    if declared_length is not None:
        expected_end = header_offset + HEADER_SIZE + declared_length
    return TruncatedFrameError(
        stage=stage,
        session_index=session_index,
        frame_index=frame_index,
        offset=header_offset,
        frame_type=frame_type,
        declared_length=declared_length,
        available=available,
        expected_end=expected_end,
        session_length=reader.limit,
        file_offset=file_offset_base + header_offset,
    )


def _walk_session(  # noqa: PLR0913 - session walk needs the full boundary context
    reader: ChunkedReader,
    *,
    session_index: int,
    file_offset_base: int,
    sink: BinaryIO | None,
    hasher: hashlib._Hash,
    on_frame: FrameCallback | None,
    summary: RecordingSummary,
) -> SessionReport:
    """Walk one session payload, delivering complete frames via ``on_frame``."""
    report = SessionReport(index=session_index)
    frame_index = 0

    while True:
        header = reader.read_exact(HEADER_SIZE)
        if not header:
            break

        if sink is not None:
            sink.write(header)
        hasher.update(header)
        summary.bytes_total += len(header)

        header_offset = reader.position - len(header)

        if len(header) < HEADER_SIZE:
            report.error = _truncation_error(
                stage="header",
                reader=reader,
                session_index=session_index,
                frame_index=frame_index,
                header_offset=header_offset,
                frame_type=None,
                declared_length=None,
                available=len(header),
                file_offset_base=file_offset_base,
            )
            report.status = "truncated"
            report.bytes_walked += len(header)
            return report

        body_length, frame_type, flags, stream_id = decode_frame_header(header)
        boundary = FrameBoundary(
            session_index=session_index,
            frame_index=frame_index,
            offset=header_offset,
            type=frame_type,
            flags=flags,
            stream_id=stream_id,
            body_length=body_length,
            file_offset=file_offset_base + header_offset,
        )

        transferred = reader.pump(sink, body_length, hasher)
        summary.bytes_total += transferred
        report.bytes_walked += HEADER_SIZE + transferred

        if transferred < body_length:
            report.error = _truncation_error(
                stage="body",
                reader=reader,
                session_index=session_index,
                frame_index=frame_index,
                header_offset=header_offset,
                frame_type=frame_type,
                declared_length=body_length,
                available=transferred,
                file_offset_base=file_offset_base,
            )
            report.status = "truncated"
            return report

        report.frame_count += 1
        summary.frames += 1
        summary.types[frame_type] = summary.types.get(frame_type, 0) + 1
        if frame_type in FRAMES:
            summary.known_frames += 1
        else:
            summary.extension_frames += 1
            if body_length == 0:
                summary.empty_extensions += 1
        if on_frame is not None:
            on_frame(boundary)
        frame_index += 1

    return report


def _record_session_outcome(
    summary: RecordingSummary,
    report: SessionReport,
    *,
    on_session_end: SessionEndCallback | None,
    on_error: ErrorCallback | None,
    strict: bool,
) -> None:
    summary.sessions += 1
    summary.session_reports.append(report)
    if report.error is not None:
        summary.sessions_failed += 1
        summary.errors.append(report.error)
        if on_error is not None:
            on_error(report.error)
        if strict:
            raise report.error
    else:
        summary.sessions_ok += 1
    if on_session_end is not None:
        on_session_end(report)


def run_recording(  # noqa: C901, PLR0913, PLR0915 - container state machine with recovery
    source: RecordingSource,
    *,
    destination: BinaryIO | None = None,
    strict: bool = False,
    on_frame: FrameCallback | None = None,
    on_session_start: SessionStartCallback | None = None,
    on_session_end: SessionEndCallback | None = None,
    on_error: ErrorCallback | None = None,
) -> RecordingSummary:
    """
    Walk a recording (container or raw stream), optionally tee bytes to ``destination``.

    With ``strict=False`` (the default) a damaged session is recorded in the
    returned :class:`RecordingSummary` and traversal continues at the next
    outer session boundary.  With ``strict=True`` the first boundary error is
    re-raised as :class:`~hyperframe.exceptions.TruncatedFrameError` or
    :class:`~hyperframe.exceptions.RecordingFormatError`.
    """
    summary = RecordingSummary()
    hasher = hashlib.sha256()

    with _open_source(source) as stream:
        prefix = stream.read(RECORDING_HEADER_SIZE)

        if prefix == RECORDING_HEADER:
            summary.mode = "container"
            if destination is not None:
                destination.write(prefix)
            hasher.update(prefix)
            summary.bytes_total += len(prefix)

            envelope_reader = ChunkedReader(stream)
            file_cursor = RECORDING_HEADER_SIZE
            session_index = 0

            while True:
                envelope = envelope_reader.read_exact(SESSION_ENVELOPE_SIZE)
                if not envelope:
                    break

                envelope_offset = file_cursor
                if len(envelope) < SESSION_ENVELOPE_SIZE:
                    error = RecordingFormatError(
                        f"truncated session envelope: expected {SESSION_ENVELOPE_SIZE} bytes, found {len(envelope)}",
                        offset=envelope_offset,
                    )
                    report = SessionReport(index=session_index, status="format-error", error=error)
                    _record_session_outcome(
                        summary, report, on_session_end=on_session_end, on_error=on_error, strict=strict,
                    )
                    if strict:
                        raise error
                    break

                magic, payload_length = SESSION_ENVELOPE_STRUCT.unpack(envelope)
                if destination is not None:
                    destination.write(envelope)
                hasher.update(envelope)
                summary.bytes_total += len(envelope)

                payload_base = file_cursor + SESSION_ENVELOPE_SIZE
                if magic != SESSION_MAGIC:
                    error = RecordingFormatError(
                        f"bad session magic {magic!r}; expected {SESSION_MAGIC!r}; "
                        f"resuming at declared payload length {payload_length}",
                        offset=envelope_offset,
                    )
                    if on_session_start is not None:
                        on_session_start(session_index, payload_length, payload_base)
                    reader = ChunkedReader(stream, limit=payload_length)
                    report = _walk_session(
                        reader,
                        session_index=session_index,
                        file_offset_base=payload_base,
                        sink=destination,
                        hasher=hasher,
                        on_frame=on_frame,
                        summary=summary,
                    )
                    if report.error is None:
                        report.status = "format-error"
                        report.error = error
                    else:
                        summary.errors.append(error)
                        if on_error is not None:
                            on_error(error)
                    drained = reader.drain(destination, hasher)
                    summary.bytes_total += drained
                    if reader.position < payload_length and report.error is None:
                        outer_error = RecordingFormatError(
                            f"session {session_index} payload truncated by end of recording: "
                            f"envelope declares {payload_length} bytes but {reader.position} were available",
                            offset=payload_base + reader.position,
                        )
                        report.status = "format-error"
                        report.error = outer_error
                    _record_session_outcome(
                        summary, report, on_session_end=on_session_end, on_error=on_error, strict=strict,
                    )
                else:
                    if on_session_start is not None:
                        on_session_start(session_index, payload_length, payload_base)
                    reader = ChunkedReader(stream, limit=payload_length)
                    report = _walk_session(
                        reader,
                        session_index=session_index,
                        file_offset_base=payload_base,
                        sink=destination,
                        hasher=hasher,
                        on_frame=on_frame,
                        summary=summary,
                    )
                    drained = reader.drain(destination, hasher)
                    summary.bytes_total += drained
                    if reader.position < payload_length and report.error is None:
                        outer_error = RecordingFormatError(
                            f"session {session_index} payload truncated by end of recording: "
                            f"envelope declares {payload_length} bytes but {reader.position} were available",
                            offset=payload_base + reader.position,
                        )
                        report.status = "format-error"
                        report.error = outer_error
                    _record_session_outcome(
                        summary, report, on_session_end=on_session_end, on_error=on_error, strict=strict,
                    )

                file_cursor = payload_base + payload_length
                session_index += 1

        else:
            summary.mode = "raw"
            reader = ChunkedReader(_PrefixedStream(stream, prefix))
            if on_session_start is not None:
                on_session_start(0, None, 0)
            report = _walk_session(
                reader,
                session_index=0,
                file_offset_base=0,
                sink=destination,
                hasher=hasher,
                on_frame=on_frame,
                summary=summary,
            )
            _record_session_outcome(
                summary, report, on_session_end=on_session_end, on_error=on_error, strict=strict,
            )

    summary.sha256 = hasher.hexdigest()
    baseline = _RSS_BASELINE or 0
    current = _current_rss_bytes()
    summary.rss_delta_bytes = None if current is None else max(0, current - baseline)
    return summary


def scan_recording(  # noqa: PLR0913 - thin callback façade over run_recording
    source: RecordingSource,
    *,
    strict: bool = False,
    on_frame: FrameCallback | None = None,
    on_session_start: SessionStartCallback | None = None,
    on_session_end: SessionEndCallback | None = None,
    on_error: ErrorCallback | None = None,
) -> RecordingSummary:
    """
    Scan a recording and report frame boundaries without writing output.

    See :func:`run_recording` for the recovery and ``strict`` semantics.
    """
    return run_recording(
        source,
        destination=None,
        strict=strict,
        on_frame=on_frame,
        on_session_start=on_session_start,
        on_session_end=on_session_end,
        on_error=on_error,
    )


def scan_session_blobs(  # noqa: PLR0913 - same callback surface as scan_recording
    sessions: Sequence[RecordingSource],
    *,
    strict: bool = False,
    on_frame: FrameCallback | None = None,
    on_session_start: SessionStartCallback | None = None,
    on_session_end: SessionEndCallback | None = None,
    on_error: ErrorCallback | None = None,
) -> RecordingSummary:
    """
    Scan independently bounded raw session payloads supplied by the caller.

    Use this when the recording's outer layer already defines session
    boundaries (length prefixes, magic records, segment files, ...): split the
    outer container yourself and pass each session's raw HTTP/2 frame stream
    as ``sessions`` (``bytes``, a path, or a binary stream).  Every blob is
    its own boundary: a truncated extension inside one session raises or is
    recorded at its exact boundary, and the remaining blobs are still scanned
    and reported in the supplied order.
    """
    summary = RecordingSummary(mode="sessions")
    hasher = hashlib.sha256()

    for session_index, session in enumerate(sessions):
        if on_session_start is not None:
            on_session_start(session_index, None, 0)
        with _open_source(session) as stream:
            reader = ChunkedReader(stream)
            report = _walk_session(
                reader,
                session_index=session_index,
                file_offset_base=0,
                sink=None,
                hasher=hasher,
                on_frame=on_frame,
                summary=summary,
            )
        _record_session_outcome(
            summary,
            report,
            on_session_end=on_session_end,
            on_error=on_error,
            strict=strict,
        )

    summary.sha256 = hasher.hexdigest()
    baseline = _RSS_BASELINE or 0
    current = _current_rss_bytes()
    summary.rss_delta_bytes = None if current is None else max(0, current - baseline)
    return summary


def collect_boundaries(source: RecordingSource) -> list[FrameBoundary]:
    """
    Return every complete frame boundary in ``source`` (small fixtures).

    Large recordings should use :func:`scan_recording` with an ``on_frame``
    callback or :func:`iter_frame_boundaries` instead, so boundaries are not
    retained in memory.
    """
    boundaries: list[FrameBoundary] = []
    scan_recording(source, on_frame=boundaries.append)
    return boundaries


def iter_frame_boundaries(source: RecordingSource) -> Iterator[FrameBoundary]:
    """
    Yield complete frame boundaries from a raw single-session stream.

    Bodies are skipped in fixed-size chunks.  A truncated header or body
    raises :class:`~hyperframe.exceptions.TruncatedFrameError` at the exact
    failure boundary; no partial or misaligned frame is yielded.
    """
    with _open_source(source) as stream:
        reader = ChunkedReader(stream)
        frame_index = 0
        while True:
            header = reader.read_exact(HEADER_SIZE)
            if not header:
                return
            header_offset = reader.position - len(header)
            if len(header) < HEADER_SIZE:
                raise _truncation_error(
                    stage="header",
                    reader=reader,
                    session_index=0,
                    frame_index=frame_index,
                    header_offset=header_offset,
                    frame_type=None,
                    declared_length=None,
                    available=len(header),
                    file_offset_base=0,
                )
            body_length, frame_type, flags, stream_id = decode_frame_header(header)
            boundary = FrameBoundary(
                session_index=0,
                frame_index=frame_index,
                offset=header_offset,
                type=frame_type,
                flags=flags,
                stream_id=stream_id,
                body_length=body_length,
                file_offset=header_offset,
            )
            transferred = reader.pump(None, body_length)
            if transferred < body_length:
                raise _truncation_error(
                    stage="body",
                    reader=reader,
                    session_index=0,
                    frame_index=frame_index,
                    header_offset=header_offset,
                    frame_type=frame_type,
                    declared_length=body_length,
                    available=transferred,
                    file_offset_base=0,
                )
            yield boundary
            frame_index += 1


def iter_frames(source: RecordingSource) -> Iterator[tuple[FrameBoundary, Frame]]:
    """
    Yield ``(boundary, parsed Frame)`` pairs from a raw session stream.

    Each complete frame body is materialized and parsed with hyperframe's
    regular frame classes; unknown types become
    :class:`~hyperframe.frame.ExtensionFrame`.  Truncation raises
    :class:`~hyperframe.exceptions.TruncatedFrameError` before any frame is
    produced for the damaged span.
    """
    with _open_source(source) as stream:
        reader = ChunkedReader(stream)
        frame_index = 0
        while True:
            header = reader.read_exact(HEADER_SIZE)
            if not header:
                return
            header_offset = reader.position - len(header)
            if len(header) < HEADER_SIZE:
                raise _truncation_error(
                    stage="header",
                    reader=reader,
                    session_index=0,
                    frame_index=frame_index,
                    header_offset=header_offset,
                    frame_type=None,
                    declared_length=None,
                    available=len(header),
                    file_offset_base=0,
                )
            body_length, frame_type, flags, stream_id = decode_frame_header(header)
            body = reader.read_exact(body_length)
            if len(body) < body_length:
                raise _truncation_error(
                    stage="body",
                    reader=reader,
                    session_index=0,
                    frame_index=frame_index,
                    header_offset=header_offset,
                    frame_type=frame_type,
                    declared_length=body_length,
                    available=len(body),
                    file_offset_base=0,
                )
            boundary = FrameBoundary(
                session_index=0,
                frame_index=frame_index,
                offset=header_offset,
                type=frame_type,
                flags=flags,
                stream_id=stream_id,
                body_length=body_length,
                file_offset=header_offset,
            )
            frame, _ = Frame.parse_frame_header(memoryview(header))
            frame.parse_body(memoryview(body))
            yield boundary, frame
            frame_index += 1


def pack_sessions(
    sessions: Sequence[RecordingSource],
    destination: RecordingDestination,
) -> PackResult:
    """
    Store raw session wire streams as one boundary-framed recording.

    Each item in ``sessions`` is one independent HTTP/2 connection capture
    (a path, ``bytes``, or a seekable binary stream).  The written container
    can be read back with :func:`scan_recording` / :func:`copy_recording`.
    """
    with _open_destination(destination) as out:
        out.write(RECORDING_HEADER)
        bytes_written = len(RECORDING_HEADER)
        count = 0
        for session in sessions:
            if isinstance(session, bytes):
                payload = session
                envelope = SESSION_ENVELOPE_STRUCT.pack(SESSION_MAGIC, len(payload))
                out.write(envelope)
                out.write(payload)
                bytes_written += len(envelope) + len(payload)
            elif isinstance(session, str | os.PathLike):
                with Path(session).open("rb", buffering=CHUNK_SIZE) as payload_stream:
                    payload_length = os.fstat(payload_stream.fileno()).st_size
                    envelope = SESSION_ENVELOPE_STRUCT.pack(SESSION_MAGIC, payload_length)
                    out.write(envelope)
                    bytes_written += len(envelope)
                    reader = ChunkedReader(payload_stream)
                    bytes_written += reader.pump(out, payload_length)
            else:
                stream = session
                try:
                    stream.seek(0, os.SEEK_END)
                    payload_length = stream.tell()
                    stream.seek(0)
                except (OSError, AttributeError) as err:
                    msg = "pack_sessions requires paths, bytes, or seekable session streams"
                    raise RecordingFormatError(msg) from err
                envelope = SESSION_ENVELOPE_STRUCT.pack(SESSION_MAGIC, payload_length)
                out.write(envelope)
                bytes_written += len(envelope)
                reader = ChunkedReader(stream)
                bytes_written += reader.pump(out, payload_length)
            count += 1
        destination_name = destination if isinstance(destination, str | os.PathLike) else None
        return PackResult(
            sessions=count,
            bytes_written=bytes_written,
            destination=str(destination_name) if destination_name is not None else "<stream>",
        )


def copy_recording(  # noqa: PLR0913 - mirrors the scan callback surface
    source: RecordingSource,
    destination: RecordingDestination,
    *,
    strict: bool = False,
    on_frame: FrameCallback | None = None,
    on_session_start: SessionStartCallback | None = None,
    on_session_end: SessionEndCallback | None = None,
    on_error: ErrorCallback | None = None,
) -> CopyResult:
    """
    Frame-aware, byte-exact transfer of a recording to ``destination``.

    Every wire byte is tee-copied through the boundary walker: complete frames
    are validated and reported, and a damaged session still contributes the
    bytes actually present.  For a healthy recording the output is identical
    to the input (verify with :func:`verify_files`).
    """
    with _open_destination(destination) as out:
        summary = run_recording(
            source,
            destination=out,
            strict=strict,
            on_frame=on_frame,
            on_session_start=on_session_start,
            on_session_end=on_session_end,
            on_error=on_error,
        )
        destination_name = destination if isinstance(destination, str | os.PathLike) else None
        return CopyResult(
            summary=summary,
            destination=str(destination_name) if destination_name is not None else None,
            bytes_copied=summary.bytes_total,
            sha256=summary.sha256 or "",
        )


def verify_files(source: str | os.PathLike[str], target: str | os.PathLike[str]) -> RoundtripResult:
    """Compare two recording files chunk by chunk and hash both."""
    source_hash = hashlib.sha256()
    target_hash = hashlib.sha256()
    bytes_compared = 0
    mismatch_offset: int | None = None

    with Path(source).open("rb", buffering=CHUNK_SIZE) as source_stream, Path(target).open(
        "rb", buffering=CHUNK_SIZE,
    ) as target_stream:
        while True:
            source_chunk = source_stream.read(CHUNK_SIZE)
            target_chunk = target_stream.read(CHUNK_SIZE)
            if not source_chunk and not target_chunk:
                break
            source_hash.update(source_chunk)
            target_hash.update(target_chunk)
            if mismatch_offset is None and source_chunk != target_chunk:
                common = min(len(source_chunk), len(target_chunk))
                differing = next(
                    (index for index in range(common) if source_chunk[index] != target_chunk[index]),
                    common if len(source_chunk) != len(target_chunk) else None,
                )
                if differing is not None:
                    mismatch_offset = bytes_compared + differing
            bytes_compared += len(source_chunk)

    identical = source_hash.hexdigest() == target_hash.hexdigest()
    return RoundtripResult(
        identical=identical,
        bytes_compared=bytes_compared,
        sha256_source=source_hash.hexdigest(),
        sha256_target=target_hash.hexdigest(),
        mismatch_offset=mismatch_offset,
    )


# ---------------------------------------------------------------------------
# Command line interface
# ---------------------------------------------------------------------------


class _TextReporter:
    """Human-readable terminal report with per-frame boundaries and summary."""

    def __init__(self, source_name: str, out: BinaryIO | None = None) -> None:
        self._out: Any = out if out is not None else sys.stdout
        self._source_name = source_name

    def _emit(self, line: str = "") -> None:
        print(line, file=self._out)

    def session_start(self, index: int, payload_length: int | None, file_offset: int) -> None:
        length_text = "raw stream" if payload_length is None else f"payload={payload_length} bytes"
        self._emit(f"session {index}: outer boundary @file offset {file_offset} ({length_text})")

    def frame(self, boundary: FrameBoundary) -> None:
        tags: list[str] = []
        if not boundary.known_type:
            tags.append("unknown-extension")
        if boundary.is_empty:
            tags.append("empty")
        tag_text = f"  [{' '.join(tags)}]" if tags else ""
        file_text = "" if boundary.file_offset is None else f" file=0x{boundary.file_offset:08X}"
        self._emit(
            f"  frame {boundary.frame_index:>4} "
            f"session={boundary.session_index} "
            f"off=0x{boundary.offset:08X}..0x{boundary.end_offset:08X}"
            f"{file_text} "
            f"type=0x{boundary.type:02X} {boundary.type_name:<14} "
            f"flags=0x{boundary.flags:02X} stream={boundary.stream_id:<10} "
            f"length={boundary.body_length:<8} complete{tag_text}",
        )

    def session_end(self, report: SessionReport) -> None:
        if report.status == "ok":
            self._emit(
                f"session {report.index}: OK — {report.frame_count} frame(s), "
                f"{report.bytes_walked} payload byte(s)",
            )
        else:
            reason = report.error.__class__.__name__ if report.error is not None else report.status
            self._emit(
                f"session {report.index}: {report.status.upper()} at boundary — "
                f"{report.frame_count} complete frame(s); {reason}",
            )

    def error(self, error: RecordingError) -> None:
        self._emit(f"  ! {error}")

    def summary(self, summary: RecordingSummary) -> None:
        self._emit("-" * 72)
        self._emit(f"recording: {self._source_name} (mode={summary.mode})")
        self._emit(
            f"sessions: {summary.sessions} ok={summary.sessions_ok} failed={summary.sessions_failed}",
        )
        self._emit(
            f"frames: {summary.frames} known={summary.known_frames} "
            f"extensions={summary.extension_frames} empty_extensions={summary.empty_extensions}",
        )
        type_text = ", ".join(f"0x{typ:02X}:{count}" for typ, count in sorted(summary.types.items()))
        if type_text:
            self._emit(f"frame types: {type_text}")
        self._emit(f"bytes: {summary.bytes_total} sha256={summary.sha256}")
        if summary.rss_delta_bytes is not None:
            self._emit(
                f"extra_rss: {summary.rss_delta_bytes / (1024 * 1024):.2f} MiB "
                f"(peak delta vs interpreter start)",
            )
        if summary.sessions_failed:
            self._emit("result: DAMAGED — one or more sessions stopped at an explicit failure boundary")
        else:
            self._emit("result: HEALTHY — every declared frame boundary was complete")

    def roundtrip(self, result: RoundtripResult, destination: str) -> None:
        status = "IDENTICAL" if result.identical else "MISMATCH"
        self._emit(
            f"roundtrip: {status} source={self._source_name} target={destination} "
            f"bytes={result.bytes_compared} sha256={result.sha256_source}",
        )
        if not result.identical and result.mismatch_offset is not None:
            self._emit(f"  first mismatch at offset {result.mismatch_offset}")

    def pack(self, result: PackResult) -> None:
        self._emit(
            f"pack: stored {result.sessions} session(s), {result.bytes_written} bytes -> {result.destination}",
        )

    def verify(self, result: RoundtripResult, source: str, target: str) -> None:
        status = "IDENTICAL" if result.identical else "MISMATCH"
        self._emit(
            f"verify: {status} {source} vs {target} bytes={result.bytes_compared} "
            f"sha256={result.sha256_source}",
        )
        if not result.identical and result.mismatch_offset is not None:
            self._emit(f"  first mismatch at offset {result.mismatch_offset}")


class _JsonlReporter:
    """Machine-readable JSON Lines report."""

    def __init__(self, source_name: str, out: BinaryIO | None = None) -> None:
        self._out: Any = out if out is not None else sys.stdout
        self._source_name = source_name

    def _write(self, event: dict[str, Any]) -> None:
        self._out.write(json.dumps(event, sort_keys=True) + "\n")
        if hasattr(self._out, "flush"):
            self._out.flush()

    def session_start(self, index: int, payload_length: int | None, file_offset: int) -> None:
        self._write(
            {
                "event": "session_start",
                "session": index,
                "payload_length": payload_length,
                "file_offset": file_offset,
            },
        )

    def frame(self, boundary: FrameBoundary) -> None:
        self._write(
            {
                "event": "frame",
                "session": boundary.session_index,
                "frame": boundary.frame_index,
                "offset": boundary.offset,
                "end_offset": boundary.end_offset,
                "file_offset": boundary.file_offset,
                "type": boundary.type,
                "type_name": boundary.type_name,
                "flags": boundary.flags,
                "stream_id": boundary.stream_id,
                "length": boundary.body_length,
                "known": boundary.known_type,
                "empty": boundary.is_empty,
            },
        )

    def session_end(self, report: SessionReport) -> None:
        self._write(
            {
                "event": "session_end",
                "session": report.index,
                "status": report.status,
                "frames": report.frame_count,
                "bytes_walked": report.bytes_walked,
                "error": str(report.error) if report.error is not None else None,
                "error_type": type(report.error).__name__ if report.error is not None else None,
            },
        )

    def error(self, error: RecordingError) -> None:
        attributes = {
            key: value
            for key, value in vars(error).items()
            if not key.startswith("_") and key != "args"
        }
        self._write({"event": "error", "error_type": type(error).__name__, "message": str(error), **attributes})

    def summary(self, summary: RecordingSummary) -> None:
        self._write(
            {
                "event": "summary",
                "source": self._source_name,
                "mode": summary.mode,
                "sessions": summary.sessions,
                "sessions_ok": summary.sessions_ok,
                "sessions_failed": summary.sessions_failed,
                "frames": summary.frames,
                "known_frames": summary.known_frames,
                "extension_frames": summary.extension_frames,
                "empty_extensions": summary.empty_extensions,
                "bytes_total": summary.bytes_total,
                "types": {str(key): value for key, value in sorted(summary.types.items())},
                "sha256": summary.sha256,
                "rss_delta_bytes": summary.rss_delta_bytes,
                "errors": [str(error) for error in summary.errors],
            },
        )

    def roundtrip(self, result: RoundtripResult, destination: str) -> None:
        self._write(
            {
                "event": "roundtrip",
                "identical": result.identical,
                "source": self._source_name,
                "target": destination,
                "bytes_compared": result.bytes_compared,
                "sha256_source": result.sha256_source,
                "sha256_target": result.sha256_target,
                "mismatch_offset": result.mismatch_offset,
            },
        )

    def pack(self, result: PackResult) -> None:
        self._write(
            {
                "event": "pack",
                "sessions": result.sessions,
                "bytes_written": result.bytes_written,
                "destination": result.destination,
            },
        )

    def verify(self, result: RoundtripResult, source: str, target: str) -> None:
        self._write(
            {
                "event": "verify",
                "identical": result.identical,
                "source": source,
                "target": target,
                "bytes_compared": result.bytes_compared,
                "sha256_source": result.sha256_source,
                "sha256_target": result.sha256_target,
                "mismatch_offset": result.mismatch_offset,
            },
        )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m hyperframe.recording",
        description="Store, inspect and byte-faithfully replay HTTP/2 frame recordings.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    pack_parser = subparsers.add_parser("pack", help="store raw session wire files in a recording container")
    pack_parser.add_argument("sessions", nargs="+", type=str, help="one raw HTTP/2 session file per argument")
    pack_parser.add_argument("-o", "--output", required=True, type=str, help="recording container to write")
    pack_parser.add_argument("--format", choices=("text", "jsonl"), default="text")

    inspect_parser = subparsers.add_parser("inspect", help="walk frame boundaries and report the recording")
    inspect_parser.add_argument("recording", type=str)
    inspect_parser.add_argument("--strict", action="store_true", help="stop at the first boundary error")
    inspect_parser.add_argument("--format", choices=("text", "jsonl"), default="text")

    copy_parser = subparsers.add_parser("copy", help="frame-aware byte-exact copy with boundary reporting")
    copy_parser.add_argument("recording", type=str)
    copy_parser.add_argument("-o", "--output", required=True, type=str)
    copy_parser.add_argument("--strict", action="store_true")
    copy_parser.add_argument("--format", choices=("text", "jsonl"), default="text")

    verify_parser = subparsers.add_parser("verify", help="compare two recordings byte by byte")
    verify_parser.add_argument("source", type=str)
    verify_parser.add_argument("target", type=str)
    verify_parser.add_argument("--format", choices=("text", "jsonl"), default="text")

    return parser


def _make_reporter(output_format: str, source_name: str) -> _TextReporter | _JsonlReporter:
    if output_format == "jsonl":
        return _JsonlReporter(source_name)
    return _TextReporter(source_name)


def main(argv: Sequence[str] | None = None) -> int:  # noqa: PLR0911 - one dispatch per subcommand
    """Command-line entry point: ``python -m hyperframe.recording``."""
    args = _build_parser().parse_args(argv)

    try:
        if args.command == "pack":
            pack_result = pack_sessions(args.sessions, args.output)
            reporter = _make_reporter(args.format, args.output)
            reporter.pack(pack_result)
            return 0

        if args.command == "inspect":
            reporter = _make_reporter(args.format, args.recording)
            summary = scan_recording(
                args.recording,
                strict=args.strict,
                on_frame=reporter.frame,
                on_session_start=reporter.session_start,
                on_session_end=reporter.session_end,
                on_error=reporter.error,
            )
            reporter.summary(summary)
            return 2 if summary.sessions_failed else 0

        if args.command == "copy":
            source_path = Path(args.recording)
            output_path = Path(args.output)
            if output_path.exists() and source_path.samefile(output_path):
                print("hyperframe-recording: output must differ from source", file=sys.stderr)  # noqa: T201
                return 1
            reporter = _make_reporter(args.format, args.recording)
            copy_result = copy_recording(
                args.recording,
                args.output,
                strict=args.strict,
                on_frame=reporter.frame,
                on_session_start=reporter.session_start,
                on_session_end=reporter.session_end,
                on_error=reporter.error,
            )
            reporter.summary(copy_result.summary)
            comparison = verify_files(args.recording, args.output)
            reporter.roundtrip(comparison, args.output)
            return 2 if copy_result.summary.sessions_failed or not comparison.identical else 0

        if args.command == "verify":
            reporter = _make_reporter(args.format, args.source)
            comparison = verify_files(args.source, args.target)
            reporter.verify(comparison, args.source, args.target)
            return 0 if comparison.identical else 1

    except RecordingError as exc:
        print(f"hyperframe-recording: {exc}", file=sys.stderr)  # noqa: T201
        return 2
    except OSError as exc:
        print(f"hyperframe-recording: {exc}", file=sys.stderr)  # noqa: T201
        return 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
