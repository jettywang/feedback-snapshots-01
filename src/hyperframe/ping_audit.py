"""
Audit HTTP/2 PING request/acknowledgement pairing in raw recordings.

The audit tool walks raw HTTP/2 frame bytes coming from a complete recording,
a file object, or an arbitrary sequence of read chunks.  Frame reassembly is
driven by the nine-byte frame header, so the result is identical for every
read granularity: feeding the whole file at once, one byte at a time, or any
chunk size in between yields the same frames, issues, and PING pairings.

A PING is eight bytes of opaque data (RFC 9113, Section 6.7).  A PING with
the ``ACK`` flag clear is treated as a request; a PING with ``ACK`` set is the
acknowledgement and must echo the exact eight opaque bytes.  Matching is
strictly scoped to one session: identical opaque data observed in two
independent recordings never cross-matches, and each session report only
reflects answers actually present in that session's bytes.

Integrity rules:

* fewer than nine bytes at a frame-header position at end of capture is a
  truncated header;
* a header-declared body whose bytes are missing at end of capture is a
  truncated body;
* a PING whose declared length is not exactly eight bytes is malformed and is
  reported as an issue; it is never paired;
* a bounded but malformed frame is skipped at its declared boundary so that
  later complete frames (SETTINGS, WINDOW_UPDATE, and other health control
  frames) are still decoded;
* sessions are audited independently, so a bad recording never prevents other
  sessions from being read.

The frame walk is a single offset loop built on
:meth:`Frame.parse_frame_header <hyperframe.frame.Frame.parse_frame_header>`
and :meth:`Frame.parse_body <hyperframe.frame.Frame.parse_body>`; the audit
bookkeeping only touches PING frames.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict, deque
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO

from .exceptions import HyperframeError
from .frame import FRAMES, ExtensionFrame, Frame, PingFrame

#: HTTP/2 frame header is always nine bytes (3 length + 1 type + 1 flags + 4 stream id).
FRAME_HEADER_SIZE = 9

#: Numeric type byte of PING frames.
PING_TYPE = PingFrame.type

#: PING frames carry exactly eight opaque bytes.
PING_BODY_LENGTH = 8

#: Issue kind: the nine-byte header itself is incomplete at end of capture.
TRUNCATED_HEADER = "truncated_header"

#: Issue kind: the frame header is complete but the declared body is missing bytes.
TRUNCATED_BODY = "truncated_body"

#: Issue kind: a complete frame boundary was parsed but the body violates the
#: frame rules (for example a PING with a length other than eight).
MALFORMED_FRAME = "malformed_frame"

#: Issue kind: the frame header could not be decoded at all.
INVALID_HEADER = "invalid_header"

#: Recording integrity is intact: every byte was consumed as valid frames.
INTEGRITY_COMPLETE = "complete"

#: The capture ends inside a frame header or body.
INTEGRITY_TRUNCATED = "truncated"

#: At least one bounded frame failed to parse.
INTEGRITY_MALFORMED = "malformed"

#: PING outcome: a request whose exact opaque data received an ACK in-session.
PING_MATCHED = "matched"

#: PING outcome: a request with no matching ACK in this recording.
PING_UNANSWERED = "unanswered"

#: PING outcome: an ACK with no outstanding request of the same opaque data.
PING_STRAY_ACK = "stray_ack"

Source = bytes | bytearray | memoryview | BinaryIO | Iterable[bytes]


@dataclass(slots=True)
class AuditIssue:
    """A single identifiable problem found while scanning one recording."""

    #: Identifier of the session/recording being audited.
    session_id: str

    #: One of the ``*_`` issue kind constants.
    kind: str

    #: Absolute byte offset in the recording where the problem frame starts.
    offset: int

    #: Human-readable, actionable description of the problem.
    message: str

    #: Body length declared by the frame header, when known.
    declared_length: int | None = None

    #: Number of body bytes actually available at the failure point.
    available_length: int | None = None

    #: Frame type byte, when the header was decoded.
    frame_type: int | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation."""
        result: dict[str, Any] = {
            "session_id": self.session_id,
            "kind": self.kind,
            "offset": self.offset,
            "message": self.message,
        }
        if self.declared_length is not None:
            result["declared_length"] = self.declared_length
        if self.available_length is not None:
            result["available_length"] = self.available_length
        if self.frame_type is not None:
            result["frame_type"] = self.frame_type
        return result


@dataclass(slots=True)
class PingMatch:
    """The pairing state of one PING request or one unmatched PING ACK."""

    #: Identifier of the session this PING belongs to.
    session_id: str

    #: The exact eight opaque bytes carried by the PING.
    opaque_data: bytes

    #: One of the ``PING_*`` outcome constants.
    state: str

    #: Offset of the request frame header, for a request or a matched pair.
    request_offset: int | None = None

    #: Offset of the ACK frame header, once matched or for a stray ACK.
    ack_offset: int | None = None

    #: Frame ordinal (0-based) of the request within the recording.
    request_index: int | None = None

    #: Frame ordinal (0-based) of the ACK within the recording.
    ack_index: int | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of the pairing."""
        return {
            "session_id": self.session_id,
            "opaque_data_hex": self.opaque_data.hex(),
            "state": self.state,
            "request_offset": self.request_offset,
            "ack_offset": self.ack_offset,
            "request_index": self.request_index,
            "ack_index": self.ack_index,
        }


@dataclass(slots=True)
class FrameRecord:
    """A fully decoded frame together with its position in the recording."""

    #: 0-based ordinal of the frame within the recording.
    index: int

    #: The parsed hyperframe frame object.
    frame: Frame

    #: Absolute offset of the nine-byte frame header.
    offset: int

    #: Body length declared by the frame header.
    length: int


@dataclass
class SessionReport:
    """Audit result for one independent session/recording."""

    #: Session identifier supplied by the caller.
    session_id: str

    #: Number of fully decoded frames.
    frame_count: int = 0

    #: Number of non-ACK PING frames observed.
    ping_request_count: int = 0

    #: Number of ACK PING frames observed.
    ping_ack_count: int = 0

    #: Chronological PING outcomes; request entries are updated when matched.
    ping_matches: list[PingMatch] = field(default_factory=list)

    #: Parse/integrity issues in discovery order.
    issues: list[AuditIssue] = field(default_factory=list)

    #: Decoded frame counts keyed by numeric frame type byte.
    frame_type_counts: dict[int, int] = field(default_factory=dict)

    #: Decoded frame counts keyed by hyperframe class name.
    frame_name_counts: dict[str, int] = field(default_factory=dict)

    @property
    def integrity(self) -> str:
        """Overall byte-stream integrity: ``complete``, ``truncated`` or ``malformed``."""
        kinds = {issue.kind for issue in self.issues}
        if TRUNCATED_HEADER in kinds or TRUNCATED_BODY in kinds:
            return INTEGRITY_TRUNCATED
        if kinds:
            return INTEGRITY_MALFORMED
        return INTEGRITY_COMPLETE

    @property
    def matched_count(self) -> int:
        """Number of PING requests paired with an in-session ACK."""
        return sum(match.state == PING_MATCHED for match in self.ping_matches)

    @property
    def unanswered_count(self) -> int:
        """Number of PING requests without an observed ACK."""
        return sum(match.state == PING_UNANSWERED for match in self.ping_matches)

    @property
    def stray_ack_count(self) -> int:
        """Number of ACK PINGs without an outstanding same-data request."""
        return sum(match.state == PING_STRAY_ACK for match in self.ping_matches)

    @property
    def verified(self) -> bool:
        """True when the recording is intact and every PING is paired both ways."""
        return (
            self.integrity == INTEGRITY_COMPLETE
            and self.unanswered_count == 0
            and self.stray_ack_count == 0
        )

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable report."""
        return {
            "session_id": self.session_id,
            "integrity": self.integrity,
            "verified": self.verified,
            "frame_count": self.frame_count,
            "frame_type_counts": {str(key): value for key, value in sorted(self.frame_type_counts.items())},
            "frame_name_counts": dict(sorted(self.frame_name_counts.items())),
            "ping_request_count": self.ping_request_count,
            "ping_ack_count": self.ping_ack_count,
            "matched_count": self.matched_count,
            "unanswered_count": self.unanswered_count,
            "stray_ack_count": self.stray_ack_count,
            "ping_matches": [match.to_dict() for match in self.ping_matches],
            "issues": [issue.to_dict() for issue in self.issues],
        }


@dataclass
class AuditReport:
    """Aggregated audit results for one or more independent sessions."""

    #: One report per session, in audit order.
    sessions: list[SessionReport]

    @property
    def session_count(self) -> int:
        """Number of audited sessions."""
        return len(self.sessions)

    @property
    def verified(self) -> bool:
        """True only when every audited session is intact and fully paired."""
        return bool(self.sessions) and all(session.verified for session in self.sessions)

    def session(self, session_id: str) -> SessionReport:
        """Return the report for ``session_id``."""
        for report in self.sessions:
            if report.session_id == session_id:
                return report
        raise KeyError(session_id)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable report."""
        return {
            "verified": self.verified,
            "session_count": len(self.sessions),
            "sessions": [session.to_dict() for session in self.sessions],
        }


class FrameStreamReader:
    """
    Reassemble HTTP/2 frames from arbitrarily chunked raw bytes.

    Feed chunks with :meth:`feed`; every complete frame is decoded immediately
    and returned as a :class:`FrameRecord`.  Chunk boundaries never affect
    framing: a frame split across any number of reads is reassembled.  After
    the final chunk, call :meth:`finish` to turn a leftover partial frame into
    an :class:`AuditIssue` instead of leaking a low-level EOF/struct error.

    A bounded frame whose body fails to parse (for example a PING with a length
    other than eight) is reported as an issue and the reader advances by the
    declared frame size, so subsequent frames stay aligned.
    """

    def __init__(self, session_id: str = "", *, strict_unknown: bool = False) -> None:
        #: Session identifier stamped on every issue.
        self.session_id = session_id

        #: Forwarded to :meth:`Frame.parse_frame_header`; unknown frame types
        #: are wrapped as ExtensionFrame unless strict mode is requested.
        self.strict_unknown = strict_unknown

        self._buffer = bytearray()
        #: Parse position relative to the start of ``self._buffer``.
        self._pos = 0
        #: Absolute recording offset corresponding to ``self._buffer[0]``.
        self._absolute = 0
        self._next_index = 0
        #: Set once a header cannot be decoded; the tail is already reported.
        self._terminal_error = False

        #: All successfully decoded frame records.
        self.records: list[FrameRecord] = []

        #: All issues discovered so far (including the :meth:`finish` residue).
        self.issues: list[AuditIssue] = []

    def feed(self, chunk: bytes | bytearray | memoryview | None) -> list[FrameRecord]:
        """Append one read chunk and decode every frame that is now complete."""
        if chunk:
            self._buffer.extend(chunk)
        return self._drain()

    def finish(self) -> list[AuditIssue]:
        """
        Flush the end of a finite recording.

        Classifies any bytes left after the last complete frame as a truncated
        header or truncated body and appends the resulting issue.  Returns the
        newly created residue issues (usually zero or one).
        """
        if self._terminal_error:
            return []

        residue = len(self._buffer) - self._pos
        if residue == 0:
            return []

        offset = self._absolute + self._pos
        if residue < FRAME_HEADER_SIZE:
            issue = AuditIssue(
                session_id=self.session_id,
                kind=TRUNCATED_HEADER,
                offset=offset,
                message=(
                    f"Truncated frame header at offset {offset}: "
                    f"expected {FRAME_HEADER_SIZE} bytes, {residue} available at end of recording"
                ),
                available_length=residue,
            )
            self.issues.append(issue)
            return [issue]

        header_bytes = memoryview(self._buffer)[self._pos:self._pos + FRAME_HEADER_SIZE]
        try:
            _, declared_length = Frame.parse_frame_header(header_bytes, strict=self.strict_unknown)
        except HyperframeError as err:
            issue = AuditIssue(
                session_id=self.session_id,
                kind=INVALID_HEADER,
                offset=offset,
                message=f"Invalid frame header at offset {offset}: {err}",
                available_length=residue,
            )
            self.issues.append(issue)
            return [issue]
        finally:
            header_bytes.release()

        body_available = residue - FRAME_HEADER_SIZE
        issue = AuditIssue(
            session_id=self.session_id,
            kind=TRUNCATED_BODY,
            offset=offset,
            message=(
                f"Truncated frame body at offset {offset}: header declares "
                f"{declared_length} body bytes but only {body_available} "
                "body bytes are present before end of recording"
            ),
            declared_length=declared_length,
            available_length=body_available,
        )
        self.issues.append(issue)
        return [issue]

    def _drain(self) -> list[FrameRecord]:
        produced: list[FrameRecord] = []
        buffer = self._buffer

        while True:
            remaining = len(buffer) - self._pos
            if remaining < FRAME_HEADER_SIZE:
                break

            # Slicing a bytearray yields a fresh copy; the parser never exports
            # the reader's persistent buffer, so compaction cannot resize a
            # live export.
            header_view = memoryview(buffer[self._pos:self._pos + FRAME_HEADER_SIZE])
            try:
                try:
                    frame, declared_length = Frame.parse_frame_header(
                        header_view, strict=self.strict_unknown,
                    )
                except HyperframeError as err:
                    offset = self._absolute + self._pos
                    self.issues.append(
                        AuditIssue(
                            session_id=self.session_id,
                            kind=INVALID_HEADER,
                            offset=offset,
                            message=f"Invalid frame header at offset {offset}: {err}",
                        ),
                    )
                    # No reliable boundary without a decoded length; mark the
                    # stream terminal so finish() does not report the same tail.
                    self._terminal_error = True
                    break
            finally:
                header_view.release()

            frame_end = self._pos + FRAME_HEADER_SIZE + declared_length
            if len(buffer) < frame_end:
                # Header is complete but the body has not arrived yet.
                break

            body_view = memoryview(buffer[self._pos + FRAME_HEADER_SIZE:frame_end])
            try:
                try:
                    frame.parse_body(body_view)
                except HyperframeError as err:
                    offset = self._absolute + self._pos
                    self.issues.append(
                        AuditIssue(
                            session_id=self.session_id,
                            kind=MALFORMED_FRAME,
                            offset=offset,
                            message=(
                                f"Malformed {type(frame).__name__} at offset {offset}: {err}"
                            ),
                            declared_length=declared_length,
                            available_length=declared_length,
                            frame_type=frame.type if isinstance(frame.type, int) else None,
                        ),
                    )
                else:
                    record = FrameRecord(
                        index=self._next_index,
                        frame=frame,
                        offset=self._absolute + self._pos,
                        length=declared_length,
                    )
                    self._next_index += 1
                    self.records.append(record)
                    produced.append(record)
            finally:
                body_view.release()

            # The frame boundary is known even when its body was invalid, so
            # skip the whole frame and keep the remaining stream aligned.
            self._pos = frame_end

        if self._pos:
            del buffer[:self._pos]
            self._absolute += self._pos
            self._pos = 0

        return produced


class _SessionAccumulator:
    """Single-pass PING matcher and frame counter for one session."""

    __slots__ = ("report", "pending")

    def __init__(self, session_id: str) -> None:
        self.report = SessionReport(session_id=session_id)
        #: Outstanding request matches keyed by exact eight-byte opaque data.
        self.pending: dict[bytes, deque[PingMatch]] = defaultdict(deque)

    def add_issue(self, issue: AuditIssue) -> None:
        self.report.issues.append(issue)

    def observe(self, frame: Frame, index: int, offset: int) -> None:
        """Account for one successfully parsed frame and pair PINGs."""
        report = self.report

        report.frame_count += 1
        frame_type = frame.type
        if isinstance(frame_type, int):
            report.frame_type_counts[frame_type] = report.frame_type_counts.get(frame_type, 0) + 1

        if frame_type != PING_TYPE or not isinstance(frame, PingFrame):
            return

        opaque_data = frame.opaque_data
        if "ACK" in frame.flags:
            report.ping_ack_count += 1
            waiting = self.pending.get(opaque_data)
            if waiting:
                request_match = waiting.popleft()
                request_match.state = PING_MATCHED
                request_match.ack_offset = offset
                request_match.ack_index = index
                if not waiting:
                    del self.pending[opaque_data]
            else:
                report.ping_matches.append(
                    PingMatch(
                        session_id=report.session_id,
                        opaque_data=opaque_data,
                        state=PING_STRAY_ACK,
                        ack_offset=offset,
                        ack_index=index,
                    ),
                )
        else:
            report.ping_request_count += 1
            request_match = PingMatch(
                session_id=report.session_id,
                opaque_data=opaque_data,
                state=PING_UNANSWERED,
                request_offset=offset,
                request_index=index,
            )
            report.ping_matches.append(request_match)
            self.pending[opaque_data].append(request_match)

    def finalize(self) -> SessionReport:
        """Derive class-name counts from type counts after the hot walk."""
        self.report.frame_name_counts = {
            FRAMES.get(frame_type, ExtensionFrame).__name__: count
            for frame_type, count in sorted(self.report.frame_type_counts.items())
        }
        return self.report


def build_session_report(
    session_id: str,
    records: Iterable[FrameRecord],
    issues: Iterable[AuditIssue],
) -> SessionReport:
    """
    Pair PING requests with ACKs from decoded frame records.

    Matching uses exact eight-byte opaque data with FIFO queues per payload
    value, all within ``session_id``.  Malformed or truncated PINGs never reach
    the queues because they have no :class:`FrameRecord`.
    """
    accumulator = _SessionAccumulator(session_id)
    for issue in issues:
        accumulator.add_issue(issue)
    for record in records:
        accumulator.observe(record.frame, record.index, record.offset)
    return accumulator.finalize()


def audit_buffer(
    session_id: str,
    data: bytes | bytearray | memoryview,
    *,
    strict_unknown: bool = False,
) -> SessionReport:
    """
    Audit one contiguous raw recording in a single offset walk.

    This is the performance-critical path: header and body slices are
    zero-copy :class:`memoryview` views and the matching runs inline, so the
    added audit bookkeeping stays well within a small fraction of raw frame
    decoding throughput.  Truncated tails and malformed bounded frames produce
    explicit issues instead of exceptions or false pairings.
    """
    accumulator = _SessionAccumulator(session_id)
    view = memoryview(data)
    total = len(view)
    offset = 0
    frame_index = 0

    try:
        while offset < total:
            remaining = total - offset
            if remaining < FRAME_HEADER_SIZE:
                accumulator.add_issue(
                    AuditIssue(
                        session_id=session_id,
                        kind=TRUNCATED_HEADER,
                        offset=offset,
                        message=(
                            f"Truncated frame header at offset {offset}: expected "
                            f"{FRAME_HEADER_SIZE} bytes, {remaining} available at end of recording"
                        ),
                        available_length=remaining,
                    ),
                )
                break

            header_slice = view[offset:offset + FRAME_HEADER_SIZE]
            try:
                frame, declared_length = Frame.parse_frame_header(
                    header_slice,
                    strict=strict_unknown,
                )
            except HyperframeError as err:
                # The nine header bytes are structurally present, but frame
                # construction/validation rejected them (for example a PING on
                # a non-zero stream).  Recover the 24-bit declared length so the
                # walk skips this bad boundary and keeps decoding later frames.
                declared_length = (
                    (header_slice[0] << 16) | (header_slice[1] << 8) | header_slice[2]
                )
                frame_end = offset + FRAME_HEADER_SIZE + declared_length
                accumulator.add_issue(
                    AuditIssue(
                        session_id=session_id,
                        kind=MALFORMED_FRAME,
                        offset=offset,
                        message=f"Malformed frame at offset {offset}: {err}",
                        declared_length=declared_length,
                        frame_type=header_slice[3],
                    ),
                )
                if frame_end > total:
                    body_available = total - (offset + FRAME_HEADER_SIZE)
                    accumulator.add_issue(
                        AuditIssue(
                            session_id=session_id,
                            kind=TRUNCATED_BODY,
                            offset=offset,
                            message=(
                                f"Truncated frame body at offset {offset}: header declares "
                                f"{declared_length} body bytes but only {body_available} body "
                                "bytes are present before end of recording"
                            ),
                            declared_length=declared_length,
                            available_length=body_available,
                        ),
                    )
                    break
                offset = frame_end
                continue

            body_start = offset + FRAME_HEADER_SIZE
            frame_end = body_start + declared_length
            if frame_end > total:
                body_available = total - body_start
                accumulator.add_issue(
                    AuditIssue(
                        session_id=session_id,
                        kind=TRUNCATED_BODY,
                        offset=offset,
                        message=(
                            f"Truncated frame body at offset {offset}: header declares "
                            f"{declared_length} body bytes but only {body_available} body "
                            "bytes are present before end of recording"
                        ),
                        declared_length=declared_length,
                        available_length=body_available,
                    ),
                )
                break

            try:
                frame.parse_body(view[body_start:frame_end])
            except HyperframeError as err:
                accumulator.add_issue(
                    AuditIssue(
                        session_id=session_id,
                        kind=MALFORMED_FRAME,
                        offset=offset,
                        message=f"Malformed {type(frame).__name__} at offset {offset}: {err}",
                        declared_length=declared_length,
                        available_length=declared_length,
                        frame_type=frame.type if isinstance(frame.type, int) else None,
                    ),
                )
            else:
                accumulator.observe(frame, frame_index, offset)
                frame_index += 1

            # The declared boundary is known even for a malformed body, so
            # skip the whole frame and keep the remaining stream aligned.
            offset = frame_end
    finally:
        view.release()

    return accumulator.finalize()


def audit_session(
    session_id: str,
    source: Source,
    *,
    chunk_size: int = 65536,
    strict_unknown: bool = False,
) -> SessionReport:
    """
    Audit one session recording from bytes, a file-like object, or chunk iterable.

    Chunked and file inputs are reassembled before scanning, so the result is
    independent of the read granularity: one shot, one byte at a time, or any
    ``chunk_size`` produce the same report.  The complete finite recording is
    consumed; use :class:`FrameStreamReader` directly for incremental/live
    frame streams.

    :param session_id: Stable identifier for the session.  Pairing is scoped to
                       this identifier; use distinct ids for parallel recordings
                       that happen to contain identical PING data.
    :param source: Complete ``bytes``/``bytearray``/``memoryview``, a binary
                    file-like object with ``read``, or an iterable of chunks.
    :param chunk_size: Read size used for file-like objects.  Does not affect
                       the result.
    :param strict_unknown: Passed to frame header parsing for unknown types.
    :returns: A :class:`SessionReport` with pair states and explicit issues.
    """
    if isinstance(source, (bytes, bytearray, memoryview)):
        return audit_buffer(session_id, source, strict_unknown=strict_unknown)

    if hasattr(source, "read") and callable(source.read):
        stream: BinaryIO = source  # type: ignore[assignment]
        parts: list[bytes] = []
        while True:
            chunk = stream.read(chunk_size)
            if not chunk:
                break
            parts.append(bytes(chunk))
        return audit_buffer(session_id, b"".join(parts), strict_unknown=strict_unknown)

    chunks = [bytes(chunk) for chunk in source]
    return audit_buffer(session_id, b"".join(chunks), strict_unknown=strict_unknown)


def audit_path(
    session_id: str,
    path: str | Path,
    *,
    chunk_size: int = 65536,
    strict_unknown: bool = False,
) -> SessionReport:
    """Audit a recording file; the file is opened and closed by this function."""
    with Path(path).open("rb") as handle:
        return audit_session(
            session_id,
            handle,
            chunk_size=chunk_size,
            strict_unknown=strict_unknown,
        )


def audit_recordings(
    recordings: Mapping[str, Source] | Iterable[tuple[str, Source]],
    *,
    chunk_size: int = 65536,
    strict_unknown: bool = False,
) -> AuditReport:
    """
    Audit multiple independent sessions in one batch.

    Each session is parsed and matched separately, so identical PING payloads
    in two recordings cannot cross-match and a bad recording does not affect
    the others.  Recordings may be given as a ``{session_id: source}`` mapping
    or an iterable of ``(session_id, source)`` pairs.
    """
    if isinstance(recordings, Mapping):
        items: list[tuple[str, Source]] = list(recordings.items())
    else:
        items = [(str(session_id), source) for session_id, source in recordings]

    sessions = [
        audit_session(session_id, source, chunk_size=chunk_size, strict_unknown=strict_unknown)
        for session_id, source in items
    ]
    return AuditReport(sessions)


def _human_summary(report: SessionReport) -> str:
    lines = [
        f"session {report.session_id!r}: integrity={report.integrity} verified={report.verified} "
        f"frames={report.frame_count} ping_requests={report.ping_request_count} "
        f"ping_acks={report.ping_ack_count} matched={report.matched_count} "
        f"unanswered={report.unanswered_count} stray_acks={report.stray_ack_count} "
        f"issues={len(report.issues)}",
    ]
    for match in report.ping_matches:
        lines.append(
            f"  PING {match.opaque_data.hex()} {match.state} "
            f"request@{match.request_offset} ack@{match.ack_offset}",
        )
    for issue in report.issues:
        lines.append(f"  ISSUE {issue.kind} @offset {issue.offset}: {issue.message}")
    return "\n".join(lines)


def _parse_cli_specs(arguments: Sequence[str]) -> list[tuple[str, Path]]:
    specs: list[tuple[str, Path]] = []
    for argument in arguments:
        if "=" in argument:
            session_id, path_text = argument.split("=", 1)
            path = Path(path_text)
            whole = Path(argument)
            if session_id and (path.exists() or not whole.exists()):
                specs.append((session_id, path))
                continue
        path = Path(argument)
        specs.append((path.stem, path))
    return specs


def main(argv: Sequence[str] | None = None) -> int:
    """Command-line entry point: ``python -m hyperframe.ping_audit SESSION=PATH ...``."""
    parser = argparse.ArgumentParser(
        prog="python -m hyperframe.ping_audit",
        description="Audit HTTP/2 PING request/ACK pairing in raw recordings.",
    )
    parser.add_argument(
        "recordings",
        nargs="+",
        help="Recording paths, optionally prefixed as SESSION_ID=PATH.",
    )
    parser.add_argument("--json", action="store_true", help="Write the full report as JSON.")
    parser.add_argument(
        "--chunk-size",
        type=int,
        default=65536,
        help="Read granularity for file inputs (results are granularity-independent).",
    )
    parser.add_argument(
        "--strict-unknown",
        action="store_true",
        help="Treat unknown frame types as errors instead of ExtensionFrame.",
    )
    args = parser.parse_args(argv)

    specs = _parse_cli_specs(args.recordings)
    reports = [
        audit_path(session_id, path, chunk_size=args.chunk_size, strict_unknown=args.strict_unknown)
        for session_id, path in specs
    ]
    report = AuditReport(reports)

    if args.json:
        json.dump(report.to_dict(), sys.stdout, indent=2, ensure_ascii=False)
        sys.stdout.write("\n")
    else:
        for session_report in reports:
            print(_human_summary(session_report))

    return 0 if report.verified else 1


if __name__ == "__main__":
    raise SystemExit(main())
