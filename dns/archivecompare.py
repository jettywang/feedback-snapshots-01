# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

"""Canonical-name comparison and deduplication for archived DNS answers.

A backup comparison tool stores transferred DNS answers in a local archive
and checks whether records describe the same canonical owner name.  DNS names
are case-insensitive per label (and relativity-sensitive), so records whose
owner names differ only in letter case are the same name under the ordinary
:class:`dns.name.Name` equality and ordering rules.

The archive is a sequence of length-prefixed DNS wire messages::

    u16 big-endian frame length, then that many bytes of DNS message wire,
    repeated for every stored source answer.

Every answer RR is decoded through dnspython's strict wire entry points and
its RR framing (fixed header plus declared RDATA length) is checked before
the owner name is allowed to become a deduplication key.  A name whose tail
is incomplete -- for example a missing root terminator at the end of a
truncated frame -- can otherwise be "completed" by the first byte of the
following RR header and render as a perfectly normal name that collides with
the preceding record.  Such a name is never normalized into an equality match:
the record becomes a :class:`FailureRecord` attributed to its source answer
range, while the healthy records around it keep their canonical groups.

Reports are normalized (groups in :class:`dns.name.Name` order, members and
failures sorted by their stable source locators), so processing the same
corpus in different access orders yields equal reports and identical
summaries and attribution.  The pipeline is streaming per frame and keeps
only compact provenance and digests, which keeps the memory overhead small.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from collections import defaultdict
from collections.abc import Iterable, Iterator
from typing import Any

import dns.exception
import dns.name
import dns.wirebase

__all__ = [
    "SourceRange",
    "Frame",
    "NamedAnswer",
    "MemberAttribution",
    "GroupSummary",
    "FailureRecord",
    "ComparisonReport",
    "ArchiveCompareError",
    "ArchiveFormatError",
    "canonical_key",
    "canonical_text",
    "build_archive",
    "iter_archive_frames",
    "compare_frames",
    "compare_archive",
    "compare_archive_file",
    "compare_messages",
    "compare_named_records",
    "format_report",
    "main",
]

_ARCHIVE_LENGTH_PREFIX = 2
_MAX_FRAME_LENGTH = 0xFFFF


class ArchiveCompareError(dns.exception.DNSException):
    """Base class for errors raised by the archive comparison tool."""


class ArchiveFormatError(ArchiveCompareError):
    """The length-prefixed archive framing is invalid."""


class SourceRange:
    """The range of one source answer inside its archive.

    :ivar source: Logical source/archive identifier (file name, corpus name).
    :ivar offset: Absolute byte offset of the attributed RR (or frame) start
        within *source*; ``-1`` when the source has no positional layout.
    :ivar length: Byte length of the attributed RR/frame; ``-1`` when unknown.
    :ivar answer_index: Zero-based index of the answer RR inside its message;
        ``-1`` for a frame- or archive-level failure.
    :ivar locator: Stable, order-independent locator used for sorting and
        attribution.  It is derived from byte positions when available and
        from the frame content otherwise.
    """

    __slots__ = ("source", "offset", "length", "answer_index", "locator")

    def __init__(
        self,
        source: str,
        offset: int,
        length: int,
        answer_index: int,
        locator: str,
    ) -> None:
        self.source = source
        self.offset = offset
        self.length = length
        self.answer_index = answer_index
        self.locator = locator

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, SourceRange):
            return NotImplemented
        return (
            self.source == other.source
            and self.offset == other.offset
            and self.length == other.length
            and self.answer_index == other.answer_index
            and self.locator == other.locator
        )

    def __hash__(self) -> int:
        return hash(
            (self.source, self.offset, self.length, self.answer_index, self.locator)
        )

    def __repr__(self) -> str:
        return (
            "SourceRange("
            f"source={self.source!r}, offset={self.offset}, length={self.length}, "
            f"answer_index={self.answer_index}, locator={self.locator!r})"
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "offset": self.offset,
            "length": self.length,
            "answer_index": self.answer_index,
            "locator": self.locator,
        }


class Frame:
    """One DNS message frame as stored in an archive.

    :ivar wire: The complete DNS message wire bytes.
    :ivar source: Logical archive/source identifier.
    :ivar offset: Byte offset of ``wire`` inside *source*; ``-1`` if the
        frame comes from a non-positional iterable.
    """

    __slots__ = ("wire", "source", "offset")

    def __init__(self, wire: bytes, source: str = "archive", offset: int = 0) -> None:
        self.wire = wire
        self.source = source
        self.offset = offset

    def __repr__(self) -> str:
        return f"Frame(source={self.source!r}, offset={self.offset}, {len(self.wire)} bytes)"


class NamedAnswer:
    """A healthy name-level answer for :func:`compare_named_records`.

    :ivar name: The parsed owner name; case variants compare equal per the
        ordinary :class:`dns.name.Name` rules.
    :ivar source_range: Optional provenance range.  When omitted a stable
        content-derived range is synthesized.
    :ivar digest: Optional stable content digest of the record.
    """

    __slots__ = ("name", "source_range", "digest")

    def __init__(
        self,
        name: dns.name.Name,
        source_range: SourceRange | None = None,
        digest: str | None = None,
    ) -> None:
        self.name = name
        self.source_range = source_range
        self.digest = digest


class MemberAttribution:
    """One archived record belonging to a canonical name group.

    :ivar source_range: The source answer range of the member.
    :ivar digest: SHA-256 hex digest of the exact RR wire bytes (or of the
        caller-supplied record content).
    """

    __slots__ = ("source_range", "digest")

    def __init__(self, source_range: SourceRange, digest: str) -> None:
        self.source_range = source_range
        self.digest = digest

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, MemberAttribution):
            return NotImplemented
        return self.source_range == other.source_range and self.digest == other.digest

    def __hash__(self) -> int:
        return hash((self.source_range, self.digest))

    def __repr__(self) -> str:
        return f"MemberAttribution({self.source_range!r}, {self.digest!r})"


class GroupSummary:
    """A deduplicated canonical name group.

    :ivar canonical_name: Lower-case canonical text (trailing dot retained for
        absolute names).
    :ivar name: The canonicalized :class:`dns.name.Name` used for ordering.
    :ivar members: Group members sorted by stable source locator.
    :ivar digest: Deterministic SHA-256 summary of the canonical name and the
        sorted member attributions/digests.
    :ivar count: Number of member records.
    """

    __slots__ = ("canonical_name", "name", "members", "digest", "count")

    def __init__(
        self,
        canonical_name: str,
        name: dns.name.Name,
        members: tuple[MemberAttribution, ...],
        digest: str,
        count: int,
    ) -> None:
        self.canonical_name = canonical_name
        self.name = name
        self.members = members
        self.digest = digest
        self.count = count

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, GroupSummary):
            return NotImplemented
        return (
            self.canonical_name == other.canonical_name
            and self.name == other.name
            and self.members == other.members
            and self.digest == other.digest
            and self.count == other.count
        )

    def __repr__(self) -> str:
        return (
            f"GroupSummary({self.canonical_name!r}, count={self.count}, "
            f"digest={self.digest[:12]}...)"
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "canonical_name": self.canonical_name,
            "count": self.count,
            "digest": self.digest,
            "members": [
                {"range": member.source_range.to_dict(), "digest": member.digest}
                for member in self.members
            ],
        }


class FailureRecord:
    """A source answer that could not participate in comparison/deduplication.

    :ivar source_range: The source answer range the failure belongs to.
    :ivar stage: Parsing stage, e.g. ``"archive-framing"``,
        ``"message-header"``, ``"question"`` or ``"answer-rr"``.
    :ivar reason: Stable machine-readable reason code.
    :ivar detail: Human-readable diagnostic including offsets and lengths.
    :ivar offset: Absolute detection offset within the source when positional
        layout is known, otherwise the in-frame offset.
    """

    __slots__ = ("source_range", "stage", "reason", "detail", "offset")

    def __init__(
        self,
        source_range: SourceRange,
        stage: str,
        reason: str,
        detail: str,
        offset: int,
    ) -> None:
        self.source_range = source_range
        self.stage = stage
        self.reason = reason
        self.detail = detail
        self.offset = offset

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, FailureRecord):
            return NotImplemented
        return (
            self.source_range == other.source_range
            and self.stage == other.stage
            and self.reason == other.reason
            and self.detail == other.detail
            and self.offset == other.offset
        )

    def __repr__(self) -> str:
        return f"FailureRecord({self.source_range.locator!r}, {self.reason!r}, {self.detail!r})"

    def to_dict(self) -> dict[str, Any]:
        return {
            "range": self.source_range.to_dict(),
            "stage": self.stage,
            "reason": self.reason,
            "detail": self.detail,
            "offset": self.offset,
        }


class ComparisonReport:
    """Order-normalized result of comparing one archive/corpus.

    Groups are ordered with the ordinary :class:`dns.name.Name` ordering and
    every member/failure list is sorted by its stable locator, so two reports
    for the same corpus in different access orders compare equal and share
    :attr:`digest`.
    """

    __slots__ = (
        "source",
        "total_records",
        "accepted_records",
        "group_count",
        "groups",
        "failures",
        "digest",
    )

    def __init__(
        self,
        source: str,
        total_records: int,
        accepted_records: int,
        groups: tuple[GroupSummary, ...],
        failures: tuple[FailureRecord, ...],
        digest: str,
    ) -> None:
        self.source = source
        self.total_records = total_records
        self.accepted_records = accepted_records
        self.group_count = len(groups)
        self.groups = groups
        self.failures = failures
        self.digest = digest

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, ComparisonReport):
            return NotImplemented
        return (
            self.source == other.source
            and self.total_records == other.total_records
            and self.accepted_records == other.accepted_records
            and self.groups == other.groups
            and self.failures == other.failures
            and self.digest == other.digest
        )

    def __hash__(self) -> int:
        return hash(self.digest)

    def __repr__(self) -> str:
        return (
            f"ComparisonReport(source={self.source!r}, accepted={self.accepted_records}, "
            f"groups={self.group_count}, failures={len(self.failures)}, digest={self.digest[:12]}...)"
        )

    def canonical_json(self) -> str:
        """Return the deterministic JSON encoding used for :attr:`digest`."""
        payload: dict[str, Any] = {
            "source": self.source,
            "total_records": self.total_records,
            "accepted_records": self.accepted_records,
            "groups": [group.to_dict() for group in self.groups],
            "failures": [failure.to_dict() for failure in self.failures],
        }
        return json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "total_records": self.total_records,
            "accepted_records": self.accepted_records,
            "group_count": self.group_count,
            "digest": self.digest,
            "groups": [group.to_dict() for group in self.groups],
            "failures": [failure.to_dict() for failure in self.failures],
        }


def canonical_key(name: dns.name.Name) -> tuple[bytes, ...]:
    """Return the case-folded label tuple used by :meth:`dns.name.Name.__hash__`.

    The tuple includes the root label (``b""``) of absolute names, so relative
    and absolute names with the same textual labels stay distinct exactly as
    they are under :class:`dns.name.Name` equality.
    """
    return tuple(label.lower() for label in name.labels)


def canonical_text(name: dns.name.Name) -> str:
    """Return the canonical (lower-case) presentation text of *name*."""
    return name.canonicalize().to_text()


def build_archive(frames: Iterable[bytes]) -> bytes:
    """Build a length-prefixed DNS archive blob from message wire frames.

    :raises ArchiveFormatError: if a frame is larger than 65535 bytes.
    """
    chunks: list[bytes] = []
    for frame in frames:
        if len(frame) > _MAX_FRAME_LENGTH:
            raise ArchiveFormatError(
                f"archive frame is {len(frame)} bytes; maximum frame length is "
                f"{_MAX_FRAME_LENGTH}"
            )
        chunks.append(len(frame).to_bytes(_ARCHIVE_LENGTH_PREFIX, "big"))
        chunks.append(frame)
    return b"".join(chunks)


def iter_archive_frames(data: bytes, source: str = "archive") -> Iterator[Frame]:
    """Yield the complete frames of a length-prefixed archive.

    A truncated trailing frame is not yielded; use :func:`compare_archive`
    for a report that also records the framing failure against its range.
    """
    position = 0
    data_length = len(data)
    while position + _ARCHIVE_LENGTH_PREFIX <= data_length:
        frame_length = int.from_bytes(
            data[position : position + _ARCHIVE_LENGTH_PREFIX], "big"
        )
        payload_start = position + _ARCHIVE_LENGTH_PREFIX
        payload_end = payload_start + frame_length
        if payload_end > data_length:
            return
        yield Frame(data[payload_start:payload_end], source, payload_start)
        position = payload_end


def _content_locator(source: str, wire: bytes, answer_index: int) -> str:
    digest = hashlib.sha256(wire).hexdigest()[:32]
    if answer_index >= 0:
        return f"{source}:{digest}#answer{answer_index}"
    return f"{source}:{digest}#frame"


def _make_range(
    frame: Frame,
    rr_start: int,
    rr_length: int,
    answer_index: int,
) -> SourceRange:
    if frame.offset >= 0:
        absolute_offset = frame.offset + rr_start
        if answer_index >= 0:
            locator = (
                f"{frame.source}@{absolute_offset}+{rr_length}#answer{answer_index}"
            )
        else:
            locator = f"{frame.source}@{absolute_offset}#frame"
        return SourceRange(
            frame.source, absolute_offset, rr_length, answer_index, locator
        )
    if answer_index >= 0:
        locator = _content_locator(frame.source, frame.wire, answer_index)
    else:
        locator = _content_locator(frame.source, frame.wire, -1)
    return SourceRange(frame.source, rr_start, rr_length, answer_index, locator)


def _classify_error(exc: Exception) -> tuple[str, str]:
    if isinstance(exc, dns.name.NameTruncated):
        return "incomplete-name-tail", "owner-name"
    if isinstance(exc, dns.name.BadPointer):
        return "bad-compression-pointer", "owner-name"
    if isinstance(exc, dns.name.PointerChainTooLong):
        return "compression-chain-too-long", "owner-name"
    if isinstance(exc, dns.name.DecompressionForbidden):
        return "decompression-forbidden", "owner-name"
    if isinstance(exc, dns.name.BadLabelType):
        return "bad-label-type", "owner-name"
    if isinstance(exc, dns.exception.FormError):
        return "malformed-wire", "rr-framing"
    return "parse-error", "wire"


class _Observation:
    __slots__ = ("name", "rr_wire", "range")

    def __init__(self, name: dns.name.Name, rr_wire: bytes, rng: SourceRange) -> None:
        self.name = name
        self.rr_wire = rr_wire
        self.range = rng


def _scan_frame(frame: Frame) -> tuple[list[_Observation], list[FailureRecord]]:
    """Strictly scan the answer RRs of one message frame.

    The owner name is parsed with the strict wire entry point and the RR
    fixed header plus RDATA length are checked against the frame boundary.
    A failure on one RR is attributed to that RR's range and stops scanning
    the damaged frame; subsequent frames are handled independently.
    """
    wire = frame.wire
    failures: list[FailureRecord] = []
    observations: list[_Observation] = []
    parser = dns.wirebase.Parser(wire)

    if parser.remaining() < 12:
        rng = _make_range(frame, 0, len(wire), -1)
        failures.append(
            FailureRecord(
                rng,
                "message-header",
                "short-message",
                f"message frame is {len(wire)} byte(s); the 12-byte header is missing",
                frame.offset if frame.offset >= 0 else 0,
            )
        )
        return observations, failures

    try:
        _message_id, _flags, question_count, answer_count, _authority, _additional = (
            parser.get_struct("!HHHHHH")
        )
    except dns.exception.FormError as exc:  # pragma: no cover - guarded by length check
        rng = _make_range(frame, 0, len(wire), -1)
        failures.append(
            FailureRecord(
                rng, "message-header", "malformed-header", str(exc), rng.offset
            )
        )
        return observations, failures

    # Skip the question section so answer indexing starts at the answers.
    for _question_index in range(question_count):
        question_start = parser.current
        try:
            dns.name.from_wire_parser(parser, True)
            parser.get_struct("!HH")
        except Exception as exc:  # adversarial archive: isolate the bad frame
            reason, stage = _classify_error(exc)
            rng = _make_range(frame, question_start, 0, -1)
            detection = (
                frame.offset + parser.current if frame.offset >= 0 else parser.current
            )
            failures.append(
                FailureRecord(
                    rng,
                    "question",
                    reason,
                    f"question section is not intact at frame offset {question_start}: {exc}",
                    detection,
                )
            )
            return observations, failures

    for answer_index in range(answer_count):
        rr_start = parser.current
        try:
            owner = dns.name.from_wire_parser(parser, True)
            _rdtype, _rdclass, _ttl, rdlen = parser.get_struct("!HHIH")
            rdata_start = parser.current
            if rdlen > parser.remaining():
                raise dns.exception.FormError(
                    f"RR declares RDLENGTH={rdlen} but only "
                    f"{parser.remaining()} byte(s) remain after the RR header"
                )
            rr_end = rdata_start + rdlen
            rr_wire = wire[rr_start:rr_end]
            parser.get_bytes(rdlen)
        except Exception as exc:
            reason, stage = _classify_error(exc)
            rr_length = max(0, parser.current - rr_start)
            rng = _make_range(frame, rr_start, rr_length, answer_index)
            detection = (
                frame.offset + parser.current if frame.offset >= 0 else parser.current
            )
            detail = (
                f"answer RR #{answer_index} at frame offset {rr_start} cannot be "
                f"decoded as a complete name/RR boundary: {exc}"
            )
            failures.append(FailureRecord(rng, stage, reason, detail, detection))
            break

        rng = _make_range(frame, rr_start, len(rr_wire), answer_index)
        observations.append(_Observation(owner, rr_wire, rng))

    return observations, failures


class _ReportBuilder:
    def __init__(self, source: str) -> None:
        self.source = source
        self.groups: dict[dns.name.Name, list[MemberAttribution]] = defaultdict(list)
        self.failures: list[FailureRecord] = []
        self.total_records = 0

    def add_observation(self, observation: _Observation) -> None:
        self.total_records += 1
        canonical_name = observation.name.canonicalize()
        digest = hashlib.sha256(observation.rr_wire).hexdigest()
        self.groups[canonical_name].append(MemberAttribution(observation.range, digest))

    def add_named(
        self, name: dns.name.Name, rng: SourceRange | None, digest: str | None
    ) -> None:
        self.total_records += 1
        canonical_name = name.canonicalize()
        if rng is None:
            canonical = canonical_text(canonical_name)
            material = f"{canonical}\0{digest or ''}".encode()
            locator = "named:" + hashlib.sha256(material).hexdigest()[:32]
            rng = SourceRange(self.source, -1, -1, -1, locator)
        if digest is None:
            digest = hashlib.sha256(canonical_text(canonical_name).encode()).hexdigest()
        self.groups[canonical_name].append(MemberAttribution(rng, digest))

    def add_failure(self, failure: FailureRecord) -> None:
        self.failures.append(failure)

    def build(self) -> ComparisonReport:
        group_summaries: list[GroupSummary] = []
        for canonical_name, members in self.groups.items():
            ordered_members = tuple(
                sorted(
                    members,
                    key=lambda member: (member.source_range.locator, member.digest),
                )
            )
            canonical = canonical_text(canonical_name)
            digest_hash = hashlib.sha256()
            digest_hash.update(canonical.encode("utf-8"))
            digest_hash.update(b"\0")
            for member in ordered_members:
                digest_hash.update(member.source_range.locator.encode("utf-8"))
                digest_hash.update(b"\0")
                digest_hash.update(member.digest.encode("ascii"))
                digest_hash.update(b"\0")
            group_summaries.append(
                GroupSummary(
                    canonical,
                    canonical_name,
                    ordered_members,
                    digest_hash.hexdigest(),
                    len(ordered_members),
                )
            )
        group_summaries.sort(key=lambda group: group.name)
        ordered_failures = tuple(
            sorted(
                self.failures,
                key=lambda failure: (
                    failure.source_range.locator,
                    failure.stage,
                    failure.reason,
                    failure.detail,
                ),
            )
        )
        report = ComparisonReport(
            source=self.source,
            total_records=self.total_records + len(self.failures),
            accepted_records=self.total_records,
            groups=tuple(group_summaries),
            failures=ordered_failures,
            digest="",
        )
        report_digest = hashlib.sha256(
            report.canonical_json().encode("utf-8")
        ).hexdigest()
        # ComparisonReport is immutable by convention; populate the digest via
        # a fresh instance so equality includes it.
        return ComparisonReport(
            source=report.source,
            total_records=report.total_records,
            accepted_records=report.accepted_records,
            groups=report.groups,
            failures=report.failures,
            digest=report_digest,
        )


def compare_frames(frames: Iterable[Frame], *, source: str = "") -> ComparisonReport:
    """Compare and deduplicate the answer RRs of archived message frames.

    :param frames: Sequence of :class:`Frame` objects.  Frames are processed
        lazily; each frame's provenance comes from its :class:`Frame` metadata.
    :param source: Report-level source label (per-frame ``source`` fields are
        used in attribution locators regardless).
    :returns: An order-normalized :class:`ComparisonReport`.
    """
    builder = _ReportBuilder(source)
    for frame in frames:
        observations, failures = _scan_frame(frame)
        for observation in observations:
            builder.add_observation(observation)
        for failure in failures:
            builder.add_failure(failure)
    return builder.build()


def compare_archive(data: bytes, *, source: str = "archive") -> ComparisonReport:
    """Compare a length-prefixed DNS archive blob.

    Framing truncation (a length prefix or declared payload missing from the
    end of *data*) is recorded as a :class:`FailureRecord` attributed to the
    incomplete frame's source range instead of raising.
    """
    builder = _ReportBuilder(source)
    position = 0
    data_length = len(data)
    while position < data_length:
        if data_length - position < _ARCHIVE_LENGTH_PREFIX:
            rng = SourceRange(
                source,
                position,
                data_length - position,
                -1,
                f"{source}@{position}#archive-tail",
            )
            builder.add_failure(
                FailureRecord(
                    rng,
                    "archive-framing",
                    "truncated-length-prefix",
                    f"archive ends with {data_length - position} byte(s) before a "
                    "2-byte frame length prefix is complete",
                    position,
                )
            )
            break
        frame_length = int.from_bytes(
            data[position : position + _ARCHIVE_LENGTH_PREFIX], "big"
        )
        payload_start = position + _ARCHIVE_LENGTH_PREFIX
        payload_end = payload_start + frame_length
        if payload_end > data_length:
            available = data_length - payload_start
            rng = SourceRange(
                source,
                position,
                data_length - position,
                -1,
                f"{source}@{position}#truncated-frame",
            )
            builder.add_failure(
                FailureRecord(
                    rng,
                    "archive-framing",
                    "truncated-frame",
                    f"frame at archive offset {position} declares {frame_length} "
                    f"message bytes but only {available} byte(s) remain",
                    payload_start,
                )
            )
            break
        frame = Frame(data[payload_start:payload_end], source, payload_start)
        observations, failures = _scan_frame(frame)
        for observation in observations:
            builder.add_observation(observation)
        for failure in failures:
            builder.add_failure(failure)
        position = payload_end
    return builder.build()


def compare_archive_file(
    path: str | os.PathLike[str], *, source: str | None = None
) -> ComparisonReport:
    """Read a length-prefixed DNS archive file and compare it."""
    archive_path = os.fspath(path)
    with open(archive_path, "rb") as handle:
        data = handle.read()
    return compare_archive(data, source=source or archive_path)


def compare_messages(
    messages: Iterable[bytes], *, source: str = "messages"
) -> ComparisonReport:
    """Compare an iterable of complete DNS message wire bytes.

    Each message is treated as an independent source answer.  Attribution
    locators are content-derived, so shuffling the iterable does not change
    the normalized report for a fixed multiset of messages.
    """
    frames = (Frame(message, source=source, offset=-1) for message in messages)
    return compare_frames(frames, source=source)


def compare_named_records(
    records: Iterable[NamedAnswer], *, source: str = "named"
) -> ComparisonReport:
    """Deduplicate already-parsed healthy names using the Name equality rules.

    This entry point never sees wire bytes, so it is useful for checking the
    canonical equality/order contract directly.  Corrupt wire names must be
    rejected earlier by :func:`compare_archive` / :func:`compare_frames` and
    must not be handed to this function as ``Name`` objects.
    """
    builder = _ReportBuilder(source)
    for record in records:
        builder.add_named(record.name, record.source_range, record.digest)
    return builder.build()


def format_report(report: ComparisonReport) -> str:
    """Render a compact human-readable summary of *report*."""
    lines = [
        f"DNS archive comparison: source={report.source!r} "
        f"records={report.total_records} accepted={report.accepted_records} "
        f"groups={report.group_count} failures={len(report.failures)}",
        f"digest={report.digest}",
        "",
        "Canonical name groups (Name order):",
    ]
    for group in report.groups:
        lines.append(
            f"  {group.canonical_name}  count={group.count}  digest={group.digest[:16]}"
        )
        for member in group.members:
            lines.append(
                f"      - {member.source_range.locator}  sha256:{member.digest[:16]}"
            )
    if report.failures:
        lines.append("")
        lines.append("Excluded source answers (failures attributed to their ranges):")
        for failure in report.failures:
            lines.append(
                f"  ! {failure.source_range.locator} [{failure.stage}/{failure.reason}] "
                f"offset={failure.offset}"
            )
            lines.append(f"      {failure.detail}")
    return "\n".join(lines)


def main(argv: Iterable[str] | None = None) -> int:
    """Command line entry point: compare a length-prefixed archive file."""
    argument_parser = argparse.ArgumentParser(
        prog="python -m dns.archivecompare",
        description=(
            "Deduplicate archived DNS answers by canonical owner name and "
            "report incomplete names against their source answer ranges."
        ),
    )
    argument_parser.add_argument(
        "archive",
        help="length-prefixed DNS archive file path, or '-' to read stdin",
    )
    argument_parser.add_argument(
        "--json", action="store_true", help="emit the full report as JSON"
    )
    argument_parser.add_argument(
        "--fail-on-errors",
        action="store_true",
        help="exit with status 1 when the report contains excluded records",
    )
    args = argument_parser.parse_args(list(argv) if argv is not None else None)

    if args.archive == "-":
        data = sys.stdin.buffer.read()
        report = compare_archive(data, source="<stdin>")
    else:
        report = compare_archive_file(args.archive)

    if args.json:
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(format_report(report))
    if args.fail_on_errors and report.failures:
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
