"""Index health inspection and physical chunk reconciliation.

The summary's ``ChunkIndex`` records are the directory an indexed read relies on,
but a corrupted or incompletely written index can declare time bounds or offsets
that disagree with the actual ``Chunk`` records in the data section. This module
reads only record framing and chunk headers (never chunk payloads) to reconcile
the two, and produces a terminal-readable report of exactly which ranges the
index covers and which parts are still confirmed by the physical file.

The read path uses :func:`reconcile_candidate_indexes` so that queue scheduling
keys are built from the authoritative chunk header bounds and so that a damaged
index cannot hide healthy chunks. The command line entry point
(``python -m mcap index-audit FILE``) uses :func:`audit_stream` for the full
report, including an optional deep payload verification.
"""

import os
import struct
from dataclasses import dataclass, field, replace
from typing import IO, Any, Dict, List, Optional, Sequence, Tuple

from .data_stream import ReadDataStream
from .opcode import Opcode
from .records import Chunk, ChunkIndex, Message
from .summary import Summary

_PREFIX = struct.Struct("<BQ")
_U32 = struct.Struct("<I")
_U64 = struct.Struct("<Q")
# Chunk body fixed fields before the compression string:
# message_start_time u64, message_end_time u64, uncompressed_size u64,
# uncompressed_crc u32.
_CHUNK_FIXED = struct.Struct("<QQQI")
_PREFIX_SIZE = _PREFIX.size
_MAGIC_SIZE = 8

OP_CHUNK = int(Opcode.CHUNK)
OP_CHUNK_INDEX = int(Opcode.CHUNK_INDEX)
OP_DATA_END = int(Opcode.DATA_END)
OP_FOOTER = int(Opcode.FOOTER)

# Finding codes. They are stable so scripts and reviewers can match on them.
FINDING_OFFSET_NOT_CHUNK = "chunk_index_offset_not_a_chunk"
FINDING_OFFSET_OUT_OF_RANGE = "chunk_index_offset_out_of_range"
FINDING_LENGTH_MISMATCH = "chunk_index_length_mismatch"
FINDING_TIME_RANGE_MISMATCH = "chunk_index_time_range_mismatch"
FINDING_COMPRESSION_MISMATCH = "chunk_index_compression_mismatch"
FINDING_DUPLICATE_OFFSET = "duplicate_chunk_index_offset"
FINDING_UNINDEXED_CHUNK = "physical_chunk_missing_from_index"
FINDING_CHUNK_UNREADABLE = "physical_chunk_unreadable"
FINDING_CHUNK_PAYLOAD_INVALID = "chunk_payload_invalid"
FINDING_OVERLAPPING_INTERVAL = "overlapping_index_time_intervals"

SEVERITY_ERROR = "error"
SEVERITY_WARNING = "warning"
SEVERITY_INFO = "info"


@dataclass(frozen=True)
class ChunkHeaderInfo:
    """The framing and header fields of one physical Chunk record.

    The chunk payload is never read while constructing this.
    """

    offset: int
    body_length: int
    record_end: int
    message_start_time: int
    message_end_time: int
    uncompressed_size: int
    uncompressed_crc: int
    compression: str
    compressed_size: int

    @property
    def total_length(self) -> int:
        """Full on-disk record length including the 9-byte record prefix."""
        return _PREFIX_SIZE + self.body_length

    def as_chunk_index(self) -> ChunkIndex:
        """Build an index descriptor from the authoritative physical header."""
        return ChunkIndex(
            chunk_length=self.total_length,
            chunk_start_offset=self.offset,
            compression=self.compression,
            compressed_size=self.compressed_size,
            message_end_time=self.message_end_time,
            message_index_length=0,
            message_index_offsets={},
            message_start_time=self.message_start_time,
            uncompressed_size=self.uncompressed_size,
        )


@dataclass
class IndexFinding:
    code: str
    severity: str
    message: str
    chunk_start_offset: Optional[int] = None
    declared: Optional[Tuple[int, int]] = None
    actual: Optional[Tuple[int, int]] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
            "chunk_start_offset": self.chunk_start_offset,
            "declared_time_range": list(self.declared) if self.declared else None,
            "actual_time_range": list(self.actual) if self.actual else None,
        }


@dataclass
class IndexAuditReport:
    file_size: Optional[int]
    chunk_indexes: List[ChunkIndex] = field(default_factory=list)
    physical_chunks: List[ChunkHeaderInfo] = field(default_factory=list)
    findings: List[IndexFinding] = field(default_factory=list)
    deep_checked: bool = False

    @property
    def healthy_offsets(self) -> frozenset:
        """Offsets whose index agrees with the physical chunk header."""
        bad = {
            f.chunk_start_offset
            for f in self.findings
            if f.code
            in (
                FINDING_TIME_RANGE_MISMATCH,
                FINDING_LENGTH_MISMATCH,
                FINDING_COMPRESSION_MISMATCH,
                FINDING_OFFSET_NOT_CHUNK,
                FINDING_OFFSET_OUT_OF_RANGE,
                FINDING_CHUNK_UNREADABLE,
                FINDING_CHUNK_PAYLOAD_INVALID,
            )
            and f.chunk_start_offset is not None
        }
        return frozenset(
            ci.chunk_start_offset
            for ci in self.chunk_indexes
            if ci.chunk_start_offset not in bad
        )

    def findings_for(self, code: str) -> List[IndexFinding]:
        return [finding for finding in self.findings if finding.code == code]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "file_size": self.file_size,
            "index_count": len(self.chunk_indexes),
            "physical_chunk_count": len(self.physical_chunks),
            "deep_checked": self.deep_checked,
            "findings": [finding.to_dict() for finding in self.findings],
            "chunk_indexes": [
                {
                    "chunk_start_offset": ci.chunk_start_offset,
                    "chunk_length": ci.chunk_length,
                    "declared_start_time": ci.message_start_time,
                    "declared_end_time": ci.message_end_time,
                    "compression": ci.compression,
                }
                for ci in self.chunk_indexes
            ],
            "physical_chunks": [
                {
                    "offset": info.offset,
                    "total_length": info.total_length,
                    "start_time": info.message_start_time,
                    "end_time": info.message_end_time,
                    "compression": info.compression,
                }
                for info in self.physical_chunks
            ],
        }

    def to_text(self) -> str:
        lines: List[str] = []
        size_text = str(self.file_size) if self.file_size is not None else "unknown"
        lines.append(
            f"MCAP index audit: {len(self.chunk_indexes)} chunk index record(s), "
            f"{len(self.physical_chunks)} physical chunk record(s), file size {size_text} bytes"
        )
        if self.deep_checked:
            lines.append("Deep verification: chunk payloads were parsed.")
        if not self.findings:
            lines.append(
                "Index health: OK - every chunk index agrees with its physical chunk."
            )
        else:
            errors = [f for f in self.findings if f.severity == SEVERITY_ERROR]
            warnings = [f for f in self.findings if f.severity == SEVERITY_WARNING]
            infos = [f for f in self.findings if f.severity == SEVERITY_INFO]
            lines.append(
                f"Index health: {len(errors)} error(s), {len(warnings)} warning(s), "
                f"{len(infos)} info item(s)."
            )
            for finding in self.findings:
                if finding.code == FINDING_OVERLAPPING_INTERVAL:
                    continue
                where = (
                    f" @offset {finding.chunk_start_offset}"
                    if finding.chunk_start_offset is not None
                    else ""
                )
                lines.append(
                    f"  [{finding.severity.upper()}] {finding.code}{where}: {finding.message}"
                )
            overlap_count = len(self.findings_for(FINDING_OVERLAPPING_INTERVAL))
            if overlap_count:
                overlap_offsets = sorted(
                    {
                        f.chunk_start_offset
                        for f in self.findings_for(FINDING_OVERLAPPING_INTERVAL)
                        if f.chunk_start_offset is not None
                    }
                )
                lines.append(
                    f"  [INFO] {FINDING_OVERLAPPING_INTERVAL}: {overlap_count} overlapping "
                    f"index interval pair(s) among offsets {overlap_offsets}; overlapping log-time "
                    f"coverage is legal, but timestamps must never be treated as unique keys."
                )
        lines.append("")
        lines.append(
            f"{'#':>3} {'index_offset':>12} {'index_len':>10} {'declared [start, end]':>34} "
            f"{'physical [start, end]':>34}  status"
        )
        physical_by_offset = {info.offset: info for info in self.physical_chunks}
        for number, ci in enumerate(self.chunk_indexes):
            info = physical_by_offset.get(ci.chunk_start_offset)
            declared = f"[{ci.message_start_time}, {ci.message_end_time}]"
            if info is None:
                actual = "not a chunk / unreadable"
                status = "BROKEN POINTER"
            else:
                actual = f"[{info.message_start_time}, {info.message_end_time}]"
                problems = []
                if (
                    ci.message_start_time != info.message_start_time
                    or ci.message_end_time != info.message_end_time
                ):
                    problems.append("time range differs")
                if ci.chunk_length != info.total_length:
                    problems.append("length differs")
                if ci.compression != info.compression:
                    problems.append("compression differs")
                status = "OK" if not problems else "; ".join(problems)
            lines.append(
                f"{number:>3} {ci.chunk_start_offset:>12} {ci.chunk_length:>10} "
                f"{declared:>34} {actual:>34}  {status}"
            )
        indexed_offsets = {ci.chunk_start_offset for ci in self.chunk_indexes}
        missing = [
            info for info in self.physical_chunks if info.offset not in indexed_offsets
        ]
        if missing:
            lines.append("")
            lines.append(
                "Physical chunks not covered by any ChunkIndex (index interval gap):"
            )
            for info in missing:
                lines.append(
                    f"  offset {info.offset}: confirmed time range "
                    f"[{info.message_start_time}, {info.message_end_time}], "
                    f"{info.compression or 'uncompressed'}"
                )
        return "\n".join(lines)


def _read_exact(stream: IO[bytes], length: int) -> bytes:
    """Read exactly ``length`` bytes, tolerating short reads from buffered streams."""
    chunks: List[bytes] = []
    remaining = length
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            raise EOFError("unexpected end of stream")
        chunks.append(bytes(chunk))
        remaining -= len(chunk)
    return b"".join(chunks)


def get_stream_size(stream: IO[bytes]) -> Optional[int]:
    try:
        stream.seek(0, os.SEEK_END)
        return stream.tell()
    except (OSError, AttributeError):
        return None


def peek_chunk_header(stream: IO[bytes], offset: int) -> Optional[ChunkHeaderInfo]:
    """Peek at the Chunk record at ``offset`` without reading its payload.

    Returns ``None`` when the offset does not frame a readable Chunk record.
    """
    try:
        stream.seek(offset)
        opcode, body_length = _PREFIX.unpack(_read_exact(stream, _PREFIX_SIZE))
        if opcode != OP_CHUNK:
            return None
        # A Chunk body always contains the 28 fixed bytes, a u32 compression length,
        # the compression string and a u64 compressed data length.
        if body_length < _CHUNK_FIXED.size + _U32.size + _U64.size:
            return None
        fixed_and_length = _read_exact(stream, _CHUNK_FIXED.size + _U32.size)
        start_time, end_time, uncompressed_size, uncompressed_crc = _CHUNK_FIXED.unpack(
            fixed_and_length[: _CHUNK_FIXED.size]
        )
        compression_length = _U32.unpack(fixed_and_length[_CHUNK_FIXED.size :])[0]
        if compression_length > body_length - _CHUNK_FIXED.size - _U32.size - _U64.size:
            return None
        tail = _read_exact(stream, compression_length + _U64.size)
        compression = tail[:compression_length].decode("utf-8", "replace")
        compressed_size = _U64.unpack(tail[compression_length:])[0]
        header_size = _CHUNK_FIXED.size + _U32.size + compression_length + _U64.size
        if header_size > body_length:
            return None
        return ChunkHeaderInfo(
            offset=offset,
            body_length=body_length,
            record_end=offset + _PREFIX_SIZE + body_length,
            message_start_time=start_time,
            message_end_time=end_time,
            uncompressed_size=uncompressed_size,
            uncompressed_crc=uncompressed_crc,
            compression=compression,
            compressed_size=compressed_size,
        )
    except (OSError, EOFError, struct.error, UnicodeDecodeError):
        return None


def sweep_data_section(stream: IO[bytes]) -> List[ChunkHeaderInfo]:
    """Walk the top-level data section and inventory every physical Chunk.

    Only record prefixes and chunk headers are read; chunk payloads are skipped
    by their declared length. The walk stops at the DataEnd or Footer record.
    """
    chunks: List[ChunkHeaderInfo] = []
    size = get_stream_size(stream)
    pos = _MAGIC_SIZE
    while True:
        try:
            stream.seek(pos)
            opcode, length = _PREFIX.unpack(_read_exact(stream, _PREFIX_SIZE))
        except (OSError, EOFError, struct.error):
            break
        if opcode in (OP_DATA_END, OP_FOOTER):
            break
        if length < 0 or (
            size is not None and pos + _PREFIX_SIZE + length > size + _MAGIC_SIZE
        ):
            # A framing length runs past the known end; the rest is not a usable chain.
            break
        if opcode == OP_CHUNK:
            info = peek_chunk_header(stream, pos)
            if info is not None:
                chunks.append(info)
        pos += _PREFIX_SIZE + length
    return chunks


def _interval_overlaps(a_start: int, a_end: int, b_start: int, b_end: int) -> bool:
    return a_start < b_end and b_start < a_end


def _window_overlaps(
    start: Optional[int], end_exclusive: Optional[int], chunk_start: int, chunk_end: int
) -> bool:
    """Same half-open [start, end) predicate as ``_chunks_matching_topics``."""
    if start is not None and chunk_end < start:
        return False
    if end_exclusive is not None and chunk_start >= end_exclusive:
        return False
    return True


def reconcile_candidate_indexes(
    stream: IO[bytes],
    candidates: Sequence[ChunkIndex],
    *,
    starting_at: Optional[int] = None,
    ending_before: Optional[int] = None,
) -> Tuple[List[ChunkIndex], List[IndexFinding]]:
    """Reconcile the chunk indexes a query selected with the physical chunks.

    Each candidate's Chunk header is peeked (framing/header bytes only). The
    returned descriptors carry the authoritative header time range and record
    length, so the log-time queue schedules a chunk from bounds that actually
    cover its messages even when the summary index's interval is incomplete.
    Descriptors are de-duplicated by physical offset (duplicate/overlapping
    index entries describe one chunk).

    If a candidate is inconsistent or unreadable, a metadata-only sweep of the
    data section inventories every physical chunk and adds the ones the summary
    index missed or mis-pointed at, so healthy chunks are still queried.
    Returns the descriptors to read and the findings raised during reconciliation.
    """
    findings: List[IndexFinding] = []
    plans: List[ChunkIndex] = []
    seen_offsets: set[int] = set()
    suspect = False

    for ci in candidates:
        info = peek_chunk_header(stream, ci.chunk_start_offset)
        if info is None:
            suspect = True
            findings.append(
                IndexFinding(
                    FINDING_OFFSET_NOT_CHUNK,
                    SEVERITY_ERROR,
                    f"selected ChunkIndex at offset {ci.chunk_start_offset} does not frame a "
                    f"readable Chunk record; falling back to the physical chunk inventory.",
                    ci.chunk_start_offset,
                    (ci.message_start_time, ci.message_end_time),
                )
            )
            continue

        effective = ci
        if (
            ci.message_start_time != info.message_start_time
            or ci.message_end_time != info.message_end_time
        ):
            suspect = True
            findings.append(
                IndexFinding(
                    FINDING_TIME_RANGE_MISMATCH,
                    SEVERITY_ERROR,
                    f"ChunkIndex offset {ci.chunk_start_offset} declares "
                    f"[{ci.message_start_time}, {ci.message_end_time}] but the Chunk header "
                    f"covers [{info.message_start_time}, {info.message_end_time}]; using the "
                    f"physical range for ordering and window selection.",
                    ci.chunk_start_offset,
                    (ci.message_start_time, ci.message_end_time),
                    (info.message_start_time, info.message_end_time),
                )
            )
            effective = replace(
                effective,
                message_start_time=info.message_start_time,
                message_end_time=info.message_end_time,
            )
        if ci.chunk_length != info.total_length:
            suspect = True
            findings.append(
                IndexFinding(
                    FINDING_LENGTH_MISMATCH,
                    SEVERITY_WARNING,
                    f"ChunkIndex offset {ci.chunk_start_offset} length {ci.chunk_length} does "
                    f"not match the physical record span {info.total_length}; using the "
                    f"physical span.",
                    ci.chunk_start_offset,
                )
            )
            effective = replace(effective, chunk_length=info.total_length)

        if not _window_overlaps(
            starting_at,
            ending_before,
            effective.message_start_time,
            effective.message_end_time,
        ):
            # The authoritative bounds say this chunk has no message in the window.
            continue
        if effective.chunk_start_offset in seen_offsets:
            findings.append(
                IndexFinding(
                    FINDING_DUPLICATE_OFFSET,
                    SEVERITY_WARNING,
                    f"duplicate ChunkIndex entries for offset {effective.chunk_start_offset}; "
                    f"the chunk is read once.",
                    effective.chunk_start_offset,
                )
            )
            continue
        seen_offsets.add(effective.chunk_start_offset)
        plans.append(effective)

    if suspect:
        for info in sweep_data_section(stream):
            if info.offset in seen_offsets:
                continue
            if not _window_overlaps(
                starting_at,
                ending_before,
                info.message_start_time,
                info.message_end_time,
            ):
                continue
            findings.append(
                IndexFinding(
                    FINDING_UNINDEXED_CHUNK,
                    SEVERITY_WARNING,
                    f"recovered physical Chunk at offset {info.offset} covering "
                    f"[{info.message_start_time}, {info.message_end_time}] during index repair.",
                    info.offset,
                    actual=(info.message_start_time, info.message_end_time),
                )
            )
            seen_offsets.add(info.offset)
            plans.append(info.as_chunk_index())

    return plans, findings


def detect_index_set_damage(
    summary: Summary, file_size: Optional[int] = None
) -> List[IndexFinding]:
    """Cheap, I/O-free integrity signals for a summary's ChunkIndex set.

    These checks look for damage that makes declared index bounds untrustworthy
    *before* choosing which chunks to read: duplicate pointers, impossible
    fields, pointers outside the file, a chunk count that disagrees with the
    statistics, or index time extrema that disagree with the file-wide
    statistics range. A time-field mutation that stays structurally plausible
    is still caught per selected candidate by :func:`reconcile_candidate_indexes`.
    """
    findings: List[IndexFinding] = []
    indexes = summary.chunk_indexes
    seen_offsets: set[int] = set()
    index_start_min: Optional[int] = None
    index_end_max: Optional[int] = None
    for number, ci in enumerate(indexes):
        if index_start_min is None or ci.message_start_time < index_start_min:
            index_start_min = ci.message_start_time
        if index_end_max is None or ci.message_end_time > index_end_max:
            index_end_max = ci.message_end_time
        if ci.chunk_start_offset in seen_offsets:
            findings.append(
                IndexFinding(
                    FINDING_DUPLICATE_OFFSET,
                    SEVERITY_ERROR,
                    f"ChunkIndex #{number} duplicates chunk offset {ci.chunk_start_offset}.",
                    ci.chunk_start_offset,
                    (ci.message_start_time, ci.message_end_time),
                )
            )
        seen_offsets.add(ci.chunk_start_offset)
        if ci.message_start_time > ci.message_end_time:
            findings.append(
                IndexFinding(
                    FINDING_TIME_RANGE_MISMATCH,
                    SEVERITY_ERROR,
                    f"ChunkIndex #{number} at offset {ci.chunk_start_offset} has "
                    f"start {ci.message_start_time} after end {ci.message_end_time}.",
                    ci.chunk_start_offset,
                    (ci.message_start_time, ci.message_end_time),
                )
            )
        if ci.chunk_length <= 0:
            findings.append(
                IndexFinding(
                    FINDING_LENGTH_MISMATCH,
                    SEVERITY_ERROR,
                    f"ChunkIndex #{number} at offset {ci.chunk_start_offset} has non-positive "
                    f"chunk_length {ci.chunk_length}.",
                    ci.chunk_start_offset,
                )
            )
        if file_size is not None and (
            ci.chunk_start_offset < _MAGIC_SIZE
            or ci.chunk_start_offset >= file_size
            or ci.chunk_start_offset + ci.chunk_length > file_size
        ):
            findings.append(
                IndexFinding(
                    FINDING_OFFSET_OUT_OF_RANGE,
                    SEVERITY_ERROR,
                    f"ChunkIndex #{number} at offset {ci.chunk_start_offset} with length "
                    f"{ci.chunk_length} runs outside the {file_size}-byte file.",
                    ci.chunk_start_offset,
                )
            )

    statistics = summary.statistics
    if statistics is not None:
        if statistics.chunk_count and statistics.chunk_count != len(indexes):
            findings.append(
                IndexFinding(
                    FINDING_UNINDEXED_CHUNK,
                    SEVERITY_ERROR,
                    f"Statistics report {statistics.chunk_count} chunks but the summary lists "
                    f"{len(indexes)} ChunkIndex records; the index directory is incomplete.",
                )
            )
        index_start = index_start_min
        index_end = index_end_max
        if (
            index_start is not None
            and statistics.message_start_time
            and index_start != statistics.message_start_time
        ):
            findings.append(
                IndexFinding(
                    FINDING_TIME_RANGE_MISMATCH,
                    SEVERITY_ERROR,
                    f"the earliest ChunkIndex start {index_start} disagrees with the statistics "
                    f"message start {statistics.message_start_time}; an index interval "
                    f"is incomplete.",
                    declared=(index_start, index_end),
                    actual=(
                        statistics.message_start_time,
                        statistics.message_end_time,
                    ),
                )
            )
        if (
            index_end is not None
            and statistics.message_end_time
            and index_end != statistics.message_end_time
        ):
            findings.append(
                IndexFinding(
                    FINDING_TIME_RANGE_MISMATCH,
                    SEVERITY_ERROR,
                    f"the latest ChunkIndex end {index_end} disagrees with the statistics message "
                    f"end {statistics.message_end_time}; an index interval is incomplete.",
                    declared=(index_start, index_end),
                    actual=(
                        statistics.message_start_time,
                        statistics.message_end_time,
                    ),
                )
            )
    return findings


def reconcile_index_set(
    stream: IO[bytes],
    summary: Summary,
    *,
    starting_at: Optional[int] = None,
    ending_before: Optional[int] = None,
) -> Tuple[List[ChunkIndex], List[IndexFinding]]:
    """Recover the authoritative chunk plan for a suspected damaged index set.

    Runs the metadata-only physical inventory (record prefixes and chunk
    headers, no payloads) and returns one descriptor per physical chunk
    overlapping the window. Unlike :func:`audit_stream` this stays linear in
    the number of chunks and does not build pairwise overlap findings, so the
    query hot path keeps bounded resident state even on a large file whose
    chunks all overlap in time. The caller already holds the structural damage
    findings from :func:`detect_index_set_damage`.
    """
    plans: List[ChunkIndex] = []
    for info in sweep_data_section(stream):
        if _window_overlaps(
            starting_at,
            ending_before,
            info.message_start_time,
            info.message_end_time,
        ):
            plans.append(info.as_chunk_index())
    return plans, []


def audit_stream(
    stream: IO[bytes],
    summary: Optional[Summary],
    *,
    deep: bool = False,
) -> IndexAuditReport:
    """Build a full index health report for a seekable MCAP stream."""
    file_size = get_stream_size(stream)
    indexes: List[ChunkIndex] = (
        list(summary.chunk_indexes) if summary is not None else []
    )
    physical = sweep_data_section(stream)
    physical_by_offset = {info.offset: info for info in physical}
    report = IndexAuditReport(
        file_size=file_size,
        chunk_indexes=indexes,
        physical_chunks=physical,
        deep_checked=deep,
    )

    seen_offsets: Dict[int, int] = {}
    for number, ci in enumerate(indexes):
        where = f"ChunkIndex #{number}"
        if ci.chunk_start_offset in seen_offsets:
            report.findings.append(
                IndexFinding(
                    FINDING_DUPLICATE_OFFSET,
                    SEVERITY_WARNING,
                    f"{where} and ChunkIndex #{seen_offsets[ci.chunk_start_offset]} both point at "
                    f"chunk offset {ci.chunk_start_offset}; the chunk is read once.",
                    ci.chunk_start_offset,
                    (ci.message_start_time, ci.message_end_time),
                )
            )
        else:
            seen_offsets[ci.chunk_start_offset] = number

        if file_size is not None and (
            ci.chunk_start_offset < _MAGIC_SIZE
            or ci.chunk_start_offset >= file_size
            or ci.chunk_length <= 0
            or ci.chunk_start_offset + ci.chunk_length > file_size
        ):
            report.findings.append(
                IndexFinding(
                    FINDING_OFFSET_OUT_OF_RANGE,
                    SEVERITY_ERROR,
                    f"{where} declares offset {ci.chunk_start_offset} length {ci.chunk_length} "
                    f"outside the {file_size}-byte file.",
                    ci.chunk_start_offset,
                    (ci.message_start_time, ci.message_end_time),
                )
            )
            continue

        info = physical_by_offset.get(ci.chunk_start_offset)
        if info is None:
            peeked = peek_chunk_header(stream, ci.chunk_start_offset)
            if peeked is None:
                report.findings.append(
                    IndexFinding(
                        FINDING_OFFSET_NOT_CHUNK,
                        SEVERITY_ERROR,
                        f"{where} points at offset {ci.chunk_start_offset}, which does not frame a "
                        f"Chunk record; its declared interval "
                        f"[{ci.message_start_time}, {ci.message_end_time}] is not "
                        f"physically covered.",
                        ci.chunk_start_offset,
                        (ci.message_start_time, ci.message_end_time),
                    )
                )
                continue
            info = peeked
            report.physical_chunks.append(info)
            physical_by_offset[info.offset] = info

        if ci.chunk_length != info.total_length:
            report.findings.append(
                IndexFinding(
                    FINDING_LENGTH_MISMATCH,
                    SEVERITY_WARNING,
                    f"{where} declares chunk_length {ci.chunk_length} but the physical "
                    f"Chunk record spans {info.total_length} bytes.",
                    ci.chunk_start_offset,
                    (ci.message_start_time, ci.message_end_time),
                    (info.message_start_time, info.message_end_time),
                )
            )
        if ci.message_start_time != info.message_start_time or (
            ci.message_end_time != info.message_end_time
        ):
            report.findings.append(
                IndexFinding(
                    FINDING_TIME_RANGE_MISMATCH,
                    SEVERITY_ERROR,
                    f"{where} declares time range [{ci.message_start_time}, "
                    f"{ci.message_end_time}] but the Chunk header at "
                    f"{ci.chunk_start_offset} covers [{info.message_start_time}, "
                    f"{info.message_end_time}]; the index interval is incomplete or stale.",
                    ci.chunk_start_offset,
                    (ci.message_start_time, ci.message_end_time),
                    (info.message_start_time, info.message_end_time),
                )
            )
        if ci.compression != info.compression:
            report.findings.append(
                IndexFinding(
                    FINDING_COMPRESSION_MISMATCH,
                    SEVERITY_WARNING,
                    f"{where} declares compression {ci.compression!r} but the Chunk header uses "
                    f"{info.compression!r}.",
                    ci.chunk_start_offset,
                )
            )

    indexed_offsets = set(seen_offsets)
    for info in physical:
        if info.offset not in indexed_offsets:
            report.findings.append(
                IndexFinding(
                    FINDING_UNINDEXED_CHUNK,
                    SEVERITY_WARNING,
                    f"physical Chunk at offset {info.offset} covers "
                    f"[{info.message_start_time}, {info.message_end_time}] but no ChunkIndex "
                    f"record references it; the summary index interval has a gap.",
                    info.offset,
                    actual=(info.message_start_time, info.message_end_time),
                )
            )

    # Overlapping declared intervals are legal for MCAP (chunks may overlap in log time),
    # but they are reported as info so a terminal review can see the merge shape.
    for i, left in enumerate(indexes):
        for right in indexes[i + 1 :]:
            if _interval_overlaps(
                left.message_start_time,
                left.message_end_time,
                right.message_start_time,
                right.message_end_time,
            ):
                report.findings.append(
                    IndexFinding(
                        FINDING_OVERLAPPING_INTERVAL,
                        SEVERITY_INFO,
                        f"ChunkIndex offsets {left.chunk_start_offset} and "
                        f"{right.chunk_start_offset} share log-time coverage; the log-time merge "
                        f"must treat timestamps as non-unique across channels and chunks.",
                        left.chunk_start_offset,
                        (left.message_start_time, left.message_end_time),
                    )
                )

    if deep:
        _deep_verify(stream, report)

    return report


def _deep_verify(stream: IO[bytes], report: IndexAuditReport) -> None:
    """Parse every physical chunk's messages to confirm the header coverage.

    Failures are attached as findings; one bad chunk never prevents auditing the
    others.
    """
    # Imported lazily to keep the lightweight header path free of decompression imports.
    from .stream_reader import _get_chunk_data, _parse_chunk_records

    for info in list(report.physical_chunks):
        try:
            stream.seek(info.offset + _PREFIX_SIZE)
            chunk = Chunk.read(ReadDataStream(stream))
            data = _get_chunk_data(chunk, validate_crc=False)
            records = _parse_chunk_records(data)
            times = [
                record.log_time for record in records if isinstance(record, Message)
            ]
            if times:
                actual = (min(times), max(times))
                if actual != (info.message_start_time, info.message_end_time):
                    report.findings.append(
                        IndexFinding(
                            FINDING_CHUNK_PAYLOAD_INVALID,
                            SEVERITY_WARNING,
                            f"chunk at offset {info.offset} headers claim "
                            f"[{info.message_start_time}, {info.message_end_time}] "
                            f"but its messages span [{actual[0]}, {actual[1]}].",
                            info.offset,
                            (info.message_start_time, info.message_end_time),
                            actual,
                        )
                    )
        except Exception as exc:  # noqa: BLE001 - audit must report, not crash
            report.findings.append(
                IndexFinding(
                    FINDING_CHUNK_PAYLOAD_INVALID,
                    SEVERITY_ERROR,
                    f"chunk at offset {info.offset} could not be fully parsed: "
                    f"{type(exc).__name__}: {exc}",
                    info.offset,
                )
            )
