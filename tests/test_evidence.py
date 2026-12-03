from __future__ import annotations

import io
from typing import TYPE_CHECKING

import pytest

from dissect.cstruct import RecordEvidence, StructureReadError, cstruct
from dissect.cstruct.exception import EOFError, ReadError
from dissect.cstruct.types.structure import ReadFrame, ReadTrace
from tests.util import NonSeekableStream, verify_compiled

if TYPE_CHECKING:
    from dissect.cstruct.cstruct import cstruct as cstruct_type

CDEF = """
struct payload {
    uint16 count;
    uint16 kind;
    uint8  items[count];
};

struct record {
    uint32  id;
    payload body;
};
"""


class LimitedStream:
    """A seekable stream that raises a cstruct ``EOFError`` once more than ``limit`` bytes are read."""

    def __init__(self, data: bytes, limit: int):
        self._fh = io.BytesIO(data)
        self.limit = limit

    def read(self, size: int = -1) -> bytes:
        position = self._fh.tell()
        if position >= self.limit:
            raise EOFError(f"Read 0 bytes, but expected {size}")

        data = self._fh.read() if size is None or size < 0 else self._fh.read(min(size, self.limit - position))

        if size is not None and size >= 0 and len(data) != size:
            raise EOFError(f"Read {len(data)} bytes, but expected {size}")
        return data

    def tell(self) -> int:
        return self._fh.tell()

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        return self._fh.seek(offset, whence)

    def seekable(self) -> bool:
        return True


@pytest.fixture
def cs(compiled: bool) -> cstruct_type:
    cs = cstruct().load(CDEF, compiled=compiled)
    assert verify_compiled(cs.record, compiled)
    return cs


def make_records(cs: cstruct_type) -> tuple[bytes, bytes]:
    """Build two records of different lengths, each with a nested, length-prefixed payload."""
    first = cs.uint32.dumps(1) + cs.uint16.dumps(2) + cs.uint16.dumps(7) + b"\x10\x20"
    second = cs.uint32.dumps(2) + cs.uint16.dumps(3) + cs.uint16.dumps(9) + b"\x30\x40\x50"
    assert len(first) == 10
    assert len(second) == 11
    return first, second


def test_read_evidence_ranges(cs: cstruct_type, compiled: bool) -> None:
    """The range of every record is determined from the real input, including the nested dynamic data."""
    first, second = make_records(cs)
    data = first + second

    evidence = cs.record.read_evidence(io.BytesIO(data))

    assert [item.range for item in evidence] == [(0, len(first)), (len(first), len(data))]
    assert all(isinstance(item, RecordEvidence) for item in evidence)
    assert evidence[0].start == 0
    assert evidence[0].end == len(first)
    assert evidence[0].size == len(first)
    assert evidence[1].start == len(first)
    assert evidence[1].end == len(data)
    assert evidence[1].size == len(second)

    assert evidence[0].value.id == 1
    assert evidence[0].value.body.count == 2
    assert evidence[0].value.body.kind == 7
    assert bytes(evidence[0].value.body.items) == b"\x10\x20"

    assert evidence[1].value.id == 2
    assert evidence[1].value.body.count == 3
    assert bytes(evidence[1].value.body.items) == b"\x30\x40\x50"


def test_read_evidence_accepts_bytes(cs: cstruct_type) -> None:
    first, second = make_records(cs)
    evidence = cs.record.read_evidence(first + second)
    assert [item.range for item in evidence] == [(0, len(first)), (len(first), len(first) + len(second))]


def test_read_evidence_empty(cs: cstruct_type) -> None:
    assert cs.record.read_evidence(b"") == []
    assert cs.record.read_evidence(io.BytesIO(b"")) == []


def test_single_structure_read_is_unchanged(cs: cstruct_type) -> None:
    """Reading a single structure directly keeps working without any evidence or trace machinery."""
    first, second = make_records(cs)
    data = first + second

    stream = io.BytesIO(data)
    record = cs.record(stream)
    assert record.id == 1
    assert stream.tell() == len(first)

    # The trace of a forensic read doesn't leak into later, regular reads
    cs.record.read_evidence(io.BytesIO(data))
    record = cs.record(io.BytesIO(second))
    assert record.id == 2
    assert bytes(record.body.items) == b"\x30\x40\x50"


def test_read_evidence_nested_interruption(cs: cstruct_type) -> None:
    """A failure inside a nested field reports the known offset and the read stage."""
    first, second = make_records(cs)
    data = first + second

    # The second record reaches its nested items, but the stream ends after only one of its three items
    cut = len(first) + 4 + 2 + 2 + 1
    assert cut < len(data)

    with pytest.raises(StructureReadError) as exc_info:
        cs.record.read_evidence(io.BytesIO(data[:cut]))

    error = exc_info.value
    assert isinstance(error, ReadError)
    assert isinstance(error.__cause__, EOFError)

    # The failing record started right after the first, complete record
    assert error.start == len(first)
    assert error.offset == cut
    assert error.stage == ("body", "items")
    assert error.field == "items"
    # The items field started after id, count and kind of the second record
    assert error.field_offset == len(first) + 8

    # Only the first, complete record is evidence, with the range confirmed before the failure
    assert [item.range for item in error.evidence] == [(0, len(first))]
    assert error.evidence[0].value.id == 1


def test_read_evidence_top_level_interruption(cs: cstruct_type) -> None:
    """A failure in a top-level field reports that field as the stage."""
    first, _ = make_records(cs)

    with pytest.raises(StructureReadError) as exc_info:
        cs.record.read_evidence(first + b"\x01\x00")

    error = exc_info.value
    assert error.start == len(first)
    assert error.offset == len(first) + 2
    assert error.stage == ("id",)
    assert error.field == "id"
    assert error.field_offset == len(first)
    assert [item.range for item in error.evidence] == [(0, len(first))]


def test_read_evidence_reports_test_stream_interruption(cs: cstruct_type) -> None:
    """The test stream itself reports the interruption once the second record enters its nested field."""
    first, second = make_records(cs)
    data = first + second

    # One item of the nested three-item array is available
    limit = len(first) + 8 + 1
    stream = LimitedStream(data, limit)

    with pytest.raises(StructureReadError) as exc_info:
        cs.record.read_evidence(stream)

    error = exc_info.value
    assert error.start == len(first)
    assert error.offset == limit
    assert error.stage == ("body", "items")
    assert error.field_offset == len(first) + 8
    assert [item.range for item in error.evidence] == [(0, len(first))]
    assert isinstance(error.__cause__, EOFError)


def test_forensic_workflow_resume_from_original(cs: cstruct_type) -> None:
    """Read the first record back from the original by its evidence, then process the full second record."""
    first, second = make_records(cs)
    data = first + second

    # A truncated archive only confirms the first record and where the second one stopped
    limit = len(first) + 8 + 1
    with pytest.raises(StructureReadError) as truncated_error:
        cs.record.read_evidence(LimitedStream(data, limit))
    confirmed = truncated_error.value.evidence
    assert [item.range for item in confirmed] == [(0, len(first))]

    # On the original, complete file, jump to the first record and read it back from the same offset
    original = io.BytesIO(data)
    original.seek(confirmed[0].start)
    first_record = cs.record(original)
    assert first_record.id == 1
    assert original.tell() == confirmed[0].end

    # Then process the complete second record, which the truncated run could only partially read
    second_record = cs.record(original)
    assert second_record.id == 2
    assert bytes(second_record.body.items) == b"\x30\x40\x50"
    assert original.tell() == len(data)

    # The full evidence covers both records, extending past the offset the truncated run confirmed
    full = cs.record.read_evidence(io.BytesIO(data))
    assert [item.range for item in full] == [(0, len(first)), (len(first), len(data))]
    assert full[1].start == truncated_error.value.start
    assert full[1].end > truncated_error.value.offset


def test_read_trace_tracks_nested_stage() -> None:
    """The trace keeps the field path and leaves the open frames in place when a read fails."""
    trace = ReadTrace()
    trace.enter("body", 10)
    trace.enter("items", 18)

    assert trace.stage == ("body", "items")
    assert trace.field_offset == 18
    assert trace.frames == [ReadFrame("body", 10), ReadFrame("items", 18)]

    trace.leave()
    assert trace.stage == ("body",)
    assert trace.field_offset == 10

    trace.leave()
    assert trace.stage == ()
    assert trace.field_offset is None


def test_read_evidence_invalid_object(cs: cstruct_type) -> None:
    with pytest.raises(TypeError, match="Invalid object type"):
        cs.record.read_evidence(123)


def test_read_evidence_requires_seekable_stream(cs: cstruct_type) -> None:
    first, _ = make_records(cs)
    with pytest.raises(TypeError, match="seekable stream"):
        cs.record.read_evidence(NonSeekableStream(first))


UNION_CDEF = """
union choice {
    uint32 a;
    uint16 b[2];
};

struct union_record {
    uint8  id;
    choice value;
};
"""


def test_read_evidence_union_ranges(compiled: bool) -> None:
    """Static unions, both nested and as top-level records, keep absolute ranges and offsets."""
    cs = cstruct().load(UNION_CDEF, compiled=compiled)

    first = bytes([1]) + cs.uint32.dumps(0x41424344)
    second = bytes([2]) + cs.uint32.dumps(7)
    evidence = cs.union_record.read_evidence(first + second)

    assert [item.range for item in evidence] == [(0, 5), (5, 10)]
    assert evidence[0].value.value.a == 0x41424344
    assert evidence[1].value.value.a == 7

    union_evidence = cs.choice.read_evidence(cs.uint32.dumps(1) + cs.uint32.dumps(2))
    assert [item.range for item in union_evidence] == [(0, 4), (4, 8)]


def test_read_evidence_union_interruption(compiled: bool) -> None:
    """A failure in a nested union field reports its absolute offset in the source stream."""
    cs = cstruct().load(UNION_CDEF, compiled=compiled)

    first = bytes([1]) + cs.uint32.dumps(0x41424344)
    # The second record only has its id and two of the four union bytes
    truncated = first + bytes([2]) + b"\x00\x00"

    with pytest.raises(StructureReadError) as exc_info:
        cs.union_record.read_evidence(io.BytesIO(truncated))

    error = exc_info.value
    assert error.start == len(first)
    assert error.offset == len(truncated)
    assert error.stage == ("value", "a")
    # The union starts right after the id byte of the second record
    assert error.field_offset == len(first) + 1
    assert [item.range for item in error.evidence] == [(0, len(first))]
