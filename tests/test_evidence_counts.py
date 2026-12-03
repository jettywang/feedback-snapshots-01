from __future__ import annotations

import io

import pytest

from dissect.cstruct import ArrayCount, StructureReadError, cstruct, dumpstruct
from tests.util import verify_compiled

CDEF = """
struct record {
    uint16 id;
    uint8  count;
    uint8  items[count];
    uint16 tail;
};
"""


def _records() -> tuple[bytes, bytes, bytes]:
    # A proven zero-item record, a two-item record, and a record whose items stop early
    zero = b"\x01\x00\x00\x34\x12"
    two = b"\x02\x00\x02\x0a\x0b\x34\x12"
    truncated = b"\x03\x00\x02\x0a"  # count says 2, only 1 item byte is present
    return zero, two, truncated


def test_array_count_states(cs: cstruct, compiled: bool) -> None:
    """A resolved zero is empty, an unresolved count is not, and both keep the declared definition."""
    cs.load(CDEF, compiled=compiled)

    assert verify_compiled(cs.record, compiled)

    zero = ArrayCount("count", 0)
    assert zero.declared == "count"
    assert zero.resolved == 0
    assert zero.known is True
    assert zero.empty is True

    unresolved = ArrayCount("count", None)
    assert unresolved.known is False
    assert unresolved.empty is None

    two = ArrayCount("count", 2)
    assert two.known is True
    assert two.empty is False


def test_dumpstruct_distinguishes_zero_and_unknown(cs: cstruct, compiled: bool) -> None:
    """A parsed zero-item array is a proven zero, while an unread placeholder stays unresolved."""
    cs.load(CDEF, compiled=compiled)

    zero_buf = b"\x01\x00\x00\x34\x12"
    fields = dumpstruct(cs.record(zero_buf), output="dict")["fields"]
    items = next(field for field in fields if field["name"] == "items[count]")
    assert items["count"] == {"declared": "count", "resolved": 0}
    assert items["display"] == "[]"

    # A structure created from values has no read evidence: the empty list is a placeholder
    constructed = cs.record(id=1, count=0)
    fields = dumpstruct(constructed, output="dict")["fields"]
    items = next(field for field in fields if field["name"] == "items[count]")
    assert items["count"] == {"declared": "count", "resolved": None}


def test_dumpstruct_expression_constants(cs: cstruct, compiled: bool) -> None:
    """The declared count keeps the expression, including a constant and an earlier field."""
    cdef = """
    #define HDR 2
    struct test {
        uint8 count;
        uint8 data[count + HDR];
    };
    """
    cs.load(cdef, compiled=compiled)

    fields = dumpstruct(cs.test(b"\x00\x0a\x0b"), output="dict")["fields"]
    data = next(field for field in fields if field["name"].startswith("data"))
    assert data["count"] == {"declared": "count + HDR", "resolved": 2}


def test_read_evidence_zero_and_two(cs: cstruct, compiled: bool) -> None:
    """Zero-item and two-item records are returned with their ranges and resolved counts."""
    cs.load(CDEF, compiled=compiled)

    zero, two, _ = _records()
    evidence = cs.record.read_evidence(io.BytesIO(zero + two))

    assert [(item.range, item.value.count, item.value.items) for item in evidence] == [
        ((0, 5), 0, []),
        ((5, 12), 2, [0x0A, 0x0B]),
    ]

    zero_count = evidence[0].array_counts["items"]
    assert zero_count.resolved == 0
    assert zero_count.empty is True

    two_count = evidence[1].array_counts["items"]
    assert two_count.resolved == 2
    assert two_count.empty is False


def test_read_evidence_stops_at_count_stage(cs: cstruct, compiled: bool) -> None:
    """A record that stops while reading the list keeps a zero record valid and leaves the count unresolved."""
    cs.load(CDEF, compiled=compiled)

    zero, _, truncated = _records()
    with pytest.raises(StructureReadError) as excinfo:
        cs.record.read_evidence(io.BytesIO(zero + truncated))

    error = excinfo.value
    assert error.stage == ("items",)
    assert error.confirmed == ("id", "count")
    assert error.pending == ("items", "tail")
    assert error.complete is False

    # The count of the failing array was not determined, so it is not a proven zero
    count = error.array_counts["items"]
    assert count.declared is not None
    assert count.resolved is None
    assert count.known is False
    assert count.empty is None

    # The earlier zero record is unchanged evidence
    assert [item.range for item in error.evidence] == [(0, 5)]
    assert error.evidence[0].array_counts["items"].resolved == 0


def test_read_evidence_reopen_with_complete_data(cs: cstruct, compiled: bool) -> None:
    """Reopening with complete data confirms the pending record without invalidating earlier evidence."""
    cs.load(CDEF, compiled=compiled)

    zero, two, truncated = _records()

    with pytest.raises(StructureReadError) as excinfo:
        cs.record.read_evidence(io.BytesIO(zero + truncated))
    assert excinfo.value.evidence[0].array_counts["items"].resolved == 0

    # Reopen with full data: the zero record, the two record and a completed third record
    complete = zero + two + b"\x03\x00\x02\x0c\x0d\x34\x12"
    evidence = cs.record.read_evidence(io.BytesIO(complete))

    assert [item.value.items for item in evidence] == [[], [0x0A, 0x0B], [0x0C, 0x0D]]
    assert [item.array_counts["items"].resolved for item in evidence] == [0, 2, 2]
    # The zero evidence is still a proven zero
    assert evidence[0].array_counts["items"].empty is True


def test_read_evidence_does_not_treat_tail_as_read(cs: cstruct, compiled: bool) -> None:
    """A field after an unresolved array is only confirmed once it is actually read."""
    cs.load(CDEF, compiled=compiled)

    zero, _, truncated = _records()
    with pytest.raises(StructureReadError) as excinfo:
        cs.record.read_evidence(io.BytesIO(zero + truncated))

    error = excinfo.value
    # tail is still pending, so its offset was never confirmed
    assert "tail" in error.pending
    assert error.offset < 12


def test_read_evidence_normal_read_unchanged(cs: cstruct, compiled: bool) -> None:
    """Reading a single record directly is unchanged and never reports a placeholder as a confirmed zero."""
    cs.load(CDEF, compiled=compiled)

    zero_buf = b"\x01\x00\x00\x34\x12"
    obj = cs.record(zero_buf)
    assert obj.count == 0
    assert obj.items == []
    # No forensic tracking was active, so there is no count evidence on a regular read
    assert obj.__array_count_evidence__ == {}


def test_read_evidence_nested_counts(cs: cstruct, compiled: bool) -> None:
    """Nested dynamic arrays keep their own count evidence, qualified by the field path."""
    cdef = """
    struct inner {
        uint8 m;
        uint8 vals[m];
    };

    struct record {
        uint8 n;
        inner body;
        uint8 vals[n];
        uint16 tail;
    };
    """
    cs.load(cdef, compiled=compiled)

    # n = 1, body.m = 0, vals[1] = 9, tail
    obj = cs.record.read_evidence(io.BytesIO(b"\x01\x00\x09\x34\x12"))[0]

    assert obj.array_counts["body.vals"].resolved == 0
    assert obj.array_counts["body.vals"].empty is True
    assert obj.array_counts["vals"].resolved == 1


def test_read_evidence_invalid_stream(cs: cstruct) -> None:
    """A stream that can't give stable offsets is rejected, like a missing read method."""
    cs.load(CDEF)

    class NonSeekable:
        def read(self, size: int = -1) -> bytes:
            return b""

        def seekable(self) -> bool:
            return False

    with pytest.raises(TypeError, match="seekable"):
        cs.record.read_evidence(NonSeekable())

    with pytest.raises(TypeError, match="Invalid object type"):
        cs.record.read_evidence(object())


def test_read_evidence_bytes(cs: cstruct) -> None:
    """Bytes-like objects are accepted as the source."""
    cs.load(CDEF)

    zero, two, _ = _records()
    evidence = cs.record.read_evidence(zero + two)
    assert [item.range for item in evidence] == [(0, 5), (5, 12)]


def test_separate_definition_and_read(cs: cstruct) -> None:
    """The declared definition and the real read are each saved on the parse result."""
    cdef = """
    #define MAX 8
    struct test {
        uint8 count;
        uint8 data[MAX];
    };
    """
    cs.load(cdef)

    # A fixed-constant array is static, so it has no count evidence; the definition keeps the size
    assert cs.test.__fields__[1].type.__num_entries__ == 8


class _StoppingStream(io.BytesIO):
    """A stand-in stream that stops delivering data after a number of bytes.

    It models a collection that ends while a record is still being read, without raising a regular EOF on the
    first call, so that the read stops at a specific stage.
    """

    def __init__(self, data: bytes, limit: int):
        super().__init__(data)
        self.limit = limit
        self._delivered = 0

    def read(self, size: int = -1) -> bytes:
        request = len(self.getbuffer()) - self.tell() if size < 0 else size
        if self._delivered >= self.limit:
            return b""
        request = min(request, self.limit - self._delivered)
        data = super().read(request)
        self._delivered += len(data)
        return data


def test_read_evidence_stops_at_count_field(cs: cstruct, compiled: bool) -> None:
    """A stand-in that stops while the count field is read leaves the array count unresolved."""
    cs.load(CDEF, compiled=compiled)

    zero, _, _ = _records()
    # Stop right after the id field of the second record, so the count field itself is not read
    stream = _StoppingStream(zero + b"\x03\x00\x02\x0a", limit=5 + 2)

    with pytest.raises(StructureReadError) as excinfo:
        cs.record.read_evidence(stream)

    error = excinfo.value
    assert error.stage == ("count",)
    assert error.confirmed == ("id",)
    assert "count" in error.pending

    # The count of the array was never determined
    assert error.array_counts["items"].resolved is None
    assert error.array_counts["items"].empty is None

    # The earlier zero record stays proven
    assert [item.range for item in error.evidence] == [(0, 5)]
    assert error.evidence[0].array_counts["items"].resolved == 0


def test_read_evidence_previous_zero_survives_later_failure(cs: cstruct, compiled: bool) -> None:
    """A later incomplete read must not change the zero-item evidence obtained earlier."""
    cs.load(CDEF, compiled=compiled)

    zero, _, truncated = _records()
    first = cs.record.read_evidence(io.BytesIO(zero))[0]
    count = first.array_counts["items"]
    assert count.resolved == 0

    # A later read of other, incomplete data fails but leaves the earlier evidence alone
    with pytest.raises(StructureReadError):
        cs.record.read_evidence(io.BytesIO(truncated))

    assert count.resolved == 0
    assert count.empty is True
    assert count.declared is not None
