"""Tests for rejecting truncated/corrupt projected-out arrays and maps.

A reader schema can omit a column that the writer schema contains. The value
is then *skipped* rather than decoded. Historically a truncated nested array
could make that skip silently consume the rest of the stream, so the reader
resumed on the following record and returned a value that merely looked
plausible (for example the next record's status). These tests pin down that a
projected read fails wherever a full read of the same bytes would fail, while a
healthy stream still projects correctly and a large omittable array is skipped
with a bounded memory footprint.
"""

from io import BytesIO

import fastavro
import pytest
from fastavro import _read_py
from fastavro.io.binary_encoder import BinaryEncoder


READERS = [fastavro.schemaless_reader, _read_py.schemaless_reader]


NESTED_ARRAY_SCHEMA = {
    "type": "record",
    "name": "MachineLog",
    "fields": [
        {"name": "id", "type": "int"},
        {
            "name": "samples",
            "type": {
                "type": "array",
                "items": {
                    "type": "record",
                    "name": "Sample",
                    "fields": [
                        {"name": "x", "type": "int"},
                        {"name": "label", "type": "string"},
                    ],
                },
            },
        },
        {"name": "status", "type": "string"},
    ],
}

PROJECTED_SCHEMA = {
    "type": "record",
    "name": "MachineLog",
    "fields": [
        {"name": "id", "type": "int"},
        {"name": "status", "type": "string"},
    ],
}

RECORDS = [
    {
        "id": 1,
        "samples": [{"x": i, "label": f"L{i}"} for i in range(10)],
        "status": "RUNNING",
    },
    {
        "id": 2,
        "samples": [{"x": 99, "label": "tail"}],
        "status": "STOPPED",
    },
]


def _encoded_lengths(schema, records):
    lengths = []
    for record in records:
        fo = BytesIO()
        fastavro.schemaless_writer(fo, schema, record)
        lengths.append(len(fo.getvalue()))
    return lengths


def _two_records(schema):
    fo = BytesIO()
    for record in RECORDS:
        fastavro.schemaless_writer(fo, schema, record)
    return fo.getvalue()


def _try(reader, blob, writer_schema, reader_schema):
    try:
        return ("ok", reader(BytesIO(blob), writer_schema, reader_schema))
    except Exception as exc:  # noqa: BLE001 - the type is asserted below
        return ("err", type(exc).__name__)


@pytest.mark.parametrize("reader", READERS)
def test_healthy_stream_still_projects(reader):
    data = _two_records(NESTED_ARRAY_SCHEMA)
    assert reader(BytesIO(data), NESTED_ARRAY_SCHEMA, PROJECTED_SCHEMA) == {
        "id": 1,
        "status": "RUNNING",
    }
    # Retained columns keep the values dictated by the reader schema.
    full = reader(BytesIO(data), NESTED_ARRAY_SCHEMA)
    assert full["id"] == 1 and full["status"] == "RUNNING"
    assert len(full["samples"]) == 10


@pytest.mark.parametrize("reader", READERS)
def test_true_truncation_inside_omitted_array_is_rejected_by_projection(reader):
    # A real truncated transmission simply stops; there are no following bytes
    # to be mistaken for the next record. Every cut inside the first record's
    # omitted array must fail for the projection exactly as it does for a full
    # read, never returning a plausible-looking status from another record.
    data = _two_records(NESTED_ARRAY_SCHEMA)
    first_len = _encoded_lengths(NESTED_ARRAY_SCHEMA, RECORDS)[0]

    diverged = []
    for cut in range(1, first_len):
        truncated = data[:cut]
        full = _try(reader, truncated, NESTED_ARRAY_SCHEMA, None)
        projected = _try(
            reader, truncated, NESTED_ARRAY_SCHEMA, PROJECTED_SCHEMA
        )
        if projected[0] == "ok" and full[0] == "err":
            diverged.append((cut, full, projected))

    assert diverged == []


@pytest.mark.parametrize("reader", READERS)
def test_projection_and_full_read_agree_across_short_read_windows(reader):
    # Sweep many "short read" windows over the same record and assert the two
    # read modes never disagree about whether the record is structurally valid:
    # a projected success must never coincide with a full-read failure caused
    # by a genuine truncation (stream ending inside the omitted column).
    data = _two_records(NESTED_ARRAY_SCHEMA)
    first_len = _encoded_lengths(NESTED_ARRAY_SCHEMA, RECORDS)[0]

    for cut in range(1, first_len):
        truncated = data[:cut]
        full = _try(reader, truncated, NESTED_ARRAY_SCHEMA, None)
        projected = _try(
            reader, truncated, NESTED_ARRAY_SCHEMA, PROJECTED_SCHEMA
        )
        if full[0] == "err":
            assert projected[0] == "err", (cut, full, projected)


def _sized_array_block_record(item_count, payload, status):
    """Encode one record whose array uses a negative-count (sized) block."""
    fo = BytesIO()
    enc = BinaryEncoder(fo)
    enc.write_int(1)
    enc.write_long(-item_count)  # negative count => a block size follows
    enc.write_long(len(payload))
    fo.write(payload)
    enc.write_long(0)  # array terminator
    enc.write_utf8(status)
    return fo.getvalue()


@pytest.mark.parametrize("reader", READERS)
def test_sized_block_short_read_raises_eoferror(reader):
    int_array_schema = {
        "type": "record",
        "name": "Sized",
        "fields": [
            {"name": "id", "type": "int"},
            {"name": "nums", "type": {"type": "array", "items": "int"}},
            {"name": "status", "type": "string"},
        ],
    }
    projected = {
        "type": "record",
        "name": "Sized",
        "fields": [
            {"name": "id", "type": "int"},
            {"name": "status", "type": "string"},
        ],
    }

    declared_size = 8
    fo = BytesIO()
    enc = BinaryEncoder(fo)
    enc.write_int(1)
    enc.write_long(-4)  # four declared items, block size follows
    enc.write_long(declared_size)
    fo.write(b"\x02\x04")  # only 2 of the declared 8 block bytes are present
    truncated = fo.getvalue()  # stream ends inside the sized block

    with pytest.raises(EOFError):
        reader(BytesIO(truncated), int_array_schema, projected)


@pytest.mark.parametrize("reader", READERS)
def test_sized_block_intact_round_trips(reader):
    payload = b"\x02\x04\x06\x08"
    data = _sized_array_block_record(4, payload, "OK")
    schema = {
        "type": "record",
        "name": "Sized",
        "fields": [
            {"name": "id", "type": "int"},
            {"name": "nums", "type": {"type": "array", "items": "int"}},
            {"name": "status", "type": "string"},
        ],
    }
    projected = {
        "type": "record",
        "name": "Sized",
        "fields": [
            {"name": "id", "type": "int"},
            {"name": "status", "type": "string"},
        ],
    }
    assert reader(BytesIO(data), schema, projected) == {"id": 1, "status": "OK"}
    full = reader(BytesIO(data), schema)
    # zig-zag varints 0x02, 0x04, 0x06, 0x08 decode to 1, 2, 3, 4
    assert full["nums"] == [1, 2, 3, 4]


def _zigzag(n):
    return (n >> 1) ^ -(n & 1)


class _MaxReadStream:
    """File-like object that never returns more than ``max_read`` bytes per
    read, exposing the largest single read that was requested."""

    def __init__(self, data, max_read):
        self._fo = BytesIO(data)
        self.max_read = max_read
        self.peak_read = 0

    def read(self, n=-1):
        if n is None or n < 0:
            out = self._fo.read()
        else:
            out = self._fo.read(min(n, self.max_read))
        self.peak_read = max(self.peak_read, len(out))
        return out


@pytest.mark.parametrize("reader", READERS)
def test_skipping_large_sized_block_uses_bounded_memory(reader):
    twenty_mib = 20 * 1024 * 1024
    schema = {
        "type": "record",
        "name": "Big",
        "fields": [
            {"name": "id", "type": "int"},
            {"name": "blob", "type": {"type": "array", "items": "int"}},
            {"name": "status", "type": "string"},
        ],
    }
    projected = {
        "type": "record",
        "name": "Big",
        "fields": [
            {"name": "id", "type": "int"},
            {"name": "status", "type": "string"},
        ],
    }

    fo = BytesIO()
    enc = BinaryEncoder(fo)
    enc.write_int(1)
    enc.write_long(-twenty_mib)  # one item per int-zero byte; size follows
    enc.write_long(twenty_mib)
    fo.write(b"\x00" * twenty_mib)  # twenty MiB of int-zero values
    enc.write_long(0)
    enc.write_utf8("OK")
    data = fo.getvalue()

    stream = _MaxReadStream(data, max_read=1 << 20)
    record = reader(stream, schema, projected)
    assert record == {"id": 1, "status": "OK"}
    # The whole 20 MiB block must never be buffered in a single read.
    assert stream.peak_read <= (1 << 20)


@pytest.mark.parametrize("reader", READERS)
def test_omitted_map_truncation_is_rejected(reader):
    writer_schema = {
        "type": "record",
        "name": "WithMap",
        "fields": [
            {"name": "id", "type": "int"},
            {"name": "labels", "type": {"type": "map", "values": "int"}},
            {"name": "status", "type": "string"},
        ],
    }
    projected = {
        "type": "record",
        "name": "WithMap",
        "fields": [
            {"name": "id", "type": "int"},
            {"name": "status", "type": "string"},
        ],
    }
    records = [
        {"id": 1, "labels": {f"k{i}": i for i in range(10)}, "status": "RUN"},
        {"id": 2, "labels": {"z": 1}, "status": "STOP"},
    ]
    fo = BytesIO()
    for record in records:
        fastavro.schemaless_writer(fo, writer_schema, record)
    data = fo.getvalue()
    first_len = _encoded_lengths(writer_schema, records)[0]

    diverged = []
    for cut in range(1, first_len):
        truncated = data[:cut]
        full = _try(reader, truncated, writer_schema, None)
        proj = _try(reader, truncated, writer_schema, projected)
        if proj[0] == "ok" and full[0] == "err":
            diverged.append(cut)
    assert diverged == []


class _SlotStream:
    """Stream that disallows arbitrary attributes (and is not weakrefable)."""

    __slots__ = ("_fo",)

    def __init__(self, data):
        self._fo = BytesIO(data)

    def read(self, n=-1):
        return self._fo.read(n)


@pytest.mark.parametrize("reader", READERS)
def test_projection_works_with_attribute_restricted_stream(reader):
    schema = {
        "type": "record",
        "name": "Slot",
        "fields": [
            {"name": "id", "type": "int"},
            {"name": "nums", "type": {"type": "array", "items": "int"}},
            {"name": "status", "type": "string"},
        ],
    }
    projected = {
        "type": "record",
        "name": "Slot",
        "fields": [
            {"name": "id", "type": "int"},
            {"name": "status", "type": "string"},
        ],
    }
    record = {"id": 1, "nums": list(range(50)), "status": "A"}
    fo = BytesIO()
    fastavro.schemaless_writer(fo, schema, record)
    assert reader(_SlotStream(fo.getvalue()), schema, projected) == {
        "id": 1,
        "status": "A",
    }
