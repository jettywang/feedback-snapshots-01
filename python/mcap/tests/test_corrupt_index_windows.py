"""Regression tests for time-window reads when ChunkIndex intervals are corrupt.

The reported failure is direction-dependent output on a file whose summary
index has an incomplete interval: a narrowed ``message_start_time`` becomes an
invalid scheduling bound for the forward log-time merge, so the affected
chunk's early messages are emitted after later chunks (and a boundary consumer
can see one fewer adjacent-device message than the reverse walk). The tests
here pin the contract:

* forward and reverse return the same trusted identity set for every window;
* reverse is the exact mirror of forward for the total tie-break order;
* messages on different channels sharing one timestamp are never dropped;
* a damaged index is reported with its actual covered range while healthy
  chunks keep their schema/channel attribution;
* duplicate/overlapping index entries do not duplicate delivery;
* narrow windows do not read the payloads of unrelated chunks.
"""

import hashlib
import random
import struct
from collections import Counter
from io import BytesIO
from typing import List, Tuple

import pytest

from mcap.reader import SeekingReader
from mcap.writer import CompressionType, IndexType, Writer

U64 = struct.Struct("<Q")
PREFIX = struct.Struct("<BQ")
OP_CHUNK_INDEX = 0x08
T = 1_000_000_000_000


def _write_multi_device_file(seed: int = 0) -> bytes:
    """Six flushed chunks, three devices, a narrow shared-time pool."""
    rng = random.Random(seed)
    out = BytesIO()
    writer = Writer(
        out,
        index_types=IndexType.ALL,
        use_statistics=True,
        use_chunking=True,
        chunk_size=10**18,
        compression=CompressionType.NONE,
    )
    writer.start()
    schema = writer.register_schema("device", "jsonschema", b"{}")
    channels = [
        writer.register_channel("/device-main/state", "json", schema),
        writer.register_channel("/device-adjacent/state", "json", schema),
        writer.register_channel("/device-other/state", "json", schema),
    ]
    time_pool = [T + i * 10 for i in range(9)] + [T + 50]
    sequence = 0
    for chunk in range(6):
        for index in range(6):
            device = rng.randrange(3)
            log_time = rng.choice(time_pool)
            if chunk == 3 and index == 0:
                log_time = T  # deterministic cross-channel tie anchor
            data = f'{{"dev":{device},"chunk":{chunk},"index":{index}}}'.encode()
            writer.add_message(channels[device], log_time, data, log_time, sequence)
            sequence += 1
        writer.flush()
    writer.finish()
    return bytearray(out.getvalue())


def _chunk_index_records(data: bytes) -> List[Tuple[int, int, int]]:
    records = []
    pos = 8
    while pos + 9 <= len(data):
        opcode, length = PREFIX.unpack_from(data, pos)
        body = pos + 9
        if opcode == OP_CHUNK_INDEX:
            records.append((pos, length, body))
        pos = body + length
    return records


def _narrow_index_start(data: bytearray, index_number: int, delta: int = 20) -> int:
    _offset, _length, body = _chunk_index_records(bytes(data))[index_number]
    current = U64.unpack_from(data, body)[0]
    U64.pack_into(data, body, current + delta)
    return U64.unpack_from(data, body + 16)[0]


def _rows(data: bytes, reverse: bool, **window) -> List[Tuple]:
    reader = SeekingReader(BytesIO(bytes(data)))
    return [
        (
            channel.id,
            channel.topic,
            message.log_time,
            message.sequence,
            hashlib.md5(bytes(message.data)).digest(),
        )
        for _schema, channel, message in reader.iter_messages(reverse=reverse, **window)
    ]


def _identities(rows: List[Tuple]) -> set:
    return {(row[0], row[2], row[3], row[4]) for row in rows}


def _corrupted_subtle() -> bytes:
    data = _write_multi_device_file(seed=0)
    # Middle chunk holds the T anchor and is not the file-wide extremum in every
    # window, so the candidate reconciliation (not only the sweep repair) owns
    # the corrected scheduling key.
    _narrow_index_start(data, 3, 20)
    return bytes(data)


def test_narrowed_index_keeps_forward_order_and_direction_agreement():
    data = _corrupted_subtle()
    window = dict(starting_at=T, ending_before=T + 21)
    forward = _rows(data, False, **window)
    reverse = _rows(data, True, **window)

    forward_times = [row[2] for row in forward]
    assert forward_times == sorted(forward_times)
    assert _identities(forward) == _identities(reverse)
    # The total key is an exact negation, so reverse mirrors forward.
    assert [row[:4] for row in reverse] == [row[:4] for row in reversed(forward)]


def test_shared_timestamp_across_channels_is_never_dropped_on_healthy_file():
    out = BytesIO()
    writer = Writer(
        out,
        index_types=IndexType.ALL,
        use_statistics=True,
        use_chunking=True,
        chunk_size=10**18,
        compression=CompressionType.NONE,
    )
    writer.start()
    schema = writer.register_schema("s", "jsonschema", b"{}")
    main = writer.register_channel("/device-main/state", "json", schema)
    adjacent = writer.register_channel("/device-adjacent/state", "json", schema)
    writer.add_message(main, T, b"main-at-t", T, 100)
    writer.add_message(adjacent, T, b"adjacent-at-t", T, 101)
    writer.add_message(main, T + 10, b"after", T + 10, 102)
    writer.flush()
    writer.finish()
    data = out.getvalue()

    for reverse in (False, True):
        rows = _rows(data, reverse, starting_at=T, ending_before=T + 1)
        topics = {row[1] for row in rows}
        assert topics == {"/device-main/state", "/device-adjacent/state"}
        assert {row[3] for row in rows} == {100, 101}
    forward = _rows(data, False, starting_at=T, ending_before=T + 1)
    reverse = _rows(data, True, starting_at=T, ending_before=T + 1)
    assert [row[:4] for row in reverse] == [row[:4] for row in reversed(forward)]


def test_deterministic_shared_pair_survives_severe_index_corruption():
    out = BytesIO()
    writer = Writer(
        out,
        index_types=IndexType.ALL,
        use_statistics=True,
        use_chunking=True,
        chunk_size=10**18,
        compression=CompressionType.NONE,
    )
    writer.start()
    schema = writer.register_schema("s", "jsonschema", b"{}")
    main = writer.register_channel("/device-main/state", "json", schema)
    adjacent = writer.register_channel("/device-adjacent/state", "json", schema)
    # Boundary chunk with the shared instant T on two channels.
    writer.add_message(main, T - 10, b"main-before", T - 10, 1)
    writer.add_message(main, T, b"main-at-t", T, 100)
    writer.add_message(adjacent, T, b"adjacent-at-t", T, 101)
    writer.add_message(adjacent, T + 10, b"adjacent-after", T + 10, 102)
    writer.flush()
    # Healthy trailing chunk far away.
    for i in range(10):
        writer.add_message(
            main, T + 10**6 + i, f"far-{i}".encode(), T + 10**6 + i, 200 + i
        )
    writer.flush()
    writer.finish()
    clean = out.getvalue()

    corrupted = bytearray(clean)
    # Narrow the boundary (first) index's start all the way to T, which also
    # disagrees with the statistics global start and triggers physical repair.
    records = _chunk_index_records(bytes(corrupted))
    _off, _len, body = records[0]
    U64.pack_into(corrupted, body, T)
    corrupted = bytes(corrupted)

    expected = {
        (main, T, 100, hashlib.md5(b"main-at-t").digest()),
        (adjacent, T, 101, hashlib.md5(b"adjacent-at-t").digest()),
    }
    for reverse in (False, True):
        rows = _rows(corrupted, reverse, starting_at=T, ending_before=T + 1)
        assert _identities(rows) == expected
        assert [row[1] for row in rows] == [
            "/device-main/state" if row[0] == main else "/device-adjacent/state"
            for row in rows
        ]

    # Random windows over the whole timeline match the clean trusted set.
    rng = random.Random(42)
    times = [m.log_time for _, _, m in SeekingReader(BytesIO(clean)).iter_messages()]
    for _ in range(40):
        start = rng.choice(times)
        end = rng.choice(times) + 1
        if start > end:
            start, end = end - 1, start + 1
        fwd = _rows(corrupted, False, starting_at=start, ending_before=end)
        rev = _rows(corrupted, True, starting_at=start, ending_before=end)
        clean_rows = _rows(clean, False, starting_at=start, ending_before=end)
        assert _identities(fwd) == _identities(rev) == _identities(clean_rows)


def test_audit_reports_corruption_range_and_keeps_attribution():
    from mcap.index_diagnostics import FINDING_TIME_RANGE_MISMATCH

    data = _corrupted_subtle()
    reader = SeekingReader(BytesIO(data))
    report = reader.audit_indexes()
    mismatches = [f for f in report.findings if f.code == FINDING_TIME_RANGE_MISMATCH]
    assert mismatches, [f.code for f in report.findings]
    finding = mismatches[0]
    assert finding.declared is not None and finding.actual is not None
    # The physical chunk still confirms a wider range than the lying index.
    assert finding.actual[0] < finding.declared[0] or finding.actual != finding.declared
    text = report.to_text()
    assert "chunk_index_time_range_mismatch" in text
    assert "time range differs" in text or "mismatch" in text.lower()

    # Consuming the query records the reconciliation findings on the reader.
    reader2 = SeekingReader(BytesIO(data))
    list(reader2.iter_messages(starting_at=T, ending_before=T + 21))
    assert any(f.code == FINDING_TIME_RANGE_MISMATCH for f in reader2.index_findings)


def _insert_duplicate_first_index(data: bytes) -> bytes:
    """Insert a byte copy of the first ChunkIndex record before the Footer."""
    records = _chunk_index_records(data)
    offset, length, body = records[0]
    duplicate = data[offset : body + length]  # full record: 9-byte prefix + body
    corrupted = bytearray(data)
    pos = 8
    footer_offset = None
    while pos + 9 <= len(corrupted):
        opcode, rec_length = PREFIX.unpack_from(corrupted, pos)
        if opcode == 0x02:  # Footer
            footer_offset = pos
            break
        pos += 9 + rec_length
    assert footer_offset is not None
    corrupted[footer_offset:footer_offset] = duplicate
    return bytes(corrupted)


def test_duplicate_chunk_index_is_read_once():
    clean = _write_multi_device_file(seed=5)
    corrupted = _insert_duplicate_first_index(clean)

    clean_rows = _rows(clean, False)
    corrupted_rows = _rows(corrupted, False)

    def signature_counter(rows):
        return Counter((row[0], row[2], row[3], row[4]) for row in rows)

    assert signature_counter(corrupted_rows) == signature_counter(clean_rows)


def test_inserted_duplicate_index_matches_reverse_too():
    clean = _write_multi_device_file(seed=6)
    corrupted = _insert_duplicate_first_index(clean)
    window = dict(starting_at=T - 100, ending_before=T + 200)
    forward = _rows(corrupted, False, **window)
    reverse = _rows(corrupted, True, **window)
    assert Counter((r[0], r[2], r[3], r[4]) for r in forward) == Counter(
        (r[0], r[2], r[3], r[4]) for r in reverse
    )


def test_reconcile_is_direction_independent_and_dedupes():
    from mcap.index_diagnostics import (
        FINDING_TIME_RANGE_MISMATCH,
        reconcile_candidate_indexes,
    )

    data = _corrupted_subtle()
    stream = BytesIO(data)
    reader = SeekingReader(stream)
    summary = reader.get_summary()
    candidates = summary.chunk_indexes
    plans_a, findings_a = reconcile_candidate_indexes(
        BytesIO(data), candidates, starting_at=T, ending_before=T + 21
    )
    plans_b, findings_b = reconcile_candidate_indexes(
        BytesIO(data), candidates, starting_at=T, ending_before=T + 21
    )
    assert [ci.chunk_start_offset for ci in plans_a] == [
        ci.chunk_start_offset for ci in plans_b
    ]
    offsets = [ci.chunk_start_offset for ci in plans_a]
    assert len(offsets) == len(set(offsets))
    assert any(f.code == FINDING_TIME_RANGE_MISMATCH for f in findings_a)


def test_narrow_window_does_not_read_outside_chunk_payloads():
    data = _write_multi_device_file(seed=9)

    class Counting(BytesIO):
        def __init__(self, payload: bytes):
            super().__init__(payload)
            self.reads: List[Tuple[int, int]] = []

        def read(self, size=-1):  # type: ignore[override]
            start = self.tell()
            result = super().read(size)
            self.reads.append((start, len(result)))
            return result

        def between(self, start: int, end: int) -> int:
            return sum(max(0, min(p + n, end) - max(p, start)) for p, n in self.reads)

    stream = Counting(data)
    reader = SeekingReader(stream)
    summary = reader.get_summary()
    list(reader.iter_messages(starting_at=T, ending_before=T + 11))
    window_offsets = {
        ci.chunk_start_offset
        for ci in summary.chunk_indexes
        if not (ci.message_end_time < T or ci.message_start_time >= T + 11)
    }
    outside = 0
    for ci in summary.chunk_indexes:
        if ci.chunk_start_offset in window_offsets:
            continue
        outside += stream.between(
            ci.chunk_start_offset + 9, ci.chunk_start_offset + ci.chunk_length
        )
    assert outside == 0


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
