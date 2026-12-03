"""Acceptance tests for the managed collection-read entry.

The scenario mirrors the device-collection worker: one memory block is reused
for every acquisition, and two ordinary synthetic ``DeviceRecord`` records are
collected through a *recordable collection double* that logs the actual read
path. The tests verify, from the managed entry's real results and the calls the
double observed:

1. Two records are collected sequentially (the shared block is overwritten
   between collections and again afterwards) and each delivered record is
   re-read repeatedly; batch number, dynamic body fields and the corresponding
   collection version stay consistent with the original material.
2. Batch checking, dynamic parsing and the audit output all derive from the
   same frozen snapshot of the delivered record.
3. A read interruption produces a recognizable incomplete status and no
   complete record; the stream position is accounted for and reads continue at
   their own position afterwards.
4. A normal continuous read through the legacy stream entry still works and
   consumes records at the stream's own position.

The fixtures and helpers in this module are intentionally importable (for
example via ``run_path``) so external verification probes can reuse the same
synthetic definition and recording double.
"""

from __future__ import annotations

import hashlib
from io import BytesIO
from typing import Any

import pytest

from dissect.cstruct import (
    CaptureIncompleteError,
    CapturePhase,
    CaptureStatus,
    ManagedReader,
    capture_record,
    cstruct,
    managed_read,
)
from dissect.cstruct.exception import EOFError as CStructEOFError

DEVICE_DEF = """
#define DEVICE_MAGIC 0x31564544
#define DEVICE_RECORD_VERSION 7

struct DeviceRecord {
    uint32 magic;
    uint16 record_version;
    char batch_id[16];
    uint16 payload_len;
    uint8 payload[payload_len];
};
"""

DEVICE_MAGIC = 0x31564544
DEVICE_RECORD_VERSION = 7
BATCH_ONE = "BATCH-ALPHA-01"
BATCH_TWO = "BATCH-BETA-02"
PAYLOAD_ONE = b"temp=21.5;status=ok"
PAYLOAD_TWO = b"pressure=101.2;flow=3.70"


class CollectionInterrupted(RuntimeError):
    """Raised by the collection double when a device read is interrupted."""


def make_cs(compiled: bool = True, endian: str = "<") -> cstruct:
    """Build a fresh cstruct instance with the synthetic device record."""
    return cstruct(endian=endian).load(DEVICE_DEF, compiled=compiled)


def build_record(
    cs: cstruct,
    *,
    batch: str,
    payload: bytes,
    record_version: int = DEVICE_RECORD_VERSION,
    magic: int = DEVICE_MAGIC,
) -> bytes:
    """Serialize one ordinary synthetic record with cstruct itself."""
    record = cs.DeviceRecord(
        magic=magic,
        record_version=record_version,
        batch_id=batch.encode("ascii"),
        payload_len=len(payload),
        payload=list(payload),
    )
    return bytes(record)


def label_text(value: Any) -> str:
    """Normalize a fixed char-array value (NUL padded) to text."""
    if isinstance(value, str):
        return value.strip("\x00").strip()
    return bytes(value).rstrip(b"\x00").decode("ascii")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class RecordingStream:
    """Recordable read-path double for a sequential byte source.

    Every ``read`` call is appended to ``log`` with the requested size, the
    returned length and the pre-call position. Optionally the stream raises
    :class:`CollectionInterrupted` once after ``interrupt_after`` bytes have been
    served, modelling a collection that ends early mid-read. The interruption is
    one-shot so subsequent reads keep working at the stream's own position.
    """

    def __init__(
        self,
        data: bytes | bytearray,
        *,
        log: list[dict[str, Any]] | None = None,
        interrupt_after: int | None = None,
    ) -> None:
        self._buffer = bytearray(data) if not isinstance(data, bytearray) else data
        self._position = 0
        self._served = 0
        self.log: list[dict[str, Any]] = log if log is not None else []
        self.seek_calls: list[tuple[int, int]] = []
        self.interrupt_after = interrupt_after
        self._interrupt_spent = False

    @property
    def position(self) -> int:
        return self._position

    def read(self, size: int = -1) -> bytes:
        requested = None if size is None or size < 0 else int(size)
        start = self._position

        if self.interrupt_after is not None and not self._interrupt_spent and self._served >= self.interrupt_after:
            self._interrupt_spent = True
            self.log.append(
                {
                    "seq": len(self.log) + 1,
                    "requested": requested,
                    "returned": 0,
                    "position": start,
                    "raised": CollectionInterrupted.__name__,
                }
            )
            raise CollectionInterrupted("device collection read interrupted by worker")

        if requested is None:
            requested = len(self._buffer) - self._position

        chunk = bytes(self._buffer[self._position : self._position + requested])
        self._position += len(chunk)
        self._served += len(chunk)
        self.log.append(
            {
                "seq": len(self.log) + 1,
                "requested": requested,
                "returned": len(chunk),
                "position": start,
                "raised": None,
            }
        )
        return chunk

    def tell(self) -> int:
        return self._position

    def seek(self, offset: int, whence: int = 0) -> int:
        if whence == 0:
            self._position = offset
        elif whence == 1:
            self._position += offset
        elif whence == 2:
            self._position = len(self._buffer) + offset
        self.seek_calls.append((offset, whence))
        return self._position

    def seekable(self) -> bool:
        return True


class RecordingCollectionDouble:
    """Recordable stand-in for the cyclic device collection worker.

    The worker keeps one memory block and overwrites it for every collection;
    this double models that with a single mutable :class:`bytearray` and hands
    out :class:`RecordingStream` views that log the actual read path.
    """

    def __init__(self) -> None:
        self.block = bytearray()
        self.log: list[dict[str, Any]] = []
        self.collections: list[tuple[int, bytes]] = []
        self.collection_version = 0

    def collect(self, record: bytes, version: int) -> int:
        """Overwrite the reused memory block with a new collection."""
        same_block = self.block
        self.block[:] = record
        assert self.block is same_block, "the worker must reuse the same memory block"
        self.collection_version = version
        self.collections.append((version, bytes(record)))
        return version

    def stream(self, *, interrupt_after: int | None = None) -> RecordingStream:
        return RecordingStream(self.block, log=self.log, interrupt_after=interrupt_after)


def _assert_record_values(record: Any, *, batch: str, payload: bytes, version: int) -> None:
    """Assert the delivered record's batch, body and embedded record version."""
    assert record.complete is True
    assert record.status is CaptureStatus.COMPLETE
    assert label_text(record.batch_id) == batch
    assert record.record_version == version
    reread = record.reread()
    assert label_text(reread.batch_id) == batch
    assert bytes(reread.payload) == payload
    assert reread.record_version == version
    assert record.check_batch(batch) is True
    assert record.check_batch("NOT-" + batch) is False


@pytest.mark.parametrize("compiled", [True, False], ids=["compiled", "interpreted"])
def test_two_records_collected_and_reread_from_same_delivered_input(compiled: bool) -> None:
    cs = make_cs(compiled=compiled)
    record_one = build_record(cs, batch=BATCH_ONE, payload=PAYLOAD_ONE)
    record_two = build_record(cs, batch=BATCH_TWO, payload=PAYLOAD_TWO)

    collector = RecordingCollectionDouble()
    collector.collect(record_one, version=1)
    reader = ManagedReader(cs, "DeviceRecord", batch_field="batch_id", version_field="record_version")

    first_stream = collector.stream()
    delivered_one = reader.capture(first_stream, capture_version=1)

    # The cyclic worker reuses the block for the second collection.
    collector.collect(record_two, version=2)
    second_stream = collector.stream()
    delivered_two = reader.capture(second_stream, capture_version=2)

    _assert_record_values(delivered_one, batch=BATCH_ONE, payload=PAYLOAD_ONE, version=DEVICE_RECORD_VERSION)
    _assert_record_values(delivered_two, batch=BATCH_TWO, payload=PAYLOAD_TWO, version=DEVICE_RECORD_VERSION)
    assert delivered_one.capture_version == 1
    assert delivered_two.capture_version == 2
    assert delivered_one.snapshot == record_one
    assert delivered_two.snapshot == record_two
    assert delivered_one.digest == sha256_hex(record_one)
    assert delivered_two.digest == sha256_hex(record_two)
    assert delivered_one.bytes_read == len(record_one)
    assert delivered_two.bytes_read == len(record_two)

    # A third, unrelated overwrite proves the delivered records own their material.
    collector.collect(b"\x7f" * 40, version=999)
    reads_after_capture = len(collector.log)

    # Re-read both delivered records repeatedly, including in reverse order.
    for _ in range(3):
        _assert_record_values(delivered_two, batch=BATCH_TWO, payload=PAYLOAD_TWO, version=DEVICE_RECORD_VERSION)
        _assert_record_values(delivered_one, batch=BATCH_ONE, payload=PAYLOAD_ONE, version=DEVICE_RECORD_VERSION)

    # Stable replay must not touch the collection double's read path anymore.
    assert len(collector.log) == reads_after_capture
    assert all(event.path == "stream.read" for event in delivered_one.events + delivered_two.events)

    # Batch check, dynamic parse and audit all reference the same frozen input.
    audit_one = delivered_one.audit_dict()
    audit_two = delivered_two.audit_dict()
    assert audit_one["bytes"] == record_one.hex()
    assert audit_two["bytes"] == record_two.hex()
    assert audit_one["type"] == "DeviceRecord"

    batch_node_one = next(node for node in audit_one["fields"] if node["name"].startswith("batch_id"))
    payload_node_one = next(node for node in audit_one["fields"] if node["name"].startswith("payload["))
    assert BATCH_ONE in batch_node_one["display"]
    assert payload_node_one["size"] == len(PAYLOAD_ONE)
    assert "".join(payload_node_one["display"].split()) == str(list(PAYLOAD_ONE)).replace(" ", "")

    batch_node_two = next(node for node in audit_two["fields"] if node["name"].startswith("batch_id"))
    assert BATCH_TWO in batch_node_two["display"]

    audit_text_one = delivered_one.audit_text()
    assert "DeviceRecord:" in audit_text_one
    assert BATCH_ONE in audit_text_one
    assert delivered_one.as_dict()["payload"] == list(PAYLOAD_ONE)
    assert delivered_two.as_dict()["payload"] == list(PAYLOAD_TWO)

    # The recorded read path actually carried the two collections.
    assert len(collector.log) >= 2
    assert sum(call["returned"] for call in collector.log) == len(record_one) + len(record_two)
    assert first_stream.position == len(record_one)
    assert second_stream.position == len(record_two)


@pytest.mark.parametrize("compiled", [True, False], ids=["compiled", "interpreted"])
def test_read_interruption_yields_recognizable_incomplete_status(compiled: bool) -> None:
    cs = make_cs(compiled=compiled)
    record_one = build_record(cs, batch=BATCH_ONE, payload=PAYLOAD_ONE)
    reader = ManagedReader(cs, "DeviceRecord")

    # Interrupt after a few served bytes; the exact call shape differs between
    # compiled (bulk prefix read) and interpreted (field-by-field) paths.
    faulty_stream = RecordingStream(record_one, interrupt_after=4)
    incomplete = reader.capture(faulty_stream, capture_version=3)

    assert incomplete.incomplete is True
    assert incomplete.complete is False
    assert incomplete.status is CaptureStatus.INCOMPLETE
    assert incomplete.structure is None
    assert incomplete.capture_version == 3
    assert incomplete.phase is CapturePhase.READ
    assert isinstance(incomplete.error, CollectionInterrupted)
    assert incomplete.snapshot is not None and 0 < len(incomplete.snapshot) <= len(record_one)
    assert any(event.raised == "CollectionInterrupted" for event in incomplete.events)
    assert any(call.get("raised") == "CollectionInterrupted" for call in faulty_stream.log)

    with pytest.raises(CaptureIncompleteError, match="incomplete"):
        incomplete.raise_for_status()
    with pytest.raises(CaptureIncompleteError, match="incomplete"):
        incomplete.reread()

    # The managed layer only read forward; it never seeked the sequential stream.
    assert faulty_stream.seek_calls == []
    assert faulty_stream.position == incomplete.bytes_read

    # The one-shot interruption is spent: subsequent reads continue at the stream's
    # own position and return the bytes that were not consumed by the failed capture.
    next_byte = faulty_stream.read(1)
    assert next_byte == record_one[incomplete.bytes_read : incomplete.bytes_read + 1]
    assert faulty_stream.position == incomplete.bytes_read + 1


@pytest.mark.parametrize("compiled", [True, False], ids=["compiled", "interpreted"])
def test_truncated_collection_is_incomplete_with_parse_phase(compiled: bool) -> None:
    cs = make_cs(compiled=compiled)
    record_one = build_record(cs, batch=BATCH_ONE, payload=PAYLOAD_ONE)
    reader = ManagedReader(cs, "DeviceRecord")

    truncated = RecordingStream(record_one[:8])
    incomplete = reader.capture(truncated, capture_version=4)

    assert incomplete.status is CaptureStatus.INCOMPLETE
    assert incomplete.phase is CapturePhase.PARSE
    assert incomplete.structure is None
    assert isinstance(incomplete.error, CStructEOFError)
    assert incomplete.snapshot == record_one[:8]


@pytest.mark.parametrize("compiled", [True, False], ids=["compiled", "interpreted"])
def test_normal_continuous_read_through_legacy_stream_entry(compiled: bool) -> None:
    cs = make_cs(compiled=compiled)
    record_one = build_record(cs, batch=BATCH_ONE, payload=PAYLOAD_ONE)
    record_two = build_record(cs, batch=BATCH_TWO, payload=PAYLOAD_TWO)

    sequential = RecordingStream(record_one + record_two)
    first = cs.DeviceRecord.read(sequential)
    second = cs.DeviceRecord.read(sequential)

    assert label_text(first.batch_id) == BATCH_ONE
    assert bytes(first.payload) == PAYLOAD_ONE
    assert label_text(second.batch_id) == BATCH_TWO
    assert bytes(second.payload) == PAYLOAD_TWO
    assert sequential.tell() == len(record_one) + len(record_two)
    assert sum(call["returned"] for call in sequential.log) == len(record_one) + len(record_two)
    assert all(call["raised"] is None for call in sequential.log)

    # The cstruct.read(name, stream) entry keeps its old convention as well.
    with BytesIO(record_one + record_two) as plain:
        via_cs_read = cs.read("DeviceRecord", plain)
        assert label_text(via_cs_read.batch_id) == BATCH_ONE
        assert plain.tell() == len(record_one)
        via_cs_read_two = cs.read("DeviceRecord", plain)
        assert label_text(via_cs_read_two.batch_id) == BATCH_TWO
        assert plain.tell() == len(record_one) + len(record_two)


@pytest.mark.parametrize("compiled", [True, False], ids=["compiled", "interpreted"])
def test_managed_entry_accepts_bytes_memoryview_and_stream(compiled: bool) -> None:
    cs = make_cs(compiled=compiled)
    record_one = build_record(cs, batch=BATCH_ONE, payload=PAYLOAD_ONE)
    reader = ManagedReader(cs.DeviceRecord)

    from_bytes = reader.capture(record_one, capture_version=1)
    from_memoryview = reader.capture(memoryview(record_one), capture_version=2)
    from_bytearray = reader.capture(bytearray(record_one), capture_version=3)
    from_stream = reader.capture(BytesIO(record_one), capture_version=4)

    for delivered, kind, version in (
        (from_bytes, "bytes", 1),
        (from_memoryview, "memoryview", 2),
        (from_bytearray, "bytearray", 3),
        (from_stream, "stream", 4),
    ):
        assert delivered.complete
        assert delivered.source_kind == kind
        assert delivered.capture_version == version
        assert label_text(delivered.batch_id) == BATCH_ONE
        assert bytes(delivered.reread().payload) == PAYLOAD_ONE
        assert delivered.snapshot == record_one


def test_functional_entries_and_cstruct_method_all_deliver_records() -> None:
    cs = make_cs(compiled=True)
    record_one = build_record(cs, batch=BATCH_ONE, payload=PAYLOAD_ONE)
    record_two = build_record(cs, batch=BATCH_TWO, payload=PAYLOAD_TWO)

    via_capture_record = capture_record(cs.DeviceRecord, BytesIO(record_one), capture_version=1)
    via_managed_read = managed_read(cs, "DeviceRecord", BytesIO(record_two), capture_version=2)
    via_cs_method = cs.managed_capture("DeviceRecord", BytesIO(record_one), capture_version=3)

    assert via_capture_record.complete and label_text(via_capture_record.batch_id) == BATCH_ONE
    assert via_managed_read.complete and label_text(via_managed_read.batch_id) == BATCH_TWO
    assert via_cs_method.complete and via_cs_method.capture_version == 3

    # The legacy direct entries are untouched and still parse the three material kinds.
    assert label_text(cs.DeviceRecord(record_one).batch_id) == BATCH_ONE
    assert label_text(cs.DeviceRecord.read(memoryview(record_one)).batch_id) == BATCH_ONE
    assert bytes(cs.DeviceRecord.read(BytesIO(record_one)).payload) == PAYLOAD_ONE


def test_memoryview_over_reused_block_does_not_rewrite_parsed_values() -> None:
    """Documents the old memoryview entry semantics alongside the managed snapshot."""
    cs = make_cs(compiled=True)
    record_one = build_record(cs, batch=BATCH_ONE, payload=PAYLOAD_ONE)
    record_two = build_record(cs, batch=BATCH_TWO, payload=PAYLOAD_TWO)

    block = bytearray(record_one)
    parsed = cs.DeviceRecord.read(memoryview(block))
    assert label_text(parsed.batch_id) == BATCH_ONE
    assert bytes(parsed.payload) == PAYLOAD_ONE

    block[:] = record_two
    assert label_text(parsed.batch_id) == BATCH_ONE
    assert bytes(parsed.payload) == PAYLOAD_ONE

    managed = ManagedReader(cs, "DeviceRecord").capture(memoryview(block), capture_version=2)
    assert managed.complete
    assert label_text(managed.batch_id) == BATCH_TWO
    assert bytes(managed.reread().payload) == PAYLOAD_TWO


def run_full_acceptance(compiled: bool = True) -> dict[str, Any]:
    """End-to-end acceptance narrative used by the pytest test and external probes.

    Returns a JSON-serializable receipt describing the actual managed results and
    the recorded read-path evidence for the two deliveries, the interruption and
    the normal continuous read.
    """
    cs = make_cs(compiled=compiled)
    record_one = build_record(cs, batch=BATCH_ONE, payload=PAYLOAD_ONE)
    record_two = build_record(cs, batch=BATCH_TWO, payload=PAYLOAD_TWO)

    collector = RecordingCollectionDouble()
    reader = ManagedReader(cs, "DeviceRecord")

    collector.collect(record_one, version=1)
    delivered_one = reader.capture(collector.stream(), capture_version=1)
    collector.collect(record_two, version=2)
    delivered_two = reader.capture(collector.stream(), capture_version=2)

    replay_one = delivered_one.reread()
    replay_two = delivered_two.reread()

    faulty = RecordingStream(record_one, interrupt_after=4)
    interrupted = reader.capture(faulty, capture_version=3)

    continuous = RecordingStream(record_one + record_two)
    continuous_first = cs.DeviceRecord.read(continuous)
    continuous_second = cs.DeviceRecord.read(continuous)

    receipt = {
        "compiled": compiled,
        "deliveries": [
            {
                "capture_version": delivered_one.capture_version,
                "status": delivered_one.status.value,
                "batch": label_text(delivered_one.batch_id),
                "body": bytes(replay_one.payload).decode("ascii"),
                "record_version": delivered_one.record_version,
                "digest": delivered_one.digest,
                "read_calls": len(delivered_one.events),
                "audit_bytes_match": delivered_one.audit_dict()["bytes"] == record_one.hex(),
            },
            {
                "capture_version": delivered_two.capture_version,
                "status": delivered_two.status.value,
                "batch": label_text(delivered_two.batch_id),
                "body": bytes(replay_two.payload).decode("ascii"),
                "record_version": delivered_two.record_version,
                "digest": delivered_two.digest,
                "read_calls": len(delivered_two.events),
                "audit_bytes_match": delivered_two.audit_dict()["bytes"] == record_two.hex(),
            },
        ],
        "reread_consistent": [
            label_text(delivered_one.reread().batch_id) == BATCH_ONE,
            bytes(delivered_one.reread().payload) == PAYLOAD_ONE,
            label_text(delivered_two.reread().batch_id) == BATCH_TWO,
            bytes(delivered_two.reread().payload) == PAYLOAD_TWO,
        ],
        "interruption": {
            "status": interrupted.status.value,
            "phase": interrupted.phase.value if interrupted.phase else None,
            "error": type(interrupted.error).__name__ if interrupted.error else None,
            "complete_record_delivered": interrupted.complete,
            "read_calls": len(interrupted.events),
            "stream_position": faulty.tell(),
            "position_matches_consumed": faulty.tell() == interrupted.bytes_read,
        },
        "continuous_read": {
            "first_batch": label_text(continuous_first.batch_id),
            "second_batch": label_text(continuous_second.batch_id),
            "position": continuous.tell(),
            "expected_position": len(record_one) + len(record_two),
            "read_calls": len(continuous.log),
        },
        "collector_read_log_calls": len(collector.log),
    }
    receipt["ok"] = (
        all(item["status"] == "complete" for item in receipt["deliveries"])
        and all(receipt["reread_consistent"])
        and all(item["audit_bytes_match"] for item in receipt["deliveries"])
        and receipt["interruption"]["status"] == "incomplete"
        and receipt["interruption"]["complete_record_delivered"] is False
        and receipt["interruption"]["position_matches_consumed"]
        and receipt["continuous_read"]["first_batch"] == BATCH_ONE
        and receipt["continuous_read"]["second_batch"] == BATCH_TWO
        and receipt["continuous_read"]["position"] == receipt["continuous_read"]["expected_position"]
    )
    return receipt


def test_full_acceptance_receipt() -> None:
    for compiled in (True, False):
        receipt = run_full_acceptance(compiled)
        assert receipt["ok"] is True, receipt


if __name__ == "__main__":
    import json

    for mode in (True, False):
        print(json.dumps(run_full_acceptance(mode), ensure_ascii=False, indent=2))
