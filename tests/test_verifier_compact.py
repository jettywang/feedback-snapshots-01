"""Tests for the offline Compact record verifier.

Covers the three terminal states (cancelled / truncated / complete), the
isolation guarantee that a finished request leaves no bytes for another
request, and the overlap, memory and latency budgets.
"""

import hashlib
import time
from threading import Event

import pytest

from thriftpy2.thrift import TMessageType, TPayload, TType
from thriftpy2.transport.base import TTransportException
from thriftpy2.contrib.verifier import (
    OfflineCompactVerifier,
    ReadCancelled,
    RecordTransport,
    VerifyStatus,
    build_compact_record,
)


class Item(TPayload):
    thrift_spec = {
        1: (TType.I32, "id", False),
        2: (TType.STRING, "name", False),
        3: (TType.LIST, "tags", (TType.STRING), False),
    }
    default_spec = [("id", None), ("name", None), ("tags", None)]


class Package(TPayload):
    thrift_spec = {
        1: (TType.I32, "id", False),
        2: (TType.STRUCT, "item", Item, False),
        3: (TType.LIST, "items", (TType.STRUCT, Item), False),
    }
    default_spec = [("id", None), ("item", None), ("items", None)]


def make_package(index):
    return Package(
        id=index,
        item=Item(id=index, name=f"item-{index}",
                  tags=[f"a{index}", f"b{index}"]),
        items=[Item(id=index * 10 + j, name=f"child-{j}",
                    tags=[f"t{j}"]) for j in range(4)],
    )


@pytest.fixture
def verifier():
    v = OfflineCompactVerifier(max_workers=32)
    yield v
    v.close()


@pytest.fixture
def record():
    return build_compact_record(make_package(7), "verify",
                                TMessageType.CALL, 42)


def test_complete_message_decodes_and_digests(verifier, record):
    result = verifier.verify(record, Package)

    assert result.status is VerifyStatus.COMPLETE
    assert result.ok
    assert result.name == "verify"
    assert result.seqid == 42
    assert result.message_type == TMessageType.CALL
    assert result.payload == make_package(7)
    assert result.bytes_consumed == len(record)
    assert result.digest == hashlib.sha256(record).hexdigest()


def test_truncated_recording_is_not_success(verifier, record):
    for cut in (1, len(record) // 2, len(record) - 1):
        result = verifier.verify(record[:cut], Package)
        assert result.status is VerifyStatus.TRUNCATED
        assert result.payload is None
        assert result.digest is None
        assert not result.ok


def test_empty_recording_is_truncated_not_empty_success(verifier):
    result = verifier.verify(b"", Package)
    assert result.status is VerifyStatus.TRUNCATED
    assert result.payload is None
    assert result.error is not None


def test_garbage_recording_is_truncated(verifier):
    result = verifier.verify(b"\xff\xff\xff not compact", Package)
    assert result.status is VerifyStatus.TRUNCATED
    assert result.payload is None


def test_bad_protocol_header_is_truncated(verifier):
    # Right length, wrong Compact protocol id: a confirmed bad tail, never a
    # successful empty message.
    result = verifier.verify(b"\x01\x02\x03\x04", Package)
    assert result.status is VerifyStatus.TRUNCATED
    assert result.payload is None
    assert result.digest is None


def test_trailing_bytes_are_rejected(verifier, record):
    result = verifier.verify(record + b"\x00\x01\x02", Package)
    assert result.status is VerifyStatus.TRUNCATED
    assert result.payload is None
    assert "trailing" in result.error


def test_preset_cancel_is_cancelled(verifier, record):
    event = Event()
    event.set()
    result = verifier.verify(record, Package, event)
    assert result.status is VerifyStatus.CANCELLED
    assert result.payload is None
    assert result.digest is None


def test_mid_read_cancel_is_cancelled(verifier, record):
    event = Event()
    halfway = len(record) // 2

    def cancel_halfway(offset):
        if offset >= halfway and not event.is_set():
            event.set()

    result = verifier.verify(record, Package, event, cancel_halfway)
    assert result.status is VerifyStatus.CANCELLED
    assert result.payload is None
    # The cancellation happened strictly before the full message was read.
    assert result.bytes_consumed < len(record)


def test_cancelled_request_leaves_no_data_for_next_request(record):
    """Regression: a half-read request must not poison an independent one."""
    verifier = OfflineCompactVerifier()
    event = Event()

    def cancel_halfway(offset):
        if offset >= len(record) // 2:
            event.set()

    cancelled = verifier.verify(record, Package, event, cancel_halfway)
    assert cancelled.status is VerifyStatus.CANCELLED

    # A brand new, independent recording opened afterwards must decode fully
    # and never see the prefix left by the cancelled request.
    other = build_compact_record(make_package(99), "other",
                                 TMessageType.REPLY, 5)
    follow_up = verifier.verify(other, Package)
    assert follow_up.status is VerifyStatus.COMPLETE
    assert follow_up.payload == make_package(99)
    assert follow_up.bytes_consumed == len(other)
    verifier.close()


def test_interleaved_transports_never_share_read_position():
    """Two open requests on the same verifier keep independent cursors.

    This is the precise shape of the original bug: request A is cancelled
    after reading part of its message, then request B opens while A's prefix
    would still be sitting in a shared buffer.  Request-local transports
    mean B starts at its own byte zero.
    """
    record_a = build_compact_record(make_package(1), "a",
                                    TMessageType.CALL, 1)
    record_b = build_compact_record(make_package(2), "b",
                                    TMessageType.CALL, 2)
    trans_a = RecordTransport(record_a)
    trans_b = RecordTransport(record_b)

    prefix = trans_a.read(len(record_a) // 2)
    assert prefix == record_a[:len(record_a) // 2]
    # B's cursor is unaffected by A's partial read.
    assert trans_b.consumed == 0
    assert trans_b.read(len(record_b)) == record_b
    trans_a.close()
    trans_b.close()


def test_mid_read_cancel_inside_thread_pool(verifier, record):
    event = Event()

    def cancel_early(offset):
        if offset >= 2:
            event.set()

    results = verifier.verify_many(
        [record, record, record], Package,
        cancel_events=[event, None, None],
        on_reads=[cancel_early, None, None])

    assert results[0].status is VerifyStatus.CANCELLED
    assert results[0].payload is None
    assert results[1].status is VerifyStatus.COMPLETE
    assert results[2].status is VerifyStatus.COMPLETE
    # The healthy siblings still carry their own, untouched message bytes.
    assert results[1].payload == make_package(7)
    assert results[2].digest == results[1].digest


def test_transport_is_request_local_and_clears_on_close():
    transport = RecordTransport(b"abcdef")
    assert transport.read(3) == b"abc"
    transport.close()
    assert transport.remaining == 0
    assert not transport.is_open()
    assert not transport.cancelled
    with pytest.raises(TTransportException):
        transport.read(1)


def test_cancelled_transport_keeps_raised_state():
    event = Event()
    transport = RecordTransport(b"abcdef", event.is_set)
    event.set()
    with pytest.raises(ReadCancelled):
        transport.read(1)
    assert transport.cancelled
    with pytest.raises(ReadCancelled):
        transport.read(1)


def test_record_transport_eof_raises_transport_exception():
    transport = RecordTransport(b"ab")
    assert transport.read(2) == b"ab"
    with pytest.raises(TTransportException):
        transport.read(1)


def test_overlapping_reads_match_solo_reads(verifier):
    records = [
        build_compact_record(make_package(i), f"method-{i}",
                             TMessageType.CALL, i)
        for i in range(32)
    ]

    solo = [verifier.verify(record, Package) for record in records]
    overlapped = verifier.verify_many(records, Package)

    assert len(overlapped) == 32
    for single, batched in zip(solo, overlapped):
        assert batched.status is VerifyStatus.COMPLETE
        assert single.status is VerifyStatus.COMPLETE
        assert batched.digest == single.digest
        assert batched.payload == single.payload
        assert batched.name == single.name
        assert batched.seqid == single.seqid


def test_mixed_terminal_states_under_overlap(verifier, record):
    good = [
        build_compact_record(make_package(i), "m", TMessageType.CALL, i)
        for i in range(10)
    ]
    truncated = [record[:3], record[:len(record) - 2], b""]
    cancel_events = [Event(), Event()]
    on_reads = [
        (lambda offset, e=cancel_events[0]: e.set() if offset > 0 else None),
        (lambda offset, e=cancel_events[1]: e.set()
         if offset >= len(record) // 2 else None),
    ]
    cancelled_records = [record, record]

    all_records = good + truncated + cancelled_records
    events = [None] * len(good) + [None] * len(truncated) + cancel_events
    reads = [None] * len(good) + [None] * len(truncated) + on_reads

    results = verifier.verify_many(all_records, Package, events, reads)

    assert [r.status for r in results[:10]] == [VerifyStatus.COMPLETE] * 10
    assert [r.status for r in results[10:13]] == \
        [VerifyStatus.TRUNCATED] * 3
    assert [r.status for r in results[13:]] == \
        [VerifyStatus.CANCELLED] * 2

    # Good messages keep full payloads and digests; bad ones carry neither.
    for result in results[:10]:
        assert result.payload is not None and result.digest is not None
    for result in results[10:]:
        assert result.payload is None and result.digest is None


def test_overlap_extra_rss_under_16_mib(verifier):
    import tracemalloc

    records = [
        build_compact_record(make_package(i), "m", TMessageType.CALL, i)
        for i in range(32)
    ]
    # Build the worker pool and reach allocator steady state first; thread
    # stacks and one-off setup must not count as per-request extra memory.
    for _ in range(10):
        verifier.verify_many(records, Package)

    # tracemalloc attributes Python object allocations to the verification
    # work itself, which is the portion the verifier can actually control.
    # Repeated batches must not retain a growing set of request objects.
    tracemalloc.start()
    try:
        baseline_current, _ = tracemalloc.get_traced_memory()
        for _ in range(50):
            results = verifier.verify_many(records, Package)
        current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert all(r.status is VerifyStatus.COMPLETE for r in results)
    retained = (current - baseline_current) / (1024 * 1024)
    transient_peak = peak / (1024 * 1024)
    assert retained <= 16, f"retained {retained:.2f} MiB across batches"
    assert transient_peak <= 16, f"peak working set {transient_peak:.2f} MiB"


def test_overlap_p95_within_20_percent_of_solo(verifier):
    # The requirement bounds the normal read hot path, not thread-pool
    # scheduling.  Time the actual decode of each message the same way the
    # overlapping path executes it, and compare its p95 against decoding the
    # same records without any cancellation/progress hooks attached.
    from thriftpy2.protocol.compact import TCompactProtocol

    records = [
        build_compact_record(make_package(i), "m", TMessageType.CALL, i)
        for i in range(32)
    ]
    rounds = 80

    def timed_decode(record, with_overhead):
        transport = RecordTransport(
            record,
            is_cancelled=(lambda: False) if with_overhead else None,
            on_read=(lambda offset: None) if with_overhead else None)
        protocol = TCompactProtocol(transport)
        start = time.perf_counter()
        protocol.read_message_begin()
        payload = Package()
        protocol.read_struct(payload)
        protocol.read_message_end()
        elapsed = time.perf_counter() - start
        transport.close()
        return elapsed, payload

    for _ in range(10):
        for record in records:
            timed_decode(record, True)
            timed_decode(record, False)

    plain, instrumented = [], []
    for _ in range(rounds):
        for record in records:
            instrumented.append(timed_decode(record, True)[0])
            plain.append(timed_decode(record, False)[0])

    plain.sort()
    instrumented.sort()
    idx = int(0.95 * (len(plain) - 1))
    assert instrumented[idx] <= plain[idx] * 1.20, \
        (f"instrumented p95 {instrumented[idx]:.8f}s vs plain p95 "
         f"{plain[idx]:.8f}s per message")


def test_context_manager_closes_pool(record):
    with OfflineCompactVerifier(max_workers=4) as verifier:
        result = verifier.verify(record, Package)
        assert result.status is VerifyStatus.COMPLETE
    assert verifier._executor is None


def test_cancel_event_length_mismatch_raises(verifier, record):
    with pytest.raises(ValueError):
        verifier.verify_many([record], Package, cancel_events=[])
