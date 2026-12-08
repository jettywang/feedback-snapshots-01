# encoding: UTF-8

import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import threading
import time

import pytest

import plyvel
from plyvel.taskstore import TaskStore


@pytest.fixture
def db_dir():
    name = tempfile.mkdtemp()

    def finalize():
        shutil.rmtree(name, ignore_errors=True)

    yield name
    finalize()


@pytest.fixture
def db(db_dir):
    db = plyvel.DB(db_dir, create_if_missing=True)
    try:
        yield db
    finally:
        db.close()


@pytest.fixture
def store(db):
    return TaskStore(db, prefix=b"jobs")


def _make_records(index, count=3):
    keys = (
        ("item-%04d" % index).encode("ascii"),
        ("meta-%04d" % index).encode("ascii"),
        ("extra-%04d" % index).encode("ascii"),
        ("aux-%04d" % index).encode("ascii"),
        ("tail-%04d" % index).encode("ascii"),
    )
    values = (b"value", b"meta", b"extra", b"aux", b"tail")
    return {key: values[i] for i, key in enumerate(keys[:count])}


def test_commit_is_atomic_and_advances_progress(store):
    result = store.commit(b"request-1", _make_records(1, 3))
    assert result.wrote
    assert not result.duplicate
    assert result.progress == 1
    assert result.data_keys == 3

    state = store.state()
    assert state.progress == 1
    assert state.data_keys == 3
    assert all(record.progress == 1 for record in state.records)


def test_retry_of_same_request_does_not_advance_progress(store):
    first = store.commit(b"request-1", _make_records(1, 3))
    before = store.state()

    for _ in range(5):
        retry = store.commit(
            b"request-1",
            {
                b"replacement": b"must-not-be-written",
                b"replacement-2": b"must-not-be-written",
            },
        )
        assert retry.duplicate
        assert not retry.wrote
        assert retry.request_progress == first.progress
        assert retry.progress == 1
        assert retry.data_keys == 3

    after = store.state()
    assert before.progress == after.progress == 1
    assert after.data_keys == 3
    assert {record.key for record in after.records} == {
        b"item-0001",
        b"meta-0001",
        b"extra-0001",
    }
    assert store.db.get(b"replacement") is None

    assert store.receipt(b"request-1").progress == 1
    assert store.recover().consistent


def test_retry_after_reopen_does_not_advance_progress(db_dir, db):
    store = TaskStore(db, prefix=b"jobs")
    store.commit(b"request-1", _make_records(1, 3))
    first_state = store.state()
    db.close()

    db = plyvel.DB(db_dir, create_if_missing=True)
    store = TaskStore(db, prefix=b"jobs")
    retry = store.commit(b"request-1", _make_records(1, 3))
    assert retry.duplicate
    assert retry.progress == first_state.progress
    assert store.state().data_keys == first_state.data_keys
    db.close()


def test_explicit_progress_must_be_monotonic(store):
    result = store.commit(b"request-1", _make_records(1, 3), progress=10)
    assert result.progress == 10
    with pytest.raises(ValueError):
        store.commit(b"request-2", _make_records(2, 3), progress=10)
    with pytest.raises(ValueError):
        store.commit(b"request-3", _make_records(3, 3), progress=5)
    assert store.progress == 10


def test_cancelled_transaction_writes_nothing(store):
    with store.request(b"request-cancelled") as transaction:
        transaction.put(b"item-0001", b"value-0001")
        transaction.put(b"meta-0001", b"meta")
        transaction.cancel()

    state = store.state()
    assert state.progress == 0
    assert state.data_keys == 0
    assert store.receipt(b"request-cancelled") is None
    assert list(store.db.iterator(prefix=b"jobs")) == []


def test_cancelled_transaction_cannot_commit(store):
    transaction = store.request(b"request-cancelled")
    transaction.put(b"item-0001", b"value-0001")
    transaction.cancel()
    with pytest.raises(plyvel.RequestCancelledError):
        transaction.commit()
    assert store.progress == 0


def test_committed_request_cannot_be_cancelled(store):
    transaction = store.request(b"request-committed")
    transaction.put(b"item-0001", b"value-0001")
    transaction.commit()
    with pytest.raises(plyvel.TaskStoreError):
        transaction.cancel()
    with pytest.raises(plyvel.TaskStoreError):
        transaction.put(b"late", b"value")
    assert store.progress == 1


def test_transaction_context_manager_commits_on_success(store):
    with store.request(b"request-1") as transaction:
        transaction.put(b"item-0001", b"value-0001")
        transaction.put(b"meta-0001", b"meta")
    assert store.progress == 1
    assert store.state().data_keys == 2


def test_transaction_context_manager_cancels_on_exception(store):
    with pytest.raises(RuntimeError):
        with store.request(b"request-1") as transaction:
            transaction.put(b"item-0001", b"value-0001")
            raise RuntimeError("abort")
    assert store.progress == 0
    assert store.state().data_keys == 0


def test_key_distribution_stays_per_request(store):
    for index in range(25):
        result = store.commit(
            ("request-%d" % index).encode("ascii"),
            _make_records(index, 3),
        )
        assert result.progress == index + 1

    report = store.recover()
    assert report.consistent
    assert report.progress == 25
    assert report.data_keys == 75
    assert report.receipts == 25
    assert report.key_distribution == {i: 3 for i in range(1, 26)}


def test_parallel_writers_advance_once_per_request(store):
    start = threading.Barrier(9)
    results = []
    errors = []

    def worker(index):
        try:
            start.wait()
            result = store.commit(
                ("request-%04d" % index).encode("ascii"),
                _make_records(index, 4),
            )
            results.append(result)
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for thread in threads:
        thread.start()
    start.wait()
    for thread in threads:
        thread.join()

    assert not errors
    assert len(results) == 8
    assert {result.progress for result in results} == set(range(1, 9))
    report = store.recover()
    assert report.consistent
    assert report.progress == 8
    assert report.data_keys == 32
    assert report.key_distribution == {i: 4 for i in range(1, 9)}


def test_readers_never_observe_partial_batches(db_dir, db, store):
    stop = threading.Event()
    bad_states = []
    reader_count = 3

    def reader():
        try:
            while not stop.is_set():
                state = store.state()
                if state.data_keys % 5 != 0:
                    bad_states.append(state)
                for epoch in range(1, state.progress + 1):
                    count = sum(1 for record in state.records if record.progress == epoch)
                    if count != 5:
                        bad_states.append(state)
        except BaseException as exc:
            bad_states.append(exc)

    threads = []
    for _ in range(reader_count):
        thread = threading.Thread(target=reader)
        thread.start()
        threads.append(thread)

    try:
        for index in range(60):
            store.commit(
                ("request-%04d" % index).encode("ascii"),
                _make_records(index, 5),
            )
    finally:
        stop.set()
        for thread in threads:
            thread.join()

    assert not bad_states

    db.close()
    db = plyvel.DB(db_dir, create_if_missing=True)
    store = TaskStore(db, prefix=b"jobs")
    try:
        report = store.recover()
        assert report.consistent
        assert report.progress == 60
        assert report.data_keys == 300
        assert set(report.key_distribution) == set(range(1, 61))
    finally:
        db.close()


def test_visible_only_after_synchronous_commit(store):
    transaction = store.request(b"request-1")
    transaction.put(b"item-0001", b"value-0001")
    assert store.progress == 0
    assert store.state().data_keys == 0
    transaction.commit()
    assert store.state().data_keys == 1


def test_commit_waits_for_compaction_and_remains_consistent(db_dir, db, store):
    for index in range(40):
        store.commit(
            ("request-%04d" % index).encode("ascii"),
            _make_records(index, 4),
        )

    stop = threading.Event()

    def compactor():
        while not stop.is_set():
            store.db.compact_range(start=b"jobs\x00", stop=b"jobs\x01")
            time.sleep(0.005)

    def writer():
        for index in range(40, 120):
            store.commit(
                ("request-%04d" % index).encode("ascii"),
                _make_records(index, 4),
            )

    compactor_thread = threading.Thread(target=compactor)
    compactor_thread.start()
    try:
        writer()
    finally:
        stop.set()
        compactor_thread.join()

    db.close()
    db = plyvel.DB(db_dir, create_if_missing=True)
    store = TaskStore(db, prefix=b"jobs")
    try:
        report = store.recover()
        assert report.consistent
        assert report.progress == 120
        assert report.data_keys == 480
        assert report.receipts == 120
        assert set(report.key_distribution) == set(range(1, 121))
        # Recovery is a scan over the real post-compaction database and must
        # report its own elapsed time.
        assert report.elapsed > 0.0
    finally:
        db.close()


CRASH_PROGRAM = r"""
import os
import sys

import plyvel
from plyvel.taskstore import TaskStore

name = sys.argv[1]
marker = sys.argv[2]

db = plyvel.DB(name, create_if_missing=True)
store = TaskStore(db, prefix=b"jobs")


def crash_after_native_write(batch):
    # The batch has reached the native synchronous write, but the caller's
    # receipt is lost before commit() returns.
    batch.write()
    with open(marker, "w") as fp:
        fp.write("durable")
    os._exit(9)


store._write = crash_after_native_write
store.commit(
    b"request-crash",
    {
        b"item-0001": b"value-0001",
        b"meta-0001": b"meta",
        b"extra-0001": b"extra",
    },
)
"""


def test_recovery_after_exit_after_durable_write_without_reply(db_dir, db):
    db.close()
    marker = os.path.join(db_dir, "durable.marker")
    environment = dict(os.environ)
    environment["PYTHONPATH"] = os.getcwd()
    process = subprocess.run(
        [sys.executable, "-c", CRASH_PROGRAM, db_dir, marker],
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert process.returncode == 9, process.stderr
    assert os.path.exists(marker)

    db = plyvel.DB(db_dir, create_if_missing=True)
    store = TaskStore(db, prefix=b"jobs")
    try:
        state = store.state()
        assert state.progress == 1
        assert state.data_keys == 3

        retry = store.commit(
            b"request-crash",
            {
                b"replacement": b"must-not-be-written",
                b"replacement-2": b"must-not-be-written",
            },
        )
        assert retry.duplicate
        assert retry.progress == 1
        assert "replacement" not in {record.key for record in store.state().records}

        report = store.recover()
        assert report.consistent
        assert report.progress == 1
        assert report.data_keys == 3
        assert report.receipts == 1
        assert report.key_distribution == {1: 3}
    finally:
        db.close()


CANCELLED_CRASH_PROGRAM = r"""
import os
import sys

import plyvel
from plyvel.taskstore import TaskStore

name = sys.argv[1]
marker = sys.argv[2]

db = plyvel.DB(name, create_if_missing=True)
store = TaskStore(db, prefix=b"jobs")

# A staged request that was cancelled in the caller's context.  Nothing has
# reached the native batch yet, so an abrupt exit must leave no partial keys.
transaction = store.request(b"request-cancelled")
transaction.put(b"item-0001", b"value-0001")
transaction.put(b"meta-0001", b"meta")
transaction.cancel()

with open(marker, "w") as fp:
    fp.write("cancelled")
os._exit(9)
"""


def test_cancelled_batch_has_no_partial_keys_after_crash(db_dir, db):
    db.close()
    marker = os.path.join(db_dir, "cancelled.marker")
    environment = dict(os.environ)
    environment["PYTHONPATH"] = os.getcwd()
    process = subprocess.run(
        [sys.executable, "-c", CANCELLED_CRASH_PROGRAM, db_dir, marker],
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert process.returncode == 9, process.stderr
    assert os.path.exists(marker)

    db = plyvel.DB(db_dir, create_if_missing=True)
    store = TaskStore(db, prefix=b"jobs")
    try:
        state = store.state()
        assert state.progress == 0
        assert state.data_keys == 0
        assert list(store.db.iterator(prefix=b"jobs")) == []

        report = store.recover()
        assert report.consistent
        assert report.progress == 0
        assert report.data_keys == 0
    finally:
        db.close()


def _throughput(store, rounds=500, run_tag=None):
    if run_tag is None:
        run_tag = "warmup"
    started = time.perf_counter()
    results = []
    for index in range(rounds):
        results.append(store.commit(
            ("throughput-%s-%04d" % (run_tag, index)).encode("ascii"),
            {
                b"item": b"value",
                b"meta": b"meta",
                b"extra": b"extra",
            },
        ))
    return time.perf_counter() - started, results


def _sync_baseline(baseline_db, rounds=500):
    started = time.perf_counter()
    for index in range(rounds):
        with baseline_db.write_batch(sync=True) as batch:
            batch.put(b"item", b"value")
            batch.put(b"meta", b"meta")
            batch.put(b"extra", b"extra")
            batch.put(b"progress", str(index).encode("ascii"))
            batch.put(b"receipt", b"request")
    return time.perf_counter() - started


def test_throughput_is_within_80_percent_of_sync_batch_baseline(db_dir):
    baseline_dir = os.path.join(db_dir, "baseline")
    os.makedirs(baseline_dir)
    baseline_db = plyvel.DB(baseline_dir, create_if_missing=True)

    store_dir = os.path.join(db_dir, "store")
    os.makedirs(store_dir)
    store_db = plyvel.DB(store_dir, create_if_missing=True)
    store = TaskStore(store_db)

    # Warm up both code paths.  Then interleave paired 500-batch runs on the
    # same filesystem and compare the median ratio, which avoids comparing a
    # cold cache baseline with a warm store run (or vice versa).
    _throughput(store, rounds=50)
    _sync_baseline(baseline_db, rounds=50)

    ratios = []
    all_store_results = []
    for pair in range(5):
        baseline_elapsed = _sync_baseline(baseline_db, rounds=500)
        store_elapsed, store_results = _throughput(
            store, rounds=500, run_tag="pair-%d" % pair
        )
        all_store_results.extend(store_results)
        ratios.append((500 / baseline_elapsed) / (500 / store_elapsed))

    assert all(
        result.wrote and not result.duplicate for result in all_store_results
    )

    baseline_db.close()
    store_db.close()

    median_ratio = sorted(ratios)[len(ratios) // 2]
    assert median_ratio >= 0.8, (
        "store throughput is %.1f%% of baseline (runs: %s)"
        % (
            100 * median_ratio,
            ", ".join("%.1f%%" % (100 * ratio) for ratio in ratios),
        )
    )


def test_recovery_detects_partial_data_without_receipt(store):
    with store.db.write_batch(sync=True) as batch:
        batch.put(b"jobs\x00d000000000009/item-orphan", b"value")
        batch.put(b"jobs\x00p", b"9")

    report = store.recover()
    assert not report.consistent
    assert report.progress == 9
    assert report.data_keys == 1
    assert report.key_distribution == {9: 1}
    assert any("no request receipt" in error for error in report.errors)


def test_recovery_detects_key_count_mismatch(store):
    store.commit(b"request-1", _make_records(1, 3), progress=3)
    with store.db.write_batch(sync=True) as batch:
        batch.put(b"jobs\x00d000000000003/late-partial", b"value")

    report = store.recover()
    assert not report.consistent
    assert report.key_distribution == {3: 4}
    assert any("receipt says 3" in error for error in report.errors)


def test_progress_and_records_are_consistent_under_concurrent_readers(store):
    stop = threading.Event()
    failures = []

    def reader():
        while not stop.is_set():
            try:
                state = store.state()
                records_by_progress = {}
                for record in state.records:
                    records_by_progress.setdefault(record.progress, set()).add(record.key)
                for epoch in range(1, state.progress + 1):
                    if len(records_by_progress.get(epoch, ())) != 4:
                        failures.append((epoch, state.progress))
            except BaseException as exc:
                failures.append(exc)

    threads = [threading.Thread(target=reader) for _ in range(4)]
    for thread in threads:
        thread.start()
    try:
        for index in range(80):
            store.commit(
                ("request-%04d" % index).encode("ascii"),
                _make_records(index, 4),
            )
    finally:
        stop.set()
        for thread in threads:
            thread.join()

    assert not failures


def test_python_commit_overhead_is_small_relative_to_native_write(store):
    native_times = []
    original_write = store._write

    def timed_write(batch):
        started = time.perf_counter()
        original_write(batch)
        native_times.append(time.perf_counter() - started)

    store._write = timed_write
    total_start = time.perf_counter()
    for index in range(100):
        store.commit(
            ("overhead-%04d" % index).encode("ascii"),
            {b"item": b"value", b"meta": b"meta", b"extra": b"extra"},
        )
    total = time.perf_counter() - total_start

    python_overhead = total - sum(native_times)
    assert python_overhead < 0.02, python_overhead


def test_distinct_request_ids_are_retried_independently(store):
    first = store.commit(b"request-a", {b"item-a": b"value-a"})
    second = store.commit(b"request-b", {b"item-b": b"value-b"})
    assert first.progress == 1
    assert second.progress == 2

    retry_a = store.commit(b"request-a", {b"ignored-a": b"x"})
    retry_b = store.commit(b"request-b", {b"ignored-b": b"y"})
    assert retry_a.duplicate and retry_a.request_progress == 1
    assert retry_b.duplicate and retry_b.request_progress == 2
    assert store.progress == 2
    assert store.state().data_keys == 2


def test_store_prefix_isolation(store):
    other = TaskStore(store.db, prefix=b"other")
    store.commit(b"request-1", {b"item": b"value"})
    other.commit(b"request-1", {b"item": b"other-value"})

    assert store.progress == 1
    assert other.progress == 1
    assert store.state().data_keys == 1
    assert other.state().data_keys == 1
    assert store.recover().consistent
    assert other.recover().consistent


def test_empty_request_advances_progress_without_data_keys(store):
    result = store.commit(b"request-empty", {})
    assert result.progress == 1
    assert result.data_keys == 0
    state = store.state()
    assert state.progress == 1
    assert state.data_keys == 0
    report = store.recover()
    assert report.consistent
    assert report.key_distribution == {}
