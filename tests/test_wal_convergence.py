"""Fast unit tests for metric math and the acceptance-check predicates.

The multi-process end-to-end scenarios live behind the ``integration`` marker
so the plain test run stays quick and side-effect free.
"""

from __future__ import annotations

import os

import pytest

from wal_convergence import checks, metrics, workload


def test_percentile_interpolates():
    values = [1.0, 2.0, 3.0, 4.0]
    assert metrics.percentile(values, 50) == pytest.approx(2.5)
    assert metrics.percentile(values, 99) == pytest.approx(3.97)
    assert metrics.percentile([], 99) == 0.0
    assert metrics.percentile([7.0], 99) == 7.0


def test_latency_summary_shape():
    summary = metrics.summarize_latencies([float(i) for i in range(1, 101)])
    assert summary["n"] == 100
    assert summary["p50_ms"] <= summary["p95_ms"] <= summary["p99_ms"] <= summary["max_ms"]


def test_busy_recorder_counts_waits():
    recorder = metrics.BusyRecorder()
    recorder.note_invocation(0)
    recorder.note_invocation(1)
    recorder.note_invocation(2)
    doc = recorder.as_dict()
    assert doc["busy_invocations"] == 3
    assert doc["max_retries_for_one_lock"] == 2
    assert doc["span_ms"] >= 0.0


def _sample(seq, wal_bytes, pages):
    return {
        "kind": "wal_sample",
        "sample": seq,
        "wal_bytes": wal_bytes,
        "wal_frames_on_disk": wal_bytes // workload.PAGE_SIZE,
        "wal_exists": True,
        "db_page_count": pages,
    }


def _convergence_result(samples):
    return {
        "growth": {"peak_wal_bytes": samples[-1]["wal_bytes"], "target_bytes": workload.GROWTH_TARGET_BYTES},
        "frozen_snapshot": {"count": 1, "checksum": 0, "max_id": 0},
        "fresh_reader": {"count": 100, "checksum": 1, "max_id": 99},
        "snapshot_unchanged_while_held": True,
        "held": {
            "wal_bytes": samples[-1]["wal_bytes"],
            "db_page_count": samples[-1]["db_page_count"],
            "passive_on_writer_connections": {
                "attempts": 6,
                "busy": 0,
                "frames_reported_by_checkpoint": 0,
                "wal_bytes_after": samples[-1]["wal_bytes"],
            },
        },
        "truncate_while_held": {
            "raised_busy": True,
            "error": "database is locked",
            "wal_bytes_after": samples[-1]["wal_bytes"],
        },
        "recovery": {
            "checkpoint_frames": (0, 0),
            "recovery_seconds": 0.001,
            "within_two_seconds": True,
            "wal_bytes": 0,
            "under_16miB": True,
        },
    }


def test_convergence_checks_pass_for_blocked_then_recovered_shape():
    samples = [_sample(1, 0, 2), _sample(20, 12 * 1024 * 1024, 400), _sample(39, 21 * 1024 * 1024, 850)]
    results = checks.convergence_checks(_convergence_result(samples), samples)
    failed = [item.name for item in results if not item.passed]
    assert failed == []


def test_convergence_checks_fail_when_wal_never_grows():
    samples = [_sample(1, 0, 2), _sample(2, 4096, 3), _sample(3, 8192, 4)]
    results = checks.convergence_checks(_convergence_result(samples), samples)
    by_name = {item.name: item for item in results}
    assert not by_name["wal_grew_past_16MiB_while_blocked"].passed
    assert not by_name["read_only_sampling_observed_wal_growth"].passed


def test_convergence_checks_fail_when_recovery_too_slow():
    samples = [_sample(1, 0, 2), _sample(39, 21 * 1024 * 1024, 850)]
    doc = _convergence_result(samples)
    doc["recovery"]["within_two_seconds"] = False
    doc["recovery"]["recovery_seconds"] = 2.5
    results = checks.convergence_checks(doc, samples)
    by_name = {item.name: item for item in results}
    assert not by_name["recovered_under_16MiB_within_2s"].passed


def test_latency_check_enforces_25ms_budget():
    base_round = {
        "contended": {"busy": {"busy_invocations": 10}},
    }
    ok_doc = {
        "within_budget": True,
        "median_p99_delta_ms": 5.0,
        "max_p99_delta_ms": 9.0,
        "final_wal_bytes": 0,
        "rounds": [base_round],
    }
    assert all(item.passed for item in checks.latency_checks(ok_doc))

    bad_doc = dict(ok_doc, within_budget=False, median_p99_delta_ms=26.0)
    by_name = {item.name: item for item in checks.latency_checks(bad_doc)}
    assert not by_name["p99_small_write_increase_at_most_25ms"].passed


def test_wal_size_missing_file_is_zero(tmp_path):
    missing = str(tmp_path / "nope.db")
    assert workload.wal_size(missing) == 0
    wal = tmp_path / "present.db-wal"
    wal.write_bytes(b"x" * 123)
    assert workload.wal_size(str(tmp_path / "present.db")) == 123


@pytest.mark.integration
def test_initialize_database_is_wal_and_anchored(tmp_path):
    db_path = str(tmp_path / "app.db")
    workload.initialize_database(db_path)
    import apsw

    conn = apsw.Connection(db_path)
    try:
        assert conn.pragma("journal_mode").lower() == "wal"
        assert conn.execute("SELECT count(*) FROM ledger").fetchone()[0] == 1
    finally:
        conn.close()
    assert os.path.exists(db_path)
