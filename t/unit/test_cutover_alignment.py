"""Unit tests for the T10 cross-generation delivery alignment primitives.

These exercise the deterministic parts of the solution without a RabbitMQ
broker: the persistent idempotent ledger, boundary windows and latency
percentiles.  The live two-broker behaviour is verified by
``cutover_lab/drill.py`` in the Linux lab fixture.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cutover_lab.ledger import DeliveryLedger, contiguous_window  # noqa: E402
from cutover_lab.metrics import LatencyStats, percentile  # noqa: E402


def test_ledger_first_delivery_runs_handler_duplicates_suppressed(tmp_path):
    ledger = DeliveryLedger(role="indep-a", run_dir=tmp_path)
    assert ledger.accept("run-000001", 1, broker="old", replica="O1") is True
    # Same business event mirrored from the new generation / redelivery.
    assert ledger.accept("run-000001", 1, broker="new", replica="N1") is False
    assert ledger.accept("run-000002", 2, broker="old", replica="O2",
                         redelivered=True) is True

    assert ledger.processed_seqs() == [1, 2]
    counts = ledger.exec_counts()
    assert counts == {1: 1, 2: 1}
    assert ledger.duplicate_count == 1
    assert ledger.delivery_count == 3
    assert ledger.delivery_broker_counts() == {"old": 2, "new": 1}
    assert ledger.delivery_replicas() == {"O1", "N1", "O2"}


def test_ledger_reload_rebuilds_dedup_state(tmp_path):
    ledger = DeliveryLedger(role="workers", run_dir=tmp_path)
    ledger.accept("run-000001", 1, broker="old", replica="O1")
    ledger.accept("run-000002", 2, broker="old", replica="O2")

    # Simulate a smooth reload: a fresh ledger handle over the same files.
    reloaded = DeliveryLedger(role="workers", run_dir=tmp_path)
    assert reloaded.processed_seqs() == [1, 2]
    assert reloaded.accept("run-000001", 1, broker="new", replica="N1") is False
    assert reloaded.accept("run-000003", 3, broker="new", replica="N1") is True
    assert reloaded.exec_counts() == {1: 1, 2: 1, 3: 1}

    processed_lines = (tmp_path / "ledger-workers.jsonl").read_text().splitlines()
    assert len(processed_lines) == 3
    delivery_lines = (tmp_path / "deliveries-workers.jsonl").read_text().splitlines()
    assert len(delivery_lines) == 4
    assert all(json.loads(line)["uid"] for line in delivery_lines)


def test_ledger_shared_by_competing_replicas_is_thread_safe(tmp_path):
    ledger = DeliveryLedger(role="group", run_dir=tmp_path)
    import threading

    def worker(start: int) -> None:
        for seq in range(start, start + 100):
            uid = f"run-{seq:06d}"
            ledger.accept(uid, seq, broker="old", replica=f"O{start % 2 + 1}")
            # Every event is also seen by the mirror generation.
            ledger.accept(uid, seq, broker="new", replica="N1")

    threads = [threading.Thread(target=worker, args=(1,)),
               threading.Thread(target=worker, args=(101,))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert ledger.processed_seqs() == list(range(1, 201))
    assert all(count == 1 for count in ledger.exec_counts().values())
    assert ledger.delivery_count == 400
    assert ledger.duplicate_count == 200


def test_boundary_window_for_late_subscription():
    expected = contiguous_window(None, 401, 500)
    assert expected == set(range(401, 501))
    assert 400 not in expected and 500 in expected and len(expected) == 100


def test_percentile_nearest_rank_and_stats_report():
    values = list(range(1, 101))  # ms
    ordered = sorted(values)
    assert percentile(ordered, 50) == 50
    assert percentile(ordered, 99) == 99
    assert percentile(ordered, 100) == 100
    report = LatencyStats.from_values([1.0, 2.0, 3.0]).report()
    assert report["count"] == 3
    assert report["p50_ms"] == 2.0
    assert report["max_ms"] == 3.0
    assert LatencyStats.from_values([]).report()["p99_ms"] == 0.0


def test_config_checkpoints_shrink_for_short_runs(monkeypatch, tmp_path):
    import cutover_lab.config as config_module
    from cutover_lab.config import load_config

    monkeypatch.setattr(config_module, "RUNS_DIR", tmp_path)
    monkeypatch.setenv("LAB_OLD_HOST", "old.example")
    monkeypatch.setenv("LAB_NEW_HOST", "new.example")
    config = load_config(events=10, run_id="unit-test-run")
    assert config.events == 10
    assert config.cutover_boundary_seq < config.late_boundary_seq <= 10
    assert config.reload_at_seq < config.cutover_boundary_seq
    assert config.indep_queue("late").startswith("t10-unit-test-run-indep-")
    assert config.exchange_name == "t10-unit-test-run-events"
    assert config.old.host == "old.example"
