"""Acceptance tests for FB-20261209-SS-W12.

Covers the four acceptance pillars from the task prompt:

* the three independent final states (not committed / committed + WAL
  notification failed / committed + notification succeeded);
* confirmed updates survive WAL recovery and are queryable after reopen;
* a failed notification never causes duplicate accounting (idempotent
  request ids + unique booking entry + recovery reconciliation);
* an old read transaction keeps its snapshot while newer writes commit;
* healthy write P99 < 35 ms and a ~32 MiB database recovers in < 2 s.

The hard-crash cases run the real ``w12_wal_service.crash_worker`` subprocess
and kill the process via ``os._exit`` at the two commit boundaries.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import apsw
import pytest

from w12_wal_service import (  # noqa: E402
    COMMITTED_NOTIFIED,
    COMMITTED_NOTIFY_FAILED,
    NOT_COMMITTED,
    CommandNotifier,
    InMemoryNotifier,
    JsonlNotifier,
    WriteService,
    SimulatedInterruption,
)
from w12_wal_service.service import CRASH_BEFORE_COMMIT, CRASH_AFTER_COMMIT  # noqa: E402

HEALTHY_P99_LIMIT_SECONDS = 0.035
RECOVERY_LIMIT_SECONDS = 2.0


# --------------------------------------------------------------------------- helpers
def _spawn_crash_worker(db: Path, request_id: str, amount: int, crash_point: str,
                        workdir: Path, notify_log: Path | None = None) -> subprocess.CompletedProcess:
    cmd = [
        sys.executable,
        "-m",
        "w12_wal_service.crash_worker",
        "--db", str(db),
        "--request-id", request_id,
        "--biz-key", "DRILL",
        "--amount", str(amount),
        "--crash", crash_point,
        "--notifier", "jsonl" if notify_log is not None else "memory",
    ]
    if notify_log is not None:
        cmd += ["--notify-log", str(notify_log)]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        cmd, cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=60,
    )


def _percentile(sorted_values: list[float], fraction: float) -> float:
    if not sorted_values:
        return 0.0
    index = int(round(fraction * (len(sorted_values) - 1)))
    return sorted_values[min(index, len(sorted_values) - 1)]


# --------------------------------------------------------------------------- mechanism
def test_failing_wal_hook_propagates_but_commit_is_durable(tmp_path: Path) -> None:
    """Reproduce the incident: hook error escapes COMMIT, data is already committed."""

    db = tmp_path / "hook.db"
    calls: list[int] = []

    def failing_hook(conn: apsw.Connection, dbname: str, nframes: int) -> int:
        calls.append(nframes)
        raise RuntimeError("notification script exploded")

    writer = apsw.Connection(str(db))
    writer.pragma("journal_mode", "wal")
    writer.execute("CREATE TABLE demo(n INTEGER)")
    writer.execute("INSERT INTO demo VALUES (1)")
    writer.set_wal_hook(failing_hook)

    writer.execute("BEGIN")
    writer.execute("INSERT INTO demo VALUES (2)")
    with pytest.raises(RuntimeError, match="notification script exploded"):
        writer.execute("COMMIT")  # the hook runs after the commit
    assert writer.in_transaction is False

    other = apsw.Connection(str(db))
    assert list(other.execute("SELECT n FROM demo ORDER BY n")) == [(1,), (2,)]
    writer.close()
    other.close()

    reopened = apsw.Connection(str(db))
    assert list(reopened.execute("SELECT n FROM demo ORDER BY n")) == [(1,), (2,)]
    reopened.close()
    assert calls  # the hook really fired


# --------------------------------------------------------------------------- three states
def test_three_final_states_are_independent_and_persist(tmp_path: Path) -> None:
    db = tmp_path / "states.db"

    # 1) committed + notification success
    ok = WriteService(db, notifier=InMemoryNotifier())
    r_ok = ok.submit("REQ-OK", "ACCT", 100)
    assert r_ok.state == COMMITTED_NOTIFIED and r_ok.applied and not r_ok.deduped
    assert r_ok.balance_after == 100
    ok.close()

    # 2) committed + notification failure (the reported incident)
    failed = WriteService(db, notifier=InMemoryNotifier(fail_once={"REQ-BAD"}))
    r_bad = failed.submit("REQ-BAD", "ACCT", 250)
    assert r_bad.state == COMMITTED_NOTIFY_FAILED
    assert r_bad.applied is True  # the money move did commit
    assert "notification script failed" in (r_bad.notification_error or "")

    # A separate connection sees the new value immediately.
    observer = apsw.Connection(str(db))
    assert observer.execute(
        "SELECT balance FROM wn_account WHERE biz_key='ACCT'"
    ).fetchone() == (350,)
    assert observer.execute(
        "SELECT amount FROM wn_entry WHERE request_id='REQ-BAD'"
    ).fetchone() == (250,)
    observer.close()

    # The failed state is durably queryable after a full reopen.
    reopened = WriteService(db, notifier=InMemoryNotifier())
    view_bad = reopened.status("REQ-BAD")
    assert view_bad is not None
    assert view_bad.status == COMMITTED_NOTIFY_FAILED
    assert view_bad.notify_state == "FAILED"
    assert view_bad.entry_count == 1
    assert reopened.account_balance("ACCT") == 350

    # Client retries the SAME business request: deduped, no second booking.
    retry = reopened.submit("REQ-BAD", "ACCT", 250)
    assert retry.state == COMMITTED_NOTIFY_FAILED
    assert retry.deduped is True and retry.applied is False
    assert reopened.status("REQ-BAD").entry_count == 1
    assert reopened.account_balance("ACCT") == 350
    assert len(reopened.entries(request_id="REQ-BAD")) == 1

    # The notification channel can be repaired without touching the booking.
    repaired = reopened.retry_notification("REQ-BAD")
    assert repaired.notify_state == "DELIVERED"
    assert repaired.notify_attempts >= 2
    assert repaired.entry_count == 1
    assert reopened.account_balance("ACCT") == 350
    reopened.close()

    # 3) not committed: an in-process interruption before COMMIT rolls the
    #    business transaction back and the service records the terminal state.
    nc = WriteService(db, notifier=InMemoryNotifier())

    def interrupt_before_commit(phase: str, request_id: str) -> None:
        if phase == CRASH_BEFORE_COMMIT:
            raise SimulatedInterruption("drill: process killed before confirmation")

    r_nc = nc.submit("REQ-NC", "ACCT2", 90, crash=interrupt_before_commit)
    assert r_nc.state == NOT_COMMITTED and r_nc.applied is False
    view_nc = nc.status("REQ-NC")
    assert view_nc is not None and view_nc.status == NOT_COMMITTED
    assert nc.entries(request_id="REQ-NC") == []
    assert nc.account_balance("ACCT2") == 0

    # Retrying the uncommitted request applies exactly once.
    r_nc2 = nc.submit("REQ-NC", "ACCT2", 90)
    assert r_nc2.state == COMMITTED_NOTIFIED and r_nc2.applied is True
    assert len(nc.entries(request_id="REQ-NC")) == 1
    assert nc.account_balance("ACCT2") == 90
    nc.close()


def test_external_notification_script_failure_is_recorded(tmp_path: Path) -> None:
    """A real helper script failing inside the WAL hook yields the failed state."""

    db = tmp_path / "script.db"
    log = tmp_path / "notify.jsonl"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    env["W12_NOTIFY_FAIL_IDS"] = "SCRIPT-BAD"
    env["W12_NOTIFY_LOG"] = str(log)

    notifier = CommandNotifier(
        [sys.executable, "-m", "w12_wal_service.notify_script"],
        env=env, cwd=str(ROOT), timeout_seconds=30,
    )
    service = WriteService(db, notifier=notifier)
    result = service.submit("SCRIPT-BAD", "ACCT", 77)
    assert result.state == COMMITTED_NOTIFY_FAILED
    assert "exited 1" in (result.notification_error or "")
    assert service.account_balance("ACCT") == 77
    assert not log.exists() or "SCRIPT-BAD" not in log.read_text()

    # Repair: same script without the failure injection redelivers idempotently.
    env_ok = dict(env)
    env_ok.pop("W12_NOTIFY_FAIL_IDS")
    service.notifier = CommandNotifier(
        [sys.executable, "-m", "w12_wal_service.notify_script"],
        env=env_ok, cwd=str(ROOT), timeout_seconds=30,
    )
    view = service.retry_notification("SCRIPT-BAD")
    assert view.notify_state == "DELIVERED"
    records = [json.loads(line) for line in log.read_text().splitlines() if line.strip()]
    assert [record["request_id"] for record in records] == ["SCRIPT-BAD"]
    service.close()


# --------------------------------------------------------------------------- snapshot isolation
def test_old_read_transaction_keeps_consistent_snapshot(tmp_path: Path) -> None:
    db = tmp_path / "snap.db"
    service = WriteService(db, notifier=InMemoryNotifier(fail_once={"SNAP-A"}))
    second = WriteService(db, notifier=InMemoryNotifier())

    reader = apsw.Connection(str(db))
    reader.execute("BEGIN")
    assert reader.execute(
        "SELECT COALESCE((SELECT balance FROM wn_account WHERE biz_key='SNAP'), 0)"
    ).fetchone() == (0,)
    assert reader.execute("SELECT COUNT(*) FROM wn_request").fetchone() == (0,)

    # The incident write (hook fails after commit), a healthy write on this
    # service and another normal write from a second connection/service.
    assert service.submit("SNAP-A", "SNAP", 1000).state == COMMITTED_NOTIFY_FAILED
    assert service.submit("SNAP-H1", "SNAP", 50).state == COMMITTED_NOTIFIED
    assert second.submit("SNAP-H2", "SNAP", 25).state == COMMITTED_NOTIFIED

    # The old read transaction still sees its pre-write snapshot.
    assert reader.execute(
        "SELECT COALESCE((SELECT balance FROM wn_account WHERE biz_key='SNAP'), 0)"
    ).fetchone() == (0,)
    assert reader.execute("SELECT COUNT(*) FROM wn_request").fetchone() == (0,)
    assert reader.execute("SELECT COUNT(*) FROM wn_entry").fetchone() == (0,)
    reader.execute("ROLLBACK")
    reader.close()

    # A fresh reader sees the complete, correctly aggregated state.
    fresh = apsw.Connection(str(db))
    assert fresh.execute(
        "SELECT balance FROM wn_account WHERE biz_key='SNAP'"
    ).fetchone() == (1075,)
    assert fresh.execute("SELECT COUNT(*) FROM wn_entry").fetchone() == (3,)
    fresh.close()
    assert service.account_balance("SNAP") == 1075

    # Retrying the failed notification-request does not change the money.
    retry = service.submit("SNAP-A", "SNAP", 1000)
    assert retry.deduped is True
    assert service.account_balance("SNAP") == 1075
    service.close()
    second.close()


# --------------------------------------------------------------------------- hard crashes
@pytest.mark.parametrize("crash_point", [CRASH_BEFORE_COMMIT, CRASH_AFTER_COMMIT])
def test_subprocess_interruption_then_restart_reconciles_once(
    tmp_path: Path, crash_point: str
) -> None:
    db = tmp_path / "crash.db"
    notify_log = tmp_path / "notify.jsonl"
    request_id = "CRASH-BEFORE" if crash_point == CRASH_BEFORE_COMMIT else "CRASH-AFTER"
    amount = 4321

    completed = _spawn_crash_worker(db, request_id, amount, crash_point, tmp_path, notify_log)
    assert completed.returncode == 137, (completed.stdout, completed.stderr)

    # "重新上线": a brand new service runs recovery against the recovered WAL.
    restarted = WriteService(db, notifier=JsonlNotifier(notify_log), auto_recover=True)
    report = restarted.recovery_report
    view = restarted.status(request_id)
    assert view is not None

    if crash_point == CRASH_BEFORE_COMMIT:
        # Intent survived; the business transaction never committed.
        assert request_id in report.reconciled_not_committed
        assert view.status == NOT_COMMITTED
        assert restarted.entries(request_id=request_id) == []
        assert restarted.account_balance("DRILL") == 0

        # The retried request is applied exactly once.
        result = restarted.submit(request_id, "DRILL", amount)
        assert result.state == COMMITTED_NOTIFIED and result.applied is True
    else:
        # Commit was durable before the hard exit; recovery finalizes it and
        # the idempotent log sink does not duplicate the notification.
        assert any(rid == request_id and state == COMMITTED_NOTIFIED
                   for rid, state in report.reconciled_committed)
        assert view.status == COMMITTED_NOTIFIED
        entries = restarted.entries(request_id=request_id)
        assert len(entries) == 1 and entries[0]["amount"] == amount
        assert restarted.account_balance("DRILL") == amount

        # A retry after recovery is a dedup, never a second booking.
        retry = restarted.submit(request_id, "DRILL", amount)
        assert retry.deduped is True and retry.applied is False

    assert len(restarted.entries(request_id=request_id)) == 1
    assert restarted.account_balance("DRILL") == amount
    restarted.close()

    # Independent process/connection readback after WAL recovery.
    verify = apsw.Connection(str(db))
    assert verify.execute(
        "SELECT COUNT(*) FROM wn_entry WHERE request_id=?", (request_id,)
    ).fetchone() == (1,)
    assert verify.execute("SELECT balance FROM wn_account WHERE biz_key='DRILL'").fetchone() == (amount,)
    verify.close()


def test_two_same_business_requests_both_retried_do_not_double_book(tmp_path: Path) -> None:
    """End-to-end drill: incident A (hook fault) and interrupted B both retry."""

    db = tmp_path / "drill.db"
    notify_log = tmp_path / "drill-notify.jsonl"

    # A: hook notification fails after a successful commit (in-process fault).
    service = WriteService(db, notifier=InMemoryNotifier(fail_once={"BIZ-A"}))
    assert service.submit("BIZ-A", "ACCOUNT", 1000).state == COMMITTED_NOTIFY_FAILED

    # B: a same-business request is hard-killed before confirmation.
    worker = _spawn_crash_worker(
        db, "BIZ-B", 1000, CRASH_BEFORE_COMMIT, tmp_path, notify_log
    )
    assert worker.returncode == 137

    # Restart/recovery: A stays committed-notify-failed; B becomes not-committed.
    service.close()
    online = WriteService(db, notifier=JsonlNotifier(notify_log), auto_recover=True)
    assert online.status("BIZ-A").status == COMMITTED_NOTIFY_FAILED
    assert online.status("BIZ-B").status == NOT_COMMITTED

    # The buggy behavior would blindly retry both and double-post.  The fixed
    # service reconciles each request to its true state and books each at most once.
    retry_a = online.submit("BIZ-A", "ACCOUNT", 1000)
    retry_b = online.submit("BIZ-B", "ACCOUNT", 1000)
    assert retry_a.deduped is True and retry_a.state == COMMITTED_NOTIFY_FAILED
    assert retry_b.state == COMMITTED_NOTIFIED and retry_b.applied is True

    online.retry_notification("BIZ-A")
    assert online.account_balance("ACCOUNT") == 2000
    assert len(online.entries(biz_key="ACCOUNT")) == 2
    assert {e["request_id"] for e in online.entries(biz_key="ACCOUNT")} == {"BIZ-A", "BIZ-B"}
    online.close()


# --------------------------------------------------------------------------- concurrency
def test_concurrent_writers_same_request_id_books_once(tmp_path: Path) -> None:
    db = tmp_path / "concurrency.db"
    barrier = threading.Barrier(8)
    errors: list[BaseException] = []
    results: list[str] = []

    def worker(index: int) -> None:
        svc = WriteService(db, notifier=InMemoryNotifier())
        try:
            barrier.wait()
            result = svc.submit("SAME-REQUEST", "SHARED", 10)
            results.append(result.state)
        except BaseException as exc:  # noqa: BLE001 - collected for assertion
            errors.append(exc)
        finally:
            svc.close()

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)

    assert errors == [], errors
    checker = apsw.Connection(str(db))
    assert checker.execute("SELECT COUNT(*) FROM wn_entry WHERE request_id='SAME-REQUEST'").fetchone() == (1,)
    assert checker.execute("SELECT balance FROM wn_account WHERE biz_key='SHARED'").fetchone() == (10,)
    checker.close()


def test_concurrent_distinct_writes_all_persist(tmp_path: Path) -> None:
    db = tmp_path / "many.db"

    def worker(start: int) -> None:
        svc = WriteService(db, notifier=InMemoryNotifier())
        try:
            for i in range(25):
                svc.submit(f"T{start}-{i}", "BULK", 1)
        finally:
            svc.close()

    threads = [threading.Thread(target=worker, args=(start,)) for start in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)

    checker = apsw.Connection(str(db))
    assert checker.execute("SELECT COUNT(*) FROM wn_entry").fetchone() == (100,)
    assert checker.execute("SELECT balance FROM wn_account WHERE biz_key='BULK'").fetchone() == (100,)
    checker.close()


# --------------------------------------------------------------------------- performance
def test_healthy_write_p99_below_35ms(tmp_path: Path) -> None:
    db = tmp_path / "perf.db"
    service = WriteService(db, notifier=InMemoryNotifier())
    try:
        for i in range(30):  # warmup
            service.submit(f"WARM-{i}", "PERF", 1)

        latencies_ms: list[float] = []
        count = 300
        for i in range(count):
            start = time.perf_counter()
            result = service.submit(f"FAST-{i}", "PERF", 1)
            latencies_ms.append((time.perf_counter() - start) * 1000.0)
            assert result.state == COMMITTED_NOTIFIED
        latencies_ms.sort()
        p99 = _percentile(latencies_ms, 0.99)
        p95 = _percentile(latencies_ms, 0.95)
        median = _percentile(latencies_ms, 0.50)
        print(f"\n[perf] n={count} median={median:.3f}ms p95={p95:.3f}ms p99={p99:.3f}ms "
              f"max={latencies_ms[-1]:.3f}ms")
        assert p99 / 1000.0 < HEALTHY_P99_LIMIT_SECONDS, f"P99 {p99:.2f}ms >= 35ms"
        assert service.account_balance("PERF") == 30 + count
    finally:
        service.close()


def test_32mib_database_recovers_within_two_seconds(tmp_path: Path) -> None:
    db = tmp_path / "big32.db"
    builder = apsw.Connection(str(db))
    builder.pragma("journal_mode", "wal")
    builder.execute("CREATE TABLE bulk(id INTEGER PRIMARY KEY, data BLOB NOT NULL)")
    builder.execute("BEGIN")
    payload = b"x" * 220
    builder.executemany(
        "INSERT INTO bulk(id, data) VALUES (?, ?)",
        ((i, payload) for i in range(1, 160_001)),
    )
    builder.execute("COMMIT")
    builder.wal_checkpoint(None, apsw.SQLITE_CHECKPOINT_TRUNCATE)
    builder.close()

    size_mib = db.stat().st_size / (1024 * 1024)
    assert size_mib >= 30.0, f"fixture only {size_mib:.1f} MiB"

    timings: list[float] = []
    for _ in range(3):
        start = time.perf_counter()
        service = WriteService(db, notifier=InMemoryNotifier(), auto_recover=True)
        elapsed = time.perf_counter() - start
        timings.append(elapsed)
        assert service.status("anything") is None
        service.close()
    print(f"\n[recovery] db={size_mib:.1f}MiB open+recover timings={[f'{t*1000:.1f}ms' for t in timings]}")
    assert max(timings) < RECOVERY_LIMIT_SECONDS
