#!/usr/bin/env python3
"""W12 end-to-end acceptance drill for the APSW WAL-notification write service.

Reproduces the incident and proves the required end states and limits:

  1. a failing WAL hook surfaces as an exception from COMMIT while the commit
     is already durable and visible to another connection;
  2. NOT_COMMITTED / COMMITTED_NOTIFY_FAILED / COMMITTED_NOTIFIED are three
     independent, persistently queryable final states;
  3. a held old read transaction keeps its snapshot while the incident write,
     a healthy write and a write from a second connection all commit;
  4. a request hard-killed at the before-commit and after-commit boundaries is
     reconciled on restart, and retries book every business request at most
     once (the integrated drill replays the exact "two requests both retry"
     story from the ticket);
  5. a real external notification script failing inside the WAL hook is
     recorded as COMMITTED_NOTIFY_FAILED and can be redelivered;
  6. healthy write P99 < 35 ms over 300 measured writes;
  7. a ~32 MiB database opens and recovers in under 2 s.

Run:
    .venv/bin/python verify_w12.py            # human-readable report
    .venv/bin/python verify_w12.py --report W12_VERIFY_REPORT.json
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import apsw  # noqa: E402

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

P99_LIMIT_MS = 35.0
RECOVERY_LIMIT_S = 2.0

CHECKS: list[dict] = []


def check(name: str, passed: bool, detail: str = "", **metrics: object) -> bool:
    record = {"name": name, "passed": bool(passed), "detail": detail, "metrics": metrics}
    CHECKS.append(record)
    mark = "PASS" if passed else "FAIL"
    print(f"  [{mark}] {name}" + (f" -- {detail}" if detail else ""))
    for key, value in metrics.items():
        print(f"           {key}: {value}")
    return passed


def section(title: str) -> None:
    print("\n" + "=" * 78)
    print(title)
    print("=" * 78)


def percentile(sorted_values: list[float], fraction: float) -> float:
    return sorted_values[min(int(round(fraction * (len(sorted_values) - 1))), len(sorted_values) - 1)]


def spawn_worker(db: Path, request_id: str, amount: int, point: str,
                 workdir: Path, notify_log: Path | None = None) -> subprocess.CompletedProcess:
    cmd = [
        sys.executable, "-m", "w12_wal_service.crash_worker",
        "--db", str(db), "--request-id", request_id, "--biz-key", "ACCOUNT",
        "--amount", str(amount), "--crash", point,
        "--notifier", "jsonl" if notify_log else "memory",
    ]
    if notify_log:
        cmd += ["--notify-log", str(notify_log)]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(cmd, cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=120)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", default=None, help="write a JSON report to this path")
    args = parser.parse_args()

    workdir = Path(tempfile.mkdtemp(prefix="w12-verify-", dir=os.environ.get("TMPDIR")))
    print(f"W12 acceptance drill  (workdir: {workdir})")
    print(f"python {platform.python_version()} | apsw {apsw.apswversion()} | sqlite {apsw.sqlitelibversion()}")
    print(f"platform {platform.system()} {platform.release()}")

    # --------------------------------------------------------------- 1 mechanism
    section("1/7  Mechanism: WAL hook failure after commit != write failure")
    mech_db = workdir / "mechanism.db"
    hook_frames: list[int] = []

    def exploding_hook(conn, dbname, nframes):
        hook_frames.append(nframes)
        raise RuntimeError("WAL notification script failed")

    writer = apsw.Connection(str(mech_db))
    writer.pragma("journal_mode", "wal")
    writer.execute("CREATE TABLE demo(n INTEGER)")
    writer.execute("INSERT INTO demo VALUES (1)")
    writer.set_wal_hook(exploding_hook)
    writer.execute("BEGIN")
    writer.execute("INSERT INTO demo VALUES (2)")
    hook_raised = False
    try:
        writer.execute("COMMIT")
    except RuntimeError as exc:
        hook_raised = "notification script failed" in str(exc)
    committed_while_error = writer.in_transaction is False
    other = apsw.Connection(str(mech_db))
    visible = list(other.execute("SELECT n FROM demo ORDER BY n"))
    writer.close()
    other.close()
    reopened = apsw.Connection(str(mech_db))
    after_reopen = list(reopened.execute("SELECT n FROM demo ORDER BY n"))
    reopened.close()
    check(
        "failing hook error escapes COMMIT", hook_raised,
        "the original callback exception is propagated by APSW/SQLite",
    )
    check("transaction already ended after the hook error", committed_while_error)
    check("another connection immediately sees the committed row", visible == [(1,), (2,)], str(visible))
    check("the row survives WAL recovery on reopen", after_reopen == [(1,), (2,)], str(after_reopen))
    check("the WAL hook really fired with frame counts", bool(hook_frames), f"frames={hook_frames}")

    # --------------------------------------------------------------- 2 three states
    section("2/7  Three independent final states")
    states_db = workdir / "states.db"
    svc = WriteService(states_db, notifier=InMemoryNotifier(fail_once={"A-FAIL"}))

    r_ok = svc.submit("H-OK", "LEDGER", 100)
    check("committed + notification success -> COMMITTED_NOTIFIED",
          r_ok.state == COMMITTED_NOTIFIED and r_ok.applied,
          f"state={r_ok.state} balance={r_ok.balance_after}")

    r_bad = svc.submit("A-FAIL", "LEDGER", 250)
    check("committed + notification failure -> COMMITTED_NOTIFY_FAILED",
          r_bad.state == COMMITTED_NOTIFY_FAILED and r_bad.applied
          and "notification script failed" in (r_bad.notification_error or ""),
          f"state={r_bad.state} error={r_bad.notification_error}")

    def kill_before_commit(phase, request_id):
        if phase == CRASH_BEFORE_COMMIT:
            raise SimulatedInterruption("drill interruption before confirmation")

    r_nc = svc.submit("B-NOTCOMMIT", "LEDGER", 90, crash=kill_before_commit)
    check("write not committed -> NOT_COMMITTED",
          r_nc.state == NOT_COMMITTED and not r_nc.applied,
          f"state={r_nc.state} detail={r_nc.detail}")
    check("NOT_COMMITTED request has no booking and no balance effect",
          svc.entries(request_id="B-NOTCOMMIT") == [] and svc.account_balance("LEDGER") == 350,
          f"balance={svc.account_balance('LEDGER')} (100+250)")

    svc.close()
    reopened_svc = WriteService(states_db, notifier=InMemoryNotifier())
    views = {row["request_id"]: row for row in reopened_svc.list_requests()}
    check("all three states are independently queryable after reopen",
          views["H-OK"]["status"] == COMMITTED_NOTIFIED
          and views["A-FAIL"]["status"] == COMMITTED_NOTIFY_FAILED
          and views["B-NOTCOMMIT"]["status"] == NOT_COMMITTED,
          ", ".join(f"{k}={v['status']}" for k, v in views.items()))
    check("failed-notification booking survived recovery exactly once",
          reopened_svc.status("A-FAIL").entry_count == 1
          and reopened_svc.account_balance("LEDGER") == 350)
    reopened_svc.close()

    # --------------------------------------------------------------- 3 snapshot
    section("3/7  Concurrent old read snapshot + another healthy write")
    snap_db = workdir / "snapshot.db"
    snap_svc = WriteService(snap_db, notifier=InMemoryNotifier(fail_once={"SNAP-A"}))
    second_svc = WriteService(snap_db, notifier=InMemoryNotifier())
    reader = apsw.Connection(str(snap_db))
    reader.execute("BEGIN")
    before_balance = reader.execute(
        "SELECT COALESCE((SELECT balance FROM wn_account WHERE biz_key='SNAP'),0)"
    ).fetchone()[0]
    before_requests = reader.execute("SELECT COUNT(*) FROM wn_request").fetchone()[0]

    snap_svc.submit("SNAP-A", "SNAP", 1000)          # hook fails after commit
    snap_svc.submit("SNAP-H1", "SNAP", 50)          # healthy write on main service
    second_svc.submit("SNAP-H2", "SNAP", 25)        # normal write on another connection/service

    old_balance = reader.execute(
        "SELECT COALESCE((SELECT balance FROM wn_account WHERE biz_key='SNAP'),0)"
    ).fetchone()[0]
    old_requests = reader.execute("SELECT COUNT(*) FROM wn_request").fetchone()[0]
    old_entries = reader.execute("SELECT COUNT(*) FROM wn_entry").fetchone()[0]
    reader.execute("ROLLBACK")
    reader.close()
    fresh = apsw.Connection(str(snap_db))
    new_balance = fresh.execute(
        "SELECT balance FROM wn_account WHERE biz_key='SNAP'"
    ).fetchone()[0]
    new_entries = fresh.execute("SELECT COUNT(*) FROM wn_entry").fetchone()[0]
    fresh.close()
    check("old read transaction sees its original snapshot (balance)",
          before_balance == old_balance == 0, f"before={before_balance} during={old_balance}")
    check("old read transaction sees no requests/entries from newer commits",
          before_requests == old_requests == 0 and old_entries == 0,
          f"requests={old_requests} entries={old_entries}")
    check("fresh reader sees all confirmed writes aggregated",
          new_balance == 1075 and new_entries == 3, f"balance={new_balance} entries={new_entries}")
    snap_svc.close()
    second_svc.close()

    # --------------------------------------------------------------- 4 crash drill
    section("4/7  Interrupted requests, restart reconciliation and retry-once")
    drill_db = workdir / "drill.db"
    notify_log = workdir / "drill-notify.jsonl"

    online = WriteService(drill_db, notifier=InMemoryNotifier(fail_once={"DRILL-A"}))
    ra = online.submit("DRILL-A", "ACCOUNT", 1000)
    check("drill request A: WAL notification failed but write committed",
          ra.state == COMMITTED_NOTIFY_FAILED, ra.state)
    online.close()

    worker_b = spawn_worker(drill_db, "DRILL-B", 1000, CRASH_BEFORE_COMMIT, workdir, notify_log)
    check("drill request B worker hard-interrupted before confirmation",
          worker_b.returncode == 137, f"exit={worker_b.returncode}")

    restarted = WriteService(drill_db, notifier=JsonlNotifier(notify_log), auto_recover=True)
    report = restarted.recovery_report
    check("restart recovery classifies A terminal and B as NOT_COMMITTED",
          restarted.status("DRILL-A").status == COMMITTED_NOTIFY_FAILED
          and restarted.status("DRILL-B").status == NOT_COMMITTED
          and "DRILL-B" in report.reconciled_not_committed,
          json.dumps(report.as_dict(), ensure_ascii=False))

    # The buggy service retried both blindly.  The fixed service reconciles first.
    retry_a = restarted.submit("DRILL-A", "ACCOUNT", 1000)
    retry_b = restarted.submit("DRILL-B", "ACCOUNT", 1000)
    check("retry of A is deduplicated (no duplicate accounting)",
          retry_a.deduped is True and retry_a.state == COMMITTED_NOTIFY_FAILED,
          f"state={retry_a.state} deduped={retry_a.deduped}")
    check("retry of B applies the uncommitted business exactly once",
          retry_b.state == COMMITTED_NOTIFIED and retry_b.applied is True,
          f"state={retry_b.state} applied={retry_b.applied}")
    repaired_a = restarted.retry_notification("DRILL-A")
    check("A notification channel redelivered idempotently after repair",
          repaired_a.notify_state == "DELIVERED", f"attempts={repaired_a.notify_attempts}")
    final_entries = restarted.entries(biz_key="ACCOUNT")
    check("account ledger contains exactly the two distinct business requests",
          len(final_entries) == 2
          and {e["request_id"] for e in final_entries} == {"DRILL-A", "DRILL-B"}
          and restarted.account_balance("ACCOUNT") == 2000,
          f"entries={[(e['request_id'], e['amount']) for e in final_entries]} "
          f"balance={restarted.account_balance('ACCOUNT')}")
    boundary = restarted.wal_boundary()
    checkpoint = restarted.checkpoint()
    check("WAL checkpoint and file boundary are observable",
          isinstance(checkpoint, tuple) and boundary.journal_mode == "wal",
          f"checkpoint(log,ckpt)={checkpoint} boundary={boundary.as_dict()}")
    restarted.close()

    # Dedicated after-commit hard crash boundary on an independent database.
    after_db = workdir / "after-commit.db"
    after_log = workdir / "after-notify.jsonl"
    worker_c = spawn_worker(after_db, "CRASH-AFTER", 500, CRASH_AFTER_COMMIT, workdir, after_log)
    check("after-commit worker hard-exited after durable commit",
          worker_c.returncode == 137, f"exit={worker_c.returncode}")
    after_svc = WriteService(after_db, notifier=JsonlNotifier(after_log), auto_recover=True)
    view_c = after_svc.status("CRASH-AFTER")
    check("after-commit crash recovered to COMMITTED_NOTIFIED with booking intact",
          view_c is not None and view_c.status == COMMITTED_NOTIFIED and view_c.entry_count == 1
          and after_svc.account_balance("ACCOUNT") == 500,
          f"status={view_c.status if view_c else None}")
    retry_c = after_svc.submit("CRASH-AFTER", "ACCOUNT", 500)
    check("retry after after-commit crash is a dedup",
          retry_c.deduped is True and after_svc.account_balance("ACCOUNT") == 500)
    after_svc.close()

    # --------------------------------------------------------------- 5 script
    section("5/7  Real notification script failure inside the WAL callback")
    script_db = workdir / "script.db"
    script_log = workdir / "script-notify.jsonl"
    env_fail = dict(os.environ)
    env_fail["PYTHONPATH"] = str(ROOT) + os.pathsep + env_fail.get("PYTHONPATH", "")
    env_fail["W12_NOTIFY_FAIL_IDS"] = "SCRIPT-A"
    env_fail["W12_NOTIFY_LOG"] = str(script_log)
    script_svc = WriteService(
        script_db,
        notifier=CommandNotifier(
            [sys.executable, "-m", "w12_wal_service.notify_script"],
            env=env_fail, cwd=str(ROOT), timeout_seconds=30,
        ),
    )
    rs = script_svc.submit("SCRIPT-A", "SCRIPT", 123)
    check("external script failure -> COMMITTED_NOTIFY_FAILED with script stderr",
          rs.state == COMMITTED_NOTIFY_FAILED and "exited 1" in (rs.notification_error or ""),
          (rs.notification_error or "")[:160])
    check("committed amount is queryable despite script failure",
          script_svc.account_balance("SCRIPT") == 123)
    env_ok = dict(env_fail)
    env_ok.pop("W12_NOTIFY_FAIL_IDS")
    script_svc.notifier = CommandNotifier(
        [sys.executable, "-m", "w12_wal_service.notify_script"],
        env=env_ok, cwd=str(ROOT), timeout_seconds=30,
    )
    repaired = script_svc.retry_notification("SCRIPT-A")
    records = [json.loads(line) for line in script_log.read_text().splitlines() if line.strip()] if script_log.exists() else []
    check("script redelivery succeeds and records exactly one delivery",
          repaired.notify_state == "DELIVERED"
          and [r["request_id"] for r in records] == ["SCRIPT-A"],
          f"records={[r['request_id'] for r in records]}")
    script_svc.close()

    # --------------------------------------------------------------- 6 P99
    section("6/7  Healthy write latency (P99 < 35 ms)")
    perf_db = workdir / "perf.db"
    perf_svc = WriteService(perf_db, notifier=InMemoryNotifier())
    for i in range(30):
        perf_svc.submit(f"WARM-{i}", "PERF", 1)
    latencies: list[float] = []
    n_measured = 300
    for i in range(n_measured):
        t0 = time.perf_counter()
        result = perf_svc.submit(f"FAST-{i}", "PERF", 1)
        latencies.append((time.perf_counter() - t0) * 1000.0)
        assert result.state == COMMITTED_NOTIFIED
    latencies.sort()
    median_ms = statistics.median(latencies)
    p95_ms = percentile(latencies, 0.95)
    p99_ms = percentile(latencies, 0.99)
    max_ms = latencies[-1]
    check(f"healthy write P99 {p99_ms:.2f} ms < {P99_LIMIT_MS:.0f} ms",
          p99_ms < P99_LIMIT_MS,
          f"n={n_measured}", median_ms=f"{median_ms:.3f} ms", p95_ms=f"{p95_ms:.3f} ms",
          p99_ms=f"{p99_ms:.3f} ms", max_ms=f"{max_ms:.3f} ms")
    check("all measured writes persisted and aggregated",
          perf_svc.account_balance("PERF") == 30 + n_measured)
    perf_svc.close()

    # --------------------------------------------------------------- 7 recovery size
    section("7/7  ~32 MiB database recovery (open + reconcile < 2 s)")
    big_db = workdir / "big32.db"
    builder = apsw.Connection(str(big_db))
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
    size_mib = big_db.stat().st_size / (1024 * 1024)

    recovery_timings: list[float] = []
    for _ in range(3):
        t0 = time.perf_counter()
        big_svc = WriteService(big_db, notifier=InMemoryNotifier(), auto_recover=True)
        recovery_timings.append(time.perf_counter() - t0)
        big_svc.close()
    worst_s = max(recovery_timings)
    check(f"{size_mib:.1f} MiB database recovery worst {worst_s:.3f} s < {RECOVERY_LIMIT_S:.0f} s",
          size_mib >= 30 and worst_s < RECOVERY_LIMIT_S,
          "open WAL db + schema ensure + ledger reconcile",
          size_mib=f"{size_mib:.1f} MiB",
          timings_ms=[round(t * 1000, 2) for t in recovery_timings])

    # --------------------------------------------------------------- summary
    section("SUMMARY")
    passed = sum(1 for item in CHECKS if item["passed"])
    total = len(CHECKS)
    for item in CHECKS:
        print(f"  [{'PASS' if item['passed'] else 'FAIL'}] {item['name']}")
    print(f"\n{passed}/{total} checks passed. Workdir: {workdir}")

    report = {
        "task": "FB-20261209-SS-W12",
        "python": platform.python_version(),
        "apsw": apsw.apswversion(),
        "sqlite": apsw.sqlitelibversion(),
        "platform": platform.platform(),
        "workdir": str(workdir),
        "passed": passed,
        "total": total,
        "p99_ms": p99_ms,
        "p95_ms": p95_ms,
        "median_ms": median_ms,
        "recovery_size_mib": size_mib,
        "recovery_timings_s": recovery_timings,
        "checks": CHECKS,
    }
    if args.report:
        report_path = Path(args.report)
        if not report_path.is_absolute():
            report_path = ROOT / report_path
        report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"JSON report written: {report_path}")
    (workdir / "w12-report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    return 0 if passed == total else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception:  # noqa: BLE001 - drill must report failure cleanly
        traceback.print_exc()
        raise SystemExit(2)
