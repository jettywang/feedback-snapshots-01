#!/usr/bin/env python3
"""
End-to-end acceptance probe for FB-20261209-SS-W32.

Exercises the exact scenario from the task prompt against the working tree
aiosqlite package:

  * two processing coroutines share one async SQLite worker connection and
    each request uses a managed transaction + internal savepoint withdrawal;
  * a read-only WAL session holds an old snapshot while writes commit;
  * the workload runs in a fresh subprocess and is reconciled after process
    restart (both tasks' durable rows present, retracted rows absent);
  * healthy shared-connection write latency P99 stays under 40 ms;
  * a hard-killed ~16 MiB WAL database recovers in under 2 s.

Run:  .venv/bin/python verify_w32.py
"""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import os
import signal
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import aiosqlite  # noqa: E402

P99_LIMIT_MS = 40.0
RECOVERY_LIMIT_S = 2.0
RECOVERY_DB_BYTES = 16 * 1024 * 1024
PERF_WRITES_PER_TASK = 500
PERF_WARMUP = 40

ITEM_SCHEMA = """
CREATE TABLE IF NOT EXISTS item (
    id TEXT PRIMARY KEY,
    task TEXT NOT NULL,
    seq INTEGER NOT NULL,
    note TEXT
)
"""


def init_item_db(path: Path) -> None:
    with sqlite3.connect(path) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA busy_timeout=5000")
        db.execute(ITEM_SCHEMA)
        db.execute(
            "INSERT OR IGNORE INTO item(id, task, seq, note) "
            "VALUES ('seed', 'seed', 0, 'baseline')"
        )
        db.commit()


def reconcile_item_db(path: Path) -> dict[str, Any]:
    with sqlite3.connect(path) as db:
        ids = {row[0] for row in db.execute("SELECT id FROM item")}
        journal = db.execute("PRAGMA journal_mode").fetchone()[0]
    return {"ids": sorted(ids), "journal_mode": journal}


async def run_two_task_scenario(db_path: Path, *, per_task: int = 48) -> dict[str, Any]:
    """Two tasks share one aiosqlite connection; reader holds an old snapshot."""
    bad_a = {3, 17, 31}
    bad_b = {5, 23, 40}

    reader = await aiosqlite.connect(f"file:{db_path}?mode=ro", uri=True)
    reader_old_count = -1
    try:
        await reader.execute("BEGIN")
        async with reader.execute("SELECT COUNT(*) FROM item") as cursor:
            reader_old_count = (await cursor.fetchone())[0]

        writer = await aiosqlite.connect(db_path)
        write_errors: list[str] = []
        latencies: list[float] = []
        try:

            async def worker(task: str, bad: set[int]) -> None:
                for seq in range(per_task):
                    row_id = f"{task}-{seq}"
                    started = time.perf_counter()
                    try:
                        async with writer.transaction():
                            async with writer.savepoint(f"request-{task}-{seq}") as sp:
                                await writer.execute(
                                    "INSERT INTO item(id, task, seq, note) "
                                    "VALUES (?, ?, ?, ?)",
                                    (row_id, task, seq, f"payload-{task}-{seq}"),
                                )
                                if seq in bad:
                                    # Internal withdrawal: only this request's
                                    # tentative write is retracted.
                                    await sp.rollback()
                            # Withdrawal followed by the task's own commit.
                            await writer.commit()
                    except BaseException as exc:  # noqa B036
                        write_errors.append(f"{task}:{seq}:{type(exc).__name__}:{exc}")
                        raise
                    latencies.append((time.perf_counter() - started) * 1000.0)
                    await asyncio.sleep(0)

            await asyncio.gather(
                worker("A", bad_a),
                worker("B", bad_b),
                return_exceptions=True,
            )

            async with reader.execute("SELECT COUNT(*) FROM item") as cursor:
                reader_new_count = (await cursor.fetchone())[0]
            async with reader.execute("SELECT id FROM item") as cursor:
                reader_view = {row[0] for row in await cursor.fetchall()}
        finally:
            await writer.close()
    finally:
        await reader.close()

    reconciled = reconcile_item_db(db_path)
    ids = set(reconciled["ids"])
    expected_present = {"seed"}
    expected_absent: set[str] = set()
    for task, bad in (("A", bad_a), ("B", bad_b)):
        expected_present.update(
            f"{task}-{seq}" for seq in range(per_task) if seq not in bad
        )
        expected_absent.update(f"{task}-{seq}" for seq in bad)

    return {
        "reader_old_count": reader_old_count,
        "reader_new_count": reader_new_count,
        "reader_view": sorted(reader_view),
        "reader_kept_old_snapshot": reader_view == {"seed"},
        "reader_count_unchanged": reader_new_count == reader_old_count == 1,
        "present_ok": expected_present <= ids,
        "missing": sorted(expected_present - ids),
        "retracted_absent": expected_absent.isdisjoint(ids),
        "leaked_retracted": sorted(expected_absent & ids),
        "write_errors": write_errors,
        "row_count": len(ids),
        "latency_ms": latencies,
        "journal_mode": reconciled["journal_mode"],
    }


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, math.ceil(pct / 100.0 * len(ordered)) - 1))
    return ordered[index]


async def phase_functional(tmp: Path) -> dict[str, Any]:
    db = tmp / "functional.db"
    init_item_db(db)
    result = await run_two_task_scenario(db)
    ok = (
        result["reader_kept_old_snapshot"]
        and result["reader_count_unchanged"]
        and result["present_ok"]
        and result["retracted_absent"]
        and not result["write_errors"]
    )
    print(
        f"[functional] rows={result['row_count']} "
        f"reader_snapshot={'old-only' if result['reader_kept_old_snapshot'] else 'CHANGED'} "
        f"missing={result['missing']} leaked={result['leaked_retracted']} "
        f"errors={len(result['write_errors'])} -> {'PASS' if ok else 'FAIL'}"
    )
    return {"name": "functional-isolation", "ok": ok, "detail": result}


def phase_restart(tmp: Path) -> dict[str, Any]:
    db = tmp / "restart.db"
    init_item_db(db)
    proc = subprocess.run(
        [sys.executable, str(ROOT / "verify_w32.py"), "--child", "workload", str(db)],
        capture_output=True,
        text=True,
        timeout=120,
        cwd=str(ROOT),
    )
    receipt: dict[str, Any] = {}
    for line in proc.stdout.splitlines():
        if line.startswith("W32_RECEIPT "):
            receipt = json.loads(line.split(" ", 1)[1])
    if proc.returncode != 0 or not receipt:
        print("[restart] child failed")
        print(proc.stdout[-2000:])
        print(proc.stderr[-2000:], file=sys.stderr)
        return {"name": "process-restart-reconcile", "ok": False}

    # Independent reconciliation from the parent process after the child exited.
    reconciled = reconcile_item_db(db)
    ids = set(reconciled["ids"])
    per_task = receipt["per_task"]
    bad = {task: set(rows) for task, rows in receipt["bad"].items()}
    expected_present = {"seed"}
    expected_absent: set[str] = set()
    for task, bad_seqs in bad.items():
        expected_present.update(
            f"{task}-{seq}" for seq in range(per_task) if seq not in bad_seqs
        )
        expected_absent.update(f"{task}-{seq}" for seq in bad_seqs)

    ok = (
        receipt.get("ok") is True
        and expected_present <= ids
        and expected_absent.isdisjoint(ids)
        and reconciled["journal_mode"] == "wal"
    )
    print(
        f"[restart] child_exit=0 reopened_rows={len(ids)} "
        f"missing={sorted(expected_present - ids)} "
        f"leaked={sorted(expected_absent & ids)} wal={reconciled['journal_mode']} "
        f"-> {'PASS' if ok else 'FAIL'}"
    )
    return {
        "name": "process-restart-reconcile",
        "ok": ok,
        "detail": {"receipt": receipt, "reopened_count": len(ids)},
    }


async def phase_performance(tmp: Path) -> dict[str, Any]:
    db = tmp / "perf.db"
    init_item_db(db)
    writer = await aiosqlite.connect(db)
    latencies: list[float] = []
    try:

        async def worker(task: str, count: int, warmup: int) -> None:
            for seq in range(warmup + count):
                started = time.perf_counter()
                async with writer.transaction():
                    async with writer.savepoint():
                        await writer.execute(
                            "INSERT INTO item(id, task, seq, note) "
                            "VALUES (?, ?, ?, 'perf')",
                            (f"{task}-{seq}", task, seq),
                        )
                    await writer.commit()
                if seq >= warmup:
                    latencies.append((time.perf_counter() - started) * 1000.0)
                await asyncio.sleep(0)

        await asyncio.gather(
            worker("P", PERF_WRITES_PER_TASK, PERF_WARMUP),
            worker("Q", PERF_WRITES_PER_TASK, PERF_WARMUP),
        )
    finally:
        await writer.close()

    p50 = percentile(latencies, 50)
    p99 = percentile(latencies, 99)
    p999 = percentile(latencies, 99.9)
    worst = max(latencies)
    ok = p99 < P99_LIMIT_MS
    print(
        f"[performance] writes={len(latencies)} p50={p50:.3f}ms "
        f"p99={p99:.3f}ms p99.9={p999:.3f}ms max={worst:.3f}ms "
        f"limit={P99_LIMIT_MS:.0f}ms -> {'PASS' if ok else 'FAIL'}"
    )
    return {
        "name": "healthy-write-p99",
        "ok": ok,
        "detail": {
            "samples": len(latencies),
            "p50_ms": p50,
            "p99_ms": p99,
            "p999_ms": p999,
            "max_ms": worst,
            "limit_ms": P99_LIMIT_MS,
        },
    }


def child_crash(db: Path) -> int:
    """Build a ~16 MiB WAL database, then die by SIGKILL without closing."""
    conn = sqlite3.connect(db)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA wal_autocheckpoint=0")
    conn.execute("CREATE TABLE blob (id INTEGER PRIMARY KEY, data BLOB)")
    payload = b"w" * (64 * 1024)
    rows_per_batch = 64  # 4 MiB per committed batch
    batches = 4  # 16 MiB total
    row_id = 0
    for _ in range(batches):
        conn.execute("BEGIN")
        for _ in range(rows_per_batch):
            conn.execute("INSERT INTO blob(id, data) VALUES (?, ?)", (row_id, payload))
            row_id += 1
        conn.commit()
    conn.execute("INSERT INTO blob(id, data) VALUES (?, ?)", (row_id, b"tail-frame"))
    conn.commit()
    # Hard crash: leave WAL/SHM and open connection behind.
    sys.stdout.flush()
    os.kill(os.getpid(), signal.SIGKILL)
    return 0


def phase_recovery(tmp: Path) -> dict[str, Any]:
    db = tmp / "recovery-16m.db"
    proc = subprocess.run(
        [sys.executable, str(ROOT / "verify_w32.py"), "--child", "crash", str(db)],
        capture_output=True,
        text=True,
        timeout=120,
        cwd=str(ROOT),
    )
    killed = proc.returncode == -int(signal.SIGKILL) or proc.returncode in (137, -9)
    if not killed:
        print(f"[recovery] child did not crash as expected: rc={proc.returncode}")
        print(proc.stderr[-1500:], file=sys.stderr)
        return {"name": "wal-recovery-16m", "ok": False}

    wal = Path(str(db) + "-wal")
    main_bytes = db.stat().st_size if db.exists() else 0
    wal_bytes = wal.stat().st_size if wal.exists() else 0

    started = time.perf_counter()
    conn = sqlite3.connect(db)
    try:
        count = conn.execute("SELECT COUNT(*) FROM blob").fetchone()[0]
        quick = conn.execute("PRAGMA quick_check").fetchone()[0]
    finally:
        conn.close()
    elapsed = time.perf_counter() - started

    expected_rows = 4 * 64 + 1
    ok = elapsed < RECOVERY_LIMIT_S and count == expected_rows and quick == "ok"
    print(
        f"[recovery] main={main_bytes / 1024 / 1024:.1f}MiB wal={wal_bytes / 1024 / 1024:.1f}MiB "
        f"recover={elapsed * 1000:.1f}ms rows={count}/{expected_rows} quick_check={quick} "
        f"limit={RECOVERY_LIMIT_S:.0f}s -> {'PASS' if ok else 'FAIL'}"
    )
    return {
        "name": "wal-recovery-16m",
        "ok": ok,
        "detail": {
            "elapsed_s": elapsed,
            "limit_s": RECOVERY_LIMIT_S,
            "rows": count,
            "expected_rows": expected_rows,
            "quick_check": quick,
            "main_bytes": main_bytes,
            "wal_bytes": wal_bytes,
        },
    }


async def child_workload(db: Path) -> int:
    result = await run_two_task_scenario(db)
    receipt = {
        "ok": (
            result["reader_kept_old_snapshot"]
            and result["present_ok"]
            and result["retracted_absent"]
            and not result["write_errors"]
        ),
        "per_task": 48,
        "bad": {"A": [3, 17, 31], "B": [5, 23, 40]},
        "row_count": result["row_count"],
        "reader_view": result["reader_view"],
        "write_errors": result["write_errors"],
    }
    print("W32_RECEIPT " + json.dumps(receipt, ensure_ascii=False))
    return 0 if receipt["ok"] else 1


async def amain() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--child", choices=["workload", "crash"])
    parser.add_argument("db", nargs="?")
    parser.add_argument("--keep", action="store_true", help="keep temp databases")
    args = parser.parse_args()

    if args.child == "crash":
        if not args.db:
            parser.error("crash child requires db path")
        return child_crash(Path(args.db))
    if args.child == "workload":
        if not args.db:
            parser.error("workload child requires db path")
        return await child_workload(Path(args.db))

    import tempfile

    tmp = Path(tempfile.mkdtemp(prefix="w32-accept-"))
    print(f"w32 acceptance workspace: {tmp}")
    reports = []
    reports.append(await phase_functional(tmp))
    reports.append(phase_restart(tmp))
    reports.append(await phase_performance(tmp))
    reports.append(phase_recovery(tmp))

    print("\n=== W32 acceptance summary ===")
    for report in reports:
        print(f"{'PASS' if report['ok'] else 'FAIL'}  {report['name']}")
    all_ok = all(report["ok"] for report in reports)
    print("W32_ACCEPTANCE", "PASS" if all_ok else "FAIL")
    if args.keep:
        print(f"databases retained under {tmp}")
    else:
        import shutil

        shutil.rmtree(tmp, ignore_errors=True)
    return 0 if all_ok else 1


def main() -> None:
    raise SystemExit(asyncio.run(amain()))


if __name__ == "__main__":
    main()
