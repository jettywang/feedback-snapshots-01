"""Drill orchestration for SS-261208-W20.

This module is both a library and the ``python -m w20_drill`` CLI.  The
canonical acceptance drill is::

    .venv/bin/python -m w20_drill run-all

It builds a ~64 MiB drill database, measures the incremental recovery state,
benchmarks healthy-read P99 with and without the recovery pointer, and runs
three fault scenarios against byte-for-byte copies of the master database:

* ``s0_savepoint_rollback`` -- outer ``BEGIN`` + ``SAVEPOINT`` rollback of a
  batch whose shadow proposal was written inside the same transaction; the
  safe protocol undoes both and keeps the confirmed point;
* ``s1_crash_inside_txn`` -- abnormal exit (``os._exit``) right after the shadow
  update while the outer savepoint transaction is open, with one parallel
  writer racing the crash; an independent process reopens, recovers and
  compares base table / virtual table / confirmation count;
* ``s2_crash_after_shadow_commit`` -- crash in the apply->confirm gap after the
  shadow proposal is durable, with a parallel committed write in the gap;
  recovery verifies/rebuilds one logical point; the reader sampler proves the
  unpublished point was never served;
* ``s3_legacy_incident`` -- the deliberately broken decoupled protocol
  reproduces the prompt's incident: a reader sees the inflated summary after
  the main data is rolled back/killed and the delta survives an independent
  reopen, with the exact batch delta.

Every child process is an independent ``python -m w20_drill`` invocation with
the repository root as cwd so the compiled APSW extension resolves.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import apsw

from . import (
    BASE_GROUPS,
    INCREMENTAL_STATE_BUDGET_BYTES,
    LEGACY_GROUP,
    P99_OVERHEAD_BUDGET_MS,
    QUESTION_ID,
    REPO_ROOT,
    TARGET_DATABASE_BYTES,
    DRILL_GROUP_SAFE,
    PARALLEL_GROUP,
)
from . import protocol as P

MODULE_INVOCATION = [sys.executable, "-m", "w20_drill"]

# Crash exit codes used by the fault children (distinct from normal failures).
EXIT_CRASH_TXN = 97
EXIT_CRASH_APPLY = 98
EXIT_CRASH_LEGACY = 99


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def write_json(path: str | Path, obj: Any) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=False), encoding="utf-8")


def read_json(path: str | Path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def log(msg: str) -> None:
    print(f"[w20-drill] {msg}", flush=True)


def run_cli(argv: list[str], *, log_path: Path | None = None, timeout: int = 600) -> subprocess.CompletedProcess:
    """Run a w20_drill subcommand as an independent process."""
    cmd = MODULE_INVOCATION + argv
    log_fh = open(log_path, "w", encoding="utf-8") if log_path else subprocess.DEVNULL
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(REPO_ROOT),
            stdout=log_fh,
            stderr=subprocess.STDOUT,
            timeout=timeout,
            check=False,
        )
    finally:
        if log_path:
            log_fh.close()
    if proc.returncode != 0:
        tail = ""
        if log_path and log_path.exists():
            tail = "\n".join(log_path.read_text(encoding="utf-8", errors="replace").splitlines()[-25:])
        raise RuntimeError(f"command failed ({proc.returncode}): {' '.join(argv)}\n{tail}")
    return proc


def start_cli(argv: list[str], log_path: Path) -> subprocess.Popen:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_fh = open(log_path, "w", encoding="utf-8")
    proc = subprocess.Popen(
        MODULE_INVOCATION + argv,
        cwd=str(REPO_ROOT),
        stdout=log_fh,
        stderr=subprocess.STDOUT,
    )
    proc._w20_log_fh = log_fh  # type: ignore[attr-defined]
    return proc


def stop_process(proc: subprocess.Popen, timeout: int = 30) -> int:
    try:
        return proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        return proc.wait(timeout=10)
    finally:
        fh = getattr(proc, "_w20_log_fh", None)
        if fh is not None:
            fh.close()


def copy_database(master: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    for suffix in ("", "-wal", "-shm"):
        p = Path(str(dst) + suffix)
        if p.exists():
            p.unlink()
    shutil.copy2(master, dst)


def percentile(sorted_values: list[float], quantile: float) -> float:
    if not sorted_values:
        return 0.0
    idx = min(len(sorted_values) - 1, max(0, int(round(quantile * (len(sorted_values) - 1)))))
    return sorted_values[idx]


# ---------------------------------------------------------------------------
# Database construction and space measurement
# ---------------------------------------------------------------------------


def _page_bytes(db: apsw.Connection, path: Path) -> int:
    page_size = int(db.execute("PRAGMA page_size").fetchone()[0])
    page_count = int(db.execute("PRAGMA page_count").fetchone()[0])
    total = page_size * page_count
    wal = Path(str(path) + "-wal")
    if wal.exists():
        total += wal.stat().st_size
    return total


def build_master_database(
    db_path: str | Path,
    *,
    base_ref_path: str | Path | None = None,
    target_bytes: int = TARGET_DATABASE_BYTES,
    groups: int = BASE_GROUPS,
    initial_rows: int = 600_000,
    pad_len: int = 96,
    chunk_rows: int = 20_000,
) -> dict[str, Any]:
    """Build the drill library: ~64 MiB of ``rec`` plus full protocol state.

    The base-only reference copy (``base_ref_path``) is taken immediately after
    the bulk load and checkpoint, before any recovery objects are populated,
    so the on-disk difference measures the incremental recovery state.
    """
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if db_path.exists():
        db_path.unlink()
    for suffix in ("-wal", "-shm"):
        p = Path(str(db_path) + suffix)
        if p.exists():
            p.unlink()

    db = P.open_database(str(db_path))
    db.execute("PRAGMA journal_mode=WAL")
    db.execute(P.DDL_REC)

    rid = 0

    def load_chunk(n: int, pad_length: int) -> int:
        nonlocal rid
        rows = []
        for _ in range(n):
            rid += 1
            grp = rid % groups
            amt = (rid % 997) + 1
            rows.append((rid, grp, amt, "k" * pad_length))
        db.executemany("INSERT INTO rec(rid, grp, amt, pad) VALUES (?, ?, ?, ?)", rows)
        return n

    db.execute("BEGIN")
    done = 0
    while done < initial_rows:
        n = min(chunk_rows, initial_rows - done)
        load_chunk(n, pad_len)
        done += n
    db.execute("COMMIT")
    db.execute("PRAGMA wal_checkpoint(TRUNCATE)")

    # Grow toward the requested size with additional deterministic chunks.
    rounds = 0
    while _page_bytes(db, db_path) < target_bytes and rounds < 12:
        db.execute("BEGIN")
        load_chunk(chunk_rows, pad_len + rounds * 8)
        db.execute("COMMIT")
        db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        rounds += 1

    db_bytes_rec = _page_bytes(db, db_path)
    rec_rows = int(db.execute("SELECT COUNT(*) FROM rec").fetchone()[0])

    # Base-only reference: same authoritative data, no recovery objects.
    base_ref_bytes = db_bytes_rec
    if base_ref_path is not None:
        base_ref_path = Path(base_ref_path)
        if base_ref_path.exists():
            base_ref_path.unlink()
        for suffix in ("-wal", "-shm"):
            p = Path(str(base_ref_path) + suffix)
            if p.exists():
                p.unlink()
        db.close()
        shutil.copy2(db_path, base_ref_path)
        bdb = P.open_database(str(base_ref_path))
        bdb.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        base_ref_bytes = _page_bytes(bdb, base_ref_path)
        bdb.close()
        db = P.open_database(str(db_path))

    # Protocol schema + baseline verified point (seq=1) + legacy control state.
    store = P.RecoveryStore(db)
    store.initialize_baseline(note="64MiB drill baseline")
    db.execute("INSERT INTO sum_plain(grp, cnt, sum_amt) SELECT grp, cnt, sum_amt FROM sum_pub")

    P.register_modules(db)
    db.execute("CREATE VIRTUAL TABLE group_summary USING w20_recovery()")
    db.execute("CREATE VIRTUAL TABLE plain_summary USING w20_plain()")
    db.execute("CREATE VIRTUAL TABLE leg_summary USING w20_legacy()")
    db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    db.close()

    final_bytes = db_path.stat().st_size
    wal = Path(str(db_path) + "-wal")
    if wal.exists():
        final_bytes += wal.stat().st_size
    return {
        "db_path": str(db_path),
        "base_ref_path": None if base_ref_path is None else str(base_ref_path),
        "rec_rows": rec_rows,
        "groups": groups,
        "db_bytes": final_bytes,
        "db_mib": round(final_bytes / (1024 * 1024), 3),
        "base_ref_bytes": base_ref_bytes,
        "target_bytes": target_bytes,
        "target_mib": round(target_bytes / (1024 * 1024), 3),
        "size_reached_target": final_bytes >= target_bytes * 0.98,
    }


def _dbstat_object_pages(db_path: Path) -> list[dict[str, Any]]:
    """Best-effort per-object bytes via the system sqlite3 dbstat vtab."""
    sqlite3_cli = shutil.which("sqlite3") or "/usr/bin/sqlite3"
    if not Path(sqlite3_cli).exists():
        return []
    try:
        proc = subprocess.run(
            [
                sqlite3_cli,
                str(db_path),
                "SELECT name, COALESCE(SUM(pgsize),0) FROM dbstat GROUP BY name ORDER BY 2 DESC;",
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if proc.returncode != 0:
            return []
        out = []
        for line in proc.stdout.splitlines():
            if "|" not in line:
                continue
            name, size = line.rsplit("|", 1)
            out.append({"object": name, "bytes": int(size)})
        return out
    except (OSError, subprocess.SubprocessError, ValueError):
        return []


def measure_space(db_path: str | Path, base_ref_path: str | Path | None = None) -> dict[str, Any]:
    db_path = Path(db_path)
    db = P.open_database(str(db_path))
    db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    db_bytes = _page_bytes(db, db_path)

    objects = {}
    payload_bytes = 0
    for table in ("sum_pub", "sum_prop", "point_log", "rcv_meta", "sum_plain", "leg_shadow", "leg_counter"):
        try:
            count = int(db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])  # noqa: S608
            cols = [r[1] for r in db.execute(f"PRAGMA table_info({table})")]
            length_expr = " + ".join(f"COALESCE(LENGTH(CAST({c} AS TEXT)),0)" for c in cols)
            payload = int(db.execute(f"SELECT COALESCE(SUM({length_expr}),0) FROM {table}").fetchone()[0])
            objects[table] = {"rows": count, "payload_bytes": payload}
            payload_bytes += payload
        except apsw.SQLError:
            objects[table] = {"rows": 0, "payload_bytes": 0}
    db.close()

    base_bytes = None
    incremental = None
    if base_ref_path is not None and Path(base_ref_path).exists():
        bdb = P.open_database(str(base_ref_path))
        bdb.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        base_bytes = _page_bytes(bdb, Path(base_ref_path))
        bdb.close()
        incremental = max(0, db_bytes - base_bytes)

    dbstat = _dbstat_object_pages(db_path)
    recovery_object_bytes = sum(
        item["bytes"]
        for item in dbstat
        if item["object"]
        in (
            "sum_pub",
            "sum_prop",
            "point_log",
            "rcv_meta",
            "sqlite_autoindex_rcv_meta_1",
            "sqlite_autoindex_point_log_1",
            "sqlite_autoindex_sum_pub_1",
            "sqlite_autoindex_sum_prop_1",
            "sqlite_autoindex_leg_shadow_1",
            "sqlite_autoindex_leg_counter_1",
            "sum_plain",
            "leg_shadow",
            "leg_counter",
        )
    )
    budget = INCREMENTAL_STATE_BUDGET_BYTES
    measured_for_gate = incremental if incremental is not None else recovery_object_bytes or payload_bytes
    return {
        "db_bytes": db_bytes,
        "db_mib": round(db_bytes / 1024 / 1024, 3),
        "base_ref_bytes": base_bytes,
        "incremental_bytes": incremental,
        "incremental_mib": None if incremental is None else round(incremental / 1024 / 1024, 4),
        "recovery_object_dbstat_bytes": recovery_object_bytes or None,
        "recovery_payload_bytes": payload_bytes,
        "objects": objects,
        "dbstat_top": dbstat[:12],
        "budget_bytes": budget,
        "budget_mib": budget / 1024 / 1024,
        "measured_incremental_bytes": measured_for_gate,
        "pass": measured_for_gate < budget,
        "method": "main-file delta vs base-only reference (page_count*page_size + wal)",
    }


# ---------------------------------------------------------------------------
# Healthy-read P99 benchmark (recovery feature vs feature-off plain vtable)
# ---------------------------------------------------------------------------


def _time_point_lookups(db: apsw.Connection, vtable: str, groups: list[int], iterations: int) -> list[float]:
    latencies: list[float] = []
    for i in range(iterations):
        grp = groups[i % len(groups)]
        t0 = time.perf_counter_ns()
        list(
            db.execute(
                f"SELECT grp, record_count, amount_total{', point_seq' if vtable == 'group_summary' else ''} "
                f"FROM {vtable} WHERE grp = ?",
                (grp,),
            )
        )
        latencies.append((time.perf_counter_ns() - t0) / 1_000_000.0)
    return latencies


def _time_full_scans(db: apsw.Connection, vtable: str, iterations: int) -> list[float]:
    latencies: list[float] = []
    cols = (
        "grp, record_count, amount_total, point_seq" if vtable == "group_summary" else "grp, record_count, amount_total"
    )
    for _ in range(iterations):
        t0 = time.perf_counter_ns()
        list(db.execute(f"SELECT {cols} FROM {vtable}"))
        latencies.append((time.perf_counter_ns() - t0) / 1_000_000.0)
    return latencies


def run_benchmark(db_path: str | Path, *, rounds: int = 3, iterations: int = 2000, warmup: int = 300) -> dict[str, Any]:
    db = P.open_database(str(db_path))
    P.register_modules(db, which=("recovery", "plain"))
    group_rows = list(db.execute("SELECT grp FROM sum_pub ORDER BY grp"))
    groups = [int(r[0]) for r in group_rows]
    rng = random.Random(20261208)
    seq = [rng.choice(groups) for _ in range(iterations)]

    # Warmup both paths (including vtable callback/JIT-ish caches).
    _time_point_lookups(db, "plain_summary", groups, warmup)
    _time_point_lookups(db, "group_summary", groups, warmup)
    _time_full_scans(db, "plain_summary", 50)
    _time_full_scans(db, "group_summary", 50)

    round_reports = []
    overheads = []
    for r in range(rounds):
        # Alternate order each round to neutralise scheduling drift.
        if r % 2 == 0:
            plain_lat = _time_point_lookups(db, "plain_summary", seq, iterations)
            rec_lat = _time_point_lookups(db, "group_summary", seq, iterations)
        else:
            rec_lat = _time_point_lookups(db, "group_summary", seq, iterations)
            plain_lat = _time_point_lookups(db, "plain_summary", seq, iterations)
        plain_sorted = sorted(plain_lat)
        rec_sorted = sorted(rec_lat)
        p99_plain = percentile(plain_sorted, 0.99)
        p99_rec = percentile(rec_sorted, 0.99)
        p95_plain = percentile(plain_sorted, 0.95)
        p95_rec = percentile(rec_sorted, 0.95)
        overhead = p99_rec - p99_plain
        overheads.append(overhead)
        round_reports.append(
            {
                "round": r + 1,
                "iterations": iterations,
                "p50_plain_ms": round(percentile(plain_sorted, 0.50), 4),
                "p50_recovery_ms": round(percentile(rec_sorted, 0.50), 4),
                "p95_plain_ms": round(p95_plain, 4),
                "p95_recovery_ms": round(p95_rec, 4),
                "p99_plain_ms": round(p99_plain, 4),
                "p99_recovery_ms": round(p99_rec, 4),
                "p99_overhead_ms": round(overhead, 4),
                "max_plain_ms": round(max(plain_lat), 4),
                "max_recovery_ms": round(max(rec_lat), 4),
            }
        )

    scan_plain = sorted(_time_full_scans(db, "plain_summary", max(200, iterations // 10)))
    scan_rec = sorted(_time_full_scans(db, "group_summary", max(200, iterations // 10)))
    db.close()

    pooled_overhead = max(r["p99_overhead_ms"] for r in round_reports)
    return {
        "workload": "point lookups through APSW vtable with BestIndex grp=? pushdown; "
        "recovery path reads sum_pub CROSS JOIN rcv_meta and returns point_seq",
        "rounds": round_reports,
        "p99_overhead_max_ms": round(pooled_overhead, 4),
        "p99_overhead_mean_ms": round(sum(overheads) / len(overheads), 4),
        "full_scan_p99_plain_ms": round(percentile(scan_plain, 0.99), 4),
        "full_scan_p99_recovery_ms": round(percentile(scan_rec, 0.99), 4),
        "budget_ms": P99_OVERHEAD_BUDGET_MS,
        "pass": pooled_overhead <= P99_OVERHEAD_BUDGET_MS,
        "note": "Budget is recovery-enabled healthy-read P99 minus feature-off plain vtable P99.",
    }


# ---------------------------------------------------------------------------
# Child command implementations
# ---------------------------------------------------------------------------


def cmd_setup(args: argparse.Namespace) -> int:
    report = build_master_database(
        args.db,
        base_ref_path=args.base_ref,
        target_bytes=args.target_mib * 1024 * 1024,
        initial_rows=args.initial_rows,
        pad_len=args.pad_len,
        chunk_rows=args.chunk_rows,
    )
    write_json(args.report, report)
    log(f"master DB: {report['db_mib']} MiB, {report['rec_rows']} rec rows -> {args.db}")
    log(f"setup report -> {args.report}")
    return 0


def cmd_space(args: argparse.Namespace) -> int:
    report = measure_space(args.db, args.base_ref)
    write_json(args.report, report)
    log(
        f"incremental state: {report['incremental_mib']} MiB "
        f"(gate {report['budget_mib']} MiB) pass={report['pass']}"
    )
    return 0 if report["pass"] else 4


def cmd_bench(args: argparse.Namespace) -> int:
    report = run_benchmark(args.db, rounds=args.rounds, iterations=args.iterations, warmup=args.warmup)
    write_json(args.report, report)
    log(
        f"P99 plain={report['rounds'][-1]['p99_plain_ms']} ms "
        f"recovery={report['rounds'][-1]['p99_recovery_ms']} ms "
        f"max overhead={report['p99_overhead_max_ms']} ms (budget {report['budget_ms']}) pass={report['pass']}"
    )
    return 0 if report["pass"] else 5


def _batch_rows(group: int, count: int, *, rid_start: int, amt_mod: int = 7) -> list[tuple]:
    return [(rid_start + i, group, (i % amt_mod) + 1, f"drill-{group}-{i % 32}") for i in range(count)]


def cmd_crash_writer(args: argparse.Namespace) -> int:
    """Staged writer: savepoint transaction, batch + shadow proposal, fault."""
    barrier_dir = Path(args.barrier_dir) if args.barrier_dir else None
    if barrier_dir:
        barrier_dir.mkdir(parents=True, exist_ok=True)
    db = P.open_database(args.db)
    store = P.RecoveryStore(db)

    if args.mode == "safe":
        group = DRILL_GROUP_SAFE
        batch = _batch_rows(group, args.batch_rows, rid_start=9_000_000)
        batch_sum = sum(row[2] for row in batch)
        seq = store.next_seq()
        log(f"safe writer: seq={seq} fault={args.fault} batch_rows={len(batch)} group={group}")

        db.execute("BEGIN")
        db.execute("SAVEPOINT w20_sp")
        db.executemany("INSERT INTO rec(rid, grp, amt, pad) VALUES (?, ?, ?, ?)", batch)
        proposal = store.insert_proposal(seq, "drill", len(batch), f"drill batch {args.fault}")

        if args.fault == "inside_txn":
            write_json(
                args.report,
                {
                    "mode": "safe",
                    "fault": args.fault,
                    "seq": seq,
                    "batch_group": group,
                    "batch_rows": len(batch),
                    "batch_sum": batch_sum,
                    "phase": "shadow_proposal_written_inside_open_savepoint",
                    "proposal_digest": proposal["digest"],
                },
            )
            log("fault point reached (shadow just updated, outer savepoint open) -> hard exit")
            P.hard_exit(EXIT_CRASH_TXN)  # never returns

        if args.fault == "rollback":
            db.execute("ROLLBACK TO SAVEPOINT w20_sp")
            db.execute("RELEASE SAVEPOINT w20_sp")
            db.execute("COMMIT")
            write_json(
                args.report,
                {
                    "mode": "safe",
                    "fault": args.fault,
                    "seq": seq,
                    "batch_group": group,
                    "batch_rows": len(batch),
                    "batch_sum": batch_sum,
                    "rolled_back_to_savepoint": True,
                },
            )
            log("savepoint rollback completed; batch and proposal undone atomically")
            db.close()
            return 0

        if args.fault == "after_apply":
            db.execute("RELEASE SAVEPOINT w20_sp")
            db.execute("COMMIT")
            write_json(
                args.report,
                {
                    "mode": "safe",
                    "fault": args.fault,
                    "seq": seq,
                    "batch_group": group,
                    "batch_rows": len(batch),
                    "batch_sum": batch_sum,
                    "phase": "apply_committed_proposal_unconfirmed",
                    "proposal_digest": proposal["digest"],
                },
            )
            if barrier_dir:
                (barrier_dir / "pw_go").touch()
                deadline = time.time() + 30
                while time.time() < deadline and not (barrier_dir / "pw_done").exists():
                    time.sleep(0.05)
            log("apply committed; shadow proposal durable but not confirmed -> hard exit")
            P.hard_exit(EXIT_CRASH_APPLY)  # never returns

        raise ValueError(f"unknown safe fault: {args.fault}")

    if args.mode == "legacy":
        group = LEGACY_GROUP
        batch = _batch_rows(group, args.batch_rows, rid_start=7_000_000, amt_mod=5)
        batch_sum = sum(row[2] for row in batch)
        manifest = {
            "mode": "legacy",
            "fault": args.fault,
            "batch_group": group,
            "batch_rows": len(batch),
            "batch_cnt": len(batch),
            "batch_sum": batch_sum,
            "rids": [row[0] for row in batch[:8]] + ["..."],
        }
        if barrier_dir:
            write_json(barrier_dir / "legacy_batch.json", manifest)
        write_json(args.report, manifest)
        log(f"legacy writer: decoupled early publish group={group} rows={len(batch)} sum={batch_sum}")

        # The buggy protocol publishes the shadow increment and the external
        # confirmation count from a separate connection in its OWN committed
        # transaction at vtable-callback time.  This commit is not bounded by
        # the outer main transaction below (the timing decoupling named in the
        # task).  Doing it first also avoids SQLite write-lock serialisation
        # with the still-open main transaction.
        pub = P.open_database(args.db)
        P.legacy_publish_batch(pub, group, len(batch), batch_sum)
        pub.close()
        if barrier_dir:
            (barrier_dir / "legacy_published").touch()

        # The reader sampler now sees the durable inflated summary while the
        # authoritative base has no such committed rows.  Let it record the
        # live contradiction (the prompt's "reader saw the increased summary
        # after the main data rolled back" observation).
        time.sleep(args.observe_seconds)

        # Outer main transaction with savepoint: insert the batch into the real
        # table, then die abnormally before commit/rollback.  On reopen SQLite
        # rolls this back; the early shadow/counter publish survives.
        db.execute("BEGIN")
        db.execute("SAVEPOINT w20_sp")
        db.executemany("INSERT INTO rec(rid, grp, amt, pad) VALUES (?, ?, ?, ?)", batch)
        log("legacy fault: abnormal exit with outer main transaction open after shadow publish")
        P.hard_exit(EXIT_CRASH_LEGACY)  # never returns

    raise ValueError(f"unknown mode: {args.mode}")


def cmd_parallel_writer(args: argparse.Namespace) -> int:
    barrier_dir = Path(args.barrier_dir) if args.barrier_dir else None
    if args.mode == "barrier" and barrier_dir:
        go = barrier_dir / "pw_go"
        deadline = time.time() + 30
        while time.time() < deadline and not go.exists():
            time.sleep(0.05)
        if not go.exists():
            write_json(barrier_dir / "parallel_result.json", {"ok": False, "error": "timeout waiting pw_go"})
            return 2

    db = P.open_database(args.db, busy_timeout_ms=30000)
    rows = _batch_rows(args.group, args.rows, rid_start=8_000_000, amt_mod=3)
    batch_sum = sum(r[2] for r in rows)
    last_error: Exception | None = None
    for attempt in range(60):
        try:
            db.execute("BEGIN IMMEDIATE")
            db.executemany("INSERT INTO rec(rid, grp, amt, pad) VALUES (?, ?, ?, ?)", rows)
            db.execute("COMMIT")
            result = {
                "ok": True,
                "group": args.group,
                "rows": len(rows),
                "sum": batch_sum,
                "attempts": attempt + 1,
                "mode": args.mode,
                "ts": time.time(),
            }
            if barrier_dir:
                write_json(barrier_dir / "parallel_result.json", result)
                (barrier_dir / "pw_done").touch()
            log(f"parallel write committed: group={args.group} rows={len(rows)} attempts={attempt + 1}")
            db.close()
            return 0
        except (apsw.BusyError, apsw.OperationalError, apsw.DatabaseError) as exc:  # type: ignore[attr-defined]
            last_error = exc
            try:
                db.execute("ROLLBACK")
            except apsw.Error:
                pass
            time.sleep(0.2)
    result = {"ok": False, "error": str(last_error)}
    if barrier_dir:
        write_json(barrier_dir / "parallel_result.json", result)
    log(f"parallel write failed: {last_error}")
    return 3


def cmd_reader_sample(args: argparse.Namespace) -> int:
    db = P.open_database(args.db)
    if args.mode == "safe":
        P.register_modules(db, which=("recovery",))
        vtable = args.vtable or "group_summary"
        cols = "grp, record_count, amount_total, point_seq"
        interval = 0.1
    else:
        P.register_modules(db, which=("legacy",))
        vtable = args.vtable or "leg_summary"
        cols = "grp, record_count, amount_total"
        interval = 0.25

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    stop = Path(args.stop_file) if args.stop_file else None
    deadline = time.time() + args.duration
    samples = 0
    half_points = 0
    live_inconsistency = 0
    distinct_seqs: set[int] = set()
    observed_target_inflated = False

    with out.open("w", encoding="utf-8") as fh:
        while time.time() < deadline:
            if stop is not None and stop.exists():
                break
            t0 = time.time()
            try:
                rows = list(db.execute(f"SELECT {cols} FROM {vtable} ORDER BY grp"))
            except apsw.Error as exc:
                fh.write(json.dumps({"ts": time.time(), "error": str(exc)}) + "\n")
                fh.flush()
                time.sleep(interval)
                continue
            if args.mode == "safe":
                seqs = {int(r[3]) for r in rows}
                distinct_seqs.update(seqs)
                if len(seqs) != 1 or any(s <= 0 for s in seqs):
                    half_points += 1
                drill = {str(g): [0, 0] for g in (DRILL_GROUP_SAFE, PARALLEL_GROUP)}
                total_cnt = total_sum = 0
                for grp, cnt, total, _seq in rows:
                    total_cnt += int(cnt)
                    total_sum += int(total)
                    if int(grp) in drill:
                        drill[str(int(grp))] = [int(cnt), int(total)]
                record = {
                    "ts": time.time(),
                    "elapsed_ms": round((time.time() - t0) * 1000, 3),
                    "total_cnt": total_cnt,
                    "total_sum": total_sum,
                    "point_seqs": sorted(seqs),
                    "drill_groups": drill,
                }
            else:
                total_cnt = sum(int(r[1]) for r in rows)
                total_sum = sum(int(r[2]) for r in rows)
                legacy_row = next((r for r in rows if int(r[0]) == args.target_group), None)
                base = db.execute(
                    "SELECT COUNT(*), COALESCE(SUM(amt), 0) FROM rec WHERE grp = ?",
                    (args.target_group,),
                ).fetchone()
                base_cnt, base_sum = int(base[0]), int(base[1])
                inflated = legacy_row is not None and int(legacy_row[1]) > base_cnt
                if inflated:
                    live_inconsistency += 1
                    observed_target_inflated = True
                record = {
                    "ts": time.time(),
                    "total_cnt": total_cnt,
                    "total_sum": total_sum,
                    "legacy_group": args.target_group,
                    "vtable_legacy": None if legacy_row is None else [int(legacy_row[1]), int(legacy_row[2])],
                    "base_legacy": [base_cnt, base_sum],
                    "live_inconsistency": bool(inflated),
                }
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
            fh.flush()
            samples += 1
            time.sleep(interval)

    summary = {
        "mode": args.mode,
        "samples": samples,
        "half_point_samples": half_points,
        "distinct_point_seqs": sorted(distinct_seqs),
        "live_inconsistency_samples": live_inconsistency,
        "observed_target_inflated": observed_target_inflated,
        "out": str(out),
    }
    summary_path = out.with_suffix(".summary.json")
    write_json(summary_path, summary)
    log(f"reader done: {summary}")
    db.close()
    return 0


def cmd_recover_verify(args: argparse.Namespace) -> int:
    db = P.open_database(args.db)
    if args.mode == "safe":
        store = P.RecoveryStore(db)
        recovery = store.recover()
        P.register_modules(db, which=("recovery",))
        rows = list(db.execute("SELECT grp, record_count, amount_total, point_seq FROM group_summary ORDER BY grp"))
        three_way = store.three_way_check(rows)
        report = {"mode": "safe", "recovery": recovery.to_dict(), "three_way": three_way}
        write_json(args.report, report)
        ok = recovery.ok and three_way["all_three_agree"]
        log(
            f"safe recover-verify: recovery_ok={recovery.ok} "
            f"three_way={three_way['all_three_agree']} actions={recovery.actions}"
        )
        db.close()
        return 0 if ok else 6

    # Legacy negative control: no recovery protocol; just expose the divergence.
    P.register_modules(db, which=("legacy",))
    rows = list(db.execute("SELECT grp, record_count, amount_total FROM leg_summary ORDER BY grp"))
    truth, digest, base_cnt, base_sum = P.truth_snapshot(db)
    shadow = P.group_aggregates(db, "leg_shadow")
    counter = db.execute("SELECT confirmed_count, last_seq FROM leg_counter WHERE id = 1").fetchone()
    manifest = read_json(args.batch_manifest) if args.batch_manifest and Path(args.batch_manifest).exists() else {}

    def agg_dict(aggs: dict[int, P.Aggregate]) -> dict[str, list[int]]:
        return {str(g): [a.cnt, a.sum_amt] for g, a in sorted(aggs.items())}

    leg_group = int(manifest.get("batch_group", LEGACY_GROUP))
    base_g = truth.get(leg_group, P.Aggregate(0, 0))
    sh_g = shadow.get(leg_group, P.Aggregate(0, 0))
    delta_cnt = sh_g.cnt - base_g.cnt
    delta_sum = sh_g.sum_amt - base_g.sum_amt
    expected_cnt = int(manifest.get("batch_cnt", manifest.get("batch_rows", 0)))
    expected_sum = int(manifest.get("batch_sum", 0))
    exact_delta = delta_cnt == expected_cnt and delta_sum == expected_sum and expected_cnt > 0
    divergence = delta_cnt != 0 or delta_sum != 0
    report = {
        "mode": "legacy",
        "bug_reproduced": bool(divergence and exact_delta),
        "divergence_persists_after_reopen": bool(divergence),
        "exact_batch_delta": exact_delta,
        "group": leg_group,
        "base_truth": agg_dict(truth),
        "legacy_shadow": agg_dict(shadow),
        "target_group_base": [base_g.cnt, base_g.sum_amt],
        "target_group_shadow": [sh_g.cnt, sh_g.sum_amt],
        "observed_delta": [delta_cnt, delta_sum],
        "expected_batch_delta": [expected_cnt, expected_sum],
        "confirmation_counter": {"confirmed_count": int(counter[0]), "last_seq": int(counter[1])} if counter else None,
        "base_totals": [base_cnt, base_sum, digest],
        "vtable_rows": [[int(r[0]), int(r[1]), int(r[2])] for r in rows],
    }
    write_json(args.report, report)
    log(
        f"legacy reopen check: divergence={divergence} exact={exact_delta} "
        f"delta=({delta_cnt},{delta_sum}) expected=({expected_cnt},{expected_sum})"
    )
    db.close()
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    """Independent fresh-process read-only three-way comparison (no recovery)."""
    db = P.open_database(args.db)
    P.register_modules(db, which=("recovery",))
    store = P.RecoveryStore(db)
    rows = list(db.execute("SELECT grp, record_count, amount_total, point_seq FROM group_summary ORDER BY grp"))
    three_way = store.three_way_check(rows)
    report = {"mode": "verify", "three_way": three_way}
    write_json(args.report, report)
    log(f"independent verify: three_way={three_way['all_three_agree']}")
    db.close()
    return 0 if three_way["all_three_agree"] else 7


# ---------------------------------------------------------------------------
# Scenario orchestration (used by run-all and pytest)
# ---------------------------------------------------------------------------


def _start_reader(
    work: Path, db: Path, mode: str, target_group: int | None = None
) -> tuple[subprocess.Popen, Path, Path]:
    out = work / f"reader-{mode}.jsonl"
    stop = work / "reader.stop"
    if stop.exists():
        stop.unlink()
    argv = [
        "reader-sample",
        "--db",
        str(db),
        "--mode",
        mode,
        "--out",
        str(out),
        "--stop-file",
        str(stop),
        "--duration",
        "180",
    ]
    if mode == "legacy":
        argv += ["--target-group", str(target_group or LEGACY_GROUP)]
    proc = start_cli(argv, work / f"reader-{mode}.log")
    return proc, out, stop


def _read_reader_summary(out: Path) -> dict[str, Any]:
    summary_path = out.with_suffix(".summary.json")
    if summary_path.exists():
        return read_json(summary_path)
    return {
        "samples": 0,
        "half_point_samples": 1,
        "distinct_point_seqs": [],
        "live_inconsistency_samples": 0,
        "observed_target_inflated": False,
    }


def run_scenario_s0(work: Path, master: Path) -> dict[str, Any]:
    d = work / "s0-savepoint-rollback"
    d.mkdir(parents=True, exist_ok=True)
    db = d / "s0.db"
    copy_database(master, db)
    writer_log = d / "writer.log"
    proc = start_cli(
        [
            "crash-writer",
            "--db",
            str(db),
            "--mode",
            "safe",
            "--fault",
            "rollback",
            "--barrier-dir",
            str(d),
            "--report",
            str(d / "writer.json"),
        ],
        writer_log,
    )
    rc = stop_process(proc, timeout=120)
    run_cli(
        ["recover-verify", "--db", str(db), "--mode", "safe", "--report", str(d / "recover.json")],
        log_path=d / "recover.log",
    )
    run_cli(
        ["verify", "--db", str(db), "--mode", "safe", "--report", str(d / "verify.json")], log_path=d / "verify.log"
    )
    writer = read_json(d / "writer.json")
    recover = read_json(d / "recover.json")
    verify = read_json(d / "verify.json")
    passed = (
        rc == 0
        and writer.get("rolled_back_to_savepoint") is True
        and recover["recovery"]["ok"]
        and recover["three_way"]["all_three_agree"]
        and verify["three_way"]["all_three_agree"]
        and recover["recovery"]["actions"] == ["clean_verified"]
    )
    return {
        "name": "s0_savepoint_rollback",
        "writer_returncode": rc,
        "writer": writer,
        "recovery": recover,
        "verify": verify,
        "pass": passed,
    }


def run_scenario_safe_crash(work: Path, master: Path, *, name: str, fault: str) -> dict[str, Any]:
    d = work / name
    d.mkdir(parents=True, exist_ok=True)
    db = d / f"{name}.db"
    copy_database(master, db)

    reader, reader_out, stop_file = _start_reader(d, db, "safe")
    parallel = start_cli(
        [
            "parallel-write",
            "--db",
            str(db),
            "--group",
            str(PARALLEL_GROUP),
            "--rows",
            "128",
            "--mode",
            "race" if fault == "inside_txn" else "barrier",
            "--barrier-dir",
            str(d),
        ],
        d / "parallel.log",
    )
    writer = start_cli(
        [
            "crash-writer",
            "--db",
            str(db),
            "--mode",
            "safe",
            "--fault",
            fault,
            "--barrier-dir",
            str(d),
            "--report",
            str(d / "writer.json"),
            "--batch-rows",
            "500",
        ],
        d / "writer.log",
    )

    writer_rc = stop_process(writer, timeout=180)
    parallel_rc = stop_process(parallel, timeout=180)
    time.sleep(0.5)
    stop_file.touch()
    reader_rc = stop_process(reader, timeout=60)

    run_cli(
        ["recover-verify", "--db", str(db), "--mode", "safe", "--report", str(d / "recover.json")],
        log_path=d / "recover.log",
    )
    run_cli(
        ["verify", "--db", str(db), "--mode", "safe", "--report", str(d / "verify.json")], log_path=d / "verify.log"
    )

    writer_report = read_json(d / "writer.json") if (d / "writer.json").exists() else {}
    parallel_report = read_json(d / "parallel_result.json") if (d / "parallel_result.json").exists() else {}
    reader_summary = _read_reader_summary(reader_out)
    recover = read_json(d / "recover.json")
    verify = read_json(d / "verify.json")

    expected_crash_rc = EXIT_CRASH_TXN if fault == "inside_txn" else EXIT_CRASH_APPLY
    three = recover["three_way"]
    final_checks = three["checks"]
    # The reader is stopped before recovery runs, so every sampled vtable point
    # must still be the last confirmed point (seq=1): the unpublished proposal
    # (seq=2) must never have been served as healthy.
    reader_kept_confirmed_point = (
        reader_summary["samples"] > 0
        and reader_summary["half_point_samples"] == 0
        and reader_summary["distinct_point_seqs"] == [1]
    )
    passed = (
        writer_rc == expected_crash_rc
        and parallel_rc == 0
        and parallel_report.get("ok") is True
        and reader_rc == 0
        and reader_kept_confirmed_point
        and recover["recovery"]["ok"]
        and three["all_three_agree"]
        and verify["three_way"]["all_three_agree"]
        and all(final_checks.values())
        and recover["recovery"].get("parallel_group_present") is True
    )
    return {
        "name": name,
        "fault": fault,
        "writer_returncode": writer_rc,
        "expected_crash_returncode": expected_crash_rc,
        "parallel_returncode": parallel_rc,
        "parallel": parallel_report,
        "reader_returncode": reader_rc,
        "reader_summary": reader_summary,
        "reader_kept_confirmed_point": reader_kept_confirmed_point,
        "writer": writer_report,
        "recovery": recover,
        "verify": verify,
        "pass": passed,
        "artifacts": {"dir": str(d)},
    }


def run_scenario_legacy(work: Path, master: Path) -> dict[str, Any]:
    d = work / "s3-legacy-incident"
    d.mkdir(parents=True, exist_ok=True)
    db = d / "s3.db"
    copy_database(master, db)

    reader, reader_out, stop_file = _start_reader(d, db, "legacy", target_group=LEGACY_GROUP)
    writer = start_cli(
        [
            "crash-writer",
            "--db",
            str(db),
            "--mode",
            "legacy",
            "--fault",
            "legacy_crash",
            "--barrier-dir",
            str(d),
            "--report",
            str(d / "writer.json"),
            "--batch-rows",
            "4000",
            "--observe-seconds",
            "2.5",
        ],
        d / "writer.log",
    )
    writer_rc = stop_process(writer, timeout=180)
    time.sleep(0.3)
    stop_file.touch()
    reader_rc = stop_process(reader, timeout=60)

    run_cli(
        [
            "recover-verify",
            "--db",
            str(db),
            "--mode",
            "legacy",
            "--batch-manifest",
            str(d / "legacy_batch.json"),
            "--report",
            str(d / "recover.json"),
        ],
        log_path=d / "recover.log",
    )

    reader_summary = _read_reader_summary(reader_out)
    recover = read_json(d / "recover.json")
    passed = (
        writer_rc == EXIT_CRASH_LEGACY
        and reader_rc == 0
        and reader_summary["samples"] > 0
        and reader_summary["live_inconsistency_samples"] >= 1
        and recover["bug_reproduced"] is True
        and recover["divergence_persists_after_reopen"] is True
        and recover["exact_batch_delta"] is True
        and recover["observed_delta"] == recover["expected_batch_delta"]
    )
    return {
        "name": "s3_legacy_incident",
        "writer_returncode": writer_rc,
        "reader_returncode": reader_rc,
        "reader_summary": reader_summary,
        "reopen_verification": recover,
        "pass": passed,
        "artifacts": {"dir": str(d)},
    }


def execute_run_all(
    workdir: Path,
    *,
    target_mib: int = 64,
    bench_rounds: int = 3,
    bench_iterations: int = 2000,
    report_path: Path | None = None,
    setup_initial_rows: int = 600_000,
    setup_pad_len: int = 96,
    setup_chunk_rows: int = 20_000,
) -> tuple[int, dict[str, Any]]:
    workdir.mkdir(parents=True, exist_ok=True)
    log(f"work directory: {workdir}")
    master = workdir / "w20-master.db"
    base_ref = workdir / "base-only.db"

    run_cli(
        [
            "setup",
            "--db",
            str(master),
            "--base-ref",
            str(base_ref),
            "--target-mib",
            str(target_mib),
            "--initial-rows",
            str(setup_initial_rows),
            "--pad-len",
            str(setup_pad_len),
            "--chunk-rows",
            str(setup_chunk_rows),
            "--report",
            str(workdir / "setup.json"),
        ],
        log_path=workdir / "setup.log",
        timeout=900,
    )
    setup = read_json(workdir / "setup.json")

    run_cli(
        ["space", "--db", str(master), "--base-ref", str(base_ref), "--report", str(workdir / "space.json")],
        log_path=workdir / "space.log",
    )
    space = read_json(workdir / "space.json")

    run_cli(
        [
            "bench",
            "--db",
            str(master),
            "--rounds",
            str(bench_rounds),
            "--iterations",
            str(bench_iterations),
            "--report",
            str(workdir / "bench.json"),
        ],
        log_path=workdir / "bench.log",
        timeout=900,
    )
    bench = read_json(workdir / "bench.json")

    s0 = run_scenario_s0(workdir, master)
    s1 = run_scenario_safe_crash(workdir, master, name="s1-crash-inside-txn", fault="inside_txn")
    s2 = run_scenario_safe_crash(workdir, master, name="s2-crash-after-shadow-commit", fault="after_apply")
    s3 = run_scenario_legacy(workdir, master)

    acceptance = {
        "database_is_64mib_drill": bool(setup["size_reached_target"]),
        "incremental_state_under_16mib": bool(space["pass"]),
        "healthy_read_p99_overhead_within_15ms": bool(bench["pass"]),
        "s0_savepoint_rollback_atomic": bool(s0["pass"]),
        "s1_crash_txn_three_way_verified": bool(s1["pass"]),
        "s2_crash_publish_gap_three_way_verified": bool(s2["pass"]),
        "s3_legacy_incident_reproduced_and_persistent": bool(s3["pass"]),
        "no_half_point_published_safe_readers": bool(
            s1["reader_summary"]["half_point_samples"] == 0
            and s2["reader_summary"]["half_point_samples"] == 0
            and s1["reader_summary"]["distinct_point_seqs"] == [1]
            and s2["reader_summary"]["distinct_point_seqs"] == [1]
        ),
    }
    overall = all(acceptance.values())
    report = {
        "question_id": QUESTION_ID,
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "environment": {
            "python": sys.version.split()[0],
            "apsw": apsw.apswversion(),
            "sqlite": apsw.sqlitelibversion(),
            "platform": sys.platform,
        },
        "budgets": {
            "p99_overhead_ms": P99_OVERHEAD_BUDGET_MS,
            "incremental_state_bytes": INCREMENTAL_STATE_BUDGET_BYTES,
            "target_database_bytes": TARGET_DATABASE_BYTES,
        },
        "setup": setup,
        "space": space,
        "benchmark": bench,
        "scenarios": {"s0": s0, "s1": s1, "s2": s2, "s3": s3},
        "acceptance": acceptance,
        "overall_pass": overall,
        "reproduction": {
            "command": ".venv/bin/python -m w20_drill run-all",
            "pytest": ".venv/bin/python -m pytest w20_drill -q",
        },
    }
    if report_path is None:
        report_path = REPO_ROOT / "w20_drill" / "reports" / "drill-report.json"
    write_json(report_path, report)
    write_json(workdir / "run-report.json", report)

    log("=" * 72)
    log("ACCEPTANCE MATRIX")
    for key, ok in acceptance.items():
        log(f"  [{'PASS' if ok else 'FAIL'}] {key}")
    log(f"  database size: {setup['db_mib']} MiB ({setup['rec_rows']} rows)")
    log(f"  incremental state: {space['incremental_mib']} MiB < {space['budget_mib']} MiB")
    log(
        f"  P99 overhead max: {bench['p99_overhead_max_ms']} ms <= {bench['budget_ms']} ms "
        f"(recovery P99 last round {bench['rounds'][-1]['p99_recovery_ms']} ms, "
        f"plain {bench['rounds'][-1]['p99_plain_ms']} ms)"
    )
    log(f"  report: {report_path}")
    log(f"OVERALL: {'PASS' if overall else 'FAIL'}")
    return 0 if overall else 1, report


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="w20_drill", description="SS-261208-W20 shadow recovery drill")
    sub = parser.add_subparsers(dest="command", required=True)

    p_setup = sub.add_parser("setup", help="build the ~64 MiB master drill database")
    p_setup.add_argument("--db", required=True)
    p_setup.add_argument("--base-ref", default=None)
    p_setup.add_argument("--target-mib", type=int, default=64)
    p_setup.add_argument("--initial-rows", type=int, default=600_000)
    p_setup.add_argument("--pad-len", type=int, default=96)
    p_setup.add_argument("--chunk-rows", type=int, default=20_000)
    p_setup.add_argument("--report", required=True)
    p_setup.set_defaults(func=cmd_setup)

    p_space = sub.add_parser("space", help="measure incremental recovery state bytes")
    p_space.add_argument("--db", required=True)
    p_space.add_argument("--base-ref", default=None)
    p_space.add_argument("--report", required=True)
    p_space.set_defaults(func=cmd_space)

    p_bench = sub.add_parser("bench", help="healthy-read P99 benchmark")
    p_bench.add_argument("--db", required=True)
    p_bench.add_argument("--rounds", type=int, default=3)
    p_bench.add_argument("--iterations", type=int, default=2000)
    p_bench.add_argument("--warmup", type=int, default=300)
    p_bench.add_argument("--report", required=True)
    p_bench.set_defaults(func=cmd_bench)

    p_writer = sub.add_parser("crash-writer", help="staged writer with fault injection")
    p_writer.add_argument("--db", required=True)
    p_writer.add_argument("--mode", choices=["safe", "legacy"], required=True)
    p_writer.add_argument("--fault", required=True)
    p_writer.add_argument("--barrier-dir", default=None)
    p_writer.add_argument("--report", required=True)
    p_writer.add_argument("--batch-rows", type=int, default=500)
    p_writer.add_argument("--observe-seconds", type=float, default=2.5)
    p_writer.set_defaults(func=cmd_crash_writer)

    p_par = sub.add_parser("parallel-write", help="the one parallel writer")
    p_par.add_argument("--db", required=True)
    p_par.add_argument("--group", type=int, default=PARALLEL_GROUP)
    p_par.add_argument("--rows", type=int, default=128)
    p_par.add_argument("--mode", choices=["race", "barrier"], default="race")
    p_par.add_argument("--barrier-dir", default=None)
    p_par.set_defaults(func=cmd_parallel_writer)

    p_reader = sub.add_parser("reader-sample", help="concurrent reader sampler")
    p_reader.add_argument("--db", required=True)
    p_reader.add_argument("--mode", choices=["safe", "legacy"], required=True)
    p_reader.add_argument("--out", required=True)
    p_reader.add_argument("--stop-file", default=None)
    p_reader.add_argument("--duration", type=float, default=180)
    p_reader.add_argument("--target-group", type=int, default=LEGACY_GROUP)
    p_reader.add_argument("--vtable", default=None)
    p_reader.set_defaults(func=cmd_reader_sample)

    p_rec = sub.add_parser("recover-verify", help="independent-process recovery + three-way compare")
    p_rec.add_argument("--db", required=True)
    p_rec.add_argument("--mode", choices=["safe", "legacy"], required=True)
    p_rec.add_argument("--report", required=True)
    p_rec.add_argument("--batch-manifest", default=None)
    p_rec.set_defaults(func=cmd_recover_verify)

    p_ver = sub.add_parser("verify", help="independent read-only three-way compare")
    p_ver.add_argument("--db", required=True)
    p_ver.add_argument("--mode", choices=["safe"], default="safe")
    p_ver.add_argument("--report", required=True)
    p_ver.set_defaults(func=cmd_verify)

    p_all = sub.add_parser("run-all", help="run the complete acceptance drill")
    p_all.add_argument("--workdir", default=None)
    p_all.add_argument("--target-mib", type=int, default=64)
    p_all.add_argument("--bench-rounds", type=int, default=3)
    p_all.add_argument("--bench-iterations", type=int, default=2000)
    p_all.add_argument("--initial-rows", type=int, default=600_000)
    p_all.add_argument("--pad-len", type=int, default=96)
    p_all.add_argument("--chunk-rows", type=int, default=20_000)
    p_all.add_argument("--report", default=None)
    p_all.set_defaults(func=cmd_run_all)

    return parser


def cmd_run_all(args: argparse.Namespace) -> int:
    workdir = Path(args.workdir) if args.workdir else Path(tempfile.gettempdir()) / f"w20-drill-{os.getpid()}"
    report_path = Path(args.report) if args.report else None
    code, _report = execute_run_all(
        workdir,
        target_mib=args.target_mib,
        bench_rounds=args.bench_rounds,
        bench_iterations=args.bench_iterations,
        report_path=report_path,
        setup_initial_rows=args.initial_rows,
        setup_pad_len=args.pad_len,
        setup_chunk_rows=args.chunk_rows,
    )
    return code


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
