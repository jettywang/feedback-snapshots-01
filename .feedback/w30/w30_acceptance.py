#!/usr/bin/env python3
"""
W30 acceptance scenario: align a cancelled commit wait with SQLite recovery.

Scenario (FB-20261209-SS-W30):

1. Request ``r1`` commits through aiosqlite.  Its worker-thread commit is
   held behind a deterministic gate while the caller's wait times out and is
   cancelled.  The commit is released afterwards and still becomes durable:
   cancelling the wait never rolls the transaction back.
2. A second, independent connection commits ``r2`` normally.
3. Request ``r3`` is a whole group of updates left uncommitted when the
   process hard-exits with an uncheckpointed WAL (``os._exit``, no close).
4. A brand-new process reopens the database and reconciles:
   ``r1``/``r2`` are committed with their values, ``r3``'s group has no
   success state and none of its rows are visible.
5. Retrying ``r1`` with a mutating payload is short-circuited by the durable
   receipt (no replay); ``r2``'s persisted content is untouched.  Retrying
   the genuinely uncommitted ``r3`` applies its group exactly once.
6. Healthy small writes report P99 < 45 ms and ten reopen cycles do not grow
   the process file-descriptor count.

Subcommands: ``writer``, ``reopen``, ``perf``, ``fdcheck``, ``all``.

The script only depends on the local aiosqlite package (it inserts the
repository root on ``sys.path``) and the standard library.
"""

from __future__ import annotations

import argparse
import asyncio
import gc
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Optional

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import aiosqlite  # noqa: E402
from aiosqlite import OutcomeLedger, TxState  # noqa: E402

P99_LIMIT_MS = 45.0
REOPEN_CYCLES = 10

R1_ID = "r1"
R2_ID = "r2"
R3_ID = "r3"

R1_VALUE = "first-value"
R2_VALUE = "second-value"
R1_RETRY_VALUE = "first-RETRY-MUST-NOT-APPLY"
R3_ROWS = (("r3a", 3, "uncommitted-a", R3_ID), ("r3b", 4, "uncommitted-b", R3_ID))


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def count_fds(pid: Optional[int] = None) -> Optional[int]:
    """Count open file descriptors via /proc on Linux, lsof elsewhere."""
    pid = pid or os.getpid()
    fd_dir = f"/proc/{pid}/fd"
    if os.path.isdir(fd_dir):
        try:
            return len(os.listdir(fd_dir))
        except OSError:
            return None
    try:
        proc = subprocess.run(
            ["lsof", "-p", str(pid), "-F", "f"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        return len([line for line in proc.stdout.splitlines() if line.startswith("f")])
    except (FileNotFoundError, subprocess.SubprocessError, OSError):
        return None


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = max(1, min(len(ordered), int((pct / 100.0) * len(ordered) + 0.999999)))
    return ordered[rank - 1]


def emit_result(payload: dict[str, Any]) -> None:
    print("W30_RESULT " + json.dumps(payload, ensure_ascii=False), flush=True)


def read_result_line(stdout: str) -> Optional[dict[str, Any]]:
    for line in reversed(stdout.splitlines()):
        if line.startswith("W30_RESULT "):
            return json.loads(line[len("W30_RESULT ") :])
    return None


class CommitGate:
    """Threading gate used by the gated sqlite connection factory."""

    def __init__(self, mode: str = "before", hold_timeout: float = 20.0) -> None:
        self.mode = mode
        self.hold_timeout = hold_timeout
        self.entered = threading.Event()
        self.release = threading.Event()
        self.armed = False

    def reset(self) -> None:
        self.entered.clear()
        self.release.clear()
        self.armed = True

    def wait_inside_commit(self) -> None:
        self.entered.set()
        self.release.wait(self.hold_timeout)


class GatedCommitConnection(sqlite3.Connection):
    """sqlite3 connection whose ``commit`` can be held on the worker thread."""

    gate: Optional[CommitGate] = None

    def commit(self) -> None:  # type: ignore[override]
        gate = type(self).gate
        if gate is not None and gate.armed:
            if gate.mode == "before":
                # Hold before the durable commit: the transaction is open and
                # the caller's wait can be cancelled while commit is pending.
                gate.wait_inside_commit()
                super().commit()
            else:
                # Hold after the real commit: durability already happened while
                # the future resolution is delayed.
                super().commit()
                gate.wait_inside_commit()
        else:
            super().commit()


async def wait_event(event: threading.Event, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if event.is_set():
            return True
        await asyncio.sleep(0.005)
    return event.is_set()


def r1_steps(value: str = R1_VALUE, updated_by: str = R1_ID) -> list[tuple[str, tuple]]:
    return [
        (
            "insert into entries(request_id, seq, content, updated_by) "
            "values (?, ?, ?, ?) "
            "on conflict(request_id) do update set "
            "seq = excluded.seq, content = excluded.content, "
            "updated_by = excluded.updated_by",
            (R1_ID, 1 if value == R1_VALUE else 99, value, updated_by),
        )
    ]


def r3_steps() -> list[tuple[str, tuple]]:
    return [
        (
            "insert into entries(request_id, seq, content, updated_by) "
            "values (?, ?, ?, ?)",
            row,
        )
        for row in R3_ROWS
    ]


# ---------------------------------------------------------------------------
# phase 1: writer process (hard exit, no close)
# ---------------------------------------------------------------------------

async def run_writer(db_path: str, manifest_path: str, gate_mode: str) -> dict[str, Any]:
    for suffix in ("", "-wal", "-shm"):
        try:
            os.unlink(db_path + suffix)
        except FileNotFoundError:
            pass

    gate = CommitGate(mode=gate_mode)
    GatedCommitConnection.gate = gate

    ledger = await OutcomeLedger.open(db_path, factory=GatedCommitConnection)
    await ledger.db.execute(
        "create table if not exists entries ("
        "request_id text primary key, seq integer, content text, updated_by text)"
    )
    await ledger.db.commit()
    await ledger.db.execute("pragma wal_autocheckpoint=0")
    await ledger.db.commit()

    observations: dict[str, Any] = {"gate_mode": gate_mode}

    # --- r1: cancelled wait, commit still lands ---------------------------
    # Disable the separate intent transaction for this phase so the gate below
    # holds exactly the business group's commit boundary (the receipt is still
    # written atomically with the group).  r3 later uses the intent journal.
    ledger.durable_intents = False
    gate.reset()
    gate.armed = True
    handle = ledger.submit(
        R1_ID, r1_steps(), group_id="group-r1", payload={"seq": 1, "content": R1_VALUE}
    )
    entered = await wait_event(gate.entered, timeout=5.0)
    observations["r1_commit_entered_gate"] = entered

    wait_error: Optional[str] = None
    wait_started = time.monotonic()
    try:
        # The caller's timeout cancels the waiting coroutine (outer wait_for,
        # the same shape as asyncio.wait_for(db.commit(), timeout=...)).
        await asyncio.wait_for(handle.wait(), timeout=0.25)
        wait_error = "unexpected_completion"
    except asyncio.TimeoutError:
        wait_error = "timeout"
    except asyncio.CancelledError:  # pragma: no cover - wait_for maps to timeout
        wait_error = "cancelled"
    observations["r1_wait_error"] = wait_error
    observations["r1_wait_elapsed_ms"] = round((time.monotonic() - wait_started) * 1000, 2)
    observations["r1_state_at_timeout"] = handle.peek_state().value
    observations["r1_wait_cancelled_flag"] = handle.wait_cancelled

    # Let the cancelled window be observable for a moment, then release the
    # worker commit and let the pipeline settle.
    await asyncio.sleep(0.15)
    gate.armed = False
    gate.release.set()
    receipt = await asyncio.wait_for(handle.task, timeout=10)
    observations["r1_final_state"] = receipt.state.value
    observations["r1_applied"] = receipt.applied
    observations["r1_ledger_state"] = (await ledger.state(R1_ID)).value
    ledger.durable_intents = True

    # --- r2: independent second connection commits normally --------------
    db2 = await aiosqlite.connect(db_path)
    await db2.execute("pragma busy_timeout=5000")
    await db2.execute(
        "insert into entries(request_id, seq, content, updated_by) values (?, ?, ?, ?)",
        (R2_ID, 2, R2_VALUE, R2_ID),
    )
    await db2.commit()
    await db2.close()
    observations["r2_committed"] = True

    # --- r3: whole group left uncommitted at crash -----------------------
    await ledger._mark_intent(R3_ID, "group-r3", None, "pending", time.time())
    await ledger.db.commit()
    for row in R3_ROWS:
        await ledger.db.execute(
            "insert into entries(request_id, seq, content, updated_by) values (?, ?, ?, ?)",
            row,
        )
    # Give the worker a moment to land the statements in the open transaction.
    await asyncio.sleep(0.05)

    wal_path = db_path + "-wal"
    observations["db_size"] = os.path.getsize(db_path) if os.path.exists(db_path) else 0
    observations["wal_exists"] = os.path.exists(wal_path)
    observations["wal_size"] = os.path.getsize(wal_path) if os.path.exists(wal_path) else 0
    observations["pid"] = os.getpid()

    manifest = {"db": db_path, "manifest": manifest_path, "observations": observations}
    Path(manifest_path).write_text(json.dumps(manifest, ensure_ascii=False, indent=1), encoding="utf-8")
    print("W30_WRITER_READY " + json.dumps(observations, ensure_ascii=False), flush=True)
    return manifest


def cmd_writer(args: argparse.Namespace) -> int:
    asyncio.run(run_writer(args.db, args.manifest, args.gate_mode))
    # Abnormal exit: bypass all close/finally cleanup, like a process crash
    # while the WAL has not been checkpointed.
    os._exit(137)


# ---------------------------------------------------------------------------
# phase 2: fresh-process reopen reconciliation + safe retry
# ---------------------------------------------------------------------------

async def run_reopen(db_path: str, manifest_path: str) -> dict[str, Any]:
    checks: dict[str, bool] = {}
    details: dict[str, Any] = {}
    manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8")) if Path(manifest_path).exists() else {}
    writer_obs = manifest.get("observations", {})
    details["writer"] = writer_obs

    ledger = await OutcomeLedger.open(db_path)
    try:
        rows = await ledger.db.execute_fetchall(
            "select request_id, seq, content, updated_by from entries order by request_id"
        )
        entries = {row[0]: {"seq": row[1], "content": row[2], "updated_by": row[3]} for row in rows}
        details["entries_after_reopen"] = entries

        reconciliation = await ledger.reconcile(attempted=[R1_ID, R2_ID, R3_ID])
        report = reconciliation.report()
        details["reconciliation"] = report

        states = {rid: (await ledger.state(rid)).value for rid in (R1_ID, R2_ID, R3_ID)}
        details["states"] = states

        # --- the three distinguishable results ----------------------------
        checks["r1_wait_was_cancelled"] = (
            writer_obs.get("r1_state_at_timeout") == TxState.WAIT_CANCELLED.value
            and writer_obs.get("r1_wait_cancelled_flag") is True
        )
        checks["r1_committed_after_cancel"] = (
            states[R1_ID] == TxState.COMMITTED.value
            and entries.get(R1_ID, {}).get("content") == R1_VALUE
        )
        checks["r2_persisted_by_independent_connection"] = (
            entries.get(R2_ID, {}).get("content") == R2_VALUE
        )
        checks["r3_group_has_no_success"] = (
            states[R3_ID] == TxState.NOT_COMMITTED.value
            and R3_ID not in entries
            and all(row[0] not in entries for row in R3_ROWS)
            and any(r["request_id"] == R3_ID and r["state"] == "not_committed" for r in report["not_committed"])
        )
        distinct = {
            writer_obs.get("r1_state_at_timeout"),
            states[R1_ID],
            states[R3_ID],
        }
        checks["three_results_distinct"] = {
            TxState.WAIT_CANCELLED.value,
            TxState.COMMITTED.value,
            TxState.NOT_COMMITTED.value,
        }.issubset(distinct)

        # --- retry confirmed r1: must not replay / must not touch r2 ------
        before = dict(entries)
        retry_receipt = await ledger.write(
            R1_ID, r1_steps(value=R1_RETRY_VALUE, updated_by="r1-retry"),
            group_id="group-r1", payload={"retry": True},
        )
        checks["r1_retry_short_circuited"] = (
            retry_receipt.state is TxState.COMMITTED
            and retry_receipt.replayed is True
            and retry_receipt.applied is False
        )
        rows = await ledger.db.execute_fetchall(
            "select request_id, seq, content, updated_by from entries order by request_id"
        )
        entries_after_retry = {
            row[0]: {"seq": row[1], "content": row[2], "updated_by": row[3]} for row in rows
        }
        details["entries_after_r1_retry"] = entries_after_retry
        checks["r1_value_not_replayed"] = (
            entries_after_retry.get(R1_ID, {}).get("content") == R1_VALUE
            and entries_after_retry[R1_ID]["updated_by"] == R1_ID
            and entries_after_retry[R1_ID]["seq"] == 1
        )
        checks["r2_content_unaffected_by_r1_retry"] = (
            entries_after_retry.get(R2_ID) == before.get(R2_ID) == {
                "seq": 2, "content": R2_VALUE, "updated_by": R2_ID
            }
        )
        checks["row_count_unchanged_by_confirmed_retry"] = (
            len(entries_after_retry) == len(before)
        )

        # --- retry the genuinely uncommitted r3 group: applies exactly once -
        r3_receipt = await ledger.write(R3_ID, r3_steps(), group_id="group-r3")
        checks["r3_retry_applies_group_once"] = (
            r3_receipt.state is TxState.COMMITTED and r3_receipt.applied is True
        )
        rows = await ledger.db.execute_fetchall(
            "select request_id, content from entries where request_id like 'r3%' order by request_id"
        )
        r3_rows = [tuple(row) for row in rows]
        checks["r3_rows_present_once"] = r3_rows == [
            ("r3a", "uncommitted-a"),
            ("r3b", "uncommitted-b"),
        ]
        r3_again = await ledger.write(R3_ID, r3_steps(), group_id="group-r3")
        checks["r3_second_retry_idempotent"] = (
            r3_again.replayed is True and r3_again.applied is False
        )
        rows = await ledger.db.execute_fetchall(
            "select count(*) from entries where request_id like 'r3%'"
        )
        checks["r3_no_duplicate_rows"] = int(rows[0][0]) == 2

        # --- independent raw sqlite3 view (not the ledger connection) -----
        raw = sqlite3.connect(db_path, timeout=10)
        try:
            raw_rows = raw.execute("select request_id, content from entries order by request_id").fetchall()
            details["raw_sqlite_view"] = raw_rows
            checks["raw_sqlite_confirms_recovery"] = (R1_ID, R1_VALUE) in raw_rows and (
                R2_ID, R2_VALUE
            ) in raw_rows
        finally:
            raw.close()
    finally:
        await ledger.close()

    ok = all(checks.values())
    return {"ok": ok, "checks": checks, "details": details}


def cmd_reopen(args: argparse.Namespace) -> int:
    report = asyncio.run(run_reopen(args.db, args.manifest))
    emit_result(report)
    failed = [name for name, passed in report["checks"].items() if not passed]
    if failed:
        print("W30_REOPEN_FAILED " + ", ".join(failed), file=sys.stderr, flush=True)
        return 1
    print("W30_REOPEN_OK all %d checks passed" % len(report["checks"]), flush=True)
    return 0


# ---------------------------------------------------------------------------
# phase 3: healthy small-write P99
# ---------------------------------------------------------------------------

async def run_perf(db_path: str, samples: int, warmup: int) -> dict[str, Any]:
    try:
        os.unlink(db_path)
        for suffix in ("-wal", "-shm"):
            try:
                os.unlink(db_path + suffix)
            except FileNotFoundError:
                pass
    except FileNotFoundError:
        pass

    ledger = await OutcomeLedger.open(db_path)
    try:
        await ledger.db.execute(
            "create table if not exists perf_entries (id integer primary key, v text)"
        )
        await ledger.db.commit()

        latencies: list[float] = []

        async def one(i: int) -> None:
            t0 = time.perf_counter()
            await ledger.write(
                f"perf-{i}",
                [("insert into perf_entries(v) values (?)", (f"value-{i}",))],
                group_id=f"perf-group-{i}",
                payload={"i": i},
            )
            latencies.append((time.perf_counter() - t0) * 1000.0)

        for i in range(warmup):
            await one(i)
        latencies.clear()
        for i in range(samples):
            await one(warmup + i)

        p50 = percentile(latencies, 50)
        p99 = percentile(latencies, 99)
        p95 = percentile(latencies, 95)
        result = {
            "samples": samples,
            "warmup": warmup,
            "p50_ms": round(p50, 3),
            "p95_ms": round(p95, 3),
            "p99_ms": round(p99, 3),
            "max_ms": round(max(latencies), 3),
            "limit_ms": P99_LIMIT_MS,
            "ok": p99 < P99_LIMIT_MS,
        }
        return result
    finally:
        await ledger.close()


def cmd_perf(args: argparse.Namespace) -> int:
    result = asyncio.run(run_perf(args.db, args.samples, args.warmup))
    emit_result(result)
    print(
        f"W30_PERF p50={result['p50_ms']}ms p95={result['p95_ms']}ms "
        f"p99={result['p99_ms']}ms max={result['max_ms']}ms "
        f"(limit {P99_LIMIT_MS}ms)",
        flush=True,
    )
    return 0 if result["ok"] else 1


# ---------------------------------------------------------------------------
# phase 4: FD stability across ten reopen cycles
# ---------------------------------------------------------------------------

async def run_fdcheck(db_path: str, cycles: int) -> dict[str, Any]:
    for suffix in ("", "-wal", "-shm"):
        try:
            os.unlink(db_path + suffix)
        except FileNotFoundError:
            pass

    # Warmup cycle so one-time lazy resources are already accounted for.
    warm = await OutcomeLedger.open(db_path)
    await warm.db.execute("create table if not exists fd_probe (id integer primary key)")
    await warm.db.commit()
    await warm.close()
    gc.collect()
    await asyncio.sleep(0.1)

    fd_before = count_fds()
    threads_before = threading.active_count()
    for _ in range(cycles):
        ledger = await OutcomeLedger.open(db_path)
        await ledger.db.execute("select 1")
        await ledger.close()
        gc.collect()
    await asyncio.sleep(0.2)
    fd_after_ledger = count_fds()
    threads_after_ledger = threading.active_count()

    # Same check with stock aiosqlite connections.
    for _ in range(cycles):
        async with aiosqlite.connect(db_path) as db:
            await db.execute("select 1")
        gc.collect()
    await asyncio.sleep(0.2)
    fd_after_raw = count_fds()
    threads_after_raw = threading.active_count()

    result = {
        "cycles": cycles,
        "fd_before": fd_before,
        "fd_after_ledger_reopens": fd_after_ledger,
        "fd_after_raw_reopens": fd_after_raw,
        "threads_before": threads_before,
        "threads_after_ledger": threads_after_ledger,
        "threads_after_raw": threads_after_raw,
    }
    if fd_before is None or fd_after_ledger is None or fd_after_raw is None:
        result["ok"] = True
        result["skipped"] = True
        result["reason"] = "no /proc/self/fd and lsof unavailable"
        return result
    result["ok"] = (
        fd_after_ledger <= fd_before and fd_after_raw <= fd_before
    )
    result["ledger_delta"] = fd_after_ledger - fd_before
    result["raw_delta"] = fd_after_raw - fd_before
    return result


def cmd_fdcheck(args: argparse.Namespace) -> int:
    result = asyncio.run(run_fdcheck(args.db, args.cycles))
    emit_result(result)
    if result.get("skipped"):
        print("W30_FD skipped:", result["reason"], flush=True)
        return 0
    print(
        f"W30_FD before={result['fd_before']} after_ledger={result['fd_after_ledger_reopens']} "
        f"after_raw={result['fd_after_raw_reopens']} "
        f"delta ledger={result['ledger_delta']} raw={result['raw_delta']}",
        flush=True,
    )
    return 0 if result["ok"] else 1


# ---------------------------------------------------------------------------
# orchestration
# ---------------------------------------------------------------------------

def run_subprocess(command: list[str], timeout: float = 120.0) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
        cwd=str(REPO_ROOT),
    )


def cmd_all(args: argparse.Namespace) -> int:
    workdir = Path(args.workdir) if args.workdir else Path(
        tempfile.mkdtemp(prefix="w30-accept-", dir=os.environ.get("TMPDIR") or None)
    )
    workdir.mkdir(parents=True, exist_ok=True)
    db_path = workdir / "w30.db"
    manifest_path = workdir / "manifest.json"
    script = Path(__file__).resolve()
    py = sys.executable

    summary: dict[str, Any] = {"workdir": str(workdir), "phases": {}}
    failures: list[str] = []
    perf_report: Optional[dict[str, Any]] = None
    fd_report: Optional[dict[str, Any]] = None

    # Phase 1+2: crash writer then fresh-process reopen/retry reconciliation.
    writer = run_subprocess(
        [py, str(script), "writer", "--db", str(db_path),
         "--manifest", str(manifest_path), "--gate-mode", args.gate_mode],
        timeout=60,
    )
    summary["phases"]["writer_returncode"] = writer.returncode
    summary["phases"]["writer_stdout_tail"] = writer.stdout.strip().splitlines()[-3:]
    if writer.returncode != 137 or "W30_WRITER_READY" not in writer.stdout:
        failures.append("writer crash phase")
        print("WRITER STDOUT:\n" + writer.stdout)
        print("WRITER STDERR:\n" + writer.stderr)
    if not manifest_path.exists():
        failures.append("manifest missing")

    reopen = run_subprocess(
        [py, str(script), "reopen", "--db", str(db_path), "--manifest", str(manifest_path)],
        timeout=60,
    )
    reopen_report = read_result_line(reopen.stdout)
    summary["phases"]["reopen_returncode"] = reopen.returncode
    summary["phases"]["reopen"] = reopen_report
    if reopen.returncode != 0 or not (reopen_report or {}).get("ok"):
        failures.append("reopen reconciliation")
        print("REOPEN STDOUT:\n" + reopen.stdout[-4000:])
        print("REOPEN STDERR:\n" + reopen.stderr[-4000:])

    # Phase 3: P99 on a dedicated database.
    if not args.skip_perf:
        perf = run_subprocess(
            [py, str(script), "perf", "--db", str(workdir / "perf.db"),
             "--samples", str(args.samples), "--warmup", str(args.warmup)],
            timeout=120,
        )
        perf_report = read_result_line(perf.stdout)
        summary["phases"]["perf"] = perf_report
        if perf.returncode != 0 or not (perf_report or {}).get("ok"):
            failures.append("p99 latency")
            print("PERF STDOUT:\n" + perf.stdout[-2000:])
            print("PERF STDERR:\n" + perf.stderr[-2000:])

    # Phase 4: FD stability.
    if not args.skip_fd:
        fd = run_subprocess(
            [py, str(script), "fdcheck", "--db", str(workdir / "fd.db"),
             "--cycles", str(REOPEN_CYCLES)],
            timeout=120,
        )
        fd_report = read_result_line(fd.stdout)
        summary["phases"]["fd"] = fd_report
        if fd.returncode != 0 or not (fd_report or {}).get("ok"):
            failures.append("fd growth")
            print("FD STDOUT:\n" + fd.stdout[-2000:])
            print("FD STDERR:\n" + fd.stderr[-2000:])

    emit_result({"phase": "all", "ok": not failures, "failures": failures, **summary})
    if failures:
        print("W30_ACCEPTANCE_FAILED: " + ", ".join(failures), file=sys.stderr, flush=True)
        return 1
    print("W30_ACCEPTANCE_OK workdir=%s" % workdir, flush=True)
    if reopen_report:
        for name, passed in reopen_report["checks"].items():
            print(f"  [{'PASS' if passed else 'FAIL'}] reopen.{name}")
    if perf_report:
        print(f"  [PASS] perf p99={perf_report['p99_ms']}ms < {P99_LIMIT_MS}ms")
    if fd_report and not fd_report.get("skipped"):
        print(
            f"  [PASS] fd stable over {REOPEN_CYCLES} reopens "
            f"(before={fd_report['fd_before']}, ledger_delta={fd_report['ledger_delta']}, "
            f"raw_delta={fd_report['raw_delta']})"
        )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_w = sub.add_parser("writer")
    p_w.add_argument("--db", required=True)
    p_w.add_argument("--manifest", required=True)
    p_w.add_argument("--gate-mode", choices=("before", "after"), default="before")
    p_w.set_defaults(func=cmd_writer)

    p_r = sub.add_parser("reopen")
    p_r.add_argument("--db", required=True)
    p_r.add_argument("--manifest", required=True)
    p_r.set_defaults(func=cmd_reopen)

    p_p = sub.add_parser("perf")
    p_p.add_argument("--db", required=True)
    p_p.add_argument("--samples", type=int, default=300)
    p_p.add_argument("--warmup", type=int, default=20)
    p_p.set_defaults(func=cmd_perf)

    p_f = sub.add_parser("fdcheck")
    p_f.add_argument("--db", required=True)
    p_f.add_argument("--cycles", type=int, default=REOPEN_CYCLES)
    p_f.set_defaults(func=cmd_fdcheck)

    p_all = sub.add_parser("all")
    p_all.add_argument("--workdir", default=None)
    p_all.add_argument("--gate-mode", choices=("before", "after"), default="before")
    p_all.add_argument("--samples", type=int, default=300)
    p_all.add_argument("--warmup", type=int, default=20)
    p_all.add_argument("--skip-perf", action="store_true")
    p_all.add_argument("--skip-fd", action="store_true")
    p_all.set_defaults(func=cmd_all)
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args) or 0)


if __name__ == "__main__":
    raise SystemExit(main())
