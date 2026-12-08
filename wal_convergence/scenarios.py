"""End-to-end scenarios, each returning a machine-readable result document."""

from __future__ import annotations

import multiprocessing as mp
import os
import time
from typing import Any

import apsw

from . import metrics, workload
from .workload import GROWTH_TARGET_BYTES, WAL_LIMIT_BYTES

_CTX = mp.get_context("spawn")


def _drain(queue: Any) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    while not queue.empty():
        items.append(queue.get())
    return items


def _wait_for_growth(db_path: str, stop_event: Any, timeout: float = 60.0) -> float:
    deadline = time.monotonic() + timeout
    peak = workload.wal_size(db_path)
    while time.monotonic() < deadline:
        peak = max(peak, workload.wal_size(db_path))
        if peak >= GROWTH_TARGET_BYTES:
            return peak
        time.sleep(0.05)
    return peak


def convergence_scenario(db_path: str, log: metrics.MetricLog) -> dict[str, Any]:
    """Long reader + two writers; checkpoints progress but cannot reclaim."""

    workload.initialize_database(db_path)
    queue: Any = _CTX.Queue()

    # The report reader opens first and keeps a read transaction open, pinning
    # the snapshot (and therefore the WAL pages it can still see).
    reader = workload.open_connection(db_path)
    reader.execute("BEGIN")
    frozen = workload.read_snapshot(reader)
    log.emit({"kind": "snapshot", "phase": "frozen_at_open", **frozen.as_dict()})

    # A read-only sampler observes real WAL size and page counts without ever
    # taking a write lock, so measurement cannot perturb the lock state.
    sampler = metrics.WalSampler(db_path, log)
    sampler.start()

    stop_event = _CTX.Event()
    # Two writers keep committing; only the designated checkpointer runs PASSIVE
    # on its committing connection so checkpoints make progress without two
    # connections fighting over the WAL lock.
    writers = [
        _CTX.Process(
            target=workload.writer_worker,
            args=(db_path, writer_id, stop_event, queue),
            kwargs={"run_checkpoints": writer_id == 1},
            name=f"writer-{writer_id}",
        )
        for writer_id in (1, 2)
    ]
    growth_started = time.monotonic()
    for process in writers:
        process.start()

    peak_bytes = _wait_for_growth(db_path, stop_event)
    growth_seconds = time.monotonic() - growth_started

    # Stop writers while the report reader is still holding its snapshot.
    stop_event.set()
    for process in writers:
        process.join(timeout=15)
    sampler.stop()

    writer_reports = _drain(queue)
    held_observation = metrics.wal_state(db_path, reader)
    held_snapshot = workload.read_snapshot(reader)
    sample_records = [r for r in log.read() if r.get("kind") == "wal_sample"]
    first_pages = sample_records[0]["db_page_count"] if sample_records else 0
    last_pages = sample_records[-1]["db_page_count"] if sample_records else 0

    # PASSIVE checkpoints ran on the committing connection while the reader held
    # its snapshot: frames were copied into the db file (db_page_count grows,
    # real progress) but the WAL could not be restarted/truncated (reclaim
    # blocked), so the on-disk WAL stayed large even as pages landed in the db.
    total_checkpoint_attempts = sum(r["checkpoints"]["attempts"] for r in writer_reports)
    total_checkpoint_busy = sum(r["checkpoints"]["busy"] for r in writer_reports)
    total_frames_checkpointed = sum(r["checkpoints"]["frames_checkpointed"] for r in writer_reports)
    passive_summary = {
        "attempts": total_checkpoint_attempts,
        "busy": total_checkpoint_busy,
        "frames_reported_by_checkpoint": total_frames_checkpointed,
        "db_page_count_first_sample": first_pages,
        "db_page_count_last_sample": last_pages,
        "pages_copied_into_db": last_pages - first_pages,
        "wal_bytes_after": held_observation["wal_bytes"],
    }
    log.emit({"kind": "passive_progress_on_writer_connections", **passive_summary})

    log.emit(
        {
            "kind": "while_reader_holds",
            "frozen_unchanged": held_snapshot == frozen,
            "wal_bytes": held_observation["wal_bytes"],
            "db_page_count": held_observation["db_page_count"],
        }
    )

    truncate_while_held: dict[str, Any]
    attempt_conn = workload.open_connection(db_path)
    try:
        log_frames, ckpt_frames = attempt_conn.wal_checkpoint(
            "main", apsw.SQLITE_CHECKPOINT_TRUNCATE
        )
        # A long reader must keep the log from being removed: no exception, but
        # frames remain and the on-disk file stays large.
        truncate_while_held = {
            "raised_busy": False,
            "wal_log_frames": log_frames,
            "checkpointed_frames": ckpt_frames,
            "wal_bytes_after": workload.wal_size(db_path),
        }
    except apsw.BusyError as exc:
        truncate_while_held = {"raised_busy": True, "error": str(exc), "wal_bytes_after": workload.wal_size(db_path)}
    finally:
        attempt_conn.close()
    log.emit({"kind": "truncate_attempt_while_held", **truncate_while_held})

    # Release the report reader, then prove bounded recovery within the budget.
    reader.execute("COMMIT")
    reader.close()
    release_started = time.monotonic()
    recovery_conn = workload.open_connection(db_path)
    final_frames = recovery_conn.wal_checkpoint("main", apsw.SQLITE_CHECKPOINT_TRUNCATE)
    recovery_seconds = time.monotonic() - release_started
    recovered_state = metrics.wal_state(db_path, recovery_conn)
    recovery_conn.close()
    within_two_seconds = recovery_seconds <= 2.0

    fresh = workload.open_connection(db_path)
    fresh_snapshot = workload.read_snapshot(fresh)
    fresh.close()
    log.emit(
        {
            "kind": "after_release",
            "recovery_seconds": round(recovery_seconds, 4),
            "wal_bytes": recovered_state["wal_bytes"],
            "frozen": frozen.as_dict(),
            "fresh": fresh_snapshot.as_dict(),
        }
    )

    return {
        "scenario": "convergence",
        "growth": {
            "peak_wal_bytes": peak_bytes,
            "growth_seconds": round(growth_seconds, 4),
            "target_bytes": GROWTH_TARGET_BYTES,
        },
        "frozen_snapshot": frozen.as_dict(),
        "snapshot_unchanged_while_held": held_snapshot == frozen,
        "held": {
            "wal_bytes": held_observation["wal_bytes"],
            "db_page_count": held_observation["db_page_count"],
            "passive_on_writer_connections": passive_summary,
        },
        "truncate_while_held": truncate_while_held,
        "recovery": {
            "checkpoint_frames": final_frames,
            "recovery_seconds": round(recovery_seconds, 4),
            "within_two_seconds": within_two_seconds,
            "wal_bytes": recovered_state["wal_bytes"],
            "under_16miB": recovered_state["wal_bytes"] <= WAL_LIMIT_BYTES,
        },
        "fresh_reader": fresh_snapshot.as_dict(),
        "writers": writer_reports,
        "sampler": {"samples": sampler.samples, "peak_bytes": sampler.peak_bytes},
    }


def busy_checkpoint_scenario(db_path: str, log: metrics.MetricLog) -> dict[str, Any]:
    """Inject one genuinely BUSY FULL checkpoint, then show a successful retry."""

    workload.initialize_database(db_path)
    # Generate some WAL so the checkpoint has real work to attempt.
    seeder = workload.open_connection(db_path)
    for seq in range(50):
        seeder.execute(
            "INSERT INTO ledger(writer, seq, payload, created) VALUES (5, ?, ?, ?)",
            (seq, "s" * 200, time.time()),
        )
    seeder.close()

    held_event = _CTX.Event()
    release_event = _CTX.Event()
    holder = _CTX.Process(target=workload.lock_holder, args=(db_path, held_event, release_event))
    holder.start()
    held_event.wait(10)

    checker = workload.open_connection(db_path)
    # Never wait: surface SQLITE_BUSY immediately and measure that it is instant.
    checker.set_busy_handler(lambda prior: False)

    busy_record: dict[str, Any]
    started = time.perf_counter()
    try:
        frames = checker.wal_checkpoint("main", apsw.SQLITE_CHECKPOINT_FULL)
        busy_record = {"status": "unexpected_ok", "frames": frames}
    except apsw.BusyError as exc:
        busy_record = {
            "status": "busy",
            "error": str(exc),
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 4),
        }
    log.emit({"kind": "busy_checkpoint", **busy_record})

    # Let the write lock go and retry the same checkpoint with waiting enabled.
    release_event.set()
    holder.join(timeout=10)
    checker.set_busy_timeout(10_000)
    retry_started = time.perf_counter()
    retry_frames = checker.wal_checkpoint("main", apsw.SQLITE_CHECKPOINT_FULL)
    retry_elapsed_ms = round((time.perf_counter() - retry_started) * 1000.0, 4)
    checker.close()
    log.emit({"kind": "retry_checkpoint", "frames": retry_frames, "elapsed_ms": retry_elapsed_ms})

    state = metrics.wal_state(db_path)
    return {
        "scenario": "busy_checkpoint",
        "busy": busy_record,
        "retry": {"frames": retry_frames, "elapsed_ms": retry_elapsed_ms},
        "wal_bytes": state["wal_bytes"],
        "holder_exitcode": holder.exitcode,
    }


def crash_scenario(db_path: str, log: metrics.MetricLog) -> dict[str, Any]:
    """A writer commits then hard-crashes; verify no committed write is lost."""

    workload.initialize_database(db_path)

    survivor = workload.open_connection(db_path)
    survivor.execute("BEGIN")
    before = workload.read_snapshot(survivor)
    log.emit({"kind": "crash_snapshot_before", **before.as_dict()})

    ready_event = _CTX.Event()
    crasher = _CTX.Process(target=workload.crash_writer, args=(db_path, ready_event))
    crasher.start()
    ready_event.wait(10)
    crasher.join(timeout=10)
    hard_exit = crasher.exitcode == 0 and not crasher.is_alive()

    # The pre-crash reader must still observe exactly its original snapshot.
    during = workload.read_snapshot(survivor)
    survivor.execute("COMMIT")
    survivor.close()

    recovered = workload.open_connection(db_path)
    integrity = recovered.execute("PRAGMA integrity_check").fetchone()[0]
    after = workload.read_snapshot(recovered)
    crash_rows = recovered.execute(
        "SELECT count(*), coalesce(min(seq), 0), coalesce(max(seq), 0)"
        " FROM ledger WHERE writer = 7"
    ).fetchone()
    # A new reader sees a single consistent point in time.
    new_reader = workload.open_connection(db_path)
    new_snapshot = workload.read_snapshot(new_reader)
    new_reader.close()
    recovered.close()

    log.emit(
        {
            "kind": "crash_recovery",
            "before": before.as_dict(),
            "during_unchanged": during == before,
            "after": after.as_dict(),
            "crash_writer_rows": crash_rows[0],
            "integrity": integrity,
        }
    )
    return {
        "scenario": "crash_recovery",
        "crasher_exitcode": crasher.exitcode,
        "hard_exit_without_close": hard_exit,
        "snapshot_before": before.as_dict(),
        "snapshot_during_unchanged": during == before,
        "snapshot_after": after.as_dict(),
        "new_reader_snapshot": new_snapshot.as_dict(),
        "crash_writer": {"rows": crash_rows[0], "min_seq": crash_rows[1], "max_seq": crash_rows[2]},
        "integrity_check": integrity,
        "no_lost_write": crash_rows[0] == 20 and after.count == before.count + 20,
    }


def _benchmark_phase(
    db_path: str,
    *,
    contended: bool,
    commits: int,
    writer_id: int,
    interval: float,
) -> dict[str, Any]:
    conn = workload.open_connection(db_path)
    recorder = metrics.BusyRecorder()
    workload.install_busy_instrument(conn, recorder)

    stop_event = _CTX.Event()
    queue: Any = _CTX.Queue()
    noise = None
    if contended:
        # A second writer plus periodic PASSIVE checkpoints create lock waits,
        # matching the production shape without a pinned long reader.
        noise = _CTX.Process(
            target=workload.writer_worker,
            args=(db_path, 9, stop_event, queue),
            kwargs={"poll_interval": 0.001},
        )
        noise.start()

    latencies: list[float] = []
    payload = "b" * 512
    for _ in range(commits):
        started = time.perf_counter()
        conn.execute(
            "INSERT INTO ledger(writer, seq, payload, created) VALUES (?, ?, ?, ?)",
            (writer_id, len(latencies), payload, time.time()),
        )
        latencies.append((time.perf_counter() - started) * 1000.0)
        time.sleep(interval)

    if noise is not None:
        stop_event.set()
        noise.join(timeout=10)
    conn.close()
    noise_report = _drain(queue)
    summary = metrics.summarize_latencies(latencies)
    summary["busy"] = recorder.as_dict()
    summary["noise_writer"] = noise_report[0] if noise_report else None
    return summary


def latency_scenario(db_path: str, log: metrics.MetricLog, *, commits: int = 400) -> dict[str, Any]:
    """Compare normal small-write P99 against the contended/checkpointed case."""

    workload.initialize_database(db_path)
    interval = 0.002

    rounds: list[dict[str, Any]] = []
    for round_index in range(3):
        baseline = _benchmark_phase(
            db_path, contended=False, commits=commits, writer_id=10 + round_index, interval=interval
        )
        contended = _benchmark_phase(
            db_path, contended=True, commits=commits, writer_id=20 + round_index, interval=interval
        )
        round_doc = {
            "round": round_index,
            "baseline_p99_ms": baseline["p99_ms"],
            "contended_p99_ms": contended["p99_ms"],
            "p99_delta_ms": round(contended["p99_ms"] - baseline["p99_ms"], 4),
            "baseline": baseline,
            "contended": contended,
        }
        rounds.append(round_doc)
        log.emit({"kind": "latency_round", **round_doc})
        # Keep the WAL bounded between rounds, as a healthy deployment would.
        cleaner = workload.open_connection(db_path)
        cleaner.wal_checkpoint("main", apsw.SQLITE_CHECKPOINT_TRUNCATE)
        cleaner.close()

    deltas = [doc["p99_delta_ms"] for doc in rounds]
    median_delta = metrics.percentile(deltas, 50)
    state = metrics.wal_state(db_path)
    return {
        "scenario": "latency",
        "rounds": rounds,
        "median_p99_delta_ms": median_delta,
        "max_p99_delta_ms": round(max(deltas), 4),
        "budget_ms": 25.0,
        "within_budget": median_delta <= 25.0,
        "final_wal_bytes": state["wal_bytes"],
    }
