#!/usr/bin/env python3
"""Business-side concurrent manual reconciliation submitter.

Modes:
  steady : one submitter pacing ``--interval`` seconds until ``--end-epoch``
  conc   : ``--threads`` long-lived submitter threads routing by current phase
  burst  : ``--count`` tasks fired simultaneously (barrier) at ``--at-epoch``

Every submission gets a deterministic Celery task id (``manual-...``), is
recorded in the shared ledger BEFORE publishing, and the writer waits for the
worker's result row, so "all manual tasks have results" is measured directly.
"""
from __future__ import annotations

import argparse
import json
import os
import statistics
import threading
import time
import uuid
from pathlib import Path

from drill import config
from drill.celery_app import RUN_ID, build_app
from drill.ledger import Ledger


class WriterStats:
    def __init__(self, role: str):
        self.role = role
        self.lock = threading.Lock()
        self.seq = 0
        self.submitted = 0
        self.done = 0
        self.failed = 0
        self.latencies: list[int] = []
        self.failures: list[dict] = []
        self.stop = threading.Event()

    def next_seq(self) -> int:
        with self.lock:
            self.seq += 1
            return self.seq

    def record_submit(self) -> None:
        with self.lock:
            self.submitted += 1

    def record_done(self, latency_ms: int | None) -> None:
        with self.lock:
            self.done += 1
            if latency_ms is not None:
                self.latencies.append(int(latency_ms))

    def record_failure(self, task_id: str, reason: str) -> None:
        with self.lock:
            self.failed += 1
            self.failures.append({"task_id": task_id, "reason": reason[:300]})

    def summary(self) -> dict:
        with self.lock:
            lat = sorted(self.latencies)
            p95 = lat[int(len(lat) * 0.95) - 1] if lat else None
            return {
                "role": self.role,
                "run_id": RUN_ID,
                "submitted": self.submitted,
                "done": self.done,
                "failed": self.failed,
                "latency_ms": {
                    "min": lat[0] if lat else None,
                    "median": int(statistics.median(lat)) if lat else None,
                    "p95": p95,
                    "max": lat[-1] if lat else None,
                },
                "failures": self.failures[-20:],
                "finished_at_ms": config.now_ms(),
            }


def _route_for_now(state: dict | None, forced: str | None) -> str:
    if forced in ("old", "new"):
        return forced
    if state:
        cut_epoch = int(state["t0"]) + int(state["cut_grid"]) * config.GRID_SECONDS
        return "old" if time.time() < cut_epoch else "new"
    return os.environ.get("DRILL_ROUTE", "old")


def submit_and_wait(stats: WriterStats, role_label: str, forced_route: str | None,
                    ledger: Ledger, apps: dict, state: dict | None,
                    timeout: float) -> None:
    seq = stats.next_seq()
    route = _route_for_now(state, forced_route)
    task_id = f"manual-{role_label}-{RUN_ID[-6:]}-{seq:05d}-{uuid.uuid4().hex[:8]}"
    submitted_ms = config.now_ms()
    kind = "fault-burst" if role_label == "burst" else "manual"
    try:
        ledger.insert_manual(task_id=task_id, seq=seq, role=role_label,
                             route=route, kind=kind, submitted_ms=submitted_ms)
        stats.record_submit()
        app = apps[route]
        app.send_task(
            config.TASK_MANUAL,
            args=(seq, role_label, route, submitted_ms, kind),
            task_id=task_id,
            headers={"drill_manual": True, "drill_role": role_label,
                     "drill_route": route},
            retries=0,
        )
    except Exception as exc:  # noqa: BLE001
        ledger.fail_manual(task_id, f"submit: {exc!r}")
        stats.record_failure(task_id, f"submit failed: {exc!r}")
        return

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if stats.stop.is_set():
            break
        row = ledger.get_manual(task_id)
        if row is not None and row["status"] in ("done", "error"):
            if row["status"] == "done":
                stats.record_done(row.get("latency_ms"))
            else:
                stats.record_failure(task_id, f"worker error: {row.get('error','')}")
            return
        time.sleep(0.2)
    stats.record_failure(task_id, f"result timeout after {timeout}s")
    ledger.fail_manual(task_id, "writer result timeout")


def run_steady(args, stats: WriterStats) -> None:
    ledger = Ledger()
    role = args.role if args.role in ("old", "new") else "old"
    apps = {role: build_app(role)}
    state = _safe_state()
    while not stats.stop.is_set():
        if time.time() >= args.end_epoch:
            break
        if args.count and stats.submitted >= args.count:
            break
        submit_and_wait(stats, args.role, role, ledger, apps, state, args.timeout)
        if args.interval > 0:
            time.sleep(args.interval)
    ledger.close()


def run_conc(args, stats: WriterStats) -> None:
    state = _safe_state()
    threads = []

    def worker() -> None:
        ledger = Ledger()
        apps = {"old": build_app("old"), "new": build_app("new")}
        try:
            while not stats.stop.is_set():
                if time.time() >= args.end_epoch:
                    break
                if args.max_total and stats.submitted >= args.max_total:
                    break
                submit_and_wait(stats, "conc", None, ledger, apps, state, args.timeout)
                if args.interval > 0:
                    time.sleep(args.interval)
        finally:
            ledger.close()

    for _ in range(args.threads):
        thread = threading.Thread(target=worker, daemon=True)
        thread.start()
        threads.append(thread)
    for thread in threads:
        thread.join()


def run_burst(args, stats: WriterStats) -> None:
    if args.at_epoch:
        while time.time() < args.at_epoch and not stats.stop.is_set():
            time.sleep(0.02)
    state = _safe_state()
    barrier = threading.Barrier(args.count)

    def one() -> None:
        # Each concurrent writer thread owns its SQLite connection and Celery
        # app instance (sqlite3 connections are thread-affine by default).
        thread_ledger = Ledger()
        thread_apps = {"old": build_app("old"), "new": build_app("new")}
        try:
            barrier.wait()
            submit_and_wait(stats, "burst", "old", thread_ledger,
                            thread_apps, state, args.timeout)
        finally:
            thread_ledger.close()

    threads = [threading.Thread(target=one, daemon=True) for _ in range(args.count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=args.timeout + 15)


def _safe_state() -> dict | None:
    try:
        return config.load_state()
    except Exception:
        return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--role", default="old",
                        choices=["old", "new", "conc", "burst"])
    parser.add_argument("--interval", type=float, default=2.0)
    parser.add_argument("--threads", type=int, default=3)
    parser.add_argument("--count", type=int, default=16)
    parser.add_argument("--max-total", type=int, default=0)
    parser.add_argument("--start-epoch", type=float, default=0.0)
    parser.add_argument("--end-epoch", type=float, default=0.0)
    parser.add_argument("--at-epoch", type=float, default=0.0)
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--summary", default="")
    args = parser.parse_args()

    if not args.end_epoch:
        args.end_epoch = time.time() + 120
    if args.start_epoch and time.time() < args.start_epoch:
        time.sleep(max(0.0, args.start_epoch - time.time()))

    stats = WriterStats(args.role)
    signal = threading.Event()

    def _handle(signum, frame):  # noqa: ANN001
        stats.stop.set()
        signal.set()

    import signal as signal_mod
    signal_mod.signal(signal_mod.SIGTERM, _handle)
    signal_mod.signal(signal_mod.SIGINT, _handle)

    started = time.time()
    if args.role == "burst":
        run_burst(args, stats)
    elif args.role == "conc":
        run_conc(args, stats)
    else:
        run_steady(args, stats)

    summary = stats.summary()
    summary["wall_seconds"] = round(time.time() - started, 2)
    summary_path = Path(args.summary or (
        config.runtime_dir() / f"writer-{args.role}-{os.getpid()}.json"))
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2),
                            encoding="utf-8")
    print(f"WRITER_SUMMARY role={args.role} submitted={summary['submitted']} "
          f"done={summary['done']} failed={summary['failed']} "
          f"median_ms={summary['latency_ms']['median']} "
          f"max_ms={summary['latency_ms']['max']} summary={summary_path}",
          flush=True)
    return 0 if stats.failed == 0 and stats.submitted > 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
