"""Subprocess helpers used by the drill to build real lock/snapshot timing.

* ``reader`` opens one database, starts an explicit read transaction, records
  the snapshot value it sees, and stays alive until a ``release-<label>``
  control file appears.  Just before exit it re-reads the marker inside the
  *same* transaction, which is the old-snapshot observation.
* ``writer`` performs one idempotent-keyed business write.  With ``--barrier``
  it pauses after executing its DML but before COMMIT and waits for a
  ``proceed-<label>`` file, letting the orchestrator order the write start
  against the old reader's lifetime deterministically.

All observations are written as JSON evidence files under the evidence dir.
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
import time
import uuid
from pathlib import Path
from typing import Any

from .receipts import atomic_write_json, now_iso


def _evidence_path(evidence_dir: Path, name: str) -> Path:
    return evidence_dir / name


def _wait_for_file(path: Path, timeout: float, interval: float = 0.1) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return True
        time.sleep(interval)
    return path.exists()


def _marker_read(connection: sqlite3.Connection) -> dict[str, Any]:
    row = connection.execute(
        "SELECT value, gen FROM kv WHERE key = 'marker'"
    ).fetchone()
    if row is None:
        return {"value": None, "gen": None}
    return {"value": row[0], "gen": row[1]}


def _run_reader(args: argparse.Namespace) -> int:
    evidence_dir = Path(args.evidence_dir)
    evidence_dir.mkdir(parents=True, exist_ok=True)
    state_file = _evidence_path(evidence_dir, f"reader-{args.label}.json")
    release_file = _evidence_path(evidence_dir, f"release-{args.label}")
    if release_file.exists():
        release_file.unlink()

    connection = sqlite3.connect(
        str(args.db), timeout=max(0.0, args.busy_timeout_ms / 1000.0),
        isolation_level=None,
    )
    state: dict[str, Any] = {
        "kind": "snapshot-reader",
        "label": args.label,
        "db": str(Path(args.db).resolve()),
        "pid": os.getpid(),
        "started_at": now_iso(),
        "phase": "holding",
    }
    try:
        connection.execute("BEGIN")
        initial = _marker_read(connection)
        state["initial_read"] = initial
        atomic_write_json(state_file, state)
        print(json.dumps({"event": "reader_ready", "label": args.label,
                          "initial_read": initial, "pid": os.getpid()}), flush=True)

        released = _wait_for_file(release_file, args.hold_timeout)
        final_reread = _marker_read(connection)
        state["final_reread"] = final_reread
        state["released_at"] = now_iso()
        state["phase"] = "released" if released else "timeout"
        atomic_write_json(state_file, state)
        try:
            connection.rollback()
        except sqlite3.Error:
            pass
        print(json.dumps({"event": "reader_exit", "label": args.label,
                          "final_reread": final_reread, "released": released}),
              flush=True)
        return 0 if released else 5
    except sqlite3.Error as exc:
        state["phase"] = "error"
        state["error"] = f"{type(exc).__name__}: {exc}"
        state["error_at"] = now_iso()
        atomic_write_json(state_file, state)
        print(json.dumps({"event": "reader_error", "label": args.label,
                          "error": state["error"]}), file=sys.stderr, flush=True)
        return 4
    finally:
        connection.close()


def _run_writer(args: argparse.Namespace) -> int:
    evidence_dir = Path(args.evidence_dir)
    evidence_dir.mkdir(parents=True, exist_ok=True)
    final_file = _evidence_path(evidence_dir, f"writer-{args.label}.json")
    barrier_file = _evidence_path(evidence_dir, f"writer-{args.label}.barrier")
    proceed_file = _evidence_path(evidence_dir, f"proceed-{args.label}")
    for stale in (barrier_file, proceed_file):
        if stale.exists():
            stale.unlink()

    observation: dict[str, Any] = {
        "kind": "independent-writer",
        "label": args.label,
        "db": str(Path(args.db).resolve()),
        "pid": os.getpid(),
        "write_id": args.write_id,
        "gen": args.gen,
        "value": args.value,
        "started_at": now_iso(),
        "phase": "running",
    }
    started = time.perf_counter()
    connection = sqlite3.connect(
        str(args.db), timeout=max(0.0, args.busy_timeout_ms / 1000.0),
        isolation_level=None,
    )
    try:
        connection.execute("BEGIN")
        connection.execute(
            "INSERT INTO write_log(write_id, site, seq, note, run_id, committed_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (args.write_id, args.site or args.label, args.seq, args.note,
             args.run_id, now_iso()),
        )
        connection.execute(
            "UPDATE kv SET value = ?, gen = ? WHERE key = 'marker'",
            (args.value, args.gen),
        )

        if args.barrier:
            barrier = {
                "stage": "before_commit",
                "label": args.label,
                "write_id": args.write_id,
                "pid": os.getpid(),
                "at": now_iso(),
                "transaction_open": connection.in_transaction,
            }
            atomic_write_json(barrier_file, barrier)
            print(json.dumps({"event": "writer_at_barrier", "label": args.label,
                              "write_id": args.write_id}), flush=True)
            if not _wait_for_file(proceed_file, args.barrier_timeout):
                raise TimeoutError(f"proceed file {proceed_file} not seen")

        commit_started = time.perf_counter()
        connection.execute("COMMIT")
        commit_ms = (time.perf_counter() - commit_started) * 1000.0
        total_ms = (time.perf_counter() - started) * 1000.0

        marker = _marker_read(connection)
        row_count = connection.execute(
            "SELECT COUNT(*) FROM write_log WHERE write_id = ?", (args.write_id,)
        ).fetchone()[0]
        observation.update(
            phase="committed",
            committed_at=now_iso(),
            commit_ms=round(commit_ms, 3),
            total_ms=round(total_ms, 3),
            readback={"marker": marker, "write_id_row_count": row_count},
        )
        atomic_write_json(final_file, observation)
        print(json.dumps({"event": "writer_committed", "label": args.label,
                          "write_id": args.write_id, "readback": observation["readback"],
                          "commit_ms": observation["commit_ms"]}), flush=True)
        return 0
    except (sqlite3.Error, TimeoutError) as exc:
        observation.update(phase="error",
                           error=f"{type(exc).__name__}: {exc}",
                           error_at=now_iso())
        atomic_write_json(final_file, observation)
        print(json.dumps({"event": "writer_error", "label": args.label,
                          "error": observation["error"]}), file=sys.stderr, flush=True)
        try:
            connection.rollback()
        except sqlite3.Error:
            pass
        return 4
    finally:
        connection.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="field_wal.children")
    sub = parser.add_subparsers(dest="role", required=True)

    reader = sub.add_parser("reader", help="hold an open read snapshot")
    reader.add_argument("--db", required=True)
    reader.add_argument("--label", required=True)
    reader.add_argument("--evidence-dir", required=True)
    reader.add_argument("--hold-timeout", type=float, default=120.0)
    reader.add_argument("--busy-timeout-ms", type=int, default=5000)
    reader.set_defaults(func=_run_reader)

    writer = sub.add_parser("writer", help="perform one independent write")
    writer.add_argument("--db", required=True)
    writer.add_argument("--label", required=True)
    writer.add_argument("--evidence-dir", required=True)
    writer.add_argument("--write-id", required=True)
    writer.add_argument("--gen", type=int, required=True)
    writer.add_argument("--value", default=None)
    writer.add_argument("--site", default=None)
    writer.add_argument("--seq", type=int, default=1)
    writer.add_argument("--note", default=None)
    writer.add_argument("--run-id", default=None)
    writer.add_argument("--busy-timeout-ms", type=int, default=15000)
    writer.add_argument("--barrier", action="store_true")
    writer.add_argument("--barrier-timeout", type=float, default=30.0)
    writer.set_defaults(func=_run_writer)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.role == "writer":
        if args.value is None:
            args.value = f"gen-{args.gen}"
        if args.run_id is None:
            args.run_id = uuid.uuid4().hex[:12]
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
