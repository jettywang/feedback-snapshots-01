"""Schema, connection factory and the workloads run by separate processes."""

from __future__ import annotations

import multiprocessing as mp
import os
import time
from typing import Any

import apsw

PAGE_SIZE = 4096
# The acceptance target for the recovered WAL size.
WAL_LIMIT_BYTES = 16 * 1024 * 1024
# Growth phase stops once the on-disk WAL clearly exceeds the limit.
GROWTH_TARGET_BYTES = 20 * 1024 * 1024

SCHEMA = """
CREATE TABLE IF NOT EXISTS ledger(
    id      INTEGER PRIMARY KEY,
    writer  INTEGER NOT NULL,
    seq     INTEGER NOT NULL,
    payload TEXT    NOT NULL,
    created REAL    NOT NULL
);
"""


def wal_path(db_path: str) -> str:
    return db_path + "-wal"


def wal_size(db_path: str) -> int:
    """Real on-disk WAL size in bytes (0 when absent or fully removed)."""
    path = wal_path(db_path)
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def open_connection(db_path: str, *, busy_timeout_ms: int = 10_000) -> apsw.Connection:
    conn = apsw.Connection(db_path)
    # Recover deterministically and avoid a surprise implicit checkpoint from
    # automatic behaviour while the harness is driving checkpoints explicitly.
    conn.set_busy_timeout(busy_timeout_ms)
    conn.pragma("journal_mode", "WAL")
    conn.pragma("synchronous", "FULL")
    conn.pragma("page_size", PAGE_SIZE)
    conn.pragma("wal_autocheckpoint", 0)
    return conn


def initialize_database(db_path: str) -> None:
    conn = open_connection(db_path)
    try:
        conn.execute(SCHEMA)
        # Anchor row so the long reader has a stable, non-empty snapshot.
        conn.execute(
            "INSERT OR IGNORE INTO ledger(id, writer, seq, payload, created)"
            " VALUES (0, 0, 0, 'anchor', ?)",
            (time.time(),),
        )
        conn.wal_checkpoint("main", apsw.SQLITE_CHECKPOINT_TRUNCATE)
    finally:
        conn.close()


class Snapshot:
    """Frozen view of the ledger captured by a report reader."""

    __slots__ = ("count", "checksum", "max_id")

    def __init__(self, count: int, checksum: int, max_id: int):
        self.count = count
        self.checksum = checksum
        self.max_id = max_id

    def as_dict(self) -> dict[str, int]:
        return {"count": self.count, "checksum": self.checksum, "max_id": self.max_id}

    def __eq__(self, other: Any) -> bool:
        if not isinstance(other, Snapshot):
            return NotImplemented
        return self.as_dict() == other.as_dict()

    def __repr__(self) -> str:
        return f"Snapshot({self.as_dict()})"


def read_snapshot(conn: apsw.Connection) -> Snapshot:
    row = conn.execute(
        "SELECT count(*), coalesce(sum(id * 1000003 + seq), 0), coalesce(max(id), 0)"
        " FROM ledger"
    ).fetchone()
    return Snapshot(int(row[0]), int(row[1]), int(row[2]))


def install_busy_instrument(conn: apsw.Connection, recorder: "metrics.BusyRecorder | None") -> None:
    """Record every lock wait while still honouring the configured timeout."""

    def handler(prior_calls: int) -> bool:
        if recorder is not None:
            recorder.note_invocation(prior_calls)
        # Defer to SQLite's own timeout policy: keep retrying until it gives up.
        return True

    conn.set_busy_handler(handler)


def writer_worker(
    db_path: str,
    writer_id: int,
    stop_event: Any,
    queue: Any,
    *,
    payload_bytes: int = 900,
    poll_interval: float = 0.002,
    passive_every: int = 250,
    run_checkpoints: bool = True,
) -> None:
    """Commit small rows until stop_event is set. Runs in its own process.

    A single designated writer (``run_checkpoints=True``) drives PASSIVE
    checkpoints on its own committing connection, mirroring where SQLite runs
    the WAL hook; letting every writer checkpoint would have them competing for
    the WAL lock and starving each other.  With a long reader this copies the
    still-valid frames into the database file but cannot reclaim the WAL; BUSY
    from a competing lock holder is counted, not fatal.
    """

    conn = open_connection(db_path)
    recorder = metrics.BusyRecorder()
    install_busy_instrument(conn, recorder)
    payload = "w" * payload_bytes
    seq = 0
    latencies: list[float] = []
    committed_ids: list[int] = []
    checkpoint_attempts = 0
    checkpoint_busy = 0
    checkpoint_frames = 0
    try:
        while not stop_event.is_set():
            seq += 1
            started = time.perf_counter()
            row_id = conn.execute(
                "INSERT INTO ledger(writer, seq, payload, created)"
                " VALUES (?, ?, ?, ?) RETURNING id",
                (writer_id, seq, payload, time.time()),
            ).fetchone()[0]
            # APSW is in autocommit mode, so the single INSERT above is already
            # one durable transaction by the time the row id is available.
            latencies.append((time.perf_counter() - started) * 1000.0)
            committed_ids.append(int(row_id))

            if run_checkpoints and passive_every and seq % passive_every == 0:
                checkpoint_attempts += 1
                try:
                    log_frames, ckpt_frames = conn.wal_checkpoint(
                        "main", apsw.SQLITE_CHECKPOINT_PASSIVE
                    )
                    checkpoint_frames += max(ckpt_frames, 0)
                except apsw.BusyError:
                    checkpoint_busy += 1

            if stop_event.wait(poll_interval):
                break
    finally:
        queue.put(
            {
                "kind": "writer_done",
                "writer": writer_id,
                "commits": len(committed_ids),
                "min_id": min(committed_ids) if committed_ids else None,
                "max_id": max(committed_ids) if committed_ids else None,
                "latency_ms": latencies,
                "busy": recorder.as_dict(),
                "checkpoints": {
                    "attempts": checkpoint_attempts,
                    "busy": checkpoint_busy,
                    "frames_checkpointed": checkpoint_frames,
                },
            }
        )
        conn.close()


def crash_writer(db_path: str, ready_event: Any, *, payload_bytes: int = 900) -> None:
    """Commit rows then terminate abruptly without closing the connection."""

    conn = open_connection(db_path)
    conn.set_busy_timeout(10_000)
    try:
        ids: list[int] = []
        for seq in range(1, 21):
            row_id = conn.execute(
                "INSERT INTO ledger(writer, seq, payload, created)"
                " VALUES (7, ?, ?, ?) RETURNING id",
                (seq, "c" * payload_bytes, time.time()),
            ).fetchone()[0]
            ids.append(int(row_id))
        # os._exit skips atexit/connection close, modelling a hard crash.
        ready_event.set()
        os._exit(0)
    finally:  # pragma: no cover - intentionally unreachable on the happy path
        pass


def lock_holder(db_path: str, held_event: Any, release_event: Any) -> None:
    """Hold a write (RESERVED->EXCLUSIVE) lock to force a BUSY checkpoint."""

    conn = open_connection(db_path)
    # Do not wait at all: the checkpoint is the party we want to see blocked.
    conn.set_busy_handler(lambda prior: False)
    conn.execute("BEGIN IMMEDIATE")
    conn.execute(
        "INSERT INTO ledger(writer, seq, payload, created) VALUES (8, 1, 'lock', ?)",
        (time.time(),),
    )
    held_event.set()
    release_event.wait(15)
    conn.execute("COMMIT")
    conn.close()


# Imported late to avoid a circular import at module evaluation time.
from . import metrics  # noqa: E402
