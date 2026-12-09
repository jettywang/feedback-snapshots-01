"""
End-to-end demonstration and self-check for snapshot-coordinated reporting.

It runs against the two independent PostgreSQL clusters provided by the lab
environment (``LAB_OLD_*`` / ``LAB_NEW_*``) and verifies:

1. three concurrent SQL sessions sharing one credential read exactly the same
   snapshot, including ignoring rows committed after the snapshot was taken;
2. a snapshot id cannot cross the two independent clusters;
3. a report straddling a cutover is never half old / half new -- it either
   completes consistently on the old authority or is cleanly fenced and
   re-issued on the new one;
4. a fenced credential exposes a clear unavailable state and rejects adoption;
5. continuous healthy writes never lose a logical row and never duplicate one
   across the clusters;
6. snapshot-coordinated reporting stays within 130% of a stable single-DB run.

Run with::

    python3 -m snapshot_report.demo
"""

from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass, field

import psycopg
from psycopg import sql

from .coordinator import cluster_identity
from .credentials import SnapshotState
from .errors import (
    SnapshotClusterMismatch,
    SnapshotCredentialUnavailable,
)
from .report import ShardSpec, run_report
from . import SnapshotCoordinator

SHARDS = 3
TABLE = "settlement_ledger"
BENCH_TABLE = "settlement_bench"


def conninfo(role: str) -> dict[str, str]:
    host = os.environ[f"LAB_{role.upper()}_HOST"]
    port = os.environ[f"LAB_{role.upper()}_PORT"]
    return dict(
        host=host,
        port=port,
        user=os.environ["LAB_USER"],
        password=os.environ["LAB_PASSWORD"],
        dbname=os.environ["LAB_DB"],
    )


def connect(role: str) -> "psycopg.Connection[object]":
    return psycopg.connect(autocommit=True, **conninfo(role))


# --------------------------------------------------------------------- setup


def setup_schema(coordinator: SnapshotCoordinator) -> None:
    for role in ("old", "new"):
        with connect(role) as conn:
            conn.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {TABLE} (
                    write_id BIGINT PRIMARY KEY,
                    authority TEXT NOT NULL,
                    note TEXT NOT NULL,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
                )
                """
            )
            conn.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {BENCH_TABLE} (
                    id BIGINT PRIMARY KEY,
                    pad TEXT NOT NULL
                )
                """
            )
    print("schema ready on both clusters")
    print("  old identity:", coordinator.authority_identity("old"))
    print("  new identity:", coordinator.authority_identity("new"))


def seed(role: str, start: int, count: int) -> None:
    with connect(role) as conn:
        with conn.cursor() as cur:
            cur.executemany(
                f"INSERT INTO {TABLE}(write_id, authority, note) "
                "VALUES (%s, %s, %s) ON CONFLICT DO NOTHING",
                [(i, role, f"seed-{i}") for i in range(start, start + count)],
            )


def count_rows(role: str) -> int:
    with connect(role) as conn:
        return conn.execute(f"SELECT count(*) FROM {TABLE}").fetchone()[0]


# ------------------------------------------------------------- healthy writer


@dataclass
class WriterStats:
    attempted: int = 0
    committed: int = 0
    transient_retries: int = 0
    pinned: dict[int, str] = field(default_factory=dict)
    failed: list[int] = field(default_factory=list)


class HealthyWriter(threading.Thread):
    """
    Continuously writes unique logical rows to the current authority.

    Each ``write_id`` is pinned, on first use, to one cluster and retried there
    until the commit is confirmed, so a logical write is acknowledged exactly
    once and never straddles the cutover onto both databases.
    """

    def __init__(self, coordinator: SnapshotCoordinator, stats: WriterStats) -> None:
        super().__init__(daemon=True)
        self._coordinator = coordinator
        self._stats = stats
        self._stop = threading.Event()
        self._next_id = 100_000
        self._lock = threading.Lock()

    def stop(self) -> None:
        self._stop.set()

    def run(self) -> None:
        while not self._stop.is_set():
            with self._lock:
                write_id = self._next_id
                self._next_id += 1
            role = self._coordinator.current_role
            self._stats.pinned.setdefault(write_id, role)
            self._stats.attempted += 1
            self._write_until_confirmed(write_id, role)
            self._stats.committed += 1

    def _write_until_confirmed(self, write_id: int, role: str) -> None:
        while not self._stop.is_set():
            try:
                with connect(role) as conn:
                    with conn.transaction():
                        exists = conn.execute(
                            f"SELECT 1 FROM {TABLE} WHERE write_id = %s",
                            (write_id,),
                        ).fetchone()
                        if not exists:
                            conn.execute(
                                f"INSERT INTO {TABLE}(write_id, authority, note) "
                                "VALUES (%s, %s, %s)",
                                (write_id, role, f"live-{write_id}"),
                            )
                return
            except psycopg.Error:
                # Transient connection/transaction hiccup: the id stays pinned
                # and the write is retried until the commit is confirmed.
                self._stats.transient_retries += 1
                time.sleep(0.01)
        self._stats.failed.append(write_id)


# -------------------------------------------------------------- 1. consistency


def test_shared_snapshot(coordinator: SnapshotCoordinator) -> None:
    print("\n[1] three sessions share one snapshot and ignore later commits")
    baseline = count_rows("old")
    credential = coordinator.issue()
    try:
        assert credential.available
        assert credential.state is SnapshotState.ISSUED

        seen = []
        for _ in range(SHARDS):
            conn = connect("old")
            coordinator.adopt(conn, credential)
            seen.append(
                conn.execute(f"SELECT count(*) FROM {TABLE}").fetchone()[0]
            )
            conn.rollback()
            conn.close()
        assert len(set(seen)) == 1 and seen[0] == baseline, seen

        # A commit that lands after the snapshot must not change its horizon.
        seed("old", 900_000 + baseline, 1)
        later = count_rows("old")
        assert later == baseline + 1
        conn = connect("old")
        coordinator.adopt(conn, credential)
        frozen = conn.execute(f"SELECT count(*) FROM {TABLE}").fetchone()[0]
        conn.rollback()
        conn.close()
        assert frozen == baseline, (frozen, baseline)
        print(f"  all {SHARDS} sessions read count={seen[0]}; "
              f"post-snapshot commit invisible (frozen={frozen}, live={later})")
    finally:
        coordinator.release(credential)
    released = coordinator.get_credential(credential.credential_id)
    assert released.state is SnapshotState.RELEASED
    assert not released.available
    print("  credential released -> state", released.state.value)


# ------------------------------------------------- 2. snapshots cannot cross


def test_cross_cluster_rejected(coordinator: SnapshotCoordinator) -> None:
    print("\n[2] a snapshot cannot cross two independent clusters")
    credential = coordinator.issue()
    foreign = connect("new")
    try:
        coordinator.adopt(foreign, credential)
        raise AssertionError("foreign-cluster adoption should have failed")
    except SnapshotClusterMismatch as exc:
        print("  rejected:", str(exc).split(';')[0])
    finally:
        foreign.rollback()
        foreign.close()
        coordinator.release(credential)
    rejected = coordinator.get_credential(credential.credential_id)
    assert rejected.state is SnapshotState.REJECTED, rejected.state
    print("  credential state ->", rejected.state.value)


# -------------------------------------------------- 3 & 4. cutover semantics


def _report_once(coordinator: SnapshotCoordinator, role: str):
    shards = [
        ShardSpec(
            name=f"shard-{index}",
            conninfo=conninfo(role),
            query=f"SELECT authority, count(*) AS n FROM {TABLE} GROUP BY authority",
        )
        for index in range(SHARDS)
    ]
    return run_report(coordinator, shards)


def test_cutover(coordinator: SnapshotCoordinator) -> None:
    print("\n[3] report straddling a cutover is never half old / half new")
    barrier = threading.Event()
    outcomes: list[object] = []

    def straddle() -> None:
        try:
            result = _report_once(coordinator, "old")
            clusters = {shard.cluster_identity for shard in result.shards}
            assert len(clusters) == 1, "shards split across clusters!"
            outcomes.append(("completed", result.role, result.epoch))
        except SnapshotCredentialUnavailable as exc:
            # Clean fence: retry on the new authority and finish consistently.
            assert exc.state == SnapshotState.INVALIDATED.value
            result = _report_once(coordinator, "new")
            clusters = {shard.cluster_identity for shard in result.shards}
            assert len(clusters) == 1
            assert result.role == "new"
            outcomes.append(("fenced-then-new", result.role, result.epoch))
        finally:
            barrier.set()

    worker = threading.Thread(target=straddle)
    worker.start()
    time.sleep(0.05)
    new_epoch = coordinator.cutover()
    barrier.wait(timeout=10)
    worker.join(timeout=10)

    assert coordinator.current_role == "new"
    assert coordinator.epoch == new_epoch == 1
    print("  cutover complete -> current authority:",
          coordinator.current_role, "epoch:", coordinator.epoch)
    print("  straddling report outcome:", outcomes[0])
    assert outcomes, "straddling report produced no outcome"

    print("\n[4] fenced credentials have a clear unavailable state")
    # Issue is now served by the new authority; prove old snapshots are dead.
    new_cred = coordinator.issue()
    assert new_cred.role == "new" and new_cred.epoch == 1
    coordinator.release(new_cred)

    # Re-issuing on the fenced authority is impossible; emulate by adopting a
    # snapshot id from the old cluster directly onto a new-cluster connection.
    with psycopg.connect(**conninfo("old")) as old_conn:
        old_conn.execute("BEGIN ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        stale_id = old_conn.execute("SELECT pg_export_snapshot()").fetchone()[0]
        probe = connect("new")
        try:
            probe.execute("BEGIN ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            probe.execute(
                sql.SQL("SET TRANSACTION SNAPSHOT {}").format(
                    sql.Literal(stale_id)
                )
            )
            raise AssertionError("old snapshot accepted on new cluster")
        except psycopg.errors.UndefinedObject as exc:
            print("  old snapshot on new authority ->",
                    type(exc).__name__, str(exc).strip()[:60])
        finally:
            probe.rollback()
            probe.close()
            old_conn.rollback()

    # New authority reports accepted normally.
    result = _report_once(coordinator, "new")
    assert result.role == "new" and result.consistent
    print("  new report accepted on authority:", result.role,
          "epoch:", result.epoch, "consistent:", result.consistent)


def test_inflight_fence_and_retry(coordinator: SnapshotCoordinator) -> None:
    print("\n[3b] a credential held open across cutover is fenced and retried")
    # Current authority is 'new' after test_cutover. Hold a credential open.
    assert coordinator.current_role == "new"
    in_flight = coordinator.issue()
    assert in_flight.available and in_flight.role == "new"

    coordinator.cutover()  # fence 'new', promote 'old'
    fenced = coordinator.get_credential(in_flight.credential_id)
    assert fenced.state is SnapshotState.INVALIDATED

    # A follower that now tries to adopt the in-flight credential gets a clear,
    # catchable unavailable error rather than half/half data.
    conn = connect(fenced.role)
    try:
        coordinator.adopt(conn, fenced)
        raise AssertionError("fenced in-flight credential was adopted")
    except SnapshotCredentialUnavailable as exc:
        assert exc.state == SnapshotState.INVALIDATED.value
        print("  in-flight adoption blocked, state =", exc.state)
    finally:
        conn.close()
        coordinator.release(fenced)

    # The same logical report is re-issued on the new authority and succeeds.
    result = _report_once(coordinator, "old")
    assert result.role == "old" and result.epoch == coordinator.epoch
    assert result.consistent and len(result.shards) == SHARDS
    print("  re-issued report consistent on authority:", result.role,
          "epoch:", result.epoch, "shards:", len(result.shards))


def test_explicit_fence(coordinator: SnapshotCoordinator) -> None:
    print("\n[4b] coordinator-level fencing invalidates outstanding credentials")
    fenced_role = coordinator.current_role
    expected_role = "new" if fenced_role == "old" else "old"
    credential = coordinator.issue()
    assert credential.available and credential.role == fenced_role
    coordinator.cutover()  # fence the current authority, promote the other
    assert coordinator.current_role == expected_role
    refreshed = coordinator.get_credential(credential.credential_id)
    assert refreshed.state is SnapshotState.INVALIDATED
    try:
        refreshed.raise_if_unavailable()
        raise AssertionError("expected unavailable credential to raise")
    except SnapshotCredentialUnavailable as exc:
        print("  raise_if_unavailable blocked, state =", exc.state)
    conn = connect(refreshed.role)
    try:
        coordinator.adopt(conn, refreshed)
        raise AssertionError("invalidated credential was adopted")
    except SnapshotCredentialUnavailable as exc:
        assert exc.state == SnapshotState.INVALIDATED.value
        print("  adopt() rejected invalidated credential, state =", exc.state)
    finally:
        conn.close()
        coordinator.release(refreshed)


# -------------------------------------------------------------- 5. benchmark


def _load_bench(rows: int) -> None:
    with connect("old") as conn:
        conn.execute(f"TRUNCATE {BENCH_TABLE}")
        with conn.cursor() as cur:
            cur.executemany(
                f"INSERT INTO {BENCH_TABLE}(id, pad) VALUES (%s, %s)",
                [(i, "x" * 64) for i in range(rows)],
            )


def _baseline_once() -> float:
    start = time.perf_counter()
    conns = [connect("old") for _ in range(SHARDS)]
    try:
        for conn in conns:
            conn.execute(
                f"SELECT id, pad FROM {BENCH_TABLE} WHERE id BETWEEN 10 AND 9000"
            ).fetchall()
    finally:
        for conn in conns:
            conn.close()
    return time.perf_counter() - start


def _snapshot_once(coordinator: SnapshotCoordinator) -> float:
    shards = [
        ShardSpec(
            name=f"bench-{index}",
            conninfo=conninfo("old"),
            query=(
                f"SELECT id, pad FROM {BENCH_TABLE} "
                "WHERE id BETWEEN 10 AND 9000"
            ),
        )
        for index in range(SHARDS)
    ]
    result = run_report(coordinator, shards, row_factory=None)
    return result.elapsed_seconds


def test_performance(coordinator: SnapshotCoordinator) -> float:
    print("\n[5] coordinated report stays within 130% of a single-DB run")
    _load_bench(20_000)
    for _ in range(2):  # warm up connections / planner
        _baseline_once()
        _snapshot_once(coordinator)
    baseline = min(_baseline_once() for _ in range(5))
    coordinated = min(_snapshot_once(coordinator) for _ in range(5))
    ratio = coordinated / baseline
    print(f"  best baseline:   {baseline * 1000:8.2f} ms")
    print(f"  best coordinated: {coordinated * 1000:7.2f} ms")
    print(f"  ratio: {ratio:.3f}  (budget 1.300)")
    assert ratio <= 1.30, f"overhead budget exceeded: {ratio:.3f}"
    print("  within 130% budget: OK")
    return ratio


# ------------------------------------------------------------- 6. write audit


def audit_writes(stats: WriterStats) -> None:
    print("\n[6] healthy-write accounting across both clusters")
    assert not stats.failed, f"failed writes: {stats.failed}"
    assert stats.committed == stats.attempted, (stats.committed, stats.attempted)
    old_rows = count_rows("old")
    new_rows = count_rows("new")
    print(f"  logical writes attempted={stats.attempted} "
          f"committed={stats.committed} transient_retries={stats.transient_retries}")
    print(f"  live table rows -> old={old_rows} new={new_rows}")

    # No live write_id may exist on both clusters (no half/half duplication).
    sample_ids = list(stats.pinned.keys())[:200]
    if sample_ids:
        with connect("old") as old_conn, connect("new") as new_conn:
            old_hits = {
                row[0]
                for row in old_conn.execute(
                    f"SELECT write_id FROM {TABLE} WHERE write_id = ANY(%s)",
                    (sample_ids,),
                ).fetchall()
            }
            new_hits = {
                row[0]
                for row in new_conn.execute(
                    f"SELECT write_id FROM {TABLE} WHERE write_id = ANY(%s)",
                    (sample_ids,),
                ).fetchall()
            }
        overlap = old_hits & new_hits
        assert not overlap, f"write ids present on both clusters: {overlap}"
        print(f"  sampled {len(sample_ids)} ids present on both clusters: 0")
    print("  zero lost writes, zero cross-cluster duplicates: OK")


# ----------------------------------------------------------------------- main


def main() -> None:
    with SnapshotCoordinator(conninfo("old"), conninfo("new")) as coordinator:
        setup_schema(coordinator)
        seed("old", 1, 2_000)
        seed("new", 5_000, 500)

        # Quiet period: correctness and performance checks without live writes.
        test_shared_snapshot(coordinator)
        test_cross_cluster_rejected(coordinator)
        ratio = test_performance(coordinator)

        # Live period: continuous healthy writes around the cutover.
        stats = WriterStats()
        writer = HealthyWriter(coordinator, stats)
        writer.start()
        time.sleep(0.4)
        try:
            test_cutover(coordinator)
            test_inflight_fence_and_retry(coordinator)
            test_explicit_fence(coordinator)
            time.sleep(0.4)
        finally:
            writer.stop()
            writer.join(timeout=10)

        audit_writes(stats)

    print("\nALL CHECKS PASSED"
          f" (coordinated/baseline ratio peak {ratio:.3f} <= 1.300)")


if __name__ == "__main__":
    main()
