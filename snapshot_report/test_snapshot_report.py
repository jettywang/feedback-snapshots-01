"""
State-machine unit tests that do not require a live PostgreSQL server.

The live, two-cluster end-to-end behaviour (real ``pg_export_snapshot`` /
``SET TRANSACTION SNAPSHOT``) is exercised by ``python -m snapshot_report.demo``
inside the lab. These tests use a tiny fake connection to pin down the
coordinator's lifecycle and fencing guarantees deterministically.
"""

from __future__ import annotations

import psycopg
import pytest

from snapshot_report import SnapshotCoordinator, SnapshotState, run_report, ShardSpec
from snapshot_report.errors import (
    SnapshotClusterMismatch,
    SnapshotCredentialUnavailable,
    SnapshotStale,
)


class FakeCursor:
    def __init__(self, conn):
        self.conn = conn

    def execute(self, query, params=None):
        self.conn.statements.append((query, params))
        return self

    def fetchall(self):
        return list(self.conn.rows)

    def fetchone(self):
        return self.conn.next_row

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeConn:
    def __init__(self, identity, *, fail_snapshot=False, autocommit=False):
        self.identity = identity
        self.autocommit = autocommit
        self.statements: list[tuple[str, object]] = []
        self.closed = False
        self.rolled_back = 0
        self.fail_snapshot = fail_snapshot
        self.rows = [{"v": 1}]
        self.next_row = None

    # coordinator.cluster_identity issues a SELECT ... pg_control_system().
    def execute(self, query, params=None):
        self.statements.append((query, params))
        if "pg_control_system" in query:
            self.next_row = (self.identity,)
        elif "pg_export_snapshot" in query:
            self.next_row = (f"snap-{self.identity}",)
        elif self.fail_snapshot and "SET TRANSACTION SNAPSHOT" in _render(query):
            raise psycopg.errors.UndefinedObject("snapshot does not exist")
        return self

    def fetchone(self):
        return self.next_row

    def cursor(self, row_factory=None):
        return FakeCursor(self)

    def rollback(self):
        self.rolled_back += 1

    def close(self):
        self.closed = True

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


def _render(statement):
    """Render a plain string or a psycopg.sql.Composed object to text."""
    if isinstance(statement, str):
        return statement
    try:
        return statement.as_string(None)
    except Exception:
        # Fallback that needs no adapter/connection context: join the rendered
        # leaves of the composed statement (the only composed SQL used here is
        # SET TRANSACTION SNAPSHOT '<literal>').
        return "".join(getattr(part, "_obj", str(part)) for part in statement)


@pytest.fixture
def coordinator(monkeypatch):
    made = []

    def fake_connect(**kwargs):
        conn = FakeConn(kwargs.get("_identity", "id-old"))
        made.append(conn)
        return conn

    coord = SnapshotCoordinator({"_identity": "id-old"}, {"_identity": "id-new"})
    monkeypatch.setattr(psycopg, "connect", fake_connect)
    coord.open()
    yield coord, made
    coord.close()


def test_open_probes_two_distinct_clusters(coordinator):
    coord, _ = coordinator
    assert coord.authority_identity("old") == "id-old"
    assert coord.authority_identity("new") == "id-new"
    assert coord.current_role == "old"
    assert coord.epoch == 0


def test_issue_and_adopt_shared_snapshot(coordinator):
    coord, made = coordinator
    credential = coord.issue()
    assert credential.state is SnapshotState.ISSUED
    assert credential.cluster_identity == "id-old"

    follower = FakeConn("id-old")
    coord.adopt(follower, credential)
    joined = " ".join(_render(query) for query, _ in follower.statements)
    assert "BEGIN ISOLATION LEVEL REPEATABLE READ" in joined
    assert "SET TRANSACTION SNAPSHOT" in joined
    assert "snap-id-old" in joined


def test_cross_cluster_adoption_is_rejected(coordinator):
    coord, _ = coordinator
    credential = coord.issue()
    foreign = FakeConn("id-new")
    with pytest.raises(SnapshotClusterMismatch):
        coord.adopt(foreign, credential)
    refreshed = coord.get_credential(credential.credential_id)
    assert refreshed.state is SnapshotState.REJECTED
    assert not refreshed.available


def test_release_is_terminal_and_idempotent(coordinator):
    coord, _ = coordinator
    credential = coord.issue()
    coord.release(credential)
    refreshed = coord.get_credential(credential.credential_id)
    assert refreshed.state is SnapshotState.RELEASED
    # Releasing again must not resurrect or error.
    coord.release(refreshed)
    assert coord.get_credential(credential.credential_id).state is (
        SnapshotState.RELEASED
    )


def test_cutover_fences_old_credentials(coordinator):
    coord, made = coordinator
    old_cred = coord.issue()
    new_epoch = coord.cutover()
    assert new_epoch == 1
    assert coord.current_role == "new"
    assert coord.get_credential(old_cred.credential_id).state is (
        SnapshotState.INVALIDATED
    )

    # Adopting the fenced credential fails with a clear unavailable state.
    follower = FakeConn("id-old")
    with pytest.raises(SnapshotCredentialUnavailable) as info:
        coord.adopt(follower, coord.get_credential(old_cred.credential_id))
    assert info.value.state == SnapshotState.INVALIDATED.value

    # New credentials come from the new authority and the new epoch.
    new_cred = coord.issue()
    assert new_cred.role == "new" and new_cred.epoch == 1
    assert new_cred.cluster_identity == "id-new"


def test_invalidated_state_never_returns_to_issued(coordinator):
    coord, _ = coordinator
    credential = coord.issue()
    coord.cutover()
    coord.release(credential)  # must not overwrite INVALIDATED
    assert coord.get_credential(credential.credential_id).state is (
        SnapshotState.INVALIDATED
    )


def test_stale_snapshot_marked_rejected(monkeypatch):
    coord = SnapshotCoordinator({"_identity": "id-old"}, {"_identity": "id-new"})
    leaders = []

    def connect(**kwargs):
        conn = FakeConn(kwargs["_identity"], fail_snapshot=True)
        leaders.append(conn)
        return conn

    monkeypatch.setattr(psycopg, "connect", connect)
    coord.open()
    credential = coord.issue()
    follower = FakeConn("id-old", fail_snapshot=True)
    with pytest.raises(SnapshotStale):
        coord.adopt(follower, credential)
    assert coord.get_credential(credential.credential_id).state is (
        SnapshotState.REJECTED
    )
    coord.close()


def test_run_report_adopts_before_querying(monkeypatch):
    coord = SnapshotCoordinator({"_identity": "id-old"}, {"_identity": "id-new"})
    created = []

    def connect(**kwargs):
        conn = FakeConn(kwargs.get("_identity", "id-old"))
        created.append((kwargs, conn))
        return conn

    monkeypatch.setattr(psycopg, "connect", connect)
    coord.open()
    shards = [
        ShardSpec(name=f"s{i}", conninfo={"_identity": "id-old"}, query="SELECT 1")
        for i in range(3)
    ]
    result = run_report(coord, shards, row_factory=None)
    assert result.consistent is True
    assert len(result.shards) == 3
    # Follower connections are exactly those that installed the snapshot.
    followers = [
        conn
        for _kwargs, conn in created
        if any("SET TRANSACTION SNAPSHOT" in _render(q) for q, _ in conn.statements)
    ]
    assert len(followers) == 3
    for conn in followers:
        text = [_render(query) for query, _ in conn.statements]
        snapshot_idx = next(
            index for index, query in enumerate(text)
            if "SET TRANSACTION SNAPSHOT" in query
        )
        query_idx = next(
            index for index, query in enumerate(text) if query == "SELECT 1"
        )
        assert snapshot_idx < query_idx
        assert conn.closed is True
    coord.close()
