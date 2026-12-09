"""Replica outage during writes: primary keeps accepting, WAL repairs gap."""

from leaderboard.scripts import REMOVE as REMOVE_SRC
from leaderboard.scripts import UPSERT as UPSERT_SRC


class _BoomScript:
    """Stand-in for a registered Lua script that raises on execution."""

    def __init__(self, script):
        self._script = script

    def __call__(self, keys=None, args=None, client=None):
        raise ConnectionError("simulated replica outage")


class FailingReplica:
    """A store proxy that fails script registration while marked down."""

    def __init__(self, inner):
        self._inner = inner
        self.down = False

    def __getattr__(self, name):
        if self.down and name == "register_script":
            return lambda text: _BoomScript(text)
        if self.down and name in ("evalsha", "eval"):
            def raise_lua(*a, **k):
                raise ConnectionError("simulated replica outage")
            return raise_lua
        return getattr(self._inner, name)


def test_write_succeeds_when_replica_is_down_then_replay_converges(manager):
    failing = FailingReplica(manager.new_store)
    lb = manager.leaderboard
    lb.replica = failing
    # Scripts were registered against the healthy client at build time; swap in
    # failing scripts so the dual-write error path is actually exercised.
    lb._replica_upsert = _BoomScript(UPSERT_SRC)
    lb._replica_remove = _BoomScript(REMOVE_SRC)
    failing.down = True

    # Caller writes never fail; primary stays authoritative.
    for i in range(10):
        lb.add_score(f"m{i}", i)
    assert lb.primary.zcard(lb._key(1, "rank")) == 10
    assert len(lb.pending_replays) > 0

    failing.down = False
    # Rebind replica scripts against the healthy inner client.
    from leaderboard.scripts import REMOVE, UPSERT
    lb._replica_upsert = manager.new_store.register_script(UPSERT)
    lb._replica_remove = manager.new_store.register_script(REMOVE)

    applied = manager.reconcile(max_entries=100)
    assert applied == 10
    assert manager.backlog() == 0

    primary_order = lb.primary.zrange(lb._key(1, "rank"), 0, -1)
    replica_order = manager.new_store.zrange(lb._key(1, "rank"), 0, -1)
    assert primary_order == replica_order
    assert len(replica_order) == 10


def test_replay_is_idempotent(manager):
    lb = manager.leaderboard
    for i in range(5):
        lb.add_score(f"m{i}", i)
    first = manager.reconcile()
    # Replaying the whole stream again must not duplicate or corrupt rows.
    manager._replay_cursor = "0-0"
    manager.reconcile()
    rows = manager.new_store.zrange(lb._key(1, "rank"), 0, -1)
    assert len(rows) == 5
    assert first == 5


def test_idempotent_op_id_makes_retries_safe(manager):
    lb = manager.leaderboard
    lb.add_score("a", 10, op_id="fixed-op")
    lb.add_score("a", 10, op_id="fixed-op")  # duplicate retried op
    assert lb.primary.hget(lb._key(1, "score"), "a") == "10"
    assert lb.primary.zcard(lb._key(1, "rank")) == 1
