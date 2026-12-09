"""Zero-dependency integration runner for the lab Redis pair.

The lab image ships redis-py but no pip/pytest, so this module provides a tiny
assertion harness. It mirrors the pytest suite one-for-one and exits non-zero
on the first failure.
"""

import os
import sys
import time
import traceback
from pathlib import Path

import redis

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from leaderboard import encoding  # noqa: E402
from leaderboard.errors import CursorExpired, StaleGeneration  # noqa: E402
from leaderboard.manager import CutoverManager  # noqa: E402
from leaderboard.scripts import REMOVE as REMOVE_SRC  # noqa: E402
from leaderboard.scripts import UPSERT as UPSERT_SRC  # noqa: E402
from leaderboard.tokens import Cursor, encode_cursor  # noqa: E402

SECRET = b"lab-check-secret-please-rotate-0000000000"


class _BoomScript:
    def __init__(self, script):
        self._script = script

    def __call__(self, keys=None, args=None, client=None):
        raise ConnectionError("simulated replica outage")


class FailingReplica:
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


def _client(host_env, port_env):
    return redis.Redis(
        host=os.environ[host_env],
        port=int(os.environ[port_env]),
        decode_responses=True,
        socket_timeout=10,
    )


def _all_pages(lb, page_size, now=None):
    seen, token = [], None
    while True:
        page = lb.read_page(page_size, token, now=now)
        seen.extend(r.member_id for r in page.rows)
        token = page.next_cursor
        if token is None:
            return seen


CHECKS = []


def check(fn):
    CHECKS.append(fn)
    return fn


def _fresh():
    old = _client("LAB_OLD_HOST", "LAB_OLD_PORT")
    new = _client("LAB_NEW_HOST", "LAB_NEW_PORT")
    old.flushdb()
    new.flushdb()
    board = "b" + os.urandom(6).hex()
    manager = CutoverManager(old, new, board, SECRET, cursor_ttl=3600)
    return old, new, manager


@check
def ties_keep_join_order_and_match_on_both_stores():
    old, new, mgr = _fresh()
    lb = mgr.leaderboard
    for member, delta in [("a", 10), ("b", 10), ("c", 10), ("d", 5)]:
        lb.add_score(member, delta)
    got = [(r.member_id, r.score, r.join_seq) for r in lb.read_page(100).rows]
    assert got == [("a", 10, 1), ("b", 10, 2), ("c", 10, 3), ("d", 5, 4)]
    old_rows = old.zrange(lb._key(1, "rank"), 0, -1)
    new_rows = new.zrange(lb._key(1, "rank"), 0, -1)
    assert old_rows == new_rows
    assert [encoding.decode_member(r)[0] for r in old_rows] == ["a", "b", "c", "d"]


@check
def order_independent_of_reinsertion_order():
    _, _, mgr = _fresh()
    lb = mgr.leaderboard
    lb.add_score("a", 10)
    lb.add_score("b", 10)
    lb.remove("a")
    lb.add_score("a", 10)
    rows = [(r.member_id, r.join_seq) for r in lb.read_page(100).rows]
    assert [m for m, _ in rows] == ["b", "a"]
    assert rows[1][1] == 3


@check
def increment_preserves_total_order():
    _, _, mgr = _fresh()
    lb = mgr.leaderboard
    for member, score in [("a", 10), ("b", 20), ("c", 20)]:
        lb.set_score(member, score)
    lb.add_score("a", 15)
    got = [(r.member_id, r.score) for r in lb.read_page(100).rows]
    assert got == [("a", 25), ("b", 20), ("c", 20)]


@check
def negative_scores_sort_last():
    _, _, mgr = _fresh()
    lb = mgr.leaderboard
    lb.add_score("a", -3)
    lb.add_score("b", 0)
    lb.add_score("c", 7)
    assert [r.member_id for r in lb.read_page(100).rows] == ["c", "b", "a"]


@check
def dual_write_on_both_stores():
    old, new, mgr = _fresh()
    lb = mgr.leaderboard
    for i in range(25):
        lb.add_score(f"m{i:02d}", i)
    for store in (old, new):
        assert store.zcard(lb._key(1, "rank")) == 25
        assert store.hlen(lb._key(1, "score")) == 25
    assert mgr.backlog() == 0


@check
def full_walk_complete_and_unique():
    _, _, mgr = _fresh()
    lb = mgr.leaderboard
    for i in range(23):
        lb.add_score(f"m{i:02d}", 100 - (i % 5))
    walked = _all_pages(lb, 5)
    assert sorted(walked) == sorted(f"m{i:02d}" for i in range(23))
    assert len(walked) == len(set(walked)) == 23


@check
def tied_members_no_duplicate_across_boundary():
    _, _, mgr = _fresh()
    lb = mgr.leaderboard
    for i in range(10):
        lb.add_score(f"m{i}", 50)
    assert _all_pages(lb, 3) == [f"m{i}" for i in range(10)]


@check
def mutation_during_paging_no_dup_no_gap():
    _, _, mgr = _fresh()
    lb = mgr.leaderboard
    for i in range(6):
        lb.add_score(f"m{i}", 10)
    first = lb.read_page(3)
    assert [r.member_id for r in first.rows] == ["m0", "m1", "m2"]
    lb.add_score("m4", 100)
    lb.add_score("m1", -50)
    second = lb.read_page(3, first.next_cursor)
    page_two = [r.member_id for r in second.rows]
    # m3 is the immediate successor of boundary m2 and must always appear;
    # boundary rows m2 is never repeated. m4 moved above the cursor (already
    # paged) so it is not re-shown; m1 dropped below the cursor and may surface
    # later, but never on top of its earlier row.
    assert page_two[0] == "m3"
    assert "m2" not in page_two
    assert "m4" not in page_two
    fresh = _all_pages(lb, 3)
    assert sorted(fresh) == [f"m{i}" for i in range(6)]
    assert len(fresh) == len(set(fresh))


@check
def delete_readd_during_paging():
    _, _, mgr = _fresh()
    lb = mgr.leaderboard
    for i in range(6):
        lb.add_score(f"m{i}", 10)
    first = lb.read_page(3)
    lb.remove("m3")
    lb.add_score("m3", 10)
    second = lb.read_page(3, first.next_cursor)
    # The re-added m3 keeps no stale slot at its old position (page-two head);
    # it now carries the newest join sequence.
    assert [r.member_id for r in second.rows][0] != "m3"
    full = _all_pages(lb, 3)
    assert sorted(full) == [f"m{i}" for i in range(6)]
    assert full[-1] == "m3"


@check
def cursor_stable_across_cutover():
    _, _, mgr = _fresh()
    lb = mgr.leaderboard
    for i in range(8):
        lb.add_score(f"m{i}", 10)
    token = lb.read_page(3).next_cursor
    mgr.reconcile()
    assert mgr.can_cutover()
    mgr.cutover()
    second = mgr.leaderboard.read_page(3, token)
    assert [r.member_id for r in second.rows] == ["m3", "m4", "m5"]


@check
def cutover_refused_with_backlog():
    _, _, mgr = _fresh()
    lb = mgr.leaderboard
    lb.add_score("a", 1)
    lb.replica.xtrim(lb._key(1, "wal"), maxlen=0)
    assert mgr.backlog() >= 1
    try:
        mgr.cutover()
    except StaleGeneration:
        pass
    else:
        raise AssertionError("cutover allowed at non-zero backlog")


@check
def cutover_swaps_primary_and_keeps_data():
    old, new, mgr = _fresh()
    lb = mgr.leaderboard
    for i in range(5):
        lb.add_score(f"m{i}", i)
    mgr.reconcile()
    gen = mgr.cutover()
    assert gen.number == 1
    assert mgr.leaderboard.primary is new
    assert mgr.leaderboard.count() == 5
    mgr.leaderboard.add_score("m9", 9)
    assert new.hget(lb._key(1, "score"), "m9") == "9"


@check
def expired_cursor_raises_explicit_status():
    _, _, mgr = _fresh()
    lb = mgr.leaderboard
    lb.add_score("a", 1)
    member = lb.primary.zrange(lb._key(1, "rank"), 0, 0)[0]
    stale = Cursor(1, member, 1_000_000_000, 10)
    token = encode_cursor(stale, lb.secret)
    try:
        lb.read_page(10, token, now=2_000_000_000)
    except CursorExpired as info:
        assert info.token_generation == 1
    else:
        raise AssertionError("expired cursor was accepted")


@check
def forged_cursor_rejected():
    _, _, mgr = _fresh()
    lb = mgr.leaderboard
    lb.add_score("a", 1)
    try:
        lb.read_page(10, "not-a-real-token")
    except CursorExpired:
        pass
    else:
        raise AssertionError("forged cursor accepted")


@check
def retired_store_legacy_cursor_expires():
    _, _, mgr = _fresh()
    lb = mgr.leaderboard
    for i in range(6):
        lb.add_score(f"m{i}", 10)
    token = lb.read_page(3).next_cursor
    mgr.reconcile()
    mgr.cutover()
    mgr.retire_old_store()
    try:
        mgr.leaderboard.read_page(3, token)
    except CursorExpired:
        pass
    else:
        raise AssertionError("legacy cursor survived store retirement")


@check
def replica_outage_then_replay_converges():
    old, new, mgr = _fresh()
    failing = FailingReplica(new)
    lb = mgr.leaderboard
    lb.replica = failing
    lb._replica_upsert = _BoomScript(UPSERT_SRC)
    lb._replica_remove = _BoomScript(REMOVE_SRC)
    failing.down = True
    for i in range(10):
        lb.add_score(f"m{i}", i)
    assert lb.primary.zcard(lb._key(1, "rank")) == 10
    assert len(lb.pending_replays) > 0
    failing.down = False
    from leaderboard.scripts import REMOVE, UPSERT
    lb._replica_upsert = new.register_script(UPSERT)
    lb._replica_remove = new.register_script(REMOVE)
    applied = mgr.reconcile(max_entries=100)
    assert applied == 10
    assert mgr.backlog() == 0
    assert old.zrange(lb._key(1, "rank"), 0, -1) == new.zrange(
        lb._key(1, "rank"), 0, -1
    )


@check
def replay_is_idempotent():
    _, _, mgr = _fresh()
    lb = mgr.leaderboard
    for i in range(5):
        lb.add_score(f"m{i}", i)
    assert mgr.reconcile() == 5
    mgr._replay_cursor = "0-0"
    mgr.reconcile()
    assert len(new_rows := mgr.new_store.zrange(lb._key(1, "rank"), 0, -1)) == 5


@check
def idempotent_op_id_retries_safe():
    _, _, mgr = _fresh()
    lb = mgr.leaderboard
    lb.add_score("a", 10, op_id="fixed-op")
    lb.add_score("a", 10, op_id="fixed-op")
    assert lb.primary.hget(lb._key(1, "score"), "a") == "10"
    assert lb.primary.zcard(lb._key(1, "rank")) == 1


@check
def set_score_is_absolute_and_encoded_correctly():
    old, new, mgr = _fresh()
    lb = mgr.leaderboard
    lb.add_score("a", 100)
    assert lb.set_score("a", 42) == 42
    assert lb.primary.hget(lb._key(1, "score"), "a") == "42"
    # Absolute assignment must land on both stores with the same encoding.
    mgr.reconcile()
    assert old.hget(lb._key(1, "enc"), "a") == new.hget(lb._key(1, "enc"), "a")


@check
def replica_seq_counter_tracks_primary_high_water_mark():
    old, new, mgr = _fresh()
    lb = mgr.leaderboard
    for i in range(5):
        lb.add_score(f"m{i}", i)
    mgr.reconcile()
    primary_seq = int(old.get(lb._key(1, "seq")))
    replica_seq = int(new.get(lb._key(1, "seq")))
    assert primary_seq == replica_seq == 5


@check
def reconcile_after_cutover_is_a_noop():
    _, _, mgr = _fresh()
    lb = mgr.leaderboard
    for i in range(4):
        lb.add_score(f"m{i}", i)
    mgr.reconcile()
    mgr.cutover()
    # Post-cutover replay must not run backwards or double-apply deltas.
    assert mgr.reconcile() == 0
    assert mgr.backlog() == 0
    assert mgr.leaderboard.count() == 4


def main():
    failures = 0
    for fn in CHECKS:
        try:
            fn()
        except Exception:  # noqa: BLE001
            failures += 1
            print(f"FAIL {fn.__name__}")
            traceback.print_exc()
        else:
            print(f"ok   {fn.__name__}")
    print(f"\n{len(CHECKS) - failures}/{len(CHECKS)} checks passed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
