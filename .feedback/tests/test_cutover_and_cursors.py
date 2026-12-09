"""Cutover gating, explicit cursor expiry and zero-loss replay."""

import pytest

from leaderboard.errors import CursorExpired, StaleGeneration
from leaderboard.tokens import Cursor, encode_cursor


def test_cutover_refused_while_backlog(manager):
    lb = manager.leaderboard
    lb.add_score("a", 1)
    # Force an artificial WAL length gap on the replica view.
    lb.replica.xtrim(lb._key(1, "wal"), maxlen=0)
    assert manager.backlog() >= 1
    with pytest.raises(StaleGeneration):
        manager.cutover()


def test_cutover_swaps_primary_and_keeps_data(manager):
    lb = manager.leaderboard
    for i in range(5):
        lb.add_score(f"m{i}", i)
    manager.reconcile()
    gen = manager.cutover()
    assert gen.number == 1
    assert manager.leaderboard.primary is manager.new_store
    assert manager.leaderboard.count() == 5
    # Writes after cutover land on the new primary first.
    manager.leaderboard.add_score("m9", 9)
    assert manager.new_store.hget(lb._key(1, "score"), "m9") == "9"


def test_expired_cursor_raises_explicit_status(manager):
    lb = manager.leaderboard
    lb.add_score("a", 1)
    rank_key = lb._key(1, "rank")
    member = lb.primary.zrange(rank_key, 0, 0)[0]
    stale = Cursor(
        generation=1,
        last_member=member,
        issued_at=1_000_000_000,
        ttl_seconds=10,
    )
    token = encode_cursor(stale, lb.secret)
    with pytest.raises(CursorExpired) as info:
        lb.read_page(10, token, now=2_000_000_000)
    assert info.value.token_generation == 1


def test_forged_cursor_is_rejected_not_trusted(manager):
    lb = manager.leaderboard
    lb.add_score("a", 1)
    with pytest.raises(CursorExpired):
        lb.read_page(10, "not-a-real-token")


def test_retired_store_makes_legacy_cursor_expire(manager):
    lb = manager.leaderboard
    for i in range(6):
        lb.add_score(f"m{i}", 10)
    first = lb.read_page(3)
    token = first.next_cursor

    manager.reconcile()
    manager.cutover()
    manager.retire_old_store()

    # The cursor references a generation whose backing store was detached; the
    # client gets an explicit expiry rather than a silent reordered result.
    with pytest.raises(CursorExpired):
        manager.leaderboard.read_page(3, token)
