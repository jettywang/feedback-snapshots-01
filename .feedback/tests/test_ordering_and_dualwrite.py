"""Deterministic ordering and cross-store convergence."""

from leaderboard import encoding


def _rank(rows):
    return [(r.member_id, r.score, r.join_seq) for r in rows]


def test_ties_keep_join_order_and_match_on_both_stores(manager):
    lb = manager.leaderboard
    for member, delta in [("a", 10), ("b", 10), ("c", 10), ("d", 5)]:
        lb.add_score(member, delta)

    expected = [("a", 10, 1), ("b", 10, 2), ("c", 10, 3), ("d", 5, 4)]
    assert _rank(lb.read_page(100).rows) == expected

    old_rows = lb.primary.zrange(lb._key(1, "rank"), 0, -1)
    new_rows = lb.replica.zrange(lb._key(1, "rank"), 0, -1)
    assert old_rows == new_rows
    assert [encoding.decode_member(r)[0] for r in old_rows] == ["a", "b", "c", "d"]


def test_order_is_independent_of_reinsertion_order(manager):
    lb = manager.leaderboard
    lb.add_score("a", 10)
    lb.add_score("b", 10)
    lb.remove("a")
    lb.add_score("a", 10)  # re-add gets a fresh, larger join sequence

    rows = _rank(lb.read_page(100).rows)
    assert [r[0] for r in rows] == ["b", "a"]
    assert rows[1][2] == 3  # a's new sequence, not its original 1


def test_increment_preserves_total_order(manager):
    lb = manager.leaderboard
    for member, score in [("a", 10), ("b", 20), ("c", 20)]:
        lb.set_score(member, score)
    lb.add_score("a", 15)  # a jumps to 25, must lead without disturbing b/c tie

    rows = _rank(lb.read_page(100).rows)
    assert [(r[0], r[1]) for r in rows] == [("a", 25), ("b", 20), ("c", 20)]


def test_negative_scores_sort_last(manager):
    lb = manager.leaderboard
    lb.add_score("a", -3)
    lb.add_score("b", 0)
    lb.add_score("c", 7)
    assert [r.member_id for r in lb.read_page(100).rows] == ["c", "b", "a"]


def test_dual_write_commits_on_both_stores(manager, stores):
    old, new = stores
    lb = manager.leaderboard
    for i in range(25):
        lb.add_score(f"m{i:02d}", i)

    for store in (old, new):
        assert store.zcard(lb._key(1, "rank")) == 25
        assert store.hlen(lb._key(1, "score")) == 25
    assert manager.backlog() == 0
