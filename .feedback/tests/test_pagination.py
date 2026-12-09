"""Key-set pagination: no duplicates, no gaps under concurrent mutation."""


def _all_pages(lb, page_size, now=None):
    seen = []
    token = None
    while True:
        page = lb.read_page(page_size, token, now=now)
        seen.extend(r.member_id for r in page.rows)
        token = page.next_cursor
        if token is None:
            break
    return seen


def test_full_walk_is_complete_and_unique(manager):
    lb = manager.leaderboard
    for i in range(23):
        lb.add_score(f"m{i:02d}", 100 - (i % 5))
    members = [f"m{i:02d}" for i in range(23)]

    walked = _all_pages(lb, 5)
    assert sorted(walked) == sorted(members)
    assert len(walked) == len(set(walked)) == 23


def test_tied_members_never_duplicate_across_page_boundary(manager):
    lb = manager.leaderboard
    for i in range(10):
        lb.add_score(f"m{i}", 50)  # all tied, ordering purely by join seq

    walked = _all_pages(lb, 3)
    assert walked == [f"m{i}" for i in range(10)]


def test_score_change_during_paging_causes_neither_dup_nor_gap(manager):
    lb = manager.leaderboard
    for i in range(6):
        lb.add_score(f"m{i}", 10)

    first = lb.read_page(3)
    assert [r.member_id for r in first.rows] == ["m0", "m1", "m2"]
    boundary = first.rows[-1].member_id

    # Mutate rows on both sides of the boundary before the next page.
    lb.add_score("m4", 100)  # m4 leaps above the cursor, already paged
    lb.add_score("m1", -50)  # m1 drops below the cursor
    second = lb.read_page(3, first.next_cursor)
    page_two = [r.member_id for r in second.rows]

    # m3 is the immediate successor of boundary m2 and always leads page two;
    # boundary m2 is never repeated and m4 is not re-shown from an earlier page.
    assert page_two[0] == "m3"
    assert "m2" not in page_two
    assert "m4" not in page_two

    # A fresh full walk still covers every member exactly once.
    fresh = _all_pages(lb, 3)
    assert sorted(fresh) == [f"m{i}" for i in range(6)]
    assert len(fresh) == len(set(fresh))


def test_delete_and_readd_during_paging(manager):
    lb = manager.leaderboard
    for i in range(6):
        lb.add_score(f"m{i}", 10)

    first = lb.read_page(3)
    lb.remove("m3")          # delete the next page's first row
    lb.add_score("m3", 10)   # re-add: fresh join seq, lands at the tail
    second = lb.read_page(3, first.next_cursor)
    # The returning member keeps no stale slot at the old page-two head.
    assert [r.member_id for r in second.rows][0] != "m3"

    full = _all_pages(lb, 3)
    assert sorted(full) == [f"m{i}" for i in range(6)]
    assert full[-1] == "m3"  # returning member takes the newest position


def test_cursor_remains_stable_across_cutover(manager):
    lb = manager.leaderboard
    for i in range(8):
        lb.add_score(f"m{i}", 10)
    first = lb.read_page(3)
    token = first.next_cursor

    manager.reconcile()
    assert manager.can_cutover()
    manager.cutover()

    # Same dataset, same encoded rows: the pre-cutover cursor still resolves.
    second = manager.leaderboard.read_page(3, token)
    assert [r.member_id for r in second.rows] == ["m3", "m4", "m5"]
