"""End-to-end cutover drill with live writes and concurrent readers."""

import os
import sys
import threading
import time
from pathlib import Path

import redis

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from leaderboard.errors import CursorExpired  # noqa: E402
from leaderboard.manager import CutoverManager  # noqa: E402

SECRET = b"e2e-secret-please-rotate-00000000000000"
MEMBERS = 200
PAGE = 25


def client(host_env, port_env):
    return redis.Redis(
        host=os.environ[host_env],
        port=int(os.environ[port_env]),
        decode_responses=True,
        socket_timeout=10,
    )


def walk(lb, page_size):
    """One reader paging to the end; returns (seen, expired_flag)."""
    seen, token, expired = [], None, False
    while True:
        try:
            page = lb.read_page(page_size, token)
        except CursorExpired:
            return seen, True
        seen.extend(r.member_id for r in page.rows)
        token = page.next_cursor
        if token is None:
            return seen, False


def main():
    old, new = client("LAB_OLD_HOST", "LAB_OLD_PORT"), client(
        "LAB_NEW_HOST", "LAB_NEW_PORT"
    )
    old.flushdb()
    new.flushdb()
    mgr = CutoverManager(old, new, "e2e", SECRET, cursor_ttl=3600)
    lb = mgr.leaderboard

    for i in range(MEMBERS):
        lb.add_score(f"m{i:04d}", (i * 7) % 50)

    stop = threading.Event()
    write_failures = []
    writes = {"n": 0}

    def writer():
        # Continuous score churn against the current primary.
        i = 0
        while not stop.is_set():
            member = f"m{(i * 13) % MEMBERS:04d}"
            try:
                lb.add_score(member, 1 if i % 2 else -1, op_id=f"w{i}")
                writes["n"] += 1
            except Exception as exc:  # noqa: BLE001
                write_failures.append(repr(exc))
            i += 1
            time.sleep(0.0005)

    thread = threading.Thread(target=writer)
    thread.start()

    # A reader starts before the cutover and holds an old-epoch cursor.
    pre_first = lb.read_page(PAGE)
    pre_token = pre_first.next_cursor

    # Drain replication while writes continue, then cut over at zero backlog.
    deadline = time.time() + 20
    while time.time() < deadline:
        mgr.reconcile(max_entries=1000)
        if mgr.backlog() == 0:
            break
        time.sleep(0.05)
    mgr.reconcile(max_entries=1000)
    assert mgr.can_cutover(), "backlog never drained"
    mgr.cutover()
    lb = mgr.leaderboard

    # The pre-cutover cursor still resolves on its original epoch (legacy read).
    legacy_page = lb.read_page(PAGE, pre_token)
    assert len(legacy_page.rows) == PAGE
    print(f"legacy cursor after cutover -> {len(legacy_page.rows)} rows (readable)")

    # New readers on the promoted primary walk the whole board without dup/gap.
    seen, expired = walk(lb, PAGE)
    assert not expired
    assert len(seen) == len(set(seen)) == MEMBERS, (len(seen), len(set(seen)))
    print(f"new-epoch full walk: {len(seen)} unique members, no expiry")

    # Retire the old store: the held legacy cursor must now expire explicitly.
    mgr.retire_old_store()
    try:
        mgr.leaderboard.read_page(PAGE, pre_token)
        raise SystemExit("legacy cursor did not expire after retirement")
    except CursorExpired as exc:
        print(f"retired legacy cursor -> explicit expiry: {exc}")

    stop.set()
    thread.join()

    assert not write_failures, write_failures[:3]
    print(f"\ncontinuous writes during cutover: {writes['n']} succeeded, 0 failed")
    print("E2E OK")


if __name__ == "__main__":
    main()
