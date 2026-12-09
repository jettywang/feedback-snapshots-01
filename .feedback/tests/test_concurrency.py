"""Concurrent score churn must preserve the encoding/order invariant."""

import os
import sys
import threading
from pathlib import Path

import redis

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from leaderboard import encoding  # noqa: E402
from leaderboard.manager import CutoverManager  # noqa: E402

SECRET = b"concurrency-secret-please-rotate-00"


def _stores():
    old = redis.Redis(
        host=os.environ["LAB_OLD_HOST"], port=int(os.environ["LAB_OLD_PORT"]),
        decode_responses=True,
    )
    new = redis.Redis(
        host=os.environ["LAB_NEW_HOST"], port=int(os.environ["LAB_NEW_PORT"]),
        decode_responses=True,
    )
    old.flushdb()
    new.flushdb()
    return old, new, CutoverManager(old, new, "conc", SECRET)


def test_lua_encoding_matches_python_encoding():
    _, _, mgr = _stores()
    lb = mgr.leaderboard
    cases = [("u1", -7), ("u2", 0), ("u3", 123456), ("u4", -99999999999999)]
    for member, score in cases:
        lb.set_score(member, score)
        stored = lb.primary.hget(lb._key(1, "enc"), member)
        join_seq = int(lb.primary.hget(lb._key(1, "members"), member))
        expected = encoding.encode_member(member, score, join_seq)
        assert stored == expected, (stored, expected)


def test_concurrent_increments_never_corrupt_order_or_scores():
    _, _, mgr = _stores()
    lb = mgr.leaderboard
    members = [f"u{i:03d}" for i in range(40)]
    for member in members:
        lb.set_score(member, 1000)

    errors = []

    def worker(worker_id):
        try:
            for step in range(200):
                member = members[(worker_id * 7 + step) % len(members)]
                lb.add_score(member, 1 if step % 2 else -1, op_id=f"{worker_id}-{step}")
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not errors, errors[:3]

    # Every stored encoding must round-trip and agree with the score hash.
    rank_key = lb._key(1, "rank")
    encoded_rows = lb.primary.zrange(rank_key, 0, -1)
    assert len(encoded_rows) == len(members)
    for encoded in encoded_rows:
        member, score, join_seq = encoding.decode_member(encoded)
        assert int(lb.primary.hget(lb._key(1, "score"), member)) == score
        assert int(lb.primary.hget(lb._key(1, "members"), member)) == join_seq

    # The rank zset must already be in the exact encoded (desc) order.
    assert encoded_rows == sorted(encoded_rows)

    # Replica converges to the identical ordered set after WAL replay.
    mgr.reconcile(max_entries=10000)
    assert mgr.backlog() == 0
    assert lb.replica.zrange(rank_key, 0, -1) == encoded_rows
    print("concurrency OK")


if __name__ == "__main__":
    test_lua_encoding_matches_python_encoding()
    test_concurrent_increments_never_corrupt_order_or_scores()
