"""P99 read-latency guard for the cutover-safe leaderboard.

Acceptance: the keyset read path's P99 stays within 125% of the healthy legacy
endpoint. The legacy endpoint is modeled faithfully as a one-round-trip, fully
decoded page (``ZREVRANGE ... WITHSCORES``), so client-side parsing is counted
on both sides.

Microsecond Redis calls on a shared lab are jitter-dominated, so the benchmark
runs several independent batches and judges the *median* per-batch P99 ratio;
one noisy batch cannot flip the verdict.
"""

import os
import statistics
import sys
import time
from pathlib import Path

import redis

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from leaderboard.manager import CutoverManager  # noqa: E402
from leaderboard.tokens import Cursor, encode_cursor  # noqa: E402

SECRET = b"bench-secret-please-rotate-0000000000000000"
N, PAGE = 5000, 50
BATCHES, ITERATIONS = 7, 300
BUDGET = 1.25


def percentile(values, pct):
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(round(pct / 100 * (len(ordered) - 1))))]


def main():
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
    manager = CutoverManager(old, new, "bench", SECRET)
    lb = manager.leaderboard
    plain_key = "bench:plain"
    for i in range(N):
        member, score = f"m{i:05d}", (i * 37) % 100
        lb.add_score(member, score)
        new.zadd(plain_key, {member: score})

    rank_key = lb._key(1, "rank")
    all_members = old.zrange(rank_key, 0, N - 1)
    slots = N // PAGE

    def cursor_for(boundary):
        return encode_cursor(
            Cursor(1, boundary, int(time.time()), 3600, 0), lb.secret
        )

    for _ in range(30):
        lb.read_page(PAGE)
        new.zrevrange(plain_key, 0, PAGE - 1, withscores=True)

    ratios, base_p99s, our_p99s = [], [], []
    for _ in range(BATCHES):
        base, ours = [], []
        for r in range(ITERATIONS):
            slot = r % slots
            offset = slot * PAGE
            token = None if slot == 0 else cursor_for(all_members[offset - 1])

            start = time.perf_counter()
            raw = new.zrevrange(
                plain_key, offset, offset + PAGE - 1, withscores=True
            )
            base_rows = [(member, int(score)) for member, score in raw]
            base.append((time.perf_counter() - start) * 1000.0)

            start = time.perf_counter()
            page = lb.read_page(PAGE, token)
            our_rows = [(row.member_id, row.score) for row in page.rows]
            ours.append((time.perf_counter() - start) * 1000.0)
            assert len(base_rows) == len(our_rows) == PAGE

        base_p99, our_p99 = percentile(base, 99), percentile(ours, 99)
        base_p99s.append(base_p99)
        our_p99s.append(our_p99)
        ratios.append(our_p99 / base_p99)

    median_ratio = statistics.median(ratios)
    print(f"batches={BATCHES} iterations/batch={ITERATIONS} page={PAGE} rows")
    print(f"baseline P99 per batch (ms): {[round(x, 4) for x in base_p99s]}")
    print(f"keyset   P99 per batch (ms): {[round(x, 4) for x in our_p99s]}")
    print(f"per-batch P99 ratios       : {[round(x, 3) for x in ratios]}")
    print(f"median P99 ratio           : {median_ratio:.3f} (budget {BUDGET})")
    assert median_ratio <= BUDGET, f"median P99 ratio {median_ratio:.3f} > {BUDGET}"
    print("PERF OK")


if __name__ == "__main__":
    main()
