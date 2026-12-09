#!/usr/bin/env python
"""Benchmark TaskStore synchronous commits against a raw sync batch baseline.

The comparison is paired: each 500-batch TaskStore run is alternated with a
raw ``write_batch(sync=True)`` baseline run containing the same number of
puts per batch.  Ratios use the correct direction
``store_rate / baseline_rate`` and are reported per group so a single
contended run cannot hide a regression behind a median.

This is a measurement script: it always exits zero and prints a verdict
against the 85% retention target.  The enforced gate lives in
``test/test_taskstore.py`` and in the desktop-review throughput probe.
"""

import argparse
import os
import shutil
import tempfile
import time

import plyvel
from plyvel.taskstore import TaskStore


def run_raw(database, rounds):
    started = time.perf_counter()
    for index in range(rounds):
        with database.write_batch(sync=True) as batch:
            batch.put(b"item", b"value")
            batch.put(b"meta", b"meta")
            batch.put(b"extra", b"extra")
            batch.put(b"progress", str(index).encode("ascii"))
            batch.put(b"receipt", b"request")
    return time.perf_counter() - started


def run_store(store, rounds, tag):
    started = time.perf_counter()
    for index in range(rounds):
        result = store.commit(
            ("bench-%s-%06d" % (tag, index)).encode("ascii"),
            {b"item": b"value", b"meta": b"meta", b"extra": b"extra"},
        )
        if not result.wrote or result.duplicate:
            raise RuntimeError("unexpected duplicate/non-write result in bench")
    return time.perf_counter() - started


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rounds", type=int, default=500)
    parser.add_argument("--runs", type=int, default=5,
                        help="number of paired groups")
    parser.add_argument("--threshold", type=float, default=0.85)
    args = parser.parse_args()

    root = tempfile.mkdtemp(prefix="plyvel-taskstore-bench-")
    try:
        baseline_db = plyvel.DB(
            os.path.join(root, "baseline"), create_if_missing=True
        )
        store_db = plyvel.DB(
            os.path.join(root, "store"), create_if_missing=True
        )
        store = TaskStore(store_db, prefix=b"task")

        run_store(store, 50, "warmup")
        run_raw(baseline_db, 50)

        ratios = []
        for pair in range(args.runs):
            if pair % 2:
                store_elapsed = run_store(
                    store, args.rounds, "g%d" % pair
                )
                raw_elapsed = run_raw(baseline_db, args.rounds)
            else:
                raw_elapsed = run_raw(baseline_db, args.rounds)
                store_elapsed = run_store(
                    store, args.rounds, "g%d" % pair
                )
            baseline_rate = args.rounds / raw_elapsed
            store_rate = args.rounds / store_elapsed
            ratio = store_rate / baseline_rate
            ratios.append(ratio)
            print(
                "pair %d: baseline=%.1f batches/s (%.3fs) "
                "taskstore=%.1f batches/s (%.3fs) ratio=%.2f%%"
                % (pair + 1, baseline_rate, raw_elapsed,
                   store_rate, store_elapsed, 100.0 * ratio),
                flush=True,
            )

        best = max(ratios)
        worst = min(ratios)
        median = sorted(ratios)[len(ratios) // 2]
        print(
            "summary: worst=%.2f%% median=%.2f%% best=%.2f%% threshold=%.0f%%"
            % (100 * worst, 100 * median, 100 * best, 100 * args.threshold)
        )
        print(
            "GATE %s: every paired group retains >= %.0f%% of the sync baseline"
            % ("PASS" if worst >= args.threshold else "FAIL",
               100 * args.threshold)
        )

        baseline_db.close()
        store_db.close()
    finally:
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    main()
