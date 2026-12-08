#!/usr/bin/env python
"""Compare TaskStore synchronous commits with a raw write-batch baseline."""

import argparse
import os
import shutil
import tempfile
import time

import plyvel


def _run_raw(db, rounds):
    started = time.perf_counter()
    for index in range(rounds):
        with db.write_batch(sync=True) as batch:
            batch.put(b"item", b"value")
            batch.put(b"meta", b"meta")
            batch.put(b"extra", b"extra")
            batch.put(b"progress", str(index).encode("ascii"))
            batch.put(b"receipt", b"request")
    return time.perf_counter() - started


def _run_store(store, rounds, run_tag):
    started = time.perf_counter()
    for index in range(rounds):
        store.commit(
            ("bench-%s-%06d" % (run_tag, index)).encode("ascii"),
            {b"item": b"value", b"meta": b"meta", b"extra": b"extra"},
        )
    return time.perf_counter() - started


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rounds", type=int, default=500)
    parser.add_argument("--runs", type=int, default=3)
    args = parser.parse_args()

    root = tempfile.mkdtemp(prefix="plyvel-taskstore-bench-")
    try:
        baseline_db = plyvel.DB(os.path.join(root, "baseline"), create_if_missing=True)
        store_db = plyvel.DB(os.path.join(root, "store"), create_if_missing=True)
        store = plyvel.TaskStore(store_db)

        _run_store(store, 20, "warmup")
        _run_raw(baseline_db, 20)
        baseline = min(
            _run_raw(baseline_db, args.rounds) for _ in range(args.runs)
        )
        store_runs = [
            _run_store(store, args.rounds, "run-%d" % run)
            for run in range(args.runs)
        ]
        measured = min(store_runs)

        baseline_rate = args.rounds / baseline
        store_rate = args.rounds / measured
        print("baseline: %.1f batches/s (%.3fs)" % (baseline_rate, baseline))
        print("taskstore: %.1f batches/s (%.3fs)" % (store_rate, measured))
        print("ratio: %.1f%%" % (100.0 * store_rate / baseline_rate))

        baseline_db.close()
        store_db.close()
    finally:
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    main()
