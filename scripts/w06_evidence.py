#!/usr/bin/env python
"""End-to-end crash-recovery evidence for FB-20261209-SS-W06.

Runs, against real Plyvel/LevelDB databases in a temp directory:

1. real synchronous vs asynchronous write latency (fsync cost);
2. on-disk file layout (WAL/MANIFEST/CURRENT/SST) before and after compaction;
3. three abrupt-exit points in a NEW process (cancelled, before native write,
   after durable native write) followed by an independent reopen;
4. two producers committing large groups strictly inside one real
   compact_range window, then reopen verification;
5. a held snapshot that keeps its old point-in-time view across compaction;
6. appended half-written WAL tail and truncated final fragment recovery;
7. five paired groups of 500 synchronous small batches vs a raw baseline,
   with the 85% retention gate per group;
8. small-library open + recovery timing against the 2 second budget.

Usage:
    .venv/bin/python scripts/w06_evidence.py
    .venv/bin/python scripts/w06_evidence.py --keep DIR
"""

import argparse
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zlib
from pathlib import Path

import plyvel
from plyvel.taskstore import TaskStore

PREFIX = b"jobs"
CONFIRMED = {b"data": b"previous", b"meta": b"keep"}
CHILD_PROGRAM = r"""
import os, sys
import plyvel
from plyvel.taskstore import TaskStore

mode = sys.argv[1]
path = sys.argv[2]
if mode == "timing":
    import time
    t0 = time.perf_counter()
    db = plyvel.DB(path)
    open_ms = (time.perf_counter() - t0) * 1000
    store = TaskStore(db, prefix=b"jobs")
    t1 = time.perf_counter()
    report = store.recover()
    rec_ms = (time.perf_counter() - t1) * 1000
    print("TIMING open_ms=%.2f recover_ms=%.2f consistent=%s progress=%d keys=%d"
          % (open_ms, rec_ms, report.consistent, report.progress, report.data_keys))
    db.close()
    sys.exit(0)

phase, nkeys = mode, int(sys.argv[3])
db = plyvel.DB(path)
store = TaskStore(db, prefix=b"jobs")
txn = store.request(b"next")
for i in range(nkeys):
    txn.put(("big-%04d" % i).encode(), b"x" * 256 + str(i).encode())
if phase == "cancel":
    txn.cancel()
    os._exit(81)

def before(batch):
    os._exit(82)

def after(batch):
    batch.write()
    os._exit(83)

store._write = before if phase == "before_write" else after
txn.commit()
"""

CHECKS = []


def check(name, condition, detail=""):
    CHECKS.append((name, bool(condition), detail))
    print(("PASS" if condition else "FAIL"), "-", name, ("| " + detail) if detail else "")


def section(title):
    print("\n" + "=" * 78)
    print(title)
    print("=" * 78)


def latency_evidence(root):
    section("1. REAL SYNC vs ASYNC WRITE LATENCY")
    path = Path(root) / "latency"
    db = plyvel.DB(str(path), create_if_missing=True)
    sync_times, async_times = [], []
    for i in range(100):
        t0 = time.perf_counter()
        db.put(b"sync-%04d" % i, b"v" * 64, sync=True)
        sync_times.append((time.perf_counter() - t0) * 1000)
    for i in range(100):
        t0 = time.perf_counter()
        db.put(b"async-%04d" % i, b"v" * 64, sync=False)
        async_times.append((time.perf_counter() - t0) * 1000)
    db.close()
    sync_times.sort(); async_times.sort()
    print("sync   put median=%.3f ms  p90=%.3f ms" %
          (sync_times[50], sync_times[90]))
    print("async  put median=%.3f ms  p90=%.3f ms" %
          (async_times[50], async_times[90]))
    check("sync writes show real fsync latency", sync_times[50] > async_times[50],
          "sync median %.3fms vs async %.3fms" %
          (sync_times[50], async_times[50]))


def layout_evidence(root):
    section("2. FILE LAYOUT (WAL / MANIFEST / CURRENT / SST)")
    path = Path(root) / "layout"
    with plyvel.DB(str(path), create_if_missing=True) as db:
        store = TaskStore(db, prefix=PREFIX)
        for i in range(20):
            store.commit(("req-%03d" % i).encode(),
                         {("k%d" % j).encode(): b"v" * 128 for j in range(8)})
    print("after confirmed commits + clean close:")
    for name in sorted(os.listdir(path)):
        print("  %-22s %10d bytes" % (name, os.path.getsize(path / name)))
    check("WAL and metadata files exist",
          any(n.endswith(".log") for n in os.listdir(path))
          and (path / "CURRENT").exists()
          and any(n.startswith("MANIFEST") for n in os.listdir(path)))

    with plyvel.DB(str(path)) as db:
        db.compact_range(start=b"", stop=b"\xff")
    sst = [n for n in os.listdir(path) if n.endswith(".ldb") or n.endswith(".sst")]
    print("after full compaction, SST files:", sst)
    for name in sorted(os.listdir(path)):
        print("  %-22s %10d bytes" % (name, os.path.getsize(path / name)))
    check("compaction rewrites data into SST files", bool(sst), str(sst))


def crash_evidence(root):
    section("3. ABRUPT EXIT IN NEW PROCESS + INDEPENDENT REOPEN")
    for phase, code, expected_progress in [
        ("cancel", 81, 1), ("before_write", 82, 1), ("after_write", 83, 2)
    ]:
        path = Path(root) / ("crash-" + phase)
        with plyvel.DB(str(path), create_if_missing=True) as db:
            TaskStore(db, prefix=PREFIX).commit(b"old", CONFIRMED)
        env = dict(os.environ, PYTHONPATH=os.getcwd())
        proc = subprocess.run(
            [sys.executable, "-c", CHILD_PROGRAM, phase, str(path), "12"],
            capture_output=True, text=True, timeout=30, env=env)
        if proc.returncode != code:
            check("crash phase %s exits %d" % (phase, code), False, proc.stderr[-500:])
            continue
        with plyvel.DB(str(path)) as db:
            store = TaskStore(db, prefix=PREFIX)
            report = store.recover()
            state = store.state()
            ok = report.consistent and state.progress == expected_progress
            detail = ("progress=%d distribution=%s receipts=%d scan=%.3fms"
                      % (state.progress, report.key_distribution,
                         report.receipts, report.elapsed * 1000))
            if phase == "after_write":
                retry = store.commit(b"next", {b"evil": b"x"})
                ok = ok and retry.duplicate and not retry.wrote
                detail += " retry_duplicate=%s" % retry.duplicate
            else:
                ok = ok and store.receipt(b"next") is None
            check("phase %s: confirmed history intact, tail excluded" % phase,
                  ok, detail)


def compaction_evidence(root):
    section("4. COMMITS INTERLEAVED WITH ONE REAL compact_range")
    path = Path(root) / "compaction"
    records = [
        {("big-%02d" % j).encode(): b"R" * 1024 for j in range(16)},
        {("big-%02d" % j).encode(): b"S" * 1024 for j in range(16)},
    ]
    started = threading.Event(); interval = []; outcomes = []; errors = []
    with plyvel.DB(str(path), create_if_missing=True,
                   compression=None, write_buffer_size=512 * 1024) as db:
        payload = os.urandom(8192)
        for block in range(128):
            with db.write_batch() as batch:
                for index in range(64):
                    batch.put(b"jobs\x00z%03d-%02d" % (block, index), payload)

        def compact():
            interval.append(time.perf_counter()); started.set()
            db.compact_range(start=b"jobs\x00", stop=b"jobs\x01")
            interval.append(time.perf_counter())

        def commit(index):
            try:
                store = TaskStore(db, prefix=PREFIX)
                started.wait(10)
                began = time.perf_counter()
                result = store.commit(("interleave-%d" % index).encode(),
                                      records[index])
                outcomes.append((index, result, began, time.perf_counter()))
            except BaseException as exc:
                errors.append(exc)

        ct = threading.Thread(target=compact)
        wt = [threading.Thread(target=commit, args=(i,)) for i in range(2)]
        ct.start()
        for t in wt: t.start()
        for t in wt: t.join(30)
        ct.join(30)
    start, finish = interval
    overlap = all(start < began < ended < finish
                  for _, _, began, ended in outcomes) and not errors and len(outcomes) == 2
    windows = ["(%.1f,%.1f)ms" % ((b - start) * 1000, (e - start) * 1000)
               for _, _, b, e in outcomes]
    print("compact duration %.1f ms; commit windows %s" %
          ((finish - start) * 1000, windows))
    with plyvel.DB(str(path)) as db:
        report = TaskStore(db, prefix=PREFIX).recover()
    check("both big batches overlap compaction and survive reopen",
          overlap and report.consistent and report.progress == 2
          and report.data_keys == 32,
          "consistent=%s dist=%s" % (report.consistent, report.key_distribution))


def snapshot_evidence(root):
    section("5. CONCURRENT OLD SNAPSHOT STAYS CONSISTENT")
    path = Path(root) / "snapshot"
    with plyvel.DB(str(path), create_if_missing=True, compression=None) as db:
        store = TaskStore(db, prefix=PREFIX)
        store.commit(b"seed", {b"seed-key": b"seed-value"})
        held = db.snapshot()
        stop = threading.Event()

        def compactor():
            while not stop.is_set():
                db.compact_range(start=b"jobs\x00", stop=b"jobs\x01")
                time.sleep(0.002)

        thread = threading.Thread(target=compactor); thread.start()
        try:
            for i in range(60):
                store.commit(("live-%04d" % i).encode(), {b"k": b"v" * 64})
        finally:
            stop.set(); thread.join()
        old_pairs = dict(held.iterator(prefix=b"jobs\x00d"))
        old_progress = held.get(b"jobs\x00p")
        held.close()
        live = store.state()
    check("held snapshot unchanged at seed point",
          old_progress == b"1" and old_pairs == {b"jobs\x00d1/seed-key": b"seed-value"},
          "old_progress=%r old_records=%d" % (old_progress, len(old_pairs)))
    check("live connection advanced to 61 batches", live.progress == 61
          and live.data_keys == 61, "progress=%d keys=%d" %
          (live.progress, live.data_keys))


def torn_evidence(root):
    section("6. HALF-WRITTEN / TRUNCATED WAL TAIL RECOVERY")
    live = Path(root) / "torn-live"
    with plyvel.DB(str(live), create_if_missing=True) as db:
        store = TaskStore(db, prefix=PREFIX)
        for i in range(20):
            store.commit(("req-%03d" % i).encode(),
                         {("k%02d" % j).encode(): b"v" * 32 for j in range(5)})
        store.commit(b"big-group",
                     {("big-%04d" % j).encode(): b"B" * 4096 for j in range(40)})
    log = max(live.glob("*.log"), key=lambda p: p.stat().st_mtime)

    append_dir = Path(root) / "torn-append"; shutil.copytree(live, append_dir)
    alog = max(append_dir.glob("*.log"), key=lambda p: p.stat().st_mtime)
    payload = b"pending-" + os.urandom(120)
    alog.write_bytes(alog.read_bytes() +
                      struct.pack("<IHB", zlib.crc32(payload) & 0xffffffff, 30000, 1)
                      + payload + os.urandom(4096))
    with plyvel.DB(str(append_dir)) as db:
        report = TaskStore(db, prefix=PREFIX).recover()
    check("appended torn fragment excluded; all 21 confirmed batches visible",
          report.consistent and report.progress == 21 and report.data_keys == 140,
          "progress=%d keys=%d consistent=%s" %
          (report.progress, report.data_keys, report.consistent))

    trunc_dir = Path(root) / "torn-trunc"; shutil.copytree(live, trunc_dir)
    tlog = max(trunc_dir.glob("*.log"), key=lambda p: p.stat().st_mtime)
    size = tlog.stat().st_size
    with open(tlog, "r+b") as handle:
        handle.truncate(size - 4000)
    with plyvel.DB(str(trunc_dir)) as db:
        report = TaskStore(db, prefix=PREFIX).recover()
    check("truncated final big batch dropped atomically; 20 healthy batches intact",
          report.consistent and report.progress == 20 and report.data_keys == 100
          and store_receipt_missing(trunc_dir, b"big-group"),
          "progress=%d keys=%d" % (report.progress, report.data_keys))


def store_receipt_missing(path, request_id):
    with plyvel.DB(str(path)) as db:
        return TaskStore(db, prefix=PREFIX).receipt(request_id) is None


def throughput_evidence(root):
    section("7. 500 SMALL SYNC BATCHES x 5 PAIRED GROUPS (target >= 85%)")
    base_dir = Path(root) / "bench-base"; store_dir = Path(root) / "bench-store"
    base_dir.mkdir(parents=True); store_dir.mkdir(parents=True)
    with plyvel.DB(str(base_dir), create_if_missing=True) as base_db, \
         plyvel.DB(str(store_dir), create_if_missing=True) as sdb:
        store = TaskStore(sdb, prefix=b"task")

        def raw(rounds):
            t0 = time.perf_counter()
            for i in range(rounds):
                with base_db.write_batch(sync=True) as batch:
                    batch.put(b"item", b"value"); batch.put(b"meta", b"meta")
                    batch.put(b"extra", b"extra"); batch.put(b"progress", str(i).encode())
                    batch.put(b"receipt", b"request")
            return time.perf_counter() - t0

        def sold(rounds, tag):
            t0 = time.perf_counter()
            for i in range(rounds):
                store.commit(("ev-%s-%04d" % (tag, i)).encode(),
                             {b"item": b"value", b"meta": b"meta", b"extra": b"extra"})
            return time.perf_counter() - t0

        sold(50, "warm"); raw(50)
        ratios = []
        for pair in range(5):
            if pair % 2:
                st = sold(500, str(pair)); bt = raw(500)
            else:
                bt = raw(500); st = sold(500, str(pair))
            ratio = (500 / st) / (500 / bt)
            ratios.append(ratio)
            print("pair %d: baseline=%.1f/s store=%.1f/s ratio=%.2f%%"
                  % (pair + 1, 500 / bt, 500 / st, 100 * ratio))
    check("every paired group retains >= 85% throughput",
          all(r >= 0.85 for r in ratios),
          "ratios=%s worst=%.1f%%" %
          (", ".join("%.1f%%" % (100 * r) for r in ratios), 100 * min(ratios)))


def recovery_evidence(root):
    section("8. SMALL-LIBRARY RECOVERY BUDGET (< 2 s)")
    path = Path(root) / "small-library"
    with plyvel.DB(str(path), create_if_missing=True) as db:
        store = TaskStore(db, prefix=PREFIX)
        for i in range(300):
            store.commit(("lib-%04d" % i).encode(),
                         {("k%02d" % j).encode(): b"payload" for j in range(6)})
        db.compact_range(start=b"jobs\x00", stop=b"jobs\x01")
    env = dict(os.environ, PYTHONPATH=os.getcwd())
    proc = subprocess.run([sys.executable, "-c", CHILD_PROGRAM, "timing", str(path)],
                          capture_output=True, text=True, timeout=30, env=env)
    print(proc.stdout.strip())
    if proc.returncode != 0:
        check("fresh-process recovery under 2s", False, proc.stderr[-500:])
        return
    line = proc.stdout.strip().splitlines()[-1]
    values = dict(part.split("=") for part in line.split() if "=" in part)
    elapsed_s = (float(values["open_ms"]) + float(values["recover_ms"])) / 1000
    check("open + recover of 1800-key library < 2 s", elapsed_s < 2.0
          and values["consistent"] == "True" and int(values["progress"]) == 300,
          "open+recover=%.3f s" % elapsed_s)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--keep", help="keep evidence directory at this path")
    args = parser.parse_args()
    root = args.keep or tempfile.mkdtemp(prefix="w06-evidence-")
    os.makedirs(root, exist_ok=True)
    print("evidence root:", root)
    try:
        latency_evidence(root)
        layout_evidence(root)
        crash_evidence(root)
        compaction_evidence(root)
        snapshot_evidence(root)
        torn_evidence(root)
        throughput_evidence(root)
        recovery_evidence(root)
    finally:
        if not args.keep:
            shutil.rmtree(root, ignore_errors=True)

    section("SUMMARY")
    passed = sum(1 for _, ok, _ in CHECKS if ok)
    for name, ok, detail in CHECKS:
        print(("%s  %s" % ("PASS" if ok else "FAIL", name)))
    print("\n%d/%d evidence checks passed" % (passed, len(CHECKS)))
    return 0 if passed == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
