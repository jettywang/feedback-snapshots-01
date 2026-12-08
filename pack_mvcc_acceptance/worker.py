"""Worker process for the FileStorage pack / MVCC acceptance scenario.

Each invocation runs in its own OS process.  The storage's lock file means
only one process may have the data file open read-write at a time, so the
controller serialises writers and packers, exactly as a real single-node
deployment would.  The *crash* happens as a real ``SIGKILL`` so there is no
Python-level cleanup, ``finally`` block or flush on the way out.
"""

import argparse
import json
import os
import signal
import sys
import threading
import time

import transaction
import persistent
import ZODB
from ZODB.FileStorage import FileStorage
from ZODB.POSException import POSKeyError

PAYLOAD = b"P" * 4096
SCRATCH_KEYS = 64


class EphemeralRecord(persistent.Persistent):
    """A standalone object whose first revision goes out of reach once it is
    replaced, so its removal by a converging pack is directly observable."""

    def __init__(self, tag, payload):
        self.tag = tag
        self.payload = payload


def wait_next_second():
    """Block until the wall clock reaches a fresh whole second.

    FileStorage.pack truncates its stop time to whole seconds
    (``TimeStamp(*time.gmtime(t)...)``).  By putting each retention landmark
    in its own second, the reconstructed stop TID never lands before the
    landmark transaction, which is what guarantees a protected snapshot stays
    readable after a pack.
    """
    now = time.time()
    target = int(now) + 1
    time.sleep(target - now + 0.05)
    return target


def open_db(path):
    storage = FileStorage(path)
    db = ZODB.DB(storage)
    return db, db.open()


def write_batch(conn, writer_id, count, ledger_path, record=True):
    """Commit ``count`` transactions for one writer.

    When ``record`` is true, every committed counter revision is appended to
    the confirmation ledger, so the controller can later prove that the
    reopened current view equals every value ever acknowledged by the two
    business writers.  Latency-only probes (``record=False``) stay out of the
    ledger and use a separate counter namespace.
    """
    counter_key = writer_id if record else f"probe::{writer_id}"
    latencies = []
    for _ in range(count):
        start = time.perf_counter()
        with conn.transaction_manager:
            root = conn.root()
            counters = root["counters"]
            counters[counter_key] = counters.get(counter_key, 0) + 1
            value = counters[counter_key]
            # Large, always-replaced mapping.  Its superseded revisions become
            # unreachable once the retention window is packed away, which is
            # what lets the second pack actually return disk space.
            root["scratch"] = {
                f"k{i:04d}": (writer_id, value, PAYLOAD)
                for i in range(SCRATCH_KEYS)
            }
            # Replace the ephemeral probe object so its protected-window
            # revision becomes unreachable and eligible for convergence.
            if record and "ephemeral" in root:
                root["ephemeral"] = EphemeralRecord(
                    f"{writer_id}-{value}", PAYLOAD)
        elapsed = (time.perf_counter() - start) * 1000.0
        latencies.append(elapsed)
        if record:
            with open(ledger_path, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(
                    {"writer": writer_id, "seq": value,
                     "tid": conn.db().lastTransaction().hex(),
                     "latency_ms": elapsed}) + "\n")
    return latencies


def write_while_pack(db, conn, writer_id, count, pack_second):
    """Run a converging pack in a background thread while committing on the
    main thread, returning per-commit latencies captured *during* packing.

    FileStorage serialises the final file switch behind its commit/file locks,
    so concurrent writers keep progressing and only contend briefly; that is
    the contention the P99 budget is meant to bound.
    """
    error = []

    def run_pack():
        try:
            db.storage.pack(pack_second, db.references)
        except Exception as exc:  # surfaced to the caller via the result
            error.append(repr(exc))

    packer = threading.Thread(target=run_pack, name="background-pack")
    latencies = []
    packer.start()
    # Give the pack a head start so most commits genuinely overlap it.
    time.sleep(0.05)
    for _ in range(count):
        start = time.perf_counter()
        with conn.transaction_manager:
            root = conn.root()
            counters = root["counters"]
            key = f"probe::{writer_id}"
            counters[key] = counters.get(key, 0) + 1
            value = counters[key]
            root["scratch"] = {
                f"k{i:04d}": (writer_id, value, PAYLOAD)
                for i in range(SCRATCH_KEYS)
            }
        latencies.append((time.perf_counter() - start) * 1000.0)
    packer.join()
    if error:
        raise RuntimeError(f"background pack failed: {error[0]}")
    return latencies


def read_snapshot(conn, at_tid):
    """Read a historical view end to end and return a compact fingerprint.

    Uses ``at=`` so the view includes the snapshot transaction itself (the
    equivalent ``before=<next tid>`` would exclude it).
    """
    historical = conn.db().open(at=at_tid)
    try:
        root = historical.root()
        docs = root["docs"]
        # Touch every object through the historical connection.  If a revision
        # in the protected window had been removed mid-query this raises
        # POSKeyError instead of returning.
        doc_total = 0
        doc_checksum = 0
        for key, value in docs.items():
            doc_total += 1
            doc_checksum ^= hash((key, value[0], len(value[1])))
        return {
            "rev": root["rev"],
            "doc_count": doc_total,
            "doc_checksum": doc_checksum,
            "counters": dict(root["counters"]),
        }
    finally:
        historical.close()


def probe_ephemeral(conn, oid, tid):
    """Return True if the object still has a revision exactly at ``tid``.

    Walks the object's back-pointer revision chain via repeated
    ``loadBefore`` calls (each call's start serial becomes the next upper
    bound) and checks whether the protected-window revision is still
    resolvable at the storage layer.  A converging pack removes it once it is
    unreachable, so the chain simply no longer contains ``tid``.
    """
    storage = conn.db().storage
    upper = b"\xff" * 8
    seen = set()
    while True:
        try:
            record = storage.loadBefore(oid, upper)
        except POSKeyError:
            return False
        if record is None:
            return False
        _data, serial, _end_tid = record
        if serial == tid:
            return True
        if serial in seen:
            return False
        seen.add(serial)
        upper = serial


def install_crash_at_switch(path):
    """Kill this process the moment the second pack passes the point of no
    return: the live data file has been renamed to ``.old`` but the packed
    file has not yet taken its place.
    """
    real_rename = os.rename
    old_target = os.path.abspath(path) + ".old"

    def crashing_rename(src, dst, *args):
        real_rename(src, dst, *args)
        if os.path.abspath(dst) == old_target:
            sys.stderr.write(
                "worker: SIGKILL at pack switch "
                "(data.fs -> data.fs.old completed, .pack not yet installed)\n")
            sys.stderr.flush()
            os.kill(os.getpid(), signal.SIGKILL)
        return None

    os.rename = crashing_rename


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--data", required=True)
    parser.add_argument("--ledger", required=True)
    parser.add_argument("--artifacts", required=True)
    parser.add_argument("command",
                        choices=["build", "write", "write-while-pack",
                                 "pack", "crash-pack", "read-current",
                                 "read-history", "read-ephemeral", "files"])
    parser.add_argument("--writer")
    parser.add_argument("--count", type=int, default=0)
    parser.add_argument("--measure", action="store_true")
    parser.add_argument("--at-tid")
    parser.add_argument("--oid")
    parser.add_argument("--pack-at-second", type=float)
    parser.add_argument("--pack-second", type=float)
    args = parser.parse_args()

    if args.command == "files":
        result = {}
        for suffix in ("", ".old", ".pack", ".index", ".lock", ".tmp"):
            candidate = args.data + suffix
            result[suffix or "data"] = {
                "exists": os.path.exists(candidate),
                "size": os.path.getsize(candidate)
                if os.path.exists(candidate) else 0,
            }
        print(json.dumps(result))
        return

    if args.command == "build":
        storage = FileStorage(args.data)
        db = ZODB.DB(storage)
        conn = db.open()
        with conn.transaction_manager:
            root = conn.root()
            root["counters"] = {}
            root["docs"] = {}
            root["scratch"] = {}
            root["rev"] = 0
        # Put the protected snapshot in a dedicated second.
        wait_next_second()
        for rev in range(1, 9):
            with conn.transaction_manager:
                root = conn.root()
                root["rev"] = rev
                root["docs"] = {
                    f"doc-{i:04d}": (rev, b"D" * 1024) for i in range(48)
                }
        # Probe object whose protected revision later becomes unreachable.
        with conn.transaction_manager:
            root = conn.root()
            root["ephemeral"] = EphemeralRecord("protected", b"E" * 2048)
        protected_tid = db.lastTransaction()
        ephemeral_oid = root["ephemeral"]._p_oid
        with open(os.path.join(args.artifacts, "protected.tid"), "wb") as h:
            h.write(protected_tid)
        with open(os.path.join(args.artifacts,
                               "ephemeral.oid"), "wb") as h:
            h.write(ephemeral_oid)

        # Retention boundary in a later, dedicated second.  Stored as an
        # epoch second so the pack stop time matches it at whole-second
        # granularity exactly.
        boundary_second = wait_next_second()
        with conn.transaction_manager:
            root = conn.root()
            root["boundary_rev"] = root["rev"]
        boundary_tid = db.lastTransaction()
        with open(os.path.join(args.artifacts, "boundary.tid"), "wb") as h:
            h.write(boundary_tid)
        with open(os.path.join(args.artifacts,
                               "boundary.second"), "w") as h:
            h.write(str(boundary_second))
        db.close()
        print(json.dumps({
            "built": True,
            "rev": rev,
            "protected_tid": protected_tid.hex(),
            "boundary_tid": boundary_tid.hex(),
            "boundary_second": boundary_second,
        }))
        return

    crash = args.command == "crash-pack"
    if crash:
        install_crash_at_switch(args.data)

    db, conn = open_db(args.data)
    try:
        if args.command == "write":
            latencies = write_batch(
                conn, args.writer, args.count, args.ledger,
                record=not args.measure)
            print(json.dumps({
                "writer": args.writer,
                "commits": len(latencies),
                "p50_ms": percentile(latencies, 50),
                "p95_ms": percentile(latencies, 95),
                "p99_ms": percentile(latencies, 99),
                "max_ms": round(max(latencies), 4),
            }))
        elif args.command == "write-while-pack":
            latencies = write_while_pack(
                db, conn, args.writer, args.count, args.pack_second)
            print(json.dumps({
                "writer": args.writer,
                "commits": len(latencies),
                "p50_ms": percentile(latencies, 50),
                "p95_ms": percentile(latencies, 95),
                "p99_ms": percentile(latencies, 99),
                "max_ms": round(max(latencies), 4),
            }))
        elif args.command in ("pack", "crash-pack"):
            if args.pack_at_second is not None:
                stop = args.pack_at_second
            else:
                # Converge: stop at the next whole second so no live or
                # in-flight transaction is touched, while every older,
                # unreachable revision becomes eligible for removal.
                stop = float(int(time.time()) + 1)
            db.storage.pack(stop, db.references)
            print(json.dumps({"packed": True,
                              "at_second": args.pack_at_second}))
        elif args.command == "read-current":
            root = conn.root()
            print(json.dumps({
                "rev": root["rev"],
                "counters": dict(root["counters"]),
                "doc_count": len(root["docs"]),
                "scratch_keys": len(root["scratch"]),
                "last_tid": db.lastTransaction().hex(),
            }))
        elif args.command == "read-history":
            tid = bytes.fromhex(args.at_tid)
            print(json.dumps(read_snapshot(conn, tid)))
        elif args.command == "read-ephemeral":
            oid = bytes.fromhex(args.oid)
            tid = bytes.fromhex(args.at_tid)
            available = probe_ephemeral(conn, oid, tid)
            print(json.dumps({"oid": args.oid, "at_tid": args.at_tid,
                              "old_revision_present": available}))
    finally:
        if not crash:
            db.close()


def percentile(values, pct):
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1,
                int(round((pct / 100.0) * (len(ordered) - 1))))
    return round(ordered[index], 4)


if __name__ == "__main__":
    main()
