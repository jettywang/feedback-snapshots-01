#!/usr/bin/env python3
"""W04 acceptance harness: persistent .index recovery for ZODB FileStorage.

This script exercises the recovery contract from the SS-261208-W04 task in
*independent processes* (every scenario runs in a fresh interpreter):

  1. healthy index            - clean shutdown with a current .index
  2. lagging index by two txns - clean index at T-2, two committed tail
                                 transactions appended by a process that exits
                                 without refreshing the index (crash emulation)
  3. pre-pack lagging index   - post-pack data file (new physical offsets)
                                 with the intact .index retained from before
                                 the pack switch (crash window emulation)
  4. partially written index  - torn/truncated/garbled .index

For every recovery it records the classification, the exact log range scanned,
the first committable write offset, the last transaction id and (for pack) the
versions on both sides of the switch.  It then:

  * reconciles the lag recovery against a full scan of the identical data
    bytes (OID/tid/record fingerprint);
  * measures lag-index recovery vs an index-less healthy full scan with
    repeated independent processes and requires a >= 2x speed-up;
  * commits a new write after recovery and proves the old log prefix is
    untouched and prior revisions remain readable.

Exit code 0 means every criterion passed.

Usage (from the repository root, with the project virtualenv):

    .venv/bin/python scripts/verify_w04_recovery.py all \
        --workdir "$TMPDIR/w04/accept"
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import persistent

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC = REPO_ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

# Deterministic workload markers.  The rare OID is updated in the last two
# transactions of the canonical workload so the two-txn lag is observable
# through a single rarely-accessed object.
RARE_FINAL = "W04-RARE-FINAL-{t}"
RARE_AFTER = "W04-AFTER-{label}"


class Rec(persistent.Persistent):
    """Minimal persistent record used by the workload.

    Defined at module top level so every worker process can unpickle the
    records written by the builder (the script runs as ``__main__`` in all
    worker processes).  Subclassing Persistent gives every record its own
    OID and its own data record in the log.
    """

    def __init__(self, seq=0, payload=b""):
        self.seq = seq
        self.payload = payload


# ---------------------------------------------------------------------------
# Workload construction (worker side)
# ---------------------------------------------------------------------------

def _build_workload(directory: Path, updates: int, workers: int,
                    payload_size: int, rare_last_n: int = 2,
                    crash_after_tail: bool = False) -> dict:
    """Build ``lab.fs`` with ``updates`` update transactions.

    Returns the meta dictionary.  When ``crash_after_tail`` is true the
    caller must have arranged that the index on disk already corresponds to
    the state before the final ``rare_last_n`` transactions; this helper is
    only used for the full canonical build otherwise.
    """
    import persistent  # noqa: F401  (ensures the runtime is present)
    import transaction
    from ZODB import DB
    from ZODB.FileStorage import FileStorage

    directory.mkdir(parents=True, exist_ok=True)
    fs_path = directory / "lab.fs"
    if fs_path.exists():
        fs_path.unlink()
    for suffix in (".index", ".index_tmp", ".lock", ".tmp", ".pack", ".old"):
        p = Path(str(fs_path) + suffix)
        if p.exists():
            p.unlink()

    storage = FileStorage(str(fs_path))
    db = DB(storage)
    conn = db.open()
    root = conn.root()

    rare = Rec(seq=0, payload=b"rare-initial")
    root["rare"] = rare
    recs = []
    for j in range(workers):
        rec = Rec(seq=0, payload=bytes([65 + (j % 26)]) * payload_size)
        root[f"worker_{j}"] = rec
        recs.append(rec)
    transaction.commit()

    rare_oid = rare._p_oid.hex()
    meta = {
        "fs": str(fs_path),
        "rare_oid": rare_oid,
        "workers": workers,
        "payload_size": payload_size,
        "updates": updates,
        "rare_last_n": rare_last_n,
        "final_worker_seq": updates,
        "final_worker_byte": 48 + (updates % 10),
        "rare_final_marker": RARE_FINAL.format(t=updates),
        "rare_markers": [RARE_FINAL.format(t=t)
                         for t in range(updates - rare_last_n + 1,
                                        updates + 1)],
    }

    for t in range(1, updates + 1):
        for j, rec in enumerate(recs):
            rec.seq = t
            rec.payload = bytes([48 + (t % 10)]) * payload_size
        if t >= updates - rare_last_n + 1:
            rare.seq = t
            rare.payload = RARE_FINAL.format(t=t).encode() * 4
        transaction.commit()

    meta["fs_size"] = fs_path.stat().st_size
    (directory / "meta.json").write_text(json.dumps(meta, indent=1))

    if crash_after_tail:
        # Durable commits already fsync; exit without FileStorage.close() so
        # the on-disk .index is not refreshed.  The caller is responsible for
        # having rolled the index back to the pre-tail state.
        try:
            storage._file.flush()
            os.fsync(storage._file.fileno())
        except OSError:
            pass
        sys.stdout.flush()
        sys.stderr.flush()
        os._exit(0)

    conn.close()
    db.close()
    meta["fs_size"] = fs_path.stat().st_size
    (directory / "meta.json").write_text(json.dumps(meta, indent=1))
    return meta


def cmd_build(args) -> dict:
    directory = Path(args.dir)
    meta = _build_workload(directory, args.txns, args.workers,
                           args.payload, rare_last_n=2)
    return {"ok": True, "mode": "build", "dir": str(directory),
            "meta": meta,
            "index_size": (directory / "lab.fs.index").stat().st_size}


def cmd_setup_lag(args) -> dict:
    """Index anchored T-2; data file carries T committed transactions."""
    import transaction
    from ZODB import DB
    from ZODB.FileStorage import FileStorage

    directory = Path(args.dir)
    tail = 2
    anchor_updates = args.txns - tail
    # Phase 1: build through T-2 and close cleanly -> index at the anchor.
    meta = _build_workload(directory, anchor_updates, args.workers,
                           args.payload, rare_last_n=tail)
    rare_oid = bytes.fromhex(meta["rare_oid"])

    # Phase 2: append the two tail transactions in a fresh storage handle and
    # exit hard without close(), leaving the phase-1 .index in place.
    fs_path = directory / "lab.fs"
    storage = FileStorage(str(fs_path))
    db = DB(storage)
    conn = db.open()
    root = conn.root()
    rare = root["rare"]
    recs = [root[f"worker_{j}"] for j in range(args.workers)]
    for t in (anchor_updates + 1, anchor_updates + 2):
        for j, rec in enumerate(recs):
            rec.seq = t
            rec.payload = bytes([48 + (t % 10)]) * args.payload
        rare.seq = t
        rare.payload = RARE_FINAL.format(t=t).encode() * 4
        transaction.commit()

    total = args.txns
    meta.update({
        "updates": total,
        "final_worker_seq": total,
        "final_worker_byte": 48 + (total % 10),
        "rare_final_marker": RARE_FINAL.format(t=total),
        "rare_markers": [RARE_FINAL.format(t=anchor_updates + 1),
                         RARE_FINAL.format(t=total)],
        "lag_txns": tail,
        "anchor_fs_size": meta["fs_size"],
    })
    (directory / "meta.json").write_text(json.dumps(meta, indent=1))
    try:
        storage._file.flush()
        os.fsync(storage._file.fileno())
    except OSError:
        pass
    result = {"ok": True, "mode": "setup-lag", "dir": str(directory),
              "meta": meta}
    # Emit the receipt, then emulate a process killed before close(): the
    # phase-1 .index must remain the anchor two transactions behind.
    print("W04JSON " + json.dumps(result, ensure_ascii=False))
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(0)


def cmd_setup_partial(args) -> dict:
    directory = Path(args.dir)
    meta = _build_workload(directory, args.txns, args.workers, args.payload)
    index_path = directory / "lab.fs.index"
    data = index_path.read_bytes()
    kind = args.kind
    if kind == "truncate_half":
        index_path.write_bytes(data[: len(data) // 2])
    elif kind == "truncate_third":
        index_path.write_bytes(data[: max(64, len(data) // 3)])
    elif kind == "garbage_prefix":
        index_path.write_bytes(b"W04-PARTIAL-INDEX\x00" * 16 + data[512:])
    elif kind == "torn_tail":
        # Valid-looking prefix but the final pickle marker / buckets cut.
        index_path.write_bytes(data[: int(len(data) * 0.8)])
    else:
        raise ValueError(kind)
    return {"ok": True, "mode": "setup-partial", "kind": kind,
            "dir": str(directory), "index_bytes_before": len(data),
            "index_bytes_after": index_path.stat().st_size}


def cmd_setup_pack(args) -> dict:
    import time as _time
    from ZODB import DB
    from ZODB.FileStorage import FileStorage
    from ZODB.FileStorage.recovery import summarize_transactions

    directory = Path(args.dir)
    meta = _build_workload(directory, args.txns, args.workers, args.payload)
    fs_path = directory / "lab.fs"
    index_path = directory / "lab.fs.index"
    pre_pack_index = index_path.read_bytes()
    (directory / "index.prepack").write_bytes(pre_pack_index)

    # Run a real online pack through the public DB API (GC reachability via
    # ZODB.serialize.referencesf), keeping the .old predecessor by default.
    storage = FileStorage(str(fs_path))
    db = DB(storage)
    conn = db.open()
    db.pack(_time.time())
    conn.close()
    db.close()

    after_pack_fs = fs_path.stat().st_size
    old_path = directory / "lab.fs.old"
    old_size = old_path.stat().st_size if old_path.exists() else None

    before = (summarize_transactions(str(old_path))
              if old_path.exists() else None)
    after = summarize_transactions(str(fs_path))
    (directory / "pack-ledger.json").write_text(json.dumps({
        "before_switch": before,
        "after_switch": after,
        "pre_pack_index_bytes": len(pre_pack_index),
        "after_pack_fs_size": after_pack_fs,
        "old_size": old_size,
    }, indent=1))

    # Emulate the crash window after the pack file switch but before the
    # post-pack _save_index(): restore the intact PRE-pack index.  Its
    # anchor/offsets belong to the .old generation.
    index_path.write_bytes(pre_pack_index)
    meta["pack"] = {
        "after_pack_fs_size": after_pack_fs,
        "old_size": old_size,
        "old_txn_count": len(before["transactions"]) if before else 0,
        "new_txn_count": len(after["transactions"]),
        "pre_last_tid": (before["transactions"][-1]["tid"]
                         if before and before["transactions"] else None),
        "post_last_tid": (after["transactions"][-1]["tid"]
                          if after["transactions"] else None),
    }
    (directory / "meta.json").write_text(json.dumps(meta, indent=1))
    return {"ok": True, "mode": "setup-pack", "dir": str(directory),
            "pack": meta["pack"]}


# ---------------------------------------------------------------------------
# Recovery / verification worker side
# ---------------------------------------------------------------------------

def _logical_checks(storage, meta: dict) -> dict:
    """Read current logical values through the full DB/unpickle stack."""
    from ZODB import DB

    rare_oid = bytes.fromhex(meta["rare_oid"])
    result = {"rare_marker": None, "rare_ok": False, "workers_ok": False,
              "worker_failures": []}
    db = DB(storage)
    try:
        conn = db.open()
        root = conn.root()
        rare_payload = bytes(root["rare"].payload)
        match = re.findall(rb"W04-RARE-FINAL-(\d+)", rare_payload)
        result["rare_marker"] = match[-1].decode() if match else None
        result["rare_ok"] = result["rare_marker"] == str(meta["updates"])

        expected_byte = meta["final_worker_byte"]
        ok = True
        for j in range(meta["workers"]):
            rec = root[f"worker_{j}"]
            if rec.seq != meta["final_worker_seq"]:
                ok = False
                result["worker_failures"].append(f"worker_{j}:seq={rec.seq}")
                break
            if bytes(rec.payload)[0] != expected_byte or \
                    len(rec.payload) != meta["payload_size"]:
                ok = False
                result["worker_failures"].append(f"worker_{j}:payload")
                break
        result["workers_ok"] = ok
        conn.close()
    finally:
        db.close()
    return result


def _fingerprint(storage) -> dict:
    """SHA-256 fingerprint of every OID's current (tid, record bytes)."""
    digest = hashlib.sha256()
    entries = []
    for oid in sorted(storage._index.keys()):
        data, tid = storage.load(oid)
        record_hash = hashlib.sha256(data).hexdigest()
        entries.append((oid.hex(), tid.hex(), record_hash))
        digest.update(oid.hex().encode())
        digest.update(tid.hex().encode())
        digest.update(record_hash.encode())
    rare_oid = None
    return {"sha256": digest.hexdigest(), "entries": entries,
            "oid_count": len(entries)}


def cmd_recover(args) -> dict:
    from ZODB.FileStorage import FileStorage

    directory = Path(args.dir)
    meta = json.loads((directory / "meta.json").read_text())
    fs_path = str(directory / "lab.fs")
    rare_oid = bytes.fromhex(meta["rare_oid"])

    started = time.perf_counter()
    storage = FileStorage(fs_path)
    open_seconds = time.perf_counter() - started

    report = storage.recovery_report.to_dict()

    raw_marker = None
    rare_tid = None
    try:
        data, rare_tid_bytes = storage.load(rare_oid)
        markers = re.findall(rb"W04-RARE-FINAL-(\d+)", data)
        raw_marker = markers[-1].decode() if markers else None
        rare_tid = rare_tid_bytes.hex()
    except Exception as exc:  # noqa: BLE001
        raw_marker = f"ERROR {type(exc).__name__}: {exc}"

    fingerprint = _fingerprint(storage)
    logical = _logical_checks(storage, meta) if not args.timing_only else None

    out = {
        "ok": True,
        "mode": "recover",
        "label": args.label or directory.name,
        "dir": str(directory),
        "open_seconds": round(open_seconds, 6),
        "report": report,
        "rare_raw_marker": raw_marker,
        "rare_tid": rare_tid,
        "fingerprint": fingerprint["sha256"],
        "oid_count": fingerprint["oid_count"],
        "entries": fingerprint["entries"] if args.include_entries else None,
        "logical": logical,
    }
    storage.close()
    return out


def cmd_write_after(args) -> dict:
    import transaction
    from ZODB import DB
    from ZODB.FileStorage import FileStorage

    directory = Path(args.dir)
    marker = args.marker
    fs_path = str(directory / "lab.fs")

    storage = FileStorage(fs_path)
    prefix_len = storage._pos
    storage._file.seek(0)
    prefix_hash = hashlib.sha256(storage._file.read(prefix_len)).hexdigest()
    (directory / "prefix.json").write_text(json.dumps({
        "prefix_len": prefix_len, "prefix_sha256": prefix_hash}))

    db = DB(storage)
    conn = db.open()
    conn.root()["rare"].payload = marker.encode()
    transaction.commit()
    new_size = (directory / "lab.fs").stat().st_size
    conn.close()
    db.close()  # closes storage and saves the index
    return {"ok": True, "mode": "write-after", "dir": str(directory),
            "marker": marker, "prefix_len": prefix_len,
            "prefix_sha256": prefix_hash, "new_fs_size": new_size}


def cmd_verify_after(args) -> dict:
    from ZODB.FileStorage import FileStorage

    directory = Path(args.dir)
    meta = json.loads((directory / "meta.json").read_text())
    prefix = json.loads((directory / "prefix.json").read_text())
    rare_oid = bytes.fromhex(meta["rare_oid"])
    old_tid = bytes.fromhex(args.old_rare_tid)

    fs_path = str(directory / "lab.fs")
    storage = FileStorage(fs_path, read_only=True)
    try:
        data, tid = storage.load(rare_oid)
        current_marker = None
        m = re.findall(rb"W04-AFTER-[^\x00]*", data)
        if m:
            current_marker = m[-1].decode("latin1", "replace")
        after_ok = args.marker.encode() in data

        # The recovered prefix must be byte-for-byte untouched by the new
        # append-only commit.
        with open(fs_path, "rb") as handle:
            handle.seek(0)
            prefix_bytes = handle.read(prefix["prefix_len"])
        prefix_now = hashlib.sha256(prefix_bytes).hexdigest()
        prefix_ok = prefix_now == prefix["prefix_sha256"]

        # The previous rare revision must still be reachable by serial.
        old_data = storage.loadSerial(rare_oid, old_tid)
        old_history_ok = (meta["rare_final_marker"].encode() in old_data)

        # And the new transaction is appended after the old boundary.
        append_ok = storage._pos >= prefix["prefix_len"]
    finally:
        storage.close()

    return {"ok": True, "mode": "verify-after", "dir": str(directory),
            "current_contains_marker": after_ok,
            "current_marker_raw": current_marker,
            "prefix_untouched": prefix_ok,
            "old_revision_readable": old_history_ok,
            "append_boundary_ok": append_ok,
            "recovered_end_pos": storage._pos}


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

def run_worker(script: Path, worker_args: list[str], tag: str,
               log_dir: Path, timeout: int = 600) -> dict:
    cmd = [sys.executable, str(script), "worker"] + worker_args
    log_dir.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["PYTHONUNBUFFERED"] = "1"
    proc = subprocess.run(cmd, capture_output=True, text=True,
                          env=env, timeout=timeout)
    (log_dir / f"{tag}.stdout.log").write_text(proc.stdout)
    (log_dir / f"{tag}.stderr.log").write_text(proc.stderr)
    if proc.returncode != 0:
        raise RuntimeError(
            f"worker {tag} failed exit={proc.returncode}\n"
            f"--- stderr tail ---\n{proc.stderr[-4000:]}")
    for line in reversed(proc.stdout.splitlines()):
        if line.startswith("W04JSON "):
            return json.loads(line[len("W04JSON "):])
    raise RuntimeError(f"worker {tag} produced no W04JSON line; "
                       f"stdout tail: {proc.stdout[-2000:]}; "
                       f"stderr tail: {proc.stderr[-2000:]}")


def copy_fixture(src: Path, dst: Path, names: list[str]) -> None:
    dst.mkdir(parents=True, exist_ok=True)
    for name in names:
        shutil.copy2(src / name, dst / name)


def orchestrate(args) -> int:
    work = Path(args.workdir).resolve()
    if work.exists() and args.clean:
        shutil.rmtree(work)
    work.mkdir(parents=True, exist_ok=True)
    log_dir = work / "logs"
    script = Path(__file__).resolve()
    T, K, P, R = args.txns, args.workers, args.payload, args.runs

    ledger: dict = {"workdir": str(work), "scale": {"txns": T, "workers": K,
                                                    "payload": P, "runs": R},
                    "scenarios": {}, "timing": {}, "checks": [],
                    "measurements": []}

    def check(name: str, ok: bool, detail: str = "") -> bool:
        ledger["checks"].append({"name": name, "passed": bool(ok),
                                 "detail": detail})
        print(f"[{'PASS' if ok else 'FAIL'}] {name} {detail}")
        return bool(ok)

    print(f"== W04 acceptance in {work} (T={T} K={K} P={P} runs={R}) ==")

    # ---- Build the four scenario templates, each in its own worker process --
    print("-- building healthy index scenario (independent process)")
    healthy = run_worker(script, ["build", "--dir", str(work / "healthy"),
                                  "--txns", str(T), "--workers", str(K),
                                  "--payload", str(P)], "build-healthy",
                         log_dir)
    print("-- building lag-by-two scenario (two-phase crash emulation)")
    lag_setup = run_worker(script, ["setup-lag", "--dir", str(work / "lag"),
                                    "--txns", str(T), "--workers", str(K),
                                    "--payload", str(P)], "setup-lag", log_dir)
    print("-- building partial-index scenarios")
    partial = run_worker(script, ["setup-partial", "--dir",
                                  str(work / "partial"), "--txns", str(T),
                                  "--workers", str(K), "--payload", str(P),
                                  "--kind", "truncate_half"],
                          "setup-partial", log_dir)
    partial_g = run_worker(script, ["setup-partial", "--dir",
                                     str(work / "partial_garbage"),
                                     "--txns", str(T), "--workers", str(K),
                                     "--payload", str(P),
                                     "--kind", "garbage_prefix"],
                           "setup-partial-garbage", log_dir)
    print("-- building pre-pack lagging index scenario")
    pack = run_worker(script, ["setup-pack", "--dir", str(work / "pack"),
                               "--txns", str(T), "--workers", str(K),
                               "--payload", str(P)], "setup-pack", log_dir)

    # Preserve a PRISTINE copy of the two-txn-lag fixture before any
    # recovery worker opens (and thereby heals) work/lag.  The timing arm
    # must measure the stale-index path, not a later healed healthy index.
    timing_source = work / "timing-source"
    copy_fixture(work / "lag", timing_source,
                 ["lab.fs", "lab.fs.index", "meta.json"])

    # ---- Full-scan oracle on identical lag data (no index) ------------------
    oracle_dir = work / "oracle_full"
    copy_fixture(work / "lag", oracle_dir, ["lab.fs", "meta.json"])
    oracle = run_worker(script, ["recover", "--dir", str(oracle_dir),
                                  "--label", "oracle-full-scan",
                                  "--include-entries"],
                         "recover-oracle", log_dir)

    # ---- Functional recovery of each required scenario ----------------------
    rec_healthy = run_worker(script, ["recover", "--dir", str(work / "healthy"),
                                     "--label", "healthy"], "recover-healthy",
                            log_dir)
    rec_lag = run_worker(script, ["recover", "--dir", str(work / "lag"),
                                   "--label", "lag2", "--include-entries"],
                          "recover-lag", log_dir)
    rec_partial = run_worker(script, ["recover", "--dir", str(work / "partial"),
                                     "--label", "partial"],
                            "recover-partial", log_dir)
    rec_partial_g = run_worker(script, ["recover", "--dir",
                                        str(work / "partial_garbage"),
                                        "--label", "partial-garbage"],
                               "recover-partial-garbage", log_dir)
    rec_pack = run_worker(script, ["recover", "--dir", str(work / "pack"),
                                  "--label", "pre-pack"],
                          "recover-pack", log_dir)

    scenarios = {
        "healthy": rec_healthy, "lag2": rec_lag, "partial": rec_partial,
        "partial_garbage": rec_partial_g, "pre_pack": rec_pack,
        "oracle_full": oracle,
    }
    ledger["scenarios"] = scenarios

    # ---- Scenario assertions ----------------------------------------------
    all_ok = True

    r = rec_healthy["report"]
    all_ok &= check("healthy: classification", r["state"] == "healthy",
                    f"state={r['state']}")
    all_ok &= check("healthy: no tail scanned",
                    r["scanned_bytes"] == 0 and
                    r["first_committable_pos"] == r["anchor_pos"],
                    f"range={r['scanned_ranges']}")
    all_ok &= check("healthy: logical values",
                    rec_healthy["logical"]["rare_ok"] and
                    rec_healthy["logical"]["workers_ok"],
                    f"rare={rec_healthy['rare_raw_marker']}")

    r = rec_lag["report"]
    lag_range = r["scanned_ranges"][0]
    all_ok &= check("lag2: classified trustworthy stale",
                    r["state"] == "stale" and
                    r["scan_mode"] == "incremental_tail",
                    f"state={r['state']} mode={r['scan_mode']}")
    all_ok &= check("lag2: scanned exactly the two-txn tail",
                    lag_range["start"] == r["anchor_pos"] and
                    r["transactions_scanned"] == 2 and
                    lag_range["end"] == r["recovered_end_pos"] and
                    lag_range["bytes_scanned"] > 0,
                    f"range=[{lag_range['start']},{lag_range['end']}) "
                    f"txns={r['transactions_scanned']} "
                    f"records={r['records_scanned']}")
    all_ok &= check("lag2: rare OID sees final two-txn value",
                    rec_lag["rare_raw_marker"] == str(T) and
                    rec_lag["logical"]["rare_ok"] and
                    rec_lag["logical"]["workers_ok"],
                    f"rare_marker={rec_lag['rare_raw_marker']}")
    all_ok &= check("lag2: reconciles with full scan of identical bytes",
                    rec_lag["fingerprint"] == oracle["fingerprint"] and
                    rec_lag["oid_count"] == oracle["oid_count"],
                    f"lag_fp={rec_lag['fingerprint'][:16]} "
                    f"full_fp={oracle['fingerprint'][:16]} "
                    f"oids={rec_lag['oid_count']}")
    ledger["lag_scanned_bytes"] = lag_range["bytes_scanned"]
    ledger["full_scan_bytes"] = oracle["report"]["scanned_bytes"]

    r = rec_partial["report"]
    all_ok &= check("partial: classified partial index",
                    r["state"] == "partial" and r["scan_mode"] == "full",
                    f"state={r['state']} load_error={r['index_load_error']}")
    all_ok &= check("partial: full log range scanned",
                    r["scanned_ranges"][0]["start"] == 4 and
                    r["scanned_ranges"][0]["end"] == r["recovered_end_pos"] and
                    r["transactions_scanned"] >= T,
                    f"range={r['scanned_ranges'][0]} txns="
                    f"{r['transactions_scanned']}")
    all_ok &= check("partial: recovery yields consistent logical data",
                    rec_partial["logical"]["rare_ok"] and
                    rec_partial["logical"]["workers_ok"],
                    f"rare={rec_partial['rare_raw_marker']}")
    all_ok &= check("partial: index healed after open",
                    r["index_rewritten_at_open"] is True,
                    "new .index written during full scan")

    r = rec_partial_g["report"]
    all_ok &= check("partial-garbage: rejected and fully recovered",
                    r["state"] == "partial" and
                    rec_partial_g["logical"]["rare_ok"],
                    f"state={r['state']} err={r['index_load_error']}")

    r = rec_pack["report"]
    pack = r.get("pack_switch") or {}
    all_ok &= check("pack: pre-pack index classified as generation mismatch",
                    r["state"] == "pre_pack" and r["scan_mode"] == "full",
                    f"state={r['state']}")
    all_ok &= check("pack: switch ledger reconciles versions",
                    bool(pack) and pack.get("old_exists") and
                    pack.get("head_tid_continuous") is True and
                    pack.get("pre_switch_last_tid") ==
                    pack.get("post_switch_last_tid") and
                    pack.get("old_txn_count", 0) >
                    pack.get("current_txn_count", 0),
                    f"old_txns={pack.get('old_txn_count')} "
                    f"new_txns={pack.get('current_txn_count')} "
                    f"pre_head={pack.get('pre_switch_last_tid')} "
                    f"post_head={pack.get('post_switch_last_tid')}")
    all_ok &= check("pack: logical data consistent across switch",
                    rec_pack["logical"]["rare_ok"] and
                    rec_pack["logical"]["workers_ok"],
                    f"rare={rec_pack['rare_raw_marker']} oids="
                    f"{rec_pack['oid_count']}")
    # Cross-check the pack ledger file produced by the setup worker.
    pack_ledger = json.loads((work / "pack" / "pack-ledger.json").read_text())
    pre_tids = [t["tid"] for t in pack_ledger["before_switch"]["transactions"]]
    post_tids = [t["tid"] for t in pack_ledger["after_switch"]["transactions"]]
    all_ok &= check("pack: post-switch head version is the pre-switch head",
                    pre_tids[-1] == post_tids[-1] and
                    pre_tids[-1] in post_tids,
                    f"pre_n={len(pre_tids)} post_n={len(post_tids)}")

    # ---- Performance gate: lag index vs index-less healthy full scan ------
    print("-- timing independent processes (min of %d each)" % R)
    lag_times, full_times = [], []
    timing_arm_ok = True
    for i in range(R):
        lag_run = work / "timing" / f"lag_{i}"
        full_run = work / "timing" / f"full_{i}"
        copy_fixture(timing_source, lag_run,
                      ["lab.fs", "lab.fs.index", "meta.json"])
        copy_fixture(timing_source, full_run, ["lab.fs", "meta.json"])
        tl = run_worker(script, ["recover", "--dir", str(lag_run),
                                "--label", f"lag-timing-{i}",
                                "--timing-only"],
                        f"time-lag-{i}", log_dir, timeout=900)
        tf = run_worker(script, ["recover", "--dir", str(full_run),
                                 "--label", f"full-timing-{i}",
                                 "--timing-only"],
                        f"time-full-{i}", log_dir, timeout=900)
        lag_times.append(tl["open_seconds"])
        full_times.append(tf["open_seconds"])
        arm_ok = (tl["report"]["state"] == "stale"
                  and tl["report"]["transactions_scanned"] == 2
                  and tf["report"]["state"] == "absent")
        timing_arm_ok = timing_arm_ok and arm_ok
        ledger["measurements"].append({
            "run": i, "lag_open_seconds": tl["open_seconds"],
            "full_open_seconds": tf["open_seconds"],
            "lag_report_seconds": tl["report"]["recovery_seconds"],
            "full_report_seconds": tf["report"]["recovery_seconds"],
            "lag_state": tl["report"]["state"],
            "lag_txns_scanned": tl["report"]["transactions_scanned"],
            "full_state": tf["report"]["state"],
            "arm_classification_ok": arm_ok,
        })
        print(f"   run {i}: lag({tl['report']['state']},"
              f"{tl['report']['transactions_scanned']}txn)="
              f"{tl['open_seconds']:.4f}s "
              f"full({tf['report']['state']})={tf['open_seconds']:.4f}s")

    lag_best = min(lag_times)
    full_best = min(full_times)
    ratio = full_best / lag_best if lag_best > 0 else float("inf")
    ledger["timing"] = {"lag_times": lag_times, "full_times": full_times,
                        "lag_best": lag_best, "full_best": full_best,
                        "speedup_ratio": ratio, "required_ratio": 2.0,
                        "lag_arm_is_stale_two_txn": timing_arm_ok}
    all_ok &= check("performance: timing arm really uses the 2-txn stale index",
                    timing_arm_ok,
                    "every lag timing run classified stale with 2 scanned "
                    "txns; every full run had no index")
    all_ok &= check("performance: lag recovery >= 2x faster than full scan",
                    ratio >= 2.0,
                    f"lag_best={lag_best:.4f}s full_best={full_best:.4f}s "
                    f"ratio={ratio:.2f}x")

    # ---- Post-recovery writes must append without overwriting history ------
    scenario_dirs = {
        "healthy": work / "healthy",
        "lag2": work / "lag",
        "partial": work / "partial",
        "pre_pack": work / "pack",
    }
    for label, rec in [("healthy", rec_healthy), ("lag2", rec_lag),
                       ("partial", rec_partial), ("pre_pack", rec_pack)]:
        scenario_dir = scenario_dirs[label]
        marker = RARE_AFTER.format(label=label)
        w = run_worker(script, ["write-after", "--dir", str(scenario_dir),
                                "--marker", marker],
                       f"write-after-{label}", log_dir)
        v = run_worker(script, ["verify-after", "--dir", str(scenario_dir),
                                "--marker", marker,
                                "--old-rare-tid", rec["rare_tid"]],
                       f"verify-after-{label}", log_dir)
        ledger["scenarios"][label]["write_after"] = w
        ledger["scenarios"][label]["verify_after"] = v
        ok = (v["current_contains_marker"] and v["prefix_untouched"] and
              v["old_revision_readable"] and v["append_boundary_ok"])
        all_ok &= check(f"write/{label}: new write appends; history intact",
                        ok,
                        f"marker={v['current_contains_marker']} "
                        f"prefix={v['prefix_untouched']} "
                        f"old_rev={v['old_revision_readable']} "
                        f"boundary={v['append_boundary_ok']}")

    report_path = work / "acceptance-report.json"
    report_path.write_text(json.dumps(ledger, ensure_ascii=False, indent=1))
    print(f"\n== ledger written to {report_path}")
    print(f"== speedup ratio (best-of-{R}): {ratio:.2f}x "
          f"(lag {lag_best:.4f}s vs full {full_best:.4f}s)")
    print("== RESULT:", "ALL CHECKS PASSED" if all_ok else "FAILURES PRESENT")
    return 0 if all_ok else 1


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_all = sub.add_parser("all", help="run the full acceptance orchestration")
    p_all.add_argument("--workdir", required=True)
    p_all.add_argument("--txns", type=int, default=120)
    p_all.add_argument("--workers", type=int, default=96)
    p_all.add_argument("--payload", type=int, default=4096)
    p_all.add_argument("--runs", type=int, default=3)
    p_all.add_argument("--clean", action="store_true", default=True)
    p_all.set_defaults(func=orchestrate)

    p_build = sub.add_parser("build")
    p_build.add_argument("--dir", required=True)
    p_build.add_argument("--txns", type=int, default=120)
    p_build.add_argument("--workers", type=int, default=96)
    p_build.add_argument("--payload", type=int, default=4096)
    p_build.set_defaults(func=cmd_build)

    p_lag = sub.add_parser("setup-lag")
    p_lag.add_argument("--dir", required=True)
    p_lag.add_argument("--txns", type=int, default=120)
    p_lag.add_argument("--workers", type=int, default=96)
    p_lag.add_argument("--payload", type=int, default=4096)
    p_lag.set_defaults(func=cmd_setup_lag)

    p_part = sub.add_parser("setup-partial")
    p_part.add_argument("--dir", required=True)
    p_part.add_argument("--txns", type=int, default=120)
    p_part.add_argument("--workers", type=int, default=96)
    p_part.add_argument("--payload", type=int, default=4096)
    p_part.add_argument("--kind", default="truncate_half")
    p_part.set_defaults(func=cmd_setup_partial)

    p_pack = sub.add_parser("setup-pack")
    p_pack.add_argument("--dir", required=True)
    p_pack.add_argument("--txns", type=int, default=120)
    p_pack.add_argument("--workers", type=int, default=96)
    p_pack.add_argument("--payload", type=int, default=4096)
    p_pack.set_defaults(func=cmd_setup_pack)

    p_rec = sub.add_parser("recover")
    p_rec.add_argument("--dir", required=True)
    p_rec.add_argument("--label", default="")
    p_rec.add_argument("--timing-only", action="store_true")
    p_rec.add_argument("--include-entries", action="store_true")
    p_rec.set_defaults(func=cmd_recover)

    p_w = sub.add_parser("write-after")
    p_w.add_argument("--dir", required=True)
    p_w.add_argument("--marker", required=True)
    p_w.set_defaults(func=cmd_write_after)

    p_v = sub.add_parser("verify-after")
    p_v.add_argument("--dir", required=True)
    p_v.add_argument("--marker", required=True)
    p_v.add_argument("--old-rare-tid", required=True)
    p_v.set_defaults(func=cmd_verify_after)

    # Worker entry: the orchestrator invokes `script worker <mode> ...`.
    if len(sys.argv) > 1 and sys.argv[1] == "worker":
        sys.argv = [sys.argv[0]] + sys.argv[2:]
        args = parser.parse_args()
        result = args.func(args)
        print("W04JSON " + json.dumps(result, ensure_ascii=False))
        return 0

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
