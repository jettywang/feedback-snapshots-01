##############################################################################
#
# Copyright (c) 2026 Zope Foundation and Contributors.
# All Rights Reserved.
#
# This software is subject to the provisions of the Zope Public License,
# Version 2.1 (ZPL).  A copy of the ZPL should accompany this distribution.
# THIS SOFTWARE IS PROVIDED "AS IS" AND ANY AND ALL EXPRESS OR IMPLIED
# WARRANTIES ARE DISCLAIMED, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
# WARRANTIES OF TITLE, MERCHANTABILITY, AGAINST INFRINGEMENT, AND FITNESS
# FOR A PARTICULAR PURPOSE
#
##############################################################################
"""Tests for crash-safe persistent-index recovery (SS-261208-W04).

Exercise the classification and reconciliation added to
:mod:`ZODB.FileStorage.recovery` and its integration in
:class:`ZODB.FileStorage.FileStorage`.  The tests are plain
``unittest`` cases so they run under both pytest and zope.testrunner and
only require the pinned runtime dependencies.
"""

import contextlib
import hashlib
import io
import json
import os
import shutil
import tempfile
import time
import unittest
from pathlib import Path

import persistent
import transaction

from ZODB import DB
from ZODB._compat import _protocol
from ZODB._compat import dump
from ZODB.FileStorage import FileStorage
from ZODB.FileStorage import recovery
from ZODB.FileStorage.recovery import INDEX_HEALTHY
from ZODB.FileStorage.recovery import INDEX_PARTIAL
from ZODB.FileStorage.recovery import INDEX_PRE_PACK
from ZODB.FileStorage.recovery import INDEX_STALE
from ZODB.fsIndex import fsIndex


class Rec(persistent.Persistent):
    def __init__(self, seq=0, payload=b""):
        self.seq = seq
        self.payload = payload


def build_workload(directory, updates=20, workers=8, payload_size=512):
    """Build a canonical workload and close cleanly (index is current)."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    fs_path = directory / "lab.fs"
    storage = FileStorage(str(fs_path))
    db = DB(storage)
    conn = db.open()
    root = conn.root()
    rare = Rec(0, b"rare-initial")
    root["rare"] = rare
    recs = []
    for j in range(workers):
        rec = Rec(0, bytes([65 + j]) * payload_size)
        root[f"w{j}"] = rec
        recs.append(rec)
    transaction.commit()
    rare_oid = rare._p_oid.hex()
    for t in range(1, updates + 1):
        for j, rec in enumerate(recs):
            rec.seq = t
            rec.payload = bytes([48 + (t % 10)]) * payload_size
        if t >= updates - 1:
            rare.seq = t
            rare.payload = f"W04-RARE-FINAL-{t}".encode() * 4
        transaction.commit()
    meta = {
        "rare_oid": rare_oid,
        "workers": workers,
        "updates": updates,
        "final_worker_byte": 48 + (updates % 10),
        "payload_size": payload_size,
    }
    (directory / "meta.json").write_text(json.dumps(meta))
    conn.close()
    db.close()
    return meta


def fingerprint(storage):
    digest = hashlib.sha256()
    count = 0
    for oid in sorted(storage._index.keys()):
        data, tid = storage.load(oid)
        digest.update(oid)
        digest.update(tid)
        digest.update(hashlib.sha256(data).digest())
        count += 1
    return digest.hexdigest(), count


def append_two_tail(fs_path, meta):
    """Append two commits without refreshing the .index.

    Mirrors a process that exits after durable commits but before
    FileStorage.close() saves the index, leaving the index two
    transactions behind the data log.
    """
    storage = FileStorage(str(fs_path))
    db = DB(storage)
    conn = db.open()
    root = conn.root()
    rare = root["rare"]
    recs = [root[f"w{j}"] for j in range(meta["workers"])]
    anchor_updates = meta["updates"] - 2
    for t in (anchor_updates + 1, anchor_updates + 2):
        for rec in recs:
            rec.seq = t
            rec.payload = bytes([48 + (t % 10)]) * meta["payload_size"]
        rare.seq = t
        rare.payload = f"W04-RARE-FINAL-{t}".encode() * 4
        transaction.commit()
    storage._file.flush()
    os.fsync(storage._file.fileno())
    storage._lock_file.close()
    if storage._tfile is not None:
        storage._tfile.close()
    storage._file.close()


class IndexRecoveryTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="w04-index-",
                                                dir=os.environ.get("TMPDIR"))
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_healthy_index_reports_zero_tail(self):
        d = self.tmp / "h"
        meta = build_workload(d, updates=6)
        st = FileStorage(str(d / "lab.fs"))
        try:
            report = st.recovery_report
            self.assertEqual(st._used_index, 1)
            self.assertEqual(report.state, INDEX_HEALTHY)
            self.assertEqual(report.scan_mode, "incremental_tail")
            self.assertEqual(report.scanned_bytes, 0)
            self.assertEqual(report.scanned_ranges[0]["start"],
                             report.anchor_pos)
            self.assertEqual(report.first_committable_pos, st._pos)
            self.assertEqual(st._pos, os.path.getsize(d / "lab.fs"))
            # Last txn rewrites all workers plus the rare OID; the root
            # record belongs to the creation transaction.
            self.assertEqual(report.anchor_records_checked,
                             meta["workers"] + 1)
            json.loads(report.to_json())
        finally:
            st.close()

    def test_empty_storage_index_is_healthy_and_writable(self):
        d = self.tmp / "empty"
        d.mkdir()
        fs_path = d / "lab.fs"
        # Create the storage and close without any commit: the index is an
        # empty snapshot anchored at the 4-byte magic offset.
        FileStorage(str(fs_path)).close()
        self.assertTrue((d / "lab.fs.index").exists())

        st = FileStorage(str(fs_path))
        try:
            report = st.recovery_report
            self.assertEqual(report.state, INDEX_HEALTHY)
            self.assertEqual(report.anchor_pos, 4)
            self.assertEqual(report.first_committable_pos, 4)
            self.assertEqual(st._pos, 4)

            db = DB(st)
            conn = db.open()
            conn.root()["k"] = 1
            transaction.commit()
            conn.close()
            db.close()
        finally:
            st.close()

        st2 = FileStorage(str(fs_path))
        try:
            db = DB(st2)
            conn = db.open()
            self.assertEqual(conn.root()["k"], 1)
            conn.close()
            db.close()
        finally:
            st2.close()

    def test_lagging_index_two_txns_trusted_and_matches_full_scan(self):
        base = self.tmp / "base"
        meta = build_workload(base, updates=20, workers=8, payload_size=2048)

        lag = self.tmp / "lag"
        lag.mkdir()
        shutil.copy2(base / "lab.fs", lag / "lab.fs")
        shutil.copy2(base / "lab.fs.index", lag / "lab.fs.index")
        lag_meta = dict(meta, updates=22)
        (lag / "meta.json").write_text(json.dumps(lag_meta))
        append_two_tail(lag / "lab.fs", lag_meta)

        oracle = self.tmp / "oracle"
        oracle.mkdir()
        shutil.copy2(lag / "lab.fs", oracle / "lab.fs")
        shutil.copy2(lag / "meta.json", oracle / "meta.json")
        oracle_st = FileStorage(str(oracle / "lab.fs"))
        try:
            self.assertEqual(oracle_st._used_index, 0)
            self.assertEqual(oracle_st.recovery_report.state, "absent")
            fp_full, n_full = fingerprint(oracle_st)
            full_bytes = oracle_st.recovery_report.scanned_bytes
            rare_oid = bytes.fromhex(lag_meta["rare_oid"])
            oracle_rare_tid = oracle_st.load(rare_oid)[1]
        finally:
            oracle_st.close()

        st = FileStorage(str(lag / "lab.fs"))
        try:
            report = st.recovery_report
            self.assertEqual(st._used_index, 1)
            self.assertEqual(report.state, INDEX_STALE)
            self.assertEqual(report.scan_mode, "incremental_tail")
            rng = report.scanned_ranges[0]
            self.assertEqual(rng["start"], report.anchor_pos)
            self.assertEqual(report.transactions_scanned, 2)
            self.assertEqual(rng["end"], st._pos)
            self.assertEqual(st._pos, os.path.getsize(lag / "lab.fs"))
            self.assertTrue(0 < report.scanned_bytes < full_bytes * 0.5)
            fp_lag, n_lag = fingerprint(st)
            self.assertEqual((fp_lag, n_lag), (fp_full, n_full))
            data, rare_tid = st.load(rare_oid)
            self.assertIn(b"W04-RARE-FINAL-22", data)
            self.assertEqual(rare_tid, oracle_rare_tid)

            db = DB(st)
            conn = db.open()
            try:
                self.assertIn(b"W04-RARE-FINAL-22",
                              bytes(conn.root()["rare"].payload))
                for j in range(lag_meta["workers"]):
                    rec = conn.root()[f"w{j}"]
                    self.assertEqual(rec.seq, 22)
                    self.assertEqual(bytes(rec.payload)[0],
                                     48 + (22 % 10))
            finally:
                conn.close()
                db.close()
        finally:
            st.close()

    def test_partial_index_triggers_full_scan_and_heals(self):
        d = self.tmp / "p"
        meta = build_workload(d, updates=8)
        index_path = d / "lab.fs.index"
        raw = index_path.read_bytes()
        index_path.write_bytes(raw[: len(raw) // 2])

        st = FileStorage(str(d / "lab.fs"))
        try:
            report = st.recovery_report
            self.assertEqual(st._used_index, 0)
            self.assertEqual(report.state, INDEX_PARTIAL)
            self.assertEqual(report.scan_mode, "full")
            self.assertIsNotNone(report.index_load_error)
            self.assertEqual(report.scanned_ranges[0]["start"], 4)
            self.assertEqual(report.scanned_ranges[0]["end"], st._pos)
            self.assertGreaterEqual(report.transactions_scanned, 8)
            rare_oid = bytes.fromhex(meta["rare_oid"])
            data, _ = st.load(rare_oid)
            self.assertIn(b"W04-RARE-FINAL-8", data)
        finally:
            st.close()

        self.assertTrue(index_path.exists() and index_path.stat().st_size > 0)
        reloaded = fsIndex.load(str(index_path))
        self.assertGreater(reloaded["pos"], 4)

    def test_partial_index_variants_are_safe(self):
        for kind in ("garbage", "torn_tail"):
            with self.subTest(kind=kind):
                d = self.tmp / f"p-{kind}"
                meta = build_workload(d, updates=6)
                index_path = d / "lab.fs.index"
                raw = index_path.read_bytes()
                if kind == "garbage":
                    index_path.write_bytes(b"W04-PARTIAL" * 32 + raw[256:])
                else:
                    index_path.write_bytes(raw[: int(len(raw) * 0.8)])
                st = FileStorage(str(d / "lab.fs"))
                try:
                    self.assertEqual(st.recovery_report.state, INDEX_PARTIAL)
                    self.assertEqual(st.recovery_report.scan_mode, "full")
                    rare_oid = bytes.fromhex(meta["rare_oid"])
                    data, _ = st.load(rare_oid)
                    self.assertIn(
                        f"W04-RARE-FINAL-{meta['updates']}".encode(), data)
                finally:
                    st.close()

    def test_pre_pack_stale_index_reconciles_switch_and_appends(self):
        d = self.tmp / "pack"
        meta = build_workload(d, updates=24, workers=8, payload_size=1024)
        fs_path = d / "lab.fs"
        index_path = d / "lab.fs.index"
        pre_pack_index = index_path.read_bytes()

        st = FileStorage(str(fs_path))
        db = DB(st)
        conn = db.open()
        db.pack(time.time())
        conn.close()
        db.close()
        self.assertTrue((d / "lab.fs.old").exists())

        index_path.write_bytes(pre_pack_index)

        recovered = FileStorage(str(fs_path))
        prefix_len = recovered._pos
        rare_oid = bytes.fromhex(meta["rare_oid"])
        try:
            report = recovered.recovery_report
            self.assertEqual(report.state, INDEX_PRE_PACK)
            self.assertEqual(report.scan_mode, "full")
            pack = report.pack_switch
            self.assertIsNotNone(pack)
            self.assertTrue(pack["old_exists"])
            self.assertTrue(pack["head_tid_continuous"])
            self.assertEqual(pack["pre_switch_last_tid"],
                             pack["post_switch_last_tid"])
            self.assertGreater(pack["old_txn_count"],
                               pack["current_txn_count"])
            rare_data, rare_tid = recovered.load(rare_oid)
            self.assertIn(b"W04-RARE-FINAL-24", rare_data)

            prefix_hash = hashlib.sha256()
            recovered._file.seek(0)
            prefix_hash.update(recovered._file.read(prefix_len))
            prefix_hash = prefix_hash.hexdigest()

            db = DB(recovered)
            conn = db.open()
            conn.root()["rare"].payload = b"W04-AFTER-PACK"
            transaction.commit()
            conn.close()
            db.close()
        finally:
            recovered.close()

        st2 = FileStorage(str(fs_path), read_only=True)
        try:
            with open(fs_path, "rb") as handle:
                handle.seek(0)
                now_hash = hashlib.sha256(
                    handle.read(prefix_len)).hexdigest()
            self.assertEqual(now_hash, prefix_hash)
            data, _ = st2.load(rare_oid)
            self.assertIn(b"W04-AFTER-PACK", data)
            old_data = st2.loadSerial(rare_oid, rare_tid)
            self.assertIn(b"W04-RARE-FINAL-24", old_data)
            self.assertGreaterEqual(st2._pos, prefix_len)
        finally:
            st2.close()

    def test_dict_index_conversion_still_works_with_report(self):
        d = self.tmp / "dict"
        meta = build_workload(d, updates=4)
        index_path = d / "lab.fs.index"
        loaded = fsIndex.load(str(index_path))
        old_index = loaded["index"]
        self.assertIsInstance(old_index, fsIndex)
        loaded["index"] = dict(old_index)
        with open(index_path, "wb") as fp:
            dump(loaded, fp, _protocol)

        st = FileStorage(str(d / "lab.fs"))
        try:
            self.assertIsInstance(st._index, fsIndex)
            self.assertIn(st.recovery_report.state,
                          (INDEX_HEALTHY, INDEX_STALE))
            rare_oid = bytes.fromhex(meta["rare_oid"])
            data, _ = st.load(rare_oid)
            self.assertIn(
                f"W04-RARE-FINAL-{meta['updates']}".encode(), data)
        finally:
            st.close()

        st_ro = FileStorage(str(d / "lab.fs"), read_only=True)
        try:
            self.assertIsInstance(st_ro._index, fsIndex)
        finally:
            st_ro.close()

    def test_recover_helper_and_cli_json(self):
        d = self.tmp / "cli"
        build_workload(d, updates=2)
        storage, report = recovery.recover(str(d / "lab.fs"))
        try:
            self.assertTrue(report.data_path.endswith("lab.fs"))
            self.assertIn(report.state, (INDEX_HEALTHY, INDEX_STALE))
        finally:
            storage.close()

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = recovery.main([str(d / "lab.fs"), "--json"])
        self.assertEqual(rc, 0)
        ledger = json.loads(buf.getvalue())
        self.assertIn(ledger["state"], (INDEX_HEALTHY, INDEX_STALE))


if __name__ == "__main__":
    unittest.main()
