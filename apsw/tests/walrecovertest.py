#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# See the accompanying LICENSE file.

from __future__ import annotations

import os
import pathlib
import shutil
import struct
import tempfile
import time
import unittest

import apsw

from apsw import walrecover as wr


class WalRecover(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self.tmp.name)
        self.db_path = self.dir / "lab.db"
        self.wal_path = self.dir / "lab.db-wal"

    def tearDown(self):
        self.tmp.cleanup()

    def _connect(self, **pragma):
        connection = apsw.Connection(str(self.db_path))
        connection.pragma("journal_mode", "wal")
        connection.pragma("wal_autocheckpoint", 0)
        for name, value in pragma.items():
            connection.pragma(name, value)
        return connection

    def test_header_and_frame_checksums(self):
        connection = self._connect()
        connection.execute("create table demo(n)")
        connection.execute("insert into demo values(1)")
        snapshot = wr.read_wal(str(self.wal_path))
        self.assertEqual(snapshot.header.page_size, connection.pragma("page_size"))
        self.assertIn(snapshot.header.magic, (wr.WAL_MAGIC_BIG_ENDIAN, wr.WAL_MAGIC_LITTLE_ENDIAN))
        self.assertGreater(len(snapshot.frames), 0)
        # Every committed transaction ends on a frame carrying the commit
        # marker; the last committed frame must therefore be a commit frame.
        self.assertTrue(snapshot.committed_frames()[-1].is_commit)
        self.assertFalse(snapshot.has_incomplete_tail)
        connection.close()

    def test_invalid_header_rejected(self):
        with self.assertRaises(wr.WalError):
            wr.read_wal(b"not a wal file at all, too short")
        bad = bytearray(self._fresh_wal_bytes())
        bad[0] ^= 0xFF
        with self.assertRaises(wr.WalError):
            wr.read_wal(bytes(bad))

    def _fresh_wal_bytes(self) -> bytes:
        connection = self._connect()
        connection.execute("create table demo(n)")
        connection.execute("insert into demo values(1)")
        data = self.wal_path.read_bytes()
        connection.close()
        return data

    def test_recycled_same_size_wal_has_distinct_identity(self):
        connection = self._connect()
        connection.execute("create table demo(n)")
        identities, sizes = [], []
        for value in range(1, 5):
            connection.execute("insert into demo values(?)", (value,))
            snapshot = wr.read_wal(str(self.wal_path))
            identities.append(snapshot.identity.as_key())
            sizes.append(self.wal_path.stat().st_size)
            # No other connection is open, so a truncate checkpoint fully
            # restarts the WAL at the same path with a fresh salt.
            connection.wal_checkpoint(mode=apsw.SQLITE_CHECKPOINT_TRUNCATE)
        connection.close()

        # After the first (creation) cycle every recycled WAL is the same
        # size, yet each generation has its own salt based identity.
        self.assertEqual(len(set(sizes[1:])), 1)
        self.assertEqual(len(set(identities)), len(identities))

    def test_identity_tracking_vfs_detects_recycle(self):
        # An inherited VFS xFullPathname cannot resolve a path reached through
        # a directory symlink on some platforms, so use the real location.
        if pathlib.Path(self.tmp.name) != pathlib.Path(pathlib.Path(self.tmp.name).resolve()):
            self.skipTest("Temporary directory is reached through a symlink")
        vfs = wr.WalIdentityVFS("walrecover-vfs", watched={str(self.db_path.resolve())})
        connection = apsw.Connection(str(self.db_path), vfs=vfs.name)
        connection.pragma("journal_mode", "wal")
        connection.pragma("wal_autocheckpoint", 0)
        connection.execute("create table demo(n)")
        connection.execute("insert into demo values(1)")
        first = wr.read_wal(str(self.wal_path)).identity
        self.assertFalse(vfs.is_stale(str(self.db_path.resolve()), first))

        # Recycle the WAL several times, leaving the final commit live so a
        # current generation can be read back from disk.
        for value in range(2, 5):
            connection.wal_checkpoint(mode=apsw.SQLITE_CHECKPOINT_TRUNCATE)
            connection.execute("insert into demo values(?)", (value,))

        current = wr.read_wal(str(self.wal_path)).identity
        # Same path and (after the first cycle) same size, but the cached
        # identity from the earlier generation is now reported stale.
        self.assertTrue(vfs.is_stale(str(self.db_path.resolve()), first))
        self.assertFalse(vfs.is_stale(str(self.db_path.resolve()), current))
        self.assertGreaterEqual(len(vfs.history(str(self.db_path.resolve()))), 2)
        connection.close()
        vfs.unregister()

    def test_open_reader_keeps_snapshot_while_reopen_sees_commit(self):
        connection = self._connect()
        connection.execute("create table demo(n)")
        connection.executemany("insert into demo values(?)", ((1,), (2,), (3,)))

        reader = apsw.Connection(str(self.db_path))
        reader.pragma("journal_mode", "wal")
        # An explicit read transaction pins the snapshot for its lifetime.
        reader.execute("begin")
        self.assertEqual(list(reader.execute("select n from demo order by n")), [(1,), (2,), (3,)])

        connection.wal_checkpoint(mode=apsw.SQLITE_CHECKPOINT_PASSIVE)
        connection.execute("insert into demo values(42)")

        # The already open snapshot is unchanged by the new commit.
        self.assertEqual(list(reader.execute("select n from demo order by n")), [(1,), (2,), (3,)])
        reader.execute("commit")

        # A freshly opened connection includes the confirmed new row.
        reopened = apsw.Connection(str(self.db_path))
        self.assertEqual(
            list(reopened.execute("select n from demo order by n")),
            [(1,), (2,), (3,), (42,)],
        )
        recovered = wr.recover(str(self.db_path))
        self.assertEqual(
            list(recovered.execute("select n from demo order by n")),
            [(1,), (2,), (3,), (42,)],
        )
        connection.close()
        reader.close()
        reopened.close()
        recovered.close()

    def test_torn_tail_is_excluded(self):
        connection = self._connect()
        connection.execute("create table demo(n)")
        connection.execute("insert into demo values(1)")
        good = self.wal_path.read_bytes()
        good_snapshot = wr.read_wal(good)
        page_size = good_snapshot.header.page_size

        # A partially written frame appended to an otherwise valid WAL.
        torn = good + (b"\x00" * (wr.WAL_FRAME_HEADER_SIZE + page_size // 2))
        snapshot = wr.read_wal(torn)
        self.assertEqual(len(snapshot.frames), len(good_snapshot.frames))
        self.assertTrue(snapshot.has_incomplete_tail)
        self.assertEqual(snapshot.valid_end, len(good))

        shutil.copy(self.db_path, self.dir / "torn.db")
        (self.dir / "torn.db-wal").write_bytes(torn)
        recovered = wr.recover(str(self.dir / "torn.db"))
        self.assertEqual(list(recovered.execute("select n from demo")), [(1,)])
        connection.close()
        recovered.close()

    def test_corrupt_frame_checksum_ends_valid_prefix(self):
        connection = self._connect()
        connection.execute("create table demo(n)")
        connection.execute("insert into demo values(1)")
        good = bytearray(self.wal_path.read_bytes())
        good[-1] ^= 0xFF
        snapshot = wr.read_wal(bytes(good))
        self.assertTrue(snapshot.has_incomplete_tail)
        connection.close()

    def test_foreign_salt_frame_ends_valid_prefix(self):
        connection = self._connect()
        connection.execute("create table demo(n)")
        connection.execute("insert into demo values(1)")
        good = bytearray(self.wal_path.read_bytes())
        # Corrupt the salt pair inside the first frame header (after page
        # number and db size, i.e. WAL header + 8 bytes into the frame header).
        salt_offset = wr.WAL_HEADER_SIZE + 8
        good[salt_offset] ^= 0x01
        snapshot = wr.read_wal(bytes(good))
        # A frame carrying a different generation's salt is not part of this
        # WAL's valid prefix, even though the path and size are unchanged.
        self.assertEqual(len(snapshot.frames), 0)
        self.assertTrue(snapshot.has_incomplete_tail)
        connection.close()

    def test_uncommitted_frames_excluded_even_with_valid_checksums(self):
        connection = self._connect()
        connection.execute("create table demo(n)")
        connection.execute("insert into demo values(1)")
        good = self.wal_path.read_bytes()
        header = wr._parse_header(good)
        page_size = header.page_size
        stride = wr.WAL_FRAME_HEADER_SIZE + page_size

        # Recompute the running checksum at the end of the valid prefix.
        seed1, seed2 = header.checksum1, header.checksum2
        offset = wr.WAL_HEADER_SIZE
        page_one = b""
        while offset + stride <= len(good):
            frame_header = good[offset : offset + wr.WAL_FRAME_HEADER_SIZE]
            page = good[offset + wr.WAL_FRAME_HEADER_SIZE : offset + stride]
            page_one = page
            seed1, seed2 = wr._checksum(frame_header[:8], seed1, seed2, header.big_endian)
            seed1, seed2 = wr._checksum(page, seed1, seed2, header.big_endian)
            offset += stride

        extra = b""
        for _ in range(2):
            seed1, seed2 = wr._checksum(struct.pack(">II", 1, 0), seed1, seed2, header.big_endian)
            seed1, seed2 = wr._checksum(page_one, seed1, seed2, header.big_endian)
            extra += struct.pack(">IIIIII", 1, 0, header.salt1, header.salt2, seed1, seed2) + page_one

        snapshot = wr.read_wal(good + extra)
        self.assertEqual(len(snapshot.frames), len(wr.read_wal(good).frames) + 2)
        # The two extra frames have valid checksums but no commit marker.
        self.assertEqual(len(snapshot.committed_frames()), len(wr.read_wal(good).committed_frames()))

        shutil.copy(self.db_path, self.dir / "uc.db")
        (self.dir / "uc.db-wal").write_bytes(good + extra)
        recovered = wr.recover(str(self.dir / "uc.db"))
        self.assertEqual(list(recovered.execute("select n from demo")), [(1,)])
        connection.close()
        recovered.close()

    def test_recover_to_output_file(self):
        connection = self._connect()
        connection.execute("create table demo(n)")
        connection.executemany("insert into demo values(?)", ((7,), (8,)))
        output = self.dir / "recovered.db"
        recovered = wr.recover(str(self.db_path), output=str(output))
        self.assertEqual(list(recovered.execute("select n from demo order by n")), [(7,), (8,)])
        recovered.close()
        on_disk = apsw.Connection(str(output))
        self.assertEqual(list(on_disk.execute("select n from demo order by n")), [(7,), (8,)])
        on_disk.close()
        connection.close()

    def test_recover_missing_wal_uses_database(self):
        connection = self._connect()
        connection.execute("create table demo(n)")
        connection.execute("insert into demo values(99)")
        connection.wal_checkpoint(mode=apsw.SQLITE_CHECKPOINT_TRUNCATE)
        connection.close()
        self.assertFalse(self.wal_path.exists())
        recovered = wr.recover(str(self.db_path))
        self.assertEqual(list(recovered.execute("select n from demo")), [(99,)])
        recovered.close()

    def test_32mib_reopen_budget(self):
        target = 32 * 1024 * 1024
        # Build directly into the main file using rollback mode so the size
        # is reached without accumulating an enormous WAL.
        builder = apsw.Connection(str(self.db_path))
        builder.pragma("synchronous", "normal")
        builder.execute("create table big(id integer primary key, payload text)")
        with builder:
            while os.path.getsize(self.db_path) < target:
                builder.executemany("insert into big(payload) values(?)", [("z" * 150,) for _ in range(8000)])
        base_rows = builder.execute("select count(*) from big").get
        builder.close()
        self.assertGreaterEqual(os.path.getsize(self.db_path), target)

        connection = apsw.Connection(str(self.db_path))
        connection.pragma("journal_mode", "wal")
        connection.pragma("synchronous", "normal")
        with connection:
            connection.executemany("insert into big(payload) values(?)", [("q" * 80,) for _ in range(2000)])

        start = time.perf_counter()
        recovered = wr.recover(str(self.db_path))
        self.assertEqual(recovered.execute("select count(*) from big").get, base_rows + 2000)
        recover_seconds = time.perf_counter() - start

        start = time.perf_counter()
        reopened = apsw.Connection(str(self.db_path))
        reopened_rows = reopened.execute("select count(*) from big").get
        reopen_seconds = time.perf_counter() - start

        self.assertLess(recover_seconds, 2.0)
        self.assertLess(reopen_seconds, 2.0)
        self.assertEqual(reopened_rows, base_rows + 2000)
        connection.close()
        recovered.close()
        reopened.close()


if __name__ == "__main__":
    unittest.main()
