##############################################################################
#
# Copyright (c) 2003 Zope Foundation and Contributors.
# All Rights Reserved.
#
# This software is subject to the provisions of the Zope Public License,
# Version 2.1 (ZPL).  A copy of the ZPL should accompany this distribution.
# THIS SOFTWARE IS PROVIDED "AS IS" AND ANY AND ALL EXPRESS OR IMPLIED
# WARRANTIES ARE DISCLAIMED, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
# WARRANTIES OF TITLE, MERCHANTABILITY, AGAINST INFRINGEMENT, AND FITNESS
# FOR A PARTICULAR PURPOSE.
#
##############################################################################
"""Tests of the file storage recovery script."""

import io as StringIO
import os
import random
import shutil
import struct
import sys
import tempfile
import unittest
from base64 import decodebytes

import transaction
from persistent.mapping import PersistentMapping

import ZODB
import ZODB.fsrecover
import ZODB.tests.util
from ZODB.FileStorage import FileStorage


class RecoverTest(ZODB.tests.util.TestCase):

    path = None

    def setUp(self):
        ZODB.tests.util.TestCase.setUp(self)
        self.path = 'source.fs'
        self.storage = FileStorage(self.path)
        self.populate()
        self.dest = 'dest.fs'
        self.recovered = None

    def tearDown(self):
        self.storage.close()
        if self.recovered is not None:
            self.recovered.close()
        temp = FileStorage(self.dest)
        temp.close()
        ZODB.tests.util.TestCase.tearDown(self)

    def populate(self):
        db = ZODB.DB(self.storage)
        cn = db.open()
        rt = cn.root()

        # Create a bunch of objects; the Data.fs is about 100KB.
        for i in range(50):
            d = rt[i] = PersistentMapping()
            transaction.commit()
            for j in range(50):
                d[j] = "a" * j
            transaction.commit()

    def damage(self, num, size):
        self.storage.close()
        # Drop size null bytes into num random spots.
        for i in range(num - 1):
            offset = random.randint(0, self.storage._pos - size)
            # Note that we open the file as r+, not a+. Seeking a file
            # open in append mode is effectively a no-op *depending on
            # platform*, as the write may simply append to the file. An
            # earlier version of this code opened the file in a+ mode,
            # meaning on some platforms it was only writing to the end of the
            # file, and so the test cases were always finding that bad data.
            # For compatibility with that, we do one write outside the loop
            # at the end.
            with open(self.path, "r+b") as f:
                f.seek(offset)
                f.write(b"\0" * size)

            with open(self.path, 'rb') as f:
                f.seek(offset)
                v = f.read(size)
                self.assertEqual(b"\0" * size, v)

        with open(self.path, 'a+b') as f:
            f.write(b"\0" * size)

    ITERATIONS = 5

    # Run recovery, from self.path to self.dest.  Return whatever
    # recovery printed to stdout, as a string.
    def recover(self):
        orig_stdout = sys.stdout
        faux_stdout = StringIO.StringIO()
        try:
            sys.stdout = faux_stdout
            try:
                ZODB.fsrecover.recover(
                    self.path, self.dest, verbose=0, partial=True, force=False,
                    pack=1)
            except SystemExit:
                raise RuntimeError("recover tried to exit")
        finally:
            sys.stdout = orig_stdout
        return faux_stdout.getvalue()

    # Caution:  because recovery is robust against many kinds of damage,
    # it's almost impossible for a call to self.recover() to raise an
    # exception.  As a result, these tests may pass even if fsrecover.py
    # is broken badly.  testNoDamage() tries to ensure that at least
    # recovery doesn't produce any error msgs if the input .fs is in
    # fact not damaged.
    def testNoDamage(self):
        output = self.recover()
        self.assertNotIn('error', output, output)
        self.assertIn('\n0 bytes removed during recovery', output, output)

        # Verify that the recovered database is identical to the original.
        with open(self.path, 'rb') as before:
            before_guts = before.read()

        with open(self.dest, 'rb') as after:
            after_guts = after.read()

        self.assertEqual(before_guts, after_guts,
                         "recovery changed a non-damaged .fs file")

    def testOneBlock(self):
        for i in range(self.ITERATIONS):
            self.damage(1, 1024)
            output = self.recover()
            self.assertIn('error', output, output)
            self.recovered = FileStorage(self.dest)
            self.recovered.close()
            os.remove(self.path)
            os.rename(self.dest, self.path)

    def testFourBlocks(self):
        for i in range(self.ITERATIONS):
            self.damage(4, 512)
            output = self.recover()
            self.assertIn('error', output, output)
            self.recovered = FileStorage(self.dest)
            self.recovered.close()
            os.remove(self.path)
            os.rename(self.dest, self.path)

    def testBigBlock(self):
        for i in range(self.ITERATIONS):
            self.damage(1, 32 * 1024)
            output = self.recover()
            self.assertIn('error', output, output)
            self.recovered = FileStorage(self.dest)
            self.recovered.close()
            os.remove(self.path)
            os.rename(self.dest, self.path)

    def testBadTransaction(self):
        # Find transaction headers and blast them.

        L = self.storage.undoLog()
        r = L[3]
        tid = decodebytes(r["id"] + b"\n")
        pos1 = self.storage._txn_find(tid, 0)

        r = L[8]
        tid = decodebytes(r["id"] + b"\n")
        pos2 = self.storage._txn_find(tid, 0)

        self.storage.close()

        # Overwrite the entire header.
        with open(self.path, "a+b") as f:
            f.seek(pos1 - 50)
            f.write(b"\0" * 100)
        output = self.recover()
        self.assertIn('error', output, output)
        self.recovered = FileStorage(self.dest)
        self.recovered.close()
        os.remove(self.path)
        os.rename(self.dest, self.path)

        # Overwrite part of the header.
        with open(self.path, "a+b") as f:
            f.seek(pos2 + 10)
            f.write(b"\0" * 100)
        output = self.recover()
        self.assertIn('error', output, output)
        self.recovered = FileStorage(self.dest)
        self.recovered.close()

    # Issue 1846:  When a transaction had 'c' status (not yet committed),
    # the attempt to open a temp file to write the trailing bytes fell
    # into an infinite loop.
    def testUncommittedAtEnd(self):
        # Find a transaction near the end.
        L = self.storage.undoLog()
        r = L[1]
        tid = decodebytes(r["id"] + b"\n")
        pos = self.storage._txn_find(tid, 0)

        # Overwrite its status with 'c'.
        with open(self.path, "r+b") as f:
            f.seek(pos + 16)
            current_status = f.read(1)
            self.assertEqual(current_status, b' ')
            f.seek(pos + 16)
            f.write(b'c')

        # Try to recover.  The original bug was that this never completed --
        # infinite loop in fsrecover.py.  Also, in the ZODB 3.2 line,
        # reference to an undefined global masked the infinite loop.
        self.recover()

        # Verify the destination got truncated.
        self.assertEqual(os.path.getsize(self.dest), pos)

        # Get rid of the temp file holding the truncated bytes.
        os.remove(ZODB.fsrecover._trname)


class OverlappingRecoveryTest(unittest.TestCase):
    """Recovery of backups whose fragments overlap.

    Two backup fragments commonly repeat one or more complete
    transactions.  The recovered storage must contain each distinct
    transaction exactly once, must not retain a partial trailing record
    of a transaction that is already complete elsewhere, and must keep
    every data record's transaction id equal to its transaction header.
    """

    def setUp(self):
        self._dir = tempfile.mkdtemp(prefix='zodb-overlap-')
        self._cwd = os.getcwd()
        os.chdir(self._dir)
        self.path = 'overlap.fs'
        self.dest = 'overlap-recovered.fs'

    def tearDown(self):
        os.chdir(self._cwd)
        shutil.rmtree(self._dir, ignore_errors=True)

    def _build(self, tids):
        """Create ``self.path`` holding one transaction per tid."""
        from ZODB.Connection import TransactionMetaData
        from ZODB.utils import p64

        storage = FileStorage(self.path, create=True)
        try:
            for tid, records in tids:
                txn = TransactionMetaData()
                storage.tpc_begin(txn, p64(tid))
                for oid, data in records:
                    storage.restore(p64(oid), p64(tid), data, '', None, txn)
                storage.tpc_vote(txn)
                storage.tpc_finish(txn)
        finally:
            storage.close()

    def _layout(self):
        """Return [(start, end, tid), ...] for the source transactions."""
        from ZODB.FileStorage.format import TRANS_HDR

        with open(self.path, 'rb') as f:
            raw = f.read()
        pos = 4
        result = []
        while pos + 23 <= len(raw):
            tid, tlen, status, ul, dl, el = struct.unpack(
                TRANS_HDR, raw[pos:pos + 23])
            result.append((pos, pos + tlen + 8, tid))
            pos += tlen + 8
        return raw, result

    def _recover(self):
        orig_stdout = sys.stdout
        sys.stdout = StringIO.StringIO()
        try:
            ZODB.fsrecover.recover(
                self.path, self.dest, verbose=0, partial=False, force=True)
        finally:
            sys.stdout = orig_stdout
        return FileStorage(self.dest)

    def _transactions(self, storage):
        return [(txn.tid, [(r.oid, r.tid, r.data) for r in txn])
                for txn in storage.iterator()]

    def testCompleteOverlapCopiedOnce(self):
        # Five distinct transactions; a later fragment replays the final
        # transaction verbatim, as an overlapping incremental backup would.
        self._build([
            (1000, [(1, b'one-1'), (2, b'two-1')]),
            (2000, [(1, b'one-2')]),
            (3000, [(2, b'two-2')]),
            (4000, [(1, b'one-3')]),
            (5000, [(2, b'two-3')]),
        ])
        raw, layout = self._layout()
        start, end, _tid = layout[4]
        with open(self.path, 'wb') as f:
            f.write(raw + raw[start:end])

        storage = self._recover()
        try:
            txns = self._transactions(storage)
        finally:
            storage.close()

        tids = [tid for tid, _ in txns]
        self.assertEqual(len(tids), len(set(tids)),
                         "a transaction id was recovered twice: %r" % (tids,))
        self.assertEqual([int.from_bytes(t, 'big') for t in tids],
                         [1000, 2000, 3000, 4000, 5000])
        for tid, records in txns:
            for _oid, rtid, _data in records:
                self.assertEqual(rtid, tid,
                                 "record tid differs from transaction tid")

    def testPartialTrailingRecordDiscarded(self):
        # The storage ends with a truncated copy of a transaction that is
        # already fully present; the partial tail must not be attributed
        # to a transaction of its own.
        self._build([
            (1000, [(1, b'one-1'), (2, b'two-1')]),
            (2000, [(1, b'one-2')]),
            (3000, [(2, b'two-2')]),
            (4000, [(1, b'one-3')]),
        ])
        raw, layout = self._layout()
        start, end, _tid = layout[3]
        partial = raw[start:start + (end - start) // 2]
        with open(self.path, 'wb') as f:
            f.write(raw + partial)

        storage = self._recover()
        try:
            txns = self._transactions(storage)
        finally:
            storage.close()

        tids = [int.from_bytes(tid, 'big') for tid, _ in txns]
        self.assertEqual(tids, [1000, 2000, 3000, 4000])
        for tid, records in txns:
            for _oid, rtid, _data in records:
                self.assertEqual(rtid, tid)

