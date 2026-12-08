import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

from peewee import *
from peewee import __sqlite_version__
from playhouse.batch_receipt import BatchReceipts

from .base import ModelTestCase
from .base import TestModel
from .base import skip_unless


database = SqliteDatabase(':memory:')


class Reg(TestModel):
    k = TextField()
    v = IntegerField(default=0)


receipts = BatchReceipts(database)
Receipt = receipts.model


returning_support = __sqlite_version__ >= (3, 35, 0)
requires_returning = skip_unless(returning_support,
                                 'requires sqlite RETURNING support')


@requires_returning
class TestBatchReceipt(ModelTestCase):
    database = database
    requires = [Reg, Receipt]

    def setUp(self):
        super(TestBatchReceipt, self).setUp()
        Reg.insert_many([('k%d' % i, i) for i in range(1, 6)]).execute()

    def update_query(self):
        return Reg.update(v=Reg.v + 100).returning(Reg.id)

    def assertValues(self, expected):
        self.assertEqual([r.v for r in Reg.select().order_by(Reg.id)],
                         expected)

    def test_commit_records_ordered_receipt(self):
        with receipts.batch(self.update_query(), batch_id='b1') as batch:
            returned = [row.id for row in batch]

        self.assertEqual(returned, [r.id for r in
                                    Reg.select().order_by(Reg.id)])
        self.assertEqual(receipts.status('b1'), 'committed')
        receipt = receipts.get_receipt('b1')
        self.assertEqual(receipt.ids, returned)  # Original order preserved.
        self.assertIsNone(receipt.reason)
        self.assertValues([101, 102, 103, 104, 105])

    def test_cursor_closed_early_aborts_with_receipt(self):
        with receipts.batch(self.update_query(), batch_id='b2') as batch:
            for row in batch:
                if len(batch.ids) == 2:
                    break  # Caller takes the first few and moves on.

        self.assertEqual(receipts.status('b2'), 'aborted')
        receipt = receipts.get_receipt('b2')
        self.assertEqual(receipt.reason, 'cursor-closed')
        self.assertEqual(receipt.ids, [1, 2])  # Ids returned before close.
        self.assertValues([1, 2, 3, 4, 5])  # Batch was rolled back.

    def test_error_in_outer_transaction_aborts_with_receipt(self):
        def run():
            with receipts.batch(self.update_query(), batch_id='b3') as batch:
                for row in batch:
                    pass
                raise RuntimeError('outer work failed')

        self.assertRaises(RuntimeError, run)
        self.assertEqual(receipts.status('b3'), 'aborted')
        receipt = receipts.get_receipt('b3')
        self.assertEqual(receipt.reason, 'transaction-cancelled')
        self.assertEqual(receipt.ids, [1, 2, 3, 4, 5])
        self.assertValues([1, 2, 3, 4, 5])

    def test_explicit_rollback_after_full_read(self):
        with receipts.batch(self.update_query(), batch_id='b4') as batch:
            returned = [row.id for row in batch]
            batch.rollback()

        self.assertEqual(receipts.status('b4'), 'aborted')
        receipt = receipts.get_receipt('b4')
        self.assertEqual(receipt.reason, 'rollback')
        self.assertEqual(receipt.ids, returned)
        self.assertValues([1, 2, 3, 4, 5])

    def test_outer_transaction_rollback_then_reconcile(self):
        with database.atomic() as txn:
            with receipts.batch(self.update_query(), batch_id='b5') as batch:
                returned = [row.id for row in batch]
            txn.rollback()  # Outer transaction cancels the batch.

        # The committed receipt was rolled back along with the batch.
        self.assertEqual(receipts.status('b5'), 'unknown')
        self.assertValues([1, 2, 3, 4, 5])

        # Reconcile finalizes the batch with a definite (aborted) receipt.
        self.assertEqual(receipts.reconcile(), ['b5'])
        receipt = receipts.get_receipt('b5')
        self.assertEqual(receipt.status, 'aborted')
        self.assertEqual(receipt.reason, 'transaction-cancelled')
        self.assertEqual(receipt.ids, returned)

    def test_unknown_batch(self):
        self.assertEqual(receipts.status('no-such-batch'), 'unknown')
        self.assertIsNone(receipts.get_receipt('no-such-batch'))


CHILD_PROGRAM = '''
import os
import sys

sys.path.insert(0, sys.argv[1])

from peewee import IntegerField, Model, SqliteDatabase, TextField
from playhouse.batch_receipt import BatchReceipts

db_path, scenario, batch_id, marker = sys.argv[2:6]

db = SqliteDatabase(db_path)

class Reg(Model):
    k = TextField()
    v = IntegerField(default=0)
    class Meta:
        database = db
        table_name = "reg"

receipts = BatchReceipts(db)
query = Reg.update(v=Reg.v + 100).returning(Reg.id)

if scenario == "commit":
    with receipts.batch(query, batch_id=batch_id) as batch:
        [row.id for row in batch]
elif scenario == "rollback":
    with receipts.batch(query, batch_id=batch_id) as batch:
        [row.id for row in batch]
        batch.rollback()
elif scenario == "crash":
    batch = receipts.batch(query, batch_id=batch_id)
    batch.__enter__()
    it = iter(batch)
    for _ in range(3):
        next(it)
    with open(marker, "w") as fh:  # External record of "success".
        fh.write("success")
    os._exit(1)
'''

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@requires_returning
class TestBatchReceiptWAL(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.mkdtemp(prefix='peewee-batch-receipt-')
        self.db_path = os.path.join(self.tempdir, 'receipts.db')
        self.db = SqliteDatabase(self.db_path, pragmas={
            'journal_mode': 'wal'})

        class Reg(Model):
            k = TextField()
            v = IntegerField(default=0)
            class Meta:
                database = self.db
                table_name = 'reg'

        self.Reg = Reg
        self.receipts = BatchReceipts(self.db)
        self.db.create_tables([Reg, self.receipts.model])
        Reg.insert_many([('k%d' % i, i) for i in range(1, 6)]).execute()

    def tearDown(self):
        self.db.close()
        shutil.rmtree(self.tempdir, ignore_errors=True)

    def run_child(self, scenario, batch_id='child-batch'):
        marker = os.path.join(self.tempdir, 'marker-%s' % scenario)
        proc = subprocess.run(
            [sys.executable, '-c', CHILD_PROGRAM, REPO_ROOT, self.db_path,
             scenario, batch_id, marker],
            capture_output=True, text=True)
        return proc, marker

    def updated_count(self):
        return self.Reg.select().where(self.Reg.v >= 100).count()

    def test_existing_reader_sees_stable_snapshot(self):
        reader = SqliteDatabase(self.db_path)
        reader.connect()
        try:
            reader.begin()  # Long-running reader enters before the batch.
            count = reader.execute_sql('SELECT COUNT(*) FROM reg') \
                .fetchone()[0]
            self.assertEqual(count, 5)

            query = (self.Reg
                     .update(v=self.Reg.v + 100)
                     .returning(self.Reg.id))
            with self.receipts.batch(query, batch_id='snap') as batch:
                [row.id for row in batch]
            self.assertEqual(self.receipts.status('snap'), 'committed')

            # The reader's snapshot is unchanged by the committed batch.
            count = reader.execute_sql(
                'SELECT COUNT(*) FROM reg WHERE v >= 100').fetchone()[0]
            self.assertEqual(count, 0)
            count = reader.execute_sql(
                'SELECT COUNT(*) FROM batch_receipt').fetchone()[0]
            self.assertEqual(count, 0)

            # A new snapshot observes both the batch and its receipt.
            reader.commit()
            count = reader.execute_sql(
                'SELECT COUNT(*) FROM reg WHERE v >= 100').fetchone()[0]
            self.assertEqual(count, 5)
            status = reader.execute_sql(
                'SELECT status FROM batch_receipt WHERE batch_id = ?',
                ('snap',)).fetchone()[0]
            self.assertEqual(status, 'committed')
        finally:
            reader.close()

    def test_child_commit_is_verifiable_after_reopen(self):
        proc, _ = self.run_child('commit')
        self.assertEqual(proc.returncode, 0, proc.stderr)

        self.assertEqual(self.receipts.status('child-batch'), 'committed')
        receipt = self.receipts.get_receipt('child-batch')
        self.assertEqual(receipt.ids, [1, 2, 3, 4, 5])
        self.assertEqual(self.updated_count(), 5)

    def test_child_rollback_has_definite_receipt(self):
        proc, _ = self.run_child('rollback')
        self.assertEqual(proc.returncode, 0, proc.stderr)

        self.assertEqual(self.receipts.status('child-batch'), 'aborted')
        receipt = self.receipts.get_receipt('child-batch')
        self.assertEqual(receipt.reason, 'rollback')
        self.assertEqual(receipt.ids, [1, 2, 3, 4, 5])
        self.assertEqual(self.updated_count(), 0)

    def test_child_crash_is_distinguishable_after_wal_recovery(self):
        proc, marker = self.run_child('crash')
        self.assertNotEqual(proc.returncode, 0)
        # The caller recorded success externally after taking a few ids.
        self.assertTrue(os.path.exists(marker))

        # After WAL recovery the partial batch is gone, and no committed
        # receipt exists -- the batch cannot be confirmed complete.
        self.assertEqual(self.updated_count(), 0)
        self.assertEqual(self.receipts.status('child-batch'), 'unknown')

        # A subsequent committed batch is clearly distinguishable.
        query = (self.Reg
                 .update(v=self.Reg.v + 100)
                 .returning(self.Reg.id))
        with self.receipts.batch(query, batch_id='child-batch') as batch:
            [row.id for row in batch]
        self.assertEqual(self.receipts.status('child-batch'), 'committed')
        self.assertEqual(self.updated_count(), 5)

    def test_receipt_throughput_within_85_percent_of_baseline(self):
        n = 1000

        class TP(Model):
            k = TextField()
            v = IntegerField(default=0)
            a = TextField(default='')
            b = FloatField(default=0.0)
            c = IntegerField(default=0, index=True)
            class Meta:
                database = self.db
                table_name = 'tp_reg'

        self.db.create_tables([TP])

        def receipt_commits():
            for i in range(n):
                query = (TP
                         .insert(k='t%d' % i, v=i, a='x', b=i * 0.5, c=i)
                         .returning(TP.id))
                with self.receipts.batch(query) as batch:
                    for row in batch:
                        pass

        def baseline_commits():
            # The same RETURNING batch commits without receipt bookkeeping.
            for i in range(n):
                query = (TP
                         .insert(k='t%d' % i, v=i, a='x', b=i * 0.5, c=i)
                         .returning(TP.id))
                with self.db.atomic():
                    for row in query.execute():
                        pass

        # Interleave rounds and keep the best of each, to make the
        # comparison robust against machine load.
        receipt_time = baseline_time = None
        for _ in range(9):
            for fn, which in ((baseline_commits, 0), (receipt_commits, 1)):
                TP.delete().execute()
                self.db.execute_sql('PRAGMA wal_checkpoint(TRUNCATE)')
                start = time.perf_counter()
                fn()
                elapsed = time.perf_counter() - start
                if which == 0:
                    if baseline_time is None or elapsed < baseline_time:
                        baseline_time = elapsed
                elif receipt_time is None or elapsed < receipt_time:
                    receipt_time = elapsed
        throughput = baseline_time / receipt_time
        self.assertGreaterEqual(
            throughput, 0.85,
            'receipt throughput %.1f%% of baseline (< 85%%): '
            'receipt=%.3fs baseline=%.3fs' % (
                throughput * 100, receipt_time, baseline_time))
