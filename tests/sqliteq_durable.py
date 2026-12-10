import json
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from playhouse.sqliteq import (
    DEFAULT_ITEMS_TABLE,
    DEFAULT_JOURNAL_TABLE,
    DurableQueueDatabase,
    ResultTimeout,
    classify_writes,
    journal_schema_statements,
    quote_identifier,
    record_checksum,
    recover_database,
    WQ_CONFIRMED,
    WQ_PENDING,
)

ROOT = Path(__file__).resolve().parent.parent
EVIDENCE_SCRIPT = ROOT / 'scripts' / 'w26_evidence.py'


def make_db_dir():
    return tempfile.mkdtemp(prefix='w26-test-',
                            dir=os.environ.get('TMPDIR') or None)


def write_kv(db, rid, stream, index, value=None):
    key = 'key-%s' % rid
    value = value if value is not None else 'value-%s' % rid
    checksum = record_checksum(rid, str(stream), index, key, value)
    op = {'kind': 'kv_put', 'key': key, 'value': value,
          'checksum': checksum}
    receipt = db.submit(rid, str(stream), op, ordinal=index)
    receipt.wait(timeout=30)
    return receipt, op


class TestDurableQueue(unittest.TestCase):
    def setUp(self):
        self.dir = make_db_dir()
        self.path = os.path.join(self.dir, 'queue.db')

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_short_write_two_streams_sequence_and_checksums(self):
        db = DurableQueueDatabase(self.path,
                                  pragmas={'journal_mode': 'wal',
                                            'synchronous': 'NORMAL',
                                            'busy_timeout': 5000})
        n = 30
        errors = []

        def stream_worker(stream):
            try:
                for i in range(n):
                    rid = 's%d-%04d' % (stream, i)
                    key = 'stream%d/key-%04d' % (stream, i)
                    value = 'short-%d-%04d' % (stream, i)
                    checksum = record_checksum(rid, str(stream), i, key, value)
                    op = {'kind': 'short_write', 'key': key, 'value': value,
                          'checksum': checksum}
                    receipt = db.submit(rid, str(stream), op, ordinal=i)
                    receipt.wait(timeout=30)
                    self.assertEqual(receipt.state, WQ_CONFIRMED)
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=stream_worker, args=(s,))
                   for s in (0, 1)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(errors, [])
        db.close()

        conn = sqlite3.connect(self.path)
        rows = conn.execute(
            'SELECT seq, request_id, stream, ord, item_key, value, '
            'checksum FROM %s ORDER BY seq'
            % quote_identifier(DEFAULT_JOURNAL_TABLE)).fetchall()
        conn.close()
        self.assertEqual(len(rows), 2 * n)
        self.assertEqual([row[0] for row in rows], list(range(1, 2 * n + 1)))
        for seq, rid, stream, ordinal, key, value, checksum in rows:
            self.assertEqual(
                checksum,
                record_checksum(rid, stream, ordinal, key, value))

    def test_duplicate_submit_and_reopen_are_idempotent(self):
        db = DurableQueueDatabase(self.path,
                                  pragmas={'journal_mode': 'wal'})
        receipt, op = write_kv(db, 'dup-1', 0, 0, 'same-value')
        self.assertEqual(receipt.seq, 1)
        same = db.submit('dup-1', '0', op, ordinal=0)
        self.assertIs(same, receipt)
        db.close()

        db2 = DurableQueueDatabase(self.path,
                                   pragmas={'journal_mode': 'wal'})
        retry = db2.submit('dup-1', '0', op, ordinal=0)
        retry.wait(timeout=30)
        self.assertEqual(retry.state, WQ_CONFIRMED)
        self.assertEqual(retry.seq, 1)
        db2.close()

        conn = sqlite3.connect(self.path)
        self.assertEqual(conn.execute(
            'SELECT COUNT(*) FROM %s WHERE request_id=?'
            % quote_identifier(DEFAULT_JOURNAL_TABLE), ('dup-1',)).fetchone()[0], 1)
        self.assertEqual(conn.execute(
            'SELECT COUNT(*) FROM %s WHERE request_id=?'
            % quote_identifier(DEFAULT_ITEMS_TABLE), ('dup-1',)).fetchone()[0], 1)
        self.assertEqual(conn.execute(
            'SELECT value FROM %s WHERE request_id=?'
            % quote_identifier(DEFAULT_ITEMS_TABLE), ('dup-1',)).fetchone()[0],
            'same-value')
        conn.close()

    def test_timeout_keeps_receipt_queryable_and_write_lands_once(self):
        db = DurableQueueDatabase(self.path,
                                  pragmas={'journal_mode': 'wal',
                                           'synchronous': 'NORMAL'})
        rid = 'timeout-1'
        key = 'timeout/key'
        value = 'late'
        checksum = record_checksum(rid, '0', 0, key, value)
        op = {'kind': 'kv_put', 'key': key, 'value': value,
              'checksum': checksum}
        receipt = db.submit(rid, '0', op, ordinal=0, delay=0.3)
        with self.assertRaises(ResultTimeout):
            receipt.wait(timeout=0.05)
        self.assertEqual(receipt.state, 'queued')

        duplicate = db.submit(rid, '0', op, ordinal=0)
        self.assertIs(duplicate, receipt)

        receipt.wait(timeout=10)
        self.assertEqual(receipt.state, WQ_CONFIRMED)
        durable = db.lookup_receipt(rid)
        self.assertEqual(durable['state'], WQ_CONFIRMED)
        self.assertEqual(durable['seq'], receipt.seq)
        db.close()

        conn = sqlite3.connect(self.path)
        self.assertEqual(conn.execute(
            'SELECT COUNT(*) FROM %s WHERE request_id=?'
            % quote_identifier(DEFAULT_ITEMS_TABLE), (rid,)).fetchone()[0], 1)
        conn.close()

    def test_old_reader_keeps_snapshot_generation(self):
        db = DurableQueueDatabase(self.path,
                                  pragmas={'journal_mode': 'wal'})
        reader = sqlite3.connect(self.path, isolation_level=None,
                                 check_same_thread=False)
        reader.execute('PRAGMA busy_timeout=5000')
        reader.execute('BEGIN')
        self.assertEqual(reader.execute(
            'SELECT COUNT(*) FROM %s' % quote_identifier(DEFAULT_ITEMS_TABLE)
        ).fetchone()[0], 0)

        for i in range(20):
            write_kv(db, 'snap-%03d' % i, 0, i)

        # The pinned read transaction must still see generation zero.
        self.assertEqual(reader.execute(
            'SELECT COUNT(*) FROM %s' % quote_identifier(DEFAULT_ITEMS_TABLE)
        ).fetchone()[0], 0)
        reader.execute('ROLLBACK')
        reader.close()
        db.close()

        fresh = sqlite3.connect(self.path)
        self.assertEqual(fresh.execute(
            'SELECT COUNT(*) FROM %s' % quote_identifier(DEFAULT_ITEMS_TABLE)
        ).fetchone()[0], 20)
        fresh.close()

    def test_close_removes_writer_thread_and_reader_connections(self):
        db = DurableQueueDatabase(self.path,
                                  pragmas={'journal_mode': 'wal'})
        write_kv(db, 'cleanup-1', 0, 0)
        db.lookup_receipt('cleanup-1')  # create a thread-local reader conn
        reader_conns = list(db._reader_conns)
        self.assertTrue(reader_conns)
        writer_thread = db._writer
        db.close()
        writer_thread.join(timeout=5)
        self.assertFalse(writer_thread.is_alive())
        for conn in reader_conns:
            with self.assertRaises(sqlite3.ProgrammingError):
                conn.execute('SELECT 1')
        self.assertFalse(
            any(t.name == 'w26-durable-writer' and t.is_alive()
                for t in threading.enumerate()))


class TestRecoveryClassification(unittest.TestCase):
    def setUp(self):
        self.dir = make_db_dir()
        self.path = os.path.join(self.dir, 'recover.db')
        conn = sqlite3.connect(self.path, isolation_level=None)
        for statement in journal_schema_statements():
            conn.execute(statement)
        conn.close()

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def _insert_pending(self, rid, stream, ordinal, key, value):
        checksum = record_checksum(rid, str(stream), ordinal, key, value)
        op = json.dumps({'kind': 'kv_put', 'key': key, 'value': value,
                         'checksum': checksum}, sort_keys=True)
        conn = sqlite3.connect(self.path, isolation_level=None)
        conn.execute(
            'INSERT INTO %s (request_id, stream, ord, kind, payload, state, '
            'created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
            % quote_identifier(DEFAULT_JOURNAL_TABLE),
            (rid, str(stream), ordinal, 'kv_put', op, WQ_PENDING,
             time.time(), time.time()))
        conn.close()
        return checksum

    def test_recover_replays_pending_with_same_seq(self):
        self._insert_pending('pending-1', 0, 1, 'k1', 'v1')
        self._insert_pending('pending-2', 1, 2, 'k2', 'v2')
        conn = sqlite3.connect(self.path)
        seqs_before = dict(conn.execute(
            'SELECT request_id, seq FROM %s'
            % quote_identifier(DEFAULT_JOURNAL_TABLE)).fetchall())
        conn.close()

        report = recover_database(self.path)
        self.assertEqual(report['pending_before'], 2)
        self.assertEqual(report['pending_after'], 0)
        self.assertEqual(len(report['replayed']), 2)
        self.assertEqual(report['failed'], [])
        self.assertEqual(report['integrity_check'], 'ok')
        self.assertLess(report['elapsed_seconds'], 2.0)

        conn = sqlite3.connect(self.path)
        rows = dict(conn.execute(
            'SELECT request_id, seq FROM %s'
            % quote_identifier(DEFAULT_JOURNAL_TABLE)).fetchall())
        items = dict(conn.execute(
            'SELECT request_id, value FROM %s'
            % quote_identifier(DEFAULT_ITEMS_TABLE)).fetchall())
        conn.close()
        self.assertEqual(rows, seqs_before)  # seq stable across recovery
        self.assertEqual(items, {'pending-1': 'v1', 'pending-2': 'v2'})

        second = recover_database(self.path)
        self.assertEqual(second['pending_before'], 0)
        self.assertEqual(second['replayed'], [])

    def test_classify_three_way_buckets(self):
        # One confirmed write produced through the queue.
        db = DurableQueueDatabase(self.path,
                                  pragmas={'journal_mode': 'wal'})
        receipt, op = write_kv(db, 'confirmed-1', 0, 0, 'c')
        confirmed_seq = receipt.seq
        db.close()

        # One durable intent left pending by a crash.
        self._insert_pending('pending-1', 0, 1, 'pk', 'p')

        manifest = [
            {'request_id': 'confirmed-1', 'stream': '0', 'ord': 0,
             'key': op['key'], 'value': 'c', 'checksum': op['checksum']},
            {'request_id': 'pending-1', 'stream': '0', 'ord': 1,
             'key': 'pk', 'value': 'p',
             'checksum': record_checksum('pending-1', '0', 1, 'pk', 'p')},
            {'request_id': 'never-1', 'stream': '1', 'ord': 0,
             'key': 'nk', 'value': 'n',
             'checksum': record_checksum('never-1', '1', 0, 'nk', 'n')},
        ]
        report = classify_writes(self.path, manifest)
        self.assertEqual(report['counts'][WQ_CONFIRMED], 1)
        self.assertEqual(report['counts'][WQ_PENDING], 1)
        self.assertEqual(report['counts']['never_executed'], 1)
        self.assertEqual(report['counts']['mismatch'], 0)
        by_id = {row['request_id']: row for row in report['records']}
        self.assertEqual(by_id['confirmed-1']['receipt_seq'], confirmed_seq)
        self.assertTrue(by_id['confirmed-1']['checksum_match'])
        self.assertIsNone(by_id['never-1']['receipt_seq'])


@unittest.skipUnless(EVIDENCE_SCRIPT.exists(), 'evidence script missing')
class TestCrashSubprocessScene(unittest.TestCase):
    def test_sigkill_during_intent_then_recovery_classifies_pending(self):
        work = make_db_dir()
        self.addCleanup(shutil.rmtree, work, ignore_errors=True)
        out = Path(work) / 'scene'
        db_path = Path(work) / 'crash.db'
        proc = subprocess.run(
            [sys.executable, str(EVIDENCE_SCRIPT), 'worker',
             '--db', str(db_path), '--out', str(out),
             '--round-name', 'unittest-intent',
             '--protocol', 'intent', '--per-stream', '20',
             '--crash-point', 'after_intent', '--crash-ord', '2'],
            capture_output=True, text=True, timeout=90)
        self.assertEqual(proc.returncode, -9,
                         msg=proc.stderr[-2000:])

        records = []
        for stream in (0, 1):
            path = out / ('manifest-s%d.jsonl' % stream)
            if path.exists():
                records.extend(json.loads(line)
                               for line in path.read_text().splitlines() if line)
        self.assertTrue(records)

        before = classify_writes(str(db_path), records)
        self.assertGreaterEqual(before['counts'][WQ_PENDING], 1)

        recovery = recover_database(str(db_path))
        self.assertEqual(recovery['pending_after'], 0)
        self.assertEqual(recovery['failed'], [])

        after = classify_writes(str(db_path), records)
        self.assertEqual(after['counts'][WQ_PENDING], 0)
        self.assertGreaterEqual(after['counts'][WQ_CONFIRMED] +
                                after['counts']['never_executed'], 1)


if __name__ == '__main__':
    unittest.main(verbosity=2)
