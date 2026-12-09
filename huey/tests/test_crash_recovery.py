"""
Crash-recovery and deterministic ownership tests for the WAL SQLite
storage backend (task SS-261208-W26).

The cross-process cases spawn a real child interpreter that claims a task
and exits hard (os._exit) at one of two points -- immediately after claim,
or after the result is persisted -- then read the database back through a
fresh connection.
"""
import json
import math
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

import huey
from huey.storage import SqliteStorage
from huey.tests.base import BaseTestCase

REPO_ROOT = Path(huey.__file__).resolve().parents[1]
CHILD_ENV = dict(os.environ)
CHILD_ENV['PYTHONPATH'] = str(REPO_ROOT) + os.pathsep + CHILD_ENV.get(
    'PYTHONPATH', '')

CHILD_CODE = r'''
import json, os, sys
from huey.storage import SqliteStorage

phase, db, qname = sys.argv[1], sys.argv[2], sys.argv[3]
n = int(sys.argv[4]) if len(sys.argv) > 4 else 12

def priority(i):
    return (i % 4) * 2

s = SqliteStorage(qname, filename=db, timeout=10)
if phase == 'inject':
    s.enqueue(b'CRASH-0000', priority=10)
    data = s.dequeue()
    print('W26CHILD ' + json.dumps({'pid': os.getpid(),
                                    'victim': data.decode()}))
    sys.stdout.flush()
    os._exit(0)

for i in range(n):
    s.enqueue(('T%04d' % i).encode(), priority=priority(i))
data = s.dequeue()
info = {'pid': os.getpid(), 'victim': data.decode()}
if phase == 'result':
    s.put_data(data, ('RESULT-' + data.decode()).encode())
print('W26CHILD ' + json.dumps(info))
sys.stdout.flush()
os._exit(0)
'''


def run_child(phase, db, qname, n=None):
    args = [sys.executable, '-c', CHILD_CODE, phase, str(db), qname]
    if n is not None:
        args.append(str(n))
    proc = subprocess.run(args, env=CHILD_ENV, cwd=str(REPO_ROOT),
                          capture_output=True, text=True, timeout=60)
    line = next((ln for ln in proc.stdout.splitlines()
                 if ln.startswith('W26CHILD ')), None)
    if line is None:
        raise AssertionError('child %r failed: %s\n%s'
                             % (phase, proc.stdout, proc.stderr))
    return json.loads(line[len('W26CHILD '):])


def canonical_order(n):
    priority = lambda i: (i % 4) * 2
    return ['T%04d' % i for i in sorted(range(n),
                                        key=lambda i: (-priority(i), i))]


class TestSqliteCrashRecovery(BaseTestCase):
    def setUp(self):
        super().setUp()
        self._tmp = tempfile.TemporaryDirectory(prefix='huey-w26-')
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()
        super().tearDown()

    def raw_conn(self, name):
        return sqlite3.connect(str(self.tmp / name), timeout=10)

    def test_claim_crash_readback_and_ordered_recovery(self):
        db = self.tmp / 'claim.db'
        qname = 'claim'
        n = 12
        expected = canonical_order(n)
        child = run_child('claim', db, qname, n)
        self.assertEqual(child['victim'], expected[0])

        # A brand-new raw connection sees the retained task number and the
        # durable ownership record.
        conn = self.raw_conn('claim.db')
        self.assertEqual(conn.execute('pragma journal_mode').fetchone()[0],
                         'wal')
        victim_id = int(child['victim'][1:]) + 1
        row = conn.execute('select data from task where id = ?',
                           (victim_id,)).fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(row[0], child['victim'].encode())
        claims = conn.execute(
            'select owner_pid, token from task_claim').fetchall()
        self.assertEqual(len(claims), 1)
        self.assertEqual(claims[0][0], child['pid'])
        self.assertTrue(claims[0][1])
        conn.close()

        storage = SqliteStorage(qname, filename=str(db), timeout=10)
        try:
            # Initialization recovered the dead owner's claim automatically.
            self.assertEqual(storage.inflight_size(), 0)
            self.assertEqual([d.decode() for d in storage.enqueued_items()],
                             expected)

            order = []
            while True:
                data = storage.dequeue()
                if data is None:
                    break
                order.append(data.decode())
                storage.put_data(data, b'ok-' + data)
                storage.ack_claim()

            # Original priority desc / id asc rules reconcile after recovery.
            self.assertEqual(order, expected)
            self.assertEqual(storage.queue_size(), 0)
            self.assertEqual(storage.inflight_size(), 0)
            results = {k.decode(): v for k, v in storage.result_items().items()}
            self.assertEqual(sorted(results), sorted(expected))
            self.assertTrue(all(v == ('ok-' + k).encode()
                                for k, v in results.items()))
        finally:
            storage.close()

        conn = self.raw_conn('claim.db')
        self.assertEqual(conn.execute('select count(*) from task').fetchone()[0],
                         0)
        self.assertEqual(
            conn.execute('select count(*) from task_claim').fetchone()[0], 0)
        conn.close()

    def test_result_crash_keeps_result_and_settles_claim(self):
        db = self.tmp / 'result.db'
        qname = 'result'
        n = 8
        victim = canonical_order(n)[0]
        child = run_child('result', db, qname, n)
        self.assertEqual(child['victim'], victim)

        conn = self.raw_conn('result.db')
        row = conn.execute(
            'select value from kv where key = ?', (victim.encode(),)).fetchone()
        self.assertEqual(row[0], ('RESULT-' + victim).encode())
        self.assertEqual(
            conn.execute('select count(*) from task_claim').fetchone()[0], 1)
        conn.close()

        storage = SqliteStorage(qname, filename=str(db), timeout=10)
        try:
            # Recovery recognizes the durable result and settles the claim
            # instead of re-delivering the completed task.
            self.assertEqual(storage.inflight_size(), 0)
            self.assertEqual(storage.queue_size(), n - 1)
            self.assertEqual(storage.peek_data(victim.encode()),
                             ('RESULT-' + victim).encode())

            delivered = []
            while True:
                data = storage.dequeue()
                if data is None:
                    break
                delivered.append(data.decode())
                storage.put_data(data, b'ok-' + data)
                storage.ack_claim()

            self.assertEqual(delivered, [t for t in canonical_order(n)
                                         if t != victim])
            # The crash-persisted result is the one that survives.
            self.assertEqual(storage.peek_data(victim.encode()),
                             ('RESULT-' + victim).encode())
            self.assertEqual(storage.result_store_size(), n)
            self.assertEqual(storage.queue_size(), 0)
            self.assertEqual(storage.inflight_size(), 0)
        finally:
            storage.close()

    def test_live_claims_are_not_stolen_by_another_connection(self):
        db = self.tmp / 'live.db'
        qname = 'live'
        first = SqliteStorage(qname, filename=str(db), timeout=10)
        second = SqliteStorage(qname, filename=str(db), timeout=10)
        try:
            for name in (b'a', b'b', b'c'):
                first.enqueue(name)
            self.assertEqual(first.dequeue(), b'a')  # claim owned by first
            self.assertEqual(second.dequeue(), b'b')  # claim owned by second

            # A fresh recovery sweep from the second instance must not reclaim
            # the first instance's live claim (same process, live PID, fresh
            # lease).
            self.assertEqual(second.recover_claims(), 0)
            self.assertEqual(first.inflight_size(), 2)

            first.ack_claim()  # a
            second.ack_claim()  # b
            self.assertEqual(second.dequeue(), b'c')
            second.ack_claim()  # c
            self.assertEqual(first.queue_size(), 0)
            self.assertEqual(first.inflight_size(), 0)
        finally:
            first.close()
            second.close()

    def test_two_workers_p99_wait_during_recovery_window(self):
        db = self.tmp / 'p99.db'
        qname = 'p99'
        run_child('inject', db, qname)  # Dead CRASH-0000 claim pre-seeded.

        storage = SqliteStorage(qname, filename=str(db), timeout=10)
        n_tasks = 200
        enq_ts = {}
        waits = []
        names = []
        lock = threading.Lock()
        stop = threading.Event()

        def producer():
            for i in range(n_tasks):
                name = 'S%05d' % i
                storage.enqueue(name.encode())
                enq_ts[name] = time.perf_counter()
                time.sleep(0.004)

        def worker():
            while not stop.is_set():
                data = storage.dequeue()
                if data is None:
                    time.sleep(0.001)
                    continue
                name = data.decode()
                if name.startswith('S'):
                    waits.append(time.perf_counter() - enq_ts[name])
                with lock:
                    names.append(name)
                time.sleep(0.002)
                storage.put_data(data, b'done')
                storage.ack_claim()

        threads = [threading.Thread(target=worker) for _ in range(2)]
        producer_t = threading.Thread(target=producer)
        for thread in threads:
            thread.start()
        producer_t.start()
        producer_t.join()

        deadline = time.perf_counter() + 30
        while time.perf_counter() < deadline:
            with lock:
                count = len(names)
            if count >= n_tasks + 1:
                break
            time.sleep(0.02)
        stop.set()
        for thread in threads:
            thread.join(timeout=10)

        with lock:
            all_names = list(names)
        short = [n for n in all_names if n.startswith('S')]
        self.assertEqual(len(short), n_tasks)
        self.assertEqual(len(set(short)), n_tasks)
        self.assertEqual(all_names.count('CRASH-0000'), 1)

        waits.sort()
        p99 = waits[int(math.ceil(0.99 * len(waits))) - 1]
        self.assertLess(p99, 0.300,
                        'P99 wait %.1f ms exceeded 300 ms' % (p99 * 1000))
        self.assertEqual(storage.queue_size(), 0)
        self.assertEqual(storage.inflight_size(), 0)
        storage.close()

    def test_huey_execute_acknowledges_claim(self):
        from huey.api import SqliteHuey
        db = self.tmp / 'huey.db'
        huey = SqliteHuey('w26unit', filename=str(db), timeout=10)

        @huey.task()
        def triple(value):
            return value * 3

        result = triple(7)
        task = huey.dequeue()
        self.assertEqual(task.id, result.id)
        huey.execute(task)
        self.assertEqual(huey.get(task.id), 21)
        self.assertEqual(huey.storage.inflight_size(), 0)
        self.assertEqual(huey.storage.queue_size(), 0)
        huey.storage.close()


if __name__ == '__main__':
    unittest.main()
