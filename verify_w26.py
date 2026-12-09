#!/usr/bin/env python3
"""
Acceptance harness for SS-261208-W26.

Verifies deterministic task ownership and crash recovery for the Huey WAL
SQLite queue, exactly along the acceptance procedure in the task prompt:

  1. Temporary WAL database; an independent test process claims a task and
     exits hard (os._exit) BEFORE persisting a result. A brand-new
     connection reads the task number and the durable ownership record.
     Reopening recovers the unfinished task; the original priority/FIFO
     order is reconciled and every number is processed exactly once.

  2. A second independent process claims a task, persists its result, and
     exits. A new connection reads the result back; recovery settles the
     completed claim without re-delivering or overwriting the result.

  3. Two healthy worker threads keep draining short tasks while a crashed
     claim is recovered inside the window. Queue-wait P99 of the short tasks
     must be below 300 ms.

  4. A real SqliteHuey + threaded Consumer processes tasks and acknowledges
     claims, leaving no half-finished state.

Run:  .venv/bin/python verify_w26.py
Exit code 0 means every acceptance check passed.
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
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from huey.storage import SqliteStorage  # noqa: E402

PYTHON = sys.executable
CHILD_ENV = dict(os.environ)
CHILD_ENV['PYTHONPATH'] = str(ROOT) + os.pathsep + CHILD_ENV.get('PYTHONPATH', '')

FAILURES = []
CHECKS = []


def check(name, condition, detail=''):
    CHECKS.append((name, bool(condition), detail))
    mark = 'PASS' if condition else 'FAIL'
    print('[%s] %s%s' % (mark, name, (' -- ' + detail) if detail else ''))
    if not condition:
        FAILURES.append(name)


CHILD_CODE = r'''
import json, os, sys
from huey.storage import SqliteStorage

phase = sys.argv[1]
db = sys.argv[2]
qname = sys.argv[3]

def prio(i):
    return (i % 4) * 2  # 0, 2, 4, 6 cycling -> deterministic canonical order

s = SqliteStorage(qname, filename=db, timeout=10, claim_lease=30.0)

if phase == 'inject':
    # Single crash victim with the highest priority.
    s.enqueue(b'CRASH-0000', priority=10)
    data = s.dequeue()
    print('W26CHILD ' + json.dumps({'phase': phase, 'pid': os.getpid(),
                                    'victim': data.decode()}))
    sys.stdout.flush()
    os._exit(0)

n = int(sys.argv[4]) if len(sys.argv) > 4 else 12
for i in range(n):
    s.enqueue(('T%04d' % i).encode(), priority=prio(i))

data = s.dequeue()  # Canonical head: smallest id at max priority -> T0003.
victim = data.decode()
info = {'phase': phase, 'pid': os.getpid(), 'victim': victim,
        'victim_priority': prio(int(victim[1:]))}

if phase == 'result':
    s.put_data(data, ('RESULT-' + victim).encode())
    info['result'] = 'RESULT-' + victim

print('W26CHILD ' + json.dumps(info))
sys.stdout.flush()
# Hard process exit: no Python/SQLite cleanup, as in a worker kill.
os._exit(0)
'''


def run_child(phase, db, qname, n=None):
    args = [PYTHON, '-c', CHILD_CODE, phase, str(db), qname]
    if n is not None:
        args.append(str(n))
    proc = subprocess.run(args, env=CHILD_ENV, cwd=str(ROOT),
                          capture_output=True, text=True, timeout=60)
    line = next((ln for ln in proc.stdout.splitlines()
                 if ln.startswith('W26CHILD ')), None)
    if line is None:
        raise RuntimeError('child %s produced no marker\nstdout=%s\nstderr=%s'
                           % (phase, proc.stdout, proc.stderr))
    info = json.loads(line[len('W26CHILD '):])
    info['returncode'] = proc.returncode
    info['stderr'] = proc.stderr
    return info


def raw_connect(db):
    conn = sqlite3.connect(str(db), timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def canonical_order(n):
    prio = lambda i: (i % 4) * 2
    return ['T%04d' % i for i in sorted(range(n),
                                        key=lambda i: (-prio(i), i))]


def drain_once(s, stop_names=None, sleep_ms=0.0):
    """Single-thread drain with result persistence + explicit ack."""
    order = []
    while True:
        data = s.dequeue()
        if data is None:
            break
        name = data.decode()
        order.append(name)
        if sleep_ms:
            time.sleep(sleep_ms / 1000.0)
        s.put_data(data, b'ok-' + data)
        s.ack_claim()
    return order


def scenario_claim_crash(tmp):
    print('\n== Scenario 1: crash after claim, before result ==')
    db = tmp / 'claim-crash.db'
    n = 12
    expected = canonical_order(n)
    child = run_child('claim', db, 'w26claim', n)
    check('claim child exited cleanly', child['returncode'] == 0,
          'rc=%s pid=%s victim=%s' % (child['returncode'], child['pid'],
                                     child['victim']))
    check('child claimed canonical priority head',
          child['victim'] == expected[0] == 'T0003',
          'victim=%s expected=%s' % (child['victim'], expected[0]))

    # Brand-new raw connection, no Huey/SqliteStorage involved.
    conn = raw_connect(db)
    journal = conn.execute('pragma journal_mode').fetchone()[0]
    task_rows = conn.execute(
        'select id, data, priority from task order by id').fetchall()
    claim_rows = conn.execute(
        'select id, owner, owner_pid, owner_host, token from task_claim'
    ).fetchall()
    conn.close()

    check('database is WAL', journal == 'wal', 'journal_mode=%s' % journal)
    victim_id = int(child['victim'][1:]) + 1  # enqueue ids start at 1
    victim_row = next((r for r in task_rows if r['id'] == victim_id), None)
    check('victim number read back from a NEW connection (task row retained)',
          victim_row is not None and victim_row['data'] == child['victim'].encode(),
          'task rows=%d, victim_id=%d' % (len(task_rows), victim_id))
    check('durable ownership record on new connection',
          len(claim_rows) == 1 and claim_rows[0]['owner_pid'] == child['pid']
          and bool(claim_rows[0]['token']),
          'claims=%s' % [dict(r) for r in claim_rows])
    dead_pid = child['pid']
    alive = True
    try:
        os.kill(dead_pid, 0)
    except ProcessLookupError:
        alive = False
    except PermissionError:
        alive = True
    check('crashed claimant process is gone', not alive, 'pid=%s' % dead_pid)

    # Reopen through the library: schema init performs automatic recovery.
    s = SqliteStorage('w26claim', filename=str(db), timeout=10)
    check('auto-recovery released the dead claim', s.inflight_size() == 0,
          'inflight=%d' % s.inflight_size())
    ready = [d.decode() for d in s.enqueued_items()]
    check('recovered queue keeps priority/FIFO order at head',
          ready == expected, 'ready=%s' % ready)

    order = drain_once(s)
    check('post-recovery delivery matches canonical priority order',
          order == expected, 'order=%s' % order)

    results = {k.decode(): v for k, v in s.result_items().items()}
    check('every number has exactly one persisted result',
          sorted(results) == sorted(expected)
          and all(results[t] == ('ok-' + t).encode() for t in expected),
          'results=%d' % len(results))

    conn = raw_connect(db)
    t_count = conn.execute('select count(*) from task').fetchone()[0]
    c_count = conn.execute('select count(*) from task_claim').fetchone()[0]
    conn.close()
    check('no half-finished rows remain (task+claim empty)',
          t_count == 0 and c_count == 0 and s.queue_size() == 0
          and s.inflight_size() == 0,
          'task=%d claim=%d' % (t_count, c_count))
    s.close()


def scenario_result_crash(tmp):
    print('\n== Scenario 2: crash after result persistence ==')
    db = tmp / 'result-crash.db'
    n = 8
    expected = canonical_order(n)
    victim = expected[0]  # T0003
    child = run_child('result', db, 'w26result', n)
    check('result child exited cleanly', child['returncode'] == 0,
          'rc=%s victim=%s' % (child['returncode'], child['victim']))
    check('child persisted the result marker',
          child.get('result') == 'RESULT-' + victim, str(child.get('result')))

    conn = raw_connect(db)
    kv = conn.execute('select queue, key, value from kv').fetchall()
    task_rows = conn.execute('select id, data from task').fetchall()
    claim_rows = conn.execute('select id, owner_pid from task_claim').fetchall()
    conn.close()
    kv_hit = [r for r in kv if r['key'] == victim.encode()
              and r['value'] == ('RESULT-' + victim).encode()]
    check('completed result read back from a NEW connection', bool(kv_hit),
          'kv=%s' % [(r['key'], r['value']) for r in kv])
    victim_id = int(victim[1:]) + 1
    check('claimed task row still present before recovery',
          any(r['id'] == victim_id for r in task_rows)
          and len(claim_rows) == 1,
          'tasks=%d claims=%d' % (len(task_rows), len(claim_rows)))

    s = SqliteStorage('w26result', filename=str(db), timeout=10)
    check('recovery settled the completed claim (no redelivery state)',
          s.inflight_size() == 0 and s.queue_size() == n - 1,
          'inflight=%d queue=%d' % (s.inflight_size(), s.queue_size()))
    check('result still visible through reopened storage',
          s.peek_data(victim.encode()) == ('RESULT-' + victim).encode(),
          'peek=%r' % s.peek_data(victim.encode()))

    order = drain_once(s)
    remaining = [t for t in expected if t != victim]
    check('only unfinished tasks are delivered after result-crash recovery',
          order == remaining, 'order=%s expected=%s' % (order, remaining))
    check('completed task result was preserved and not overwritten',
          s.peek_data(victim.encode()) == ('RESULT-' + victim).encode(),
          'value=%r' % s.peek_data(victim.encode()))
    results = {k.decode(): v for k, v in s.result_items().items()}
    check('one result per task, crash result unique',
          len(results) == n and results[victim] == ('RESULT-' + victim).encode()
          and all(results[t] == ('ok-' + t).encode() for t in remaining),
          'result keys=%d' % len(results))

    conn = raw_connect(db)
    t_count = conn.execute('select count(*) from task').fetchone()[0]
    c_count = conn.execute('select count(*) from task_claim').fetchone()[0]
    kv_count = conn.execute('select count(*) from kv').fetchone()[0]
    conn.close()
    check('no half-finished rows; all n results retained',
          t_count == 0 and c_count == 0 and kv_count == n,
          'task=%d claim=%d kv=%d' % (t_count, c_count, kv_count))
    s.close()


def scenario_concurrency_p99(tmp):
    print('\n== Scenario 3: two healthy workers + recovery window, P99 < 300ms ==')
    db = tmp / 'perf-recovery.db'
    qname = 'w26perf'
    # Seed a crashed claimant whose dead claim is recovered while the load
    # generators and the two healthy workers are running.
    inj = run_child('inject', db, qname)
    inject_done = time.perf_counter()
    check('crash-inject child exited', inj['returncode'] == 0
          and inj['victim'] == 'CRASH-0000', str(inj))

    s = SqliteStorage(qname, filename=str(db), timeout=10)
    n_tasks = 240
    arrival_interval = 0.004
    work_seconds = 0.002
    enq_ts = {}
    waits = []
    dequeued_names = []
    crash_dequeued_at = {}
    lock = threading.Lock()
    stop = threading.Event()

    def producer():
        for i in range(n_tasks):
            name = 'S%05d' % i
            s.enqueue(name.encode(), priority=0)
            enq_ts[name] = time.perf_counter()
            time.sleep(arrival_interval)

    def worker(wid):
        while not stop.is_set():
            data = s.dequeue()
            if data is None:
                time.sleep(0.001)
                continue
            name = data.decode()
            deq_now = time.perf_counter()
            if name.startswith('S'):
                waits.append(deq_now - enq_ts.get(name, deq_now))
            elif name == 'CRASH-0000':
                crash_dequeued_at[wid] = deq_now
            with lock:
                dequeued_names.append(name)
            time.sleep(work_seconds)
            s.put_data(data, b'done')
            s.ack_claim()

    workers = [threading.Thread(target=worker, args=(w,), name='healthy-%d' % w)
              for w in range(2)]
    producer_t = threading.Thread(target=producer, name='producer')
    t0 = time.perf_counter()
    for w in workers:
        w.start()
    producer_t.start()
    producer_t.join()

    deadline = time.perf_counter() + 30
    while time.perf_counter() < deadline:
        with lock:
            done = len(dequeued_names)
        if done >= n_tasks + 1:
            break
        time.sleep(0.02)
    stop.set()
    for w in workers:
        w.join(timeout=10)
    elapsed = time.perf_counter() - t0

    with lock:
        names = list(dequeued_names)
    s_names = sorted(n for n in names if n.startswith('S'))
    check('all %d short tasks claimed by the two healthy workers' % n_tasks,
          len(s_names) == n_tasks and len(set(s_names)) == n_tasks,
          'short dequeued=%d unique=%d elapsed=%.2fs'
          % (len(s_names), len(set(s_names)), elapsed))
    check('recovered crash victim claimed exactly once',
          names.count('CRASH-0000') == 1, 'crash occurrences=%d'
          % names.count('CRASH-0000'))

    if waits:
        ws = sorted(waits)
        p50 = ws[int(math.ceil(0.50 * len(ws))) - 1] * 1000
        p95 = ws[int(math.ceil(0.95 * len(ws))) - 1] * 1000
        p99 = ws[int(math.ceil(0.99 * len(ws))) - 1] * 1000
        pmax = ws[-1] * 1000
        print('  short-task queue wait ms: p50=%.2f p95=%.2f p99=%.2f '
              'max=%.2f (n=%d)' % (p50, p95, p99, pmax, len(ws)))
        check('P99 short-task wait < 300 ms during recovery window',
              p99 < 300.0, 'p99=%.2f ms' % p99)
    else:
        check('P99 short-task wait < 300 ms during recovery window', False,
              'no wait samples')
        p99 = None

    if crash_dequeued_at:
        rec_lat = min(crash_dequeued_at.values()) - inject_done
        print('  crash victim recovery-to-claim latency: %.1f ms'
              % (rec_lat * 1000))
        check('dead claim recovered promptly (< 1 s)', rec_lat < 1.0,
              'latency=%.1f ms' % (rec_lat * 1000))
    else:
        check('dead claim recovered promptly (< 1 s)', False,
              'victim never re-claimed')

    conn = raw_connect(db)
    t_count = conn.execute('select count(*) from task').fetchone()[0]
    c_count = conn.execute('select count(*) from task_claim').fetchone()[0]
    conn.close()
    check('concurrency run leaves no task/claim half-state',
          t_count == 0 and c_count == 0 and s.queue_size() == 0
          and s.inflight_size() == 0,
          'task=%d claim=%d' % (t_count, c_count))
    s.close()
    return p99


def scenario_midstream_crash(tmp):
    print('\n== Scenario 3b: crash injected while two workers are live ==')
    db = tmp / 'midstream.db'
    qname = 'w26mid'
    s = SqliteStorage(qname, filename=str(db), timeout=10)
    n_tasks = 120
    enq_ts = {}
    waits = []
    names = []
    lock = threading.Lock()
    stop = threading.Event()

    def producer():
        for i in range(n_tasks):
            name = 'S%04d' % i
            s.enqueue(name.encode(), priority=0)
            enq_ts[name] = time.perf_counter()
            time.sleep(0.005)

    def worker():
        while not stop.is_set():
            data = s.dequeue()
            if data is None:
                time.sleep(0.002)
                continue
            name = data.decode()
            if name.startswith('S'):
                waits.append(time.perf_counter() - enq_ts.get(name, time.perf_counter()))
            with lock:
                names.append(name)
            time.sleep(0.002)
            s.put_data(data, b'done')
            s.ack_claim()

    threads = [threading.Thread(target=worker, name='live-%d' % w)
               for w in range(2)]
    producer_t = threading.Thread(target=producer)
    for thread in threads:
        thread.start()
    producer_t.start()
    time.sleep(0.3)  # Recovery window is already active.

    inject = run_child('inject', db, qname)
    check('mid-stream crash child exited', inject['returncode'] == 0,
          str(inject.get('victim')))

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
    check('all short tasks accounted exactly once with live crash recovery',
          len(short) == n_tasks and len(set(short)) == n_tasks
          and all_names.count('CRASH-0000') == 1,
          'short=%d unique=%d crash=%d total=%d'
          % (len(short), len(set(short)), all_names.count('CRASH-0000'),
             len(all_names)))
    if waits:
        ws = sorted(waits)
        p99 = ws[int(math.ceil(0.99 * len(ws))) - 1] * 1000
        print('  mid-stream short-task P99 wait: %.2f ms (n=%d)' % (p99, len(ws)))
        check('mid-stream P99 short-task wait < 300 ms', p99 < 300.0,
              'p99=%.2f ms' % p99)
    check('mid-stream run leaves no half-state',
          s.queue_size() == 0 and s.inflight_size() == 0)
    s.close()


def scenario_real_huey_consumer(tmp):
    print('\n== Scenario 4: real SqliteHuey + threaded Consumer ==')
    import logging
    logging.getLogger('huey').setLevel(logging.CRITICAL)
    from huey.api import SqliteHuey
    from huey.consumer import Consumer

    db = tmp / 'huey-consumer.db'
    huey = SqliteHuey('w26e2e', filename=str(db), timeout=10)

    @huey.task()
    def short_add(a, b):
        time.sleep(0.004)
        return a + b

    consumer = Consumer(huey, workers=2, worker_type='thread', periodic=False,
                       initial_delay=0.001, max_delay=0.01, backoff=1.1,
                       check_worker_health=False)
    consumer.start()
    try:
        results = [short_add(i, i) for i in range(20)]
        values = [r.get(blocking=True, timeout=20, preserve=True)
                  for r in results]
        check('real consumer executes all tasks with correct results',
              values == [2 * i for i in range(20)], 'values=%s' % values[:5])

        deadline = time.perf_counter() + 5
        while time.perf_counter() < deadline and huey.storage.inflight_size() != 0:
            time.sleep(0.02)
        check('consumer path acknowledges every claim',
              huey.storage.inflight_size() == 0,
              'inflight=%d queue=%d' % (huey.storage.inflight_size(),
                                        huey.storage.queue_size()))
        conn = raw_connect(db)
        t_count = conn.execute('select count(*) from task').fetchone()[0]
        c_count = conn.execute('select count(*) from task_claim').fetchone()[0]
        r_count = conn.execute('select count(*) from kv').fetchone()[0]
        conn.close()
        check('consumer leaves clean queue/claim tables and results',
              t_count == 0 and c_count == 0 and r_count >= 20,
              'task=%d claim=%d kv=%d' % (t_count, c_count, r_count))
    finally:
        consumer.stop(graceful=True)
        huey.storage.close()


def scenario_direct_huey_ack(tmp):
    print('\n== Scenario 5: direct Huey.dequeue/execute claim ack ==')
    from huey.api import SqliteHuey
    db = tmp / 'direct-ack.db'
    huey = SqliteHuey('w26direct', filename=str(db), timeout=10)

    @huey.task()
    def echo(value):
        return value * 3

    result = echo(7)
    task = huey.dequeue()
    check('Huey.dequeue returns the registered task', task is not None
          and task.id == result.id, 'task=%s' % (task.id if task else None))
    huey.execute(task)
    value = huey.get(task.id)  # Destructive read; capture once.
    check('result persisted under task id', value == 21, 'got=%r' % value)
    check('claim and queue row acknowledged after execute',
          huey.storage.inflight_size() == 0 and huey.storage.queue_size() == 0,
          'inflight=%d queue=%d' % (huey.storage.inflight_size(),
                                    huey.storage.queue_size()))
    huey.storage.close()


def main():
    tmp = Path(tempfile.mkdtemp(prefix='w26-verify-'))
    print('Temporary WAL workspace: %s' % tmp)
    p99 = None
    try:
        scenario_claim_crash(tmp)
        scenario_result_crash(tmp)
        p99 = scenario_concurrency_p99(tmp)
        scenario_midstream_crash(tmp)
        scenario_real_huey_consumer(tmp)
        scenario_direct_huey_ack(tmp)
    except Exception:
        import traceback
        traceback.print_exc()
        FAILURES.append('exception during scenarios')
    print('\n' + '=' * 72)
    print('Checks: %d passed, %d failed' % (
        sum(1 for _, ok, _ in CHECKS if ok),
        sum(1 for _, ok, _ in CHECKS if not ok)))
    if p99 is not None:
        print('Recovery-window short-task P99 wait: %.2f ms (limit 300 ms)'
              % p99)
    if FAILURES:
        print('FAILED: %s' % ', '.join(FAILURES))
        return 1
    print('ALL W26 ACCEPTANCE CHECKS PASSED')
    return 0


if __name__ == '__main__':
    sys.exit(main())
