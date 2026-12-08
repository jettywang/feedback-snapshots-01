"""Two-Redis cutover scenario for RQ long-polling result attribution.

Topology (all online simultaneously):
  * two independent Redis servers ("old" and "new", no replication between them)
  * a producer enqueuing jobs on either side
  * an RQ Worker bound to each Redis
  * waiter threads whose blocking latest_result() calls represent the
    "waiting containers"

The scenario asserts:
  1. a wait that spans the cutover still resolves to the NEW execution;
  2. a wait that times out is retried against the new side and succeeds;
  3. the same job ID reused for a fresh execution keeps results attributable
     to their distinct execution IDs;
  4. a late failure of the old execution can never replace the new result;
  5. every normal submission finishes successfully (zero failures);
  6. within 400 ms of commit, every normal query entry sees one terminal state.
"""
from __future__ import annotations

import multiprocessing
import os
import sys
import threading
import time

from redis import Redis

from rq import Queue, Worker
from rq.job import Job, JobStatus
from rq.results import Result

from lab_cutover.tasks import fast_ok, slow_fail, slow_ok

OLD = Redis(host=os.environ['LAB_OLD_HOST'], port=int(os.environ.get('LAB_OLD_PORT', 6379)))
NEW = Redis(host=os.environ['LAB_NEW_HOST'], port=int(os.environ.get('LAB_NEW_PORT', 6379)))
QUEUE_NAME = 'cutover'
WAIT_TIMEOUT = 4


class CheckFailure(AssertionError):
    pass


def check(condition, label, detail=''):
    status = 'PASS' if condition else 'FAIL'
    print(f'[{status}] {label}' + (f' :: {detail}' if detail else ''), flush=True)
    if not condition:
        raise CheckFailure(label)


def flush_prefix(connection: Redis):
    prefix = os.environ['RQ_KEY_PREFIX']
    for key in connection.scan_iter(match=f'{prefix}:*', count=500):
        connection.delete(key)


def worker_process(host: str, name: str):
    """Entry point for a worker subprocess: one Worker bound to one Redis."""
    port = int(os.environ.get('LAB_REDIS_PORT', os.environ.get('LAB_OLD_PORT', 6379)))
    connection = Redis(host=host, port=port)
    queue = Queue(QUEUE_NAME, connection=connection)
    worker = Worker([queue], connection=connection, name=name)
    worker.work(logging_level='WARNING', max_idle_time=20)


def start_worker(host: str, name: str) -> multiprocessing.Process:
    process = multiprocessing.Process(target=worker_process, args=(host, name), name=name, daemon=True)
    process.start()
    return process


def stop_worker(process: multiprocessing.Process):
    process.join(timeout=30)
    if process.is_alive():
        process.terminate()
        process.join(timeout=5)
    check(not process.is_alive(), f'worker {process.name} exits cleanly when idle')


def wait_result(job: Job, timeout, deadline=None, execution_id=None, last_id=None) -> dict:
    """One long-poll attempt; records everything needed to audit the wait."""
    started = time.monotonic()
    result = job.latest_result(
        timeout=timeout, deadline=deadline, execution_id=execution_id, last_id=last_id
    )
    return {
        'result': result,
        'waited_for': time.monotonic() - started,
        'deadline_remaining': None if deadline is None else deadline - time.monotonic(),
        'result_id': result.id if result else None,
        'execution_id': result.execution_id if result else None,
        'type': result.type.name if result else None,
    }


def run():
    experiment = os.environ.get('LAB_EXPERIMENT', 'local')
    print(f'== cutover scenario experiment={experiment} ==', flush=True)
    flush_prefix(OLD)
    flush_prefix(NEW)

    old_queue = Queue(QUEUE_NAME, connection=OLD)
    new_queue = Queue(QUEUE_NAME, connection=NEW)
    old_worker = start_worker('old', 'worker-old')
    new_worker = start_worker('new', 'worker-new')
    time.sleep(1)

    normal_failures = []

    # ------------------------------------------------------------------
    # Baseline: normal submissions succeed on both independent Redis servers.
    # ------------------------------------------------------------------
    print('-- baseline submissions --', flush=True)
    baseline_jobs = []
    for index in range(4):
        job = old_queue.enqueue(fast_ok, f'old-{index}', job_id=f'baseline-old-{index}')
        baseline_jobs.append(('old', job))
    for index in range(4):
        job = new_queue.enqueue(fast_ok, f'new-{index}', job_id=f'baseline-new-{index}')
        baseline_jobs.append(('new', job))

    deadline = time.monotonic() + 20
    for side, job in baseline_jobs:
        conn = OLD if side == 'old' else NEW
        fetched = Job.fetch(job.id, connection=conn)
        outcome = wait_result(fetched, timeout=20)
        result = outcome['result']
        ok = (
            result is not None
            and result.type == Result.Type.SUCCESSFUL
            and result.return_value == fetched.return_value()
            and result.execution_id is not None
            and fetched.get_status() == JobStatus.FINISHED
        )
        if not ok:
            normal_failures.append(job.id)
        check(ok, f'baseline {side} job {job.id} succeeds with an execution id', outcome)

    # ------------------------------------------------------------------
    # Scenario A: wait spans the cutover; late old failure must not win.
    # ------------------------------------------------------------------
    print('-- scenario A: wait spanning cutover --', flush=True)
    old_job = old_queue.enqueue(slow_fail, 3.5, job_id='cutover-A')
    new_job = Job('cutover-A', connection=NEW)

    overall_deadline = time.monotonic() + WAIT_TIMEOUT
    first = wait_result(old_job, timeout=1, deadline=overall_deadline)
    check(first['result'] is None, 'A: pre-cutover wait on old Redis times out with no result', first)
    check(
        first['deadline_remaining'] is not None and first['deadline_remaining'] > 2.5,
        'A: shared deadline still has most of its budget after the first wait',
        first,
    )

    # Cutover happens here: the retry is issued against the new Redis, reusing the job ID.
    retry_job = new_queue.enqueue(fast_ok, 'new-success', job_id='cutover-A')
    second = wait_result(new_job, timeout=WAIT_TIMEOUT, deadline=overall_deadline)
    check(second['result'] is not None, 'A: retried wait on new Redis gets a result', second)
    check(second['type'] == 'SUCCESSFUL', 'A: effective terminal state is successful', second)
    check(
        second['execution_id'] == retry_job.latest_result().execution_id,
        'A: terminal result is attributed to the new-side execution number',
        second,
    )
    check(
        second['deadline_remaining'] is not None and second['deadline_remaining'] > 0,
        'A: retried wait returned before the shared deadline',
        second,
    )

    # The old execution finishes later and records a failure on the old Redis.
    old_outcome = wait_result(Job('cutover-A', connection=OLD), timeout=10)
    check(old_outcome['type'] == 'FAILED', 'A: old side eventually records its late failure', old_outcome)
    old_execution_id = old_outcome['execution_id']
    check(
        old_execution_id != second['execution_id'],
        'A: old failure and new success carry different execution numbers',
        f'old={old_execution_id} new={second["execution_id"]}',
    )
    check(
        Job('cutover-A', connection=NEW).latest_result().id == second['result_id'],
        'A: independent old-side failure cannot overwrite the new-side terminal result',
    )

    # Simulate the late failure also arriving at the new side (duplicated write).
    # The newest stream entry is then the stale failure, so callers that wait for a
    # specific execution must fence it out instead of trusting stream position alone.
    time.sleep(0.01)
    Result.create_failure(
        new_job, ttl=100, exc_string='late duplicated old failure', execution_id=old_execution_id
    )
    raw_latest = new_job.latest_result()
    check(
        raw_latest.type == Result.Type.FAILED and raw_latest.execution_id == old_execution_id,
        'A: duplicated stale failure becomes the newest raw stream entry and stays attributable',
        f'latest={raw_latest.type}/{raw_latest.execution_id}',
    )
    fenced = new_job.latest_result(execution_id=second['execution_id'])
    check(
        fenced is not None and fenced.id == second['result_id'] and fenced.type == Result.Type.SUCCESSFUL,
        'A: execution-id fence on the new execution ignores the stale failure',
    )
    stale = new_job.latest_result(execution_id=old_execution_id)
    check(
        stale is not None and stale.type == Result.Type.FAILED and stale.execution_id == old_execution_id,
        'A: stale failure remains individually auditable under its own execution id',
    )
    # A waiter that already observed the new success likewise never regresses to it.
    check(
        new_job.latest_result(last_id=second['result_id']).execution_id == old_execution_id,
        'A: last_id fence distinguishes the post-cutover stale entry from the observed success',
    )

    # ------------------------------------------------------------------
    # Scenario B: timeout followed by a retry on the new side.
    # ------------------------------------------------------------------
    print('-- scenario B: timeout then retry --', flush=True)
    waiting_job = Job('retry-B', connection=NEW)
    deadline_b = time.monotonic() + WAIT_TIMEOUT
    timed_out = wait_result(waiting_job, timeout=1, deadline=deadline_b)
    check(timed_out['result'] is None, 'B: first wait times out while nothing is enqueued', timed_out)
    check(
        timed_out['waited_for'] >= 1 and timed_out['deadline_remaining'] > 2.5,
        'B: timeout took about one second and the shared deadline survived',
        timed_out,
    )

    retried = new_queue.enqueue(slow_ok, 0.5, 'retry-success', job_id='retry-B')
    retried_outcome = wait_result(waiting_job, timeout=WAIT_TIMEOUT, deadline=deadline_b)
    check(retried_outcome['type'] == 'SUCCESSFUL', 'B: retry on new Redis succeeds', retried_outcome)
    check(
        retried_outcome['execution_id'] == retried.latest_result().execution_id,
        'B: success is attributed to the retry execution',
        retried_outcome,
    )
    check(
        retried_outcome['deadline_remaining'] is not None and retried_outcome['deadline_remaining'] > 0,
        'B: retried wait honored the original deadline instead of restarting the clock',
        retried_outcome,
    )

    # A last_id fence makes a second waiter skip everything already observed.
    no_new = wait_result(waiting_job, timeout=1, last_id=retried_outcome['result_id'])
    check(no_new['result'] is None, 'B: last_id fence hides the already-observed terminal result', no_new)

    # ------------------------------------------------------------------
    # Scenario C: same job ID, distinct executions.
    # ------------------------------------------------------------------
    print('-- scenario C: same job id, different execution --', flush=True)
    shared_job = Job('shared-C', connection=NEW)
    new_queue.enqueue(fast_ok, 'round-1', job_id='shared-C')
    first_outcome = wait_result(shared_job, timeout=10)
    check(first_outcome['type'] == 'SUCCESSFUL', 'C: first execution succeeds', first_outcome)
    first_execution = first_outcome['execution_id']

    # A waiting container starts blocking before the second enqueue. It fences on
    # the first result's stream id so the previous round can never be returned.
    waiter_holder = {}

    def block_for_second_execution():
        waiter_holder['outcome'] = wait_result(
            shared_job, timeout=10, last_id=first_outcome['result_id']
        )

    waiter = threading.Thread(target=block_for_second_execution, name='waiter-C', daemon=True)
    waiter.start()
    time.sleep(0.2)  # Let the long-poll enter XREAD before the producer re-enqueues.
    new_queue.enqueue(fast_ok, 'round-2', job_id='shared-C')
    waiter.join(timeout=12)
    check(not waiter.is_alive(), 'C: waiting container resolves once the second execution commits')
    second_outcome = waiter_holder['outcome']
    check(second_outcome['type'] == 'SUCCESSFUL', 'C: re-enqueued same job id succeeds', second_outcome)
    second_execution = second_outcome['execution_id']
    check(
        first_execution != second_execution,
        'C: each execution has its own execution number',
        f'{first_execution} != {second_execution}',
    )
    check(
        second_outcome['result_id'] > first_outcome['result_id'],
        'C: second execution result is a newer stream entry than the first',
        f"{first_outcome['result_id']} -> {second_outcome['result_id']}",
    )

    check(
        shared_job.latest_result().execution_id == second_execution,
        'C: unfiltered latest result belongs to the second execution',
    )
    check(
        shared_job.latest_result(execution_id=first_execution).execution_id == first_execution,
        'C: first execution result is still retrievable by its execution id',
    )
    all_results = shared_job.results()
    check(
        [r.execution_id for r in all_results] == [second_execution, first_execution],
        'C: result stream orders both executions newest first with clear attribution',
        [r.execution_id for r in all_results],
    )
    check(
        shared_job.return_value() == 'round-2' and shared_job.get_status() == JobStatus.FINISHED,
        'C: return value and status expose the second execution terminal state',
    )

    # ------------------------------------------------------------------
    # 400 ms consistency across every normal query entry.
    # ------------------------------------------------------------------
    print('-- 400 ms terminal-state consistency --', flush=True)
    probe_job = new_queue.enqueue(fast_ok, 'consistent', job_id='consistency-D')
    probe = Job('consistency-D', connection=NEW)
    terminal = wait_result(probe, timeout=10)['result']
    check(terminal is not None, 'D: consistency probe produced a terminal result')

    t0 = time.monotonic()
    convergence_s = None
    while time.monotonic() - t0 < 2.0:
        latest = probe.latest_result()
        entries_agree = (
            latest is not None
            and latest.id == terminal.id
            and latest.execution_id == terminal.execution_id
            and probe.return_value(refresh=True) == 'consistent'
            and probe.results()[0].id == terminal.id
            and probe.get_status() == JobStatus.FINISHED
        )
        if entries_agree:
            convergence_s = time.monotonic() - t0
            break
        time.sleep(0.005)
    check(convergence_s is not None, 'D: all query entries eventually agree')
    check(
        convergence_s is not None and convergence_s <= 0.4,
        'D: latest_result, return_value, results and status agree within 400 ms',
        f'converged in {convergence_s:.3f}s',
    )

    check(not normal_failures, 'normal submissions have zero failures', f'failures={normal_failures}')
    stop_worker(old_worker)
    stop_worker(new_worker)
    flush_prefix(OLD)
    flush_prefix(NEW)
    print('== ALL CHECKS PASSED ==', flush=True)


if __name__ == '__main__':
    multiprocessing.freeze_support()
    try:
        run()
    except CheckFailure as exc:
        print(f'SCENARIO FAILED: {exc}', flush=True)
        sys.exit(1)
