"""End-to-end T36 drill: fenced retry accounting across two live Redis sides.

Runs in one disposable lab experiment (two independent Redis servers supplied
via LAB_OLD_HOST/LAB_NEW_HOST) and against two loopback Redis servers when a
host harness points the ``old``/``new`` names at ephemeral ports.

Topology / coverage:

* Main queue ``drill`` has real Worker subprocesses on both sides and a
  continuous healthy load on BOTH Redis ends through cutover and rollback.
  Incident B (``BIZ-EXHAUST``) spends its whole Retry budget on the old side
  and reaches stable ``FAILED`` + ``FailedJobRegistry`` before the main
  cutover; the coordinator moves it to the new failed registry only and
  reconciliation evicts a stray queue push within the 2-second SLA.
* Dedicated queue ``late`` (no long-lived consumers) reproduces incident A
  deterministically: old attempt-1 failure is fenced/accounted, the state
  migrates, a one-shot SimpleWorker runs the second attempt on the new side,
  and the delayed attempt-1 notification is rejected as ``stale``.
* ``BIZ-DUP`` on the default job namespace proves a replayed same-attempt
  report is ``duplicate`` and consumes budget exactly once.
* Healthy jobs have zero failures; cutover and rollback each converge the
  retry queue within 2 s.
"""

from __future__ import annotations

import multiprocessing
import os
import sys
import threading
import time
from dataclasses import dataclass

from redis import Redis
from redis.exceptions import ConnectionError as RedisConnectionError

from rq import Queue, SimpleWorker, Worker
from rq.attempt_fence import apply_failure_report, bump_attempt, recorded_attempts
from rq.cutover import Cutover, ReconcilerThread
from rq.job import Job, JobStatus, Retry
from rq.registry import FailedJobRegistry
from rq.results import Result

from .tasks import always_fail_job, healthy_job

QUEUE_NAME = os.environ.get('CUTOVER_QUEUE', 'drill')
LATE_QUEUE = 'late'
EXPERIMENT = os.environ.get('LAB_EXPERIMENT') or os.environ.get('CUTOVER_EXPERIMENT') or 'local'
KEY_PREFIX_TAG = f'cutover-drill:{EXPERIMENT}'
LOAD_INTERVAL = float(os.environ.get('DRILL_LOAD_INTERVAL', '0.2'))
LOAD_SECONDS = float(os.environ.get('DRILL_LOAD_SECONDS', '10'))
SETTLE_TIMEOUT = 30.0


class DrillFailure(AssertionError):
    pass


def check(condition: bool, label: str, detail: str = '') -> None:
    print(f"[{'PASS' if condition else 'FAIL'}] {label}" + (f' :: {detail}' if detail else ''),
          flush=True)
    if not condition:
        raise DrillFailure(label + (f' :: {detail}' if detail else ''))


def side_host(side: str) -> str:
    return os.environ.get(f'CUTOVER_{side.upper()}_HOST') or os.environ.get(f'LAB_{side.upper()}_HOST') or side


def side_port(side: str) -> int:
    return int(os.environ.get(f'CUTOVER_{side.upper()}_PORT')
               or os.environ.get(f'LAB_{side.upper()}_PORT') or 6379)


def make_client(side: str, retries: int = 40, delay: float = 0.25) -> Redis:
    host, port = side_host(side), side_port(side)
    last: Exception | None = None
    for _ in range(retries):
        client = Redis(host=host, port=port, socket_timeout=5, socket_connect_timeout=5)
        try:
            if client.ping():
                return client
        except RedisConnectionError as exc:
            last = exc
        time.sleep(delay)
    if host != side:  # host harness DNS shim resolving the literal side name
        client = Redis(host=side, port=port, socket_timeout=5, socket_connect_timeout=5)
        for _ in range(retries):
            try:
                if client.ping():
                    print(f'[INFO] {side}: connected via fallback name {side}', flush=True)
                    return client
            except RedisConnectionError:
                time.sleep(delay)
    raise RuntimeError(f'cannot connect to Redis side {side} at {host}:{port}: {last}')


def flush_drill_keys(client: Redis) -> None:
    keys = list(client.scan_iter(match='rq:*', count=500))
    keys += list(client.scan_iter(match=f'{KEY_PREFIX_TAG}:*', count=500))
    if keys:
        client.delete(*keys)


def worker_main(side: str, queue_name: str) -> None:
    """Module-level worker entry for a forked worker process."""
    conn = make_client(side)
    queue = Queue(queue_name, connection=conn)
    Worker([queue], connection=conn, name=f'drill-worker-{side}').work(logging_level='ERROR')


@dataclass
class WorkerFleet:
    old_process: multiprocessing.Process | None = None
    new_process: multiprocessing.Process | None = None

    def start(self) -> None:
        methods = multiprocessing.get_all_start_methods()
        ctx = multiprocessing.get_context('fork') if 'fork' in methods else multiprocessing.get_context()
        for side, attr in (('old', 'old_process'), ('new', 'new_process')):
            process = ctx.Process(target=worker_main, args=(side, QUEUE_NAME),
                                  name=f'drill-worker-{side}', daemon=True)
            process.start()
            setattr(self, attr, process)
        time.sleep(2.0)

    def stop(self) -> None:
        for process in (self.old_process, self.new_process):
            if process and process.is_alive():
                process.terminate()
                process.join(timeout=8)
                if process.is_alive():
                    process.kill()
                    process.join(timeout=5)


def counter_value(conn: Redis, name: str) -> int:
    raw = conn.get(f'{KEY_PREFIX_TAG}:{name}')
    return int(raw) if raw is not None else 0


def wait_for(predicate, timeout: float, label: str, interval: float = 0.05):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            value = predicate()
            if value:
                return value
        except Exception as exc:  # noqa: BLE001
            last = exc
        time.sleep(interval)
    raise AssertionError(f'timed out waiting for {label}' + (f' last={last}' if last else ''))


def seed_retry_job(conn: Redis, job_id: str, max_retries: int) -> Job:
    """Create a persisted retry job hash without pushing it to a live queue."""
    job = Job.create(healthy_job, 'seed', job_id=job_id, connection=conn,
                     retry=Retry(max=max_retries, interval=0))
    job.save()
    return job


def run_incident_a(old: Redis, new: Redis) -> None:
    """Deterministic late-notification ordering on the isolated ``late`` queue."""
    print('-- incident A: late old attempt-1 notice vs new attempt 2 --', flush=True)
    late_cutover = Cutover(old, new, queue=LATE_QUEUE)
    old_late_q = Queue(LATE_QUEUE, connection=old)
    new_late_q = Queue(LATE_QUEUE, connection=new)
    a_id = 'BIZ-LATE'

    seed_retry_job(old, a_id, max_retries=2)
    bump_attempt(old, a_id)  # atomic start stamp of old round 1
    event = apply_failure_report(old, a_id, attempt=1, execution_id='old-exec-round-1')
    check(event.status == 'retried' and event.remaining_retries == 1,
          'A: first actual failure consumes one of two retry opportunities', str(event))
    old.hset(Job.key_for(a_id), 'status', JobStatus.QUEUED.value)
    old_late_q.push_job_id(a_id)
    old_job = Job.fetch(a_id, connection=old)
    check(old_job.retries_left == 1 and old_job.attempt == 1,
          'A: old state keeps one retry and attempt=1',
          f'left={old_job.retries_left} attempt={old_job.attempt}')
    check(recorded_attempts(old, a_id).get(1) == 'old-exec-round-1',
          'A: attempt-1 ledger records the old execution token')

    report = late_cutover.cutover()
    print(report.summary(), flush=True)
    check(report.authority == 'new', 'A: late-queue cutover authority is new')
    check(new.lpos(late_cutover.queue_key('new'), a_id) is not None,
          'A: pending retry migrated onto the new late queue')
    migrated = Job.fetch(a_id, connection=new)
    check(migrated.attempt == 1 and migrated.retries_left == 1,
          'A: budget and attempt intact on new',
          f'attempt={migrated.attempt} left={migrated.retries_left}')

    # The new side really executes the second attempt (one-shot worker).
    worker = SimpleWorker([new_late_q], connection=new, name='late-burst-new')
    worker.work(burst=True, logging_level='ERROR')

    def finished_round_two():
        job = Job.fetch(a_id, connection=new)
        result = job.latest_result()
        if job.get_status() == JobStatus.FINISHED and result is not None \
                and result.type == Result.Type.SUCCESSFUL:
            return job, result
        return None

    a_job, a_result = wait_for(finished_round_two, SETTLE_TIMEOUT,
                               'BIZ-LATE second execution succeeds on new')
    new_exec = a_result.execution_id
    check(bool(new_exec) and new_exec != 'old-exec-round-1',
          'A: new round-2 execution has its own identity', f'new_exec={new_exec}')
    check(a_job.attempt == 2, 'A: attempt ordinal advanced to 2 on new',
          f'attempt={a_job.attempt}')

    # The delayed old notification arrives after the newer success.
    late = apply_failure_report(new, a_id, attempt=1, execution_id='old-exec-round-1-late')
    check(late.status == 'stale', 'A: delayed attempt-1 notice is fenced stale', str(late))
    after = Job.fetch(a_id, connection=new)
    check(after.get_status() == JobStatus.FINISHED and after.attempt == 2
          and after.retries_left == 1,
          'A: stale notice does not rewrite newer result/budget/status',
          f'status={after.get_status()} attempt={after.attempt} left={after.retries_left}')
    latest = after.latest_result()
    check(latest is not None and latest.type == Result.Type.SUCCESSFUL
          and latest.execution_id == new_exec,
          'A: authoritative latest result remains the new round-2 success',
          f'latest={latest.type.name if latest else None}/{latest.execution_id if latest else None}')
    check(recorded_attempts(new, a_id).get(1) == 'old-exec-round-1',
          'A: copied attempt-1 token preserved, not overwritten by the late notice')


def run_duplicate_probe(new: Redis) -> None:
    print('-- duplicate same-attempt notification consumes budget once --', flush=True)
    d_id = 'BIZ-DUP'
    seed_retry_job(new, d_id, max_retries=2)
    bump_attempt(new, d_id)
    first = apply_failure_report(new, d_id, attempt=1, execution_id='dup-exec-1')
    replay = apply_failure_report(new, d_id, attempt=1, execution_id='dup-exec-1-replay')
    check(first.status == 'retried' and first.remaining_retries == 1,
          'DUP: first report applies and decrements once', str(first))
    check(replay.status == 'duplicate', 'DUP: replayed same-attempt report is a no-op', str(replay))
    check(Job.fetch(d_id, connection=new).retries_left == 1,
          'DUP: retry budget unchanged by the duplicate')
    check(recorded_attempts(new, d_id).get(1) == 'dup-exec-1',
          'DUP: original execution token retained')


def run() -> int:
    print(f'== T36 cutover drill experiment={EXPERIMENT} queue={QUEUE_NAME} ==', flush=True)
    old = make_client('old')
    new = make_client('new')
    old_info, new_info = old.info('server'), new.info('server')
    check(old_info['run_id'] != new_info['run_id'], 'two independent Redis instances',
          f"old={old_info['run_id'][:8]} new={new_info['run_id'][:8]} "
          f"hosts={side_host('old')}:{side_port('old')} / {side_host('new')}:{side_port('new')}")
    flush_drill_keys(old)
    flush_drill_keys(new)

    old_q = Queue(QUEUE_NAME, connection=old)
    new_q = Queue(QUEUE_NAME, connection=new)
    cutover = Cutover(old, new, queue=QUEUE_NAME)
    fleet = WorkerFleet()
    reconciler = ReconcilerThread(cutover, 'new', interval=0.1)

    healthy_ids: dict[str, list[str]] = {'old': [], 'new': []}
    load_stop = threading.Event()

    def load_generator():
        started = time.monotonic()
        index = 0
        while not load_stop.is_set() and time.monotonic() - started < LOAD_SECONDS:
            side = 'old' if index % 2 == 0 else 'new'
            queue = old_q if side == 'old' else new_q
            job_id = f'health-{side}-{index:04d}'
            try:
                queue.enqueue(healthy_job, f'{index}', job_id=job_id)
                healthy_ids[side].append(job_id)
            except Exception as exc:  # noqa: BLE001
                print(f'[WARN] load enqueue {job_id} failed: {exc}', flush=True)
            index += 1
            load_stop.wait(LOAD_INTERVAL)

    load_thread = threading.Thread(target=load_generator, name='healthy-load', daemon=True)
    try:
        fleet.start()
        reconciler.start()
        load_thread.start()

        # Incident B: full budget exhaustion on old before the main cutover.
        print('-- incident B: budget exhausted on old reaches stable terminal --', flush=True)
        b_id = 'BIZ-EXHAUST'
        old_q.enqueue(always_fail_job, b_id, job_id=b_id, retry=Retry(max=1, interval=0))
        failed_registry_old = FailedJobRegistry(name=QUEUE_NAME, connection=old)

        def b_terminal():
            job = Job.fetch(b_id, connection=old)
            if job.get_status() == JobStatus.FAILED and b_id in failed_registry_old:
                return job
            return None

        b_job = wait_for(b_terminal, SETTLE_TIMEOUT, 'BIZ-EXHAUST terminal in old FailedJobRegistry')
        check(b_job.attempt == 2 and b_job.retries_left == 0,
              'B: two actual executions consume the one prescribed retry',
              f'attempt={b_job.attempt} retries_left={b_job.retries_left}')
        check(counter_value(old, f'exhaust-runs:{b_id}') == 2,
              'B: old worker reports two actual runs',
              f"counter={counter_value(old, f'exhaust-runs:{b_id}')}")
        b_failed_score = old.zscore(cutover.registry_key('old', 'failed'), b_id)
        check(b_failed_score is not None, 'B: old FailedJobRegistry score recorded')

        # Deterministic fence incidents on isolated queues/namespaces.
        run_duplicate_probe(new)
        run_incident_a(old, new)

        # Main online cutover of the shared drill queue under live traffic.
        print('-- main cutover old -> new under continuous healthy traffic --', flush=True)
        cutover_report = cutover.cutover()
        print(cutover_report.summary(), flush=True)
        check(cutover_report.authority == 'new', 'main cutover authority is new')
        check(cutover_report.convergence_seconds is not None
              and cutover_report.convergence_seconds <= 2.0,
              'cutover retry queue stabilizes within 2 seconds',
              f"{cutover_report.convergence_seconds * 1000:.1f} ms")

        new_b = Job.fetch(b_id, connection=new)
        check(new_b.get_status() == JobStatus.FAILED and new_b.retries_left == 0,
              'B: migrated job is terminal failed on new',
              f'status={new_b.get_status()} left={new_b.retries_left}')
        check(new.zscore(cutover.registry_key('new', 'failed'), b_id) is not None,
              'B: present in new FailedJobRegistry with preserved membership')
        check(new.lpos(cutover.queue_key('new'), b_id) is None,
              'B: exhausted job is NOT in the new queue list after migration')
        check(new.zscore(cutover.registry_key('new', 'scheduled'), b_id) is None,
              'B: exhausted job is NOT in the new scheduled set')
        check(counter_value(new, f'exhaust-runs:{b_id}') == 0,
              'B: new worker never executes the exhausted job',
              f"new exhaust counter={counter_value(new, f'exhaust-runs:{b_id}')}")
        new_b_score = new.zscore(cutover.registry_key('new', 'failed'), b_id)
        check(abs(float(new_b_score) - float(b_failed_score)) < 2,
              'B: failed-registry expiry score preserved across migration')

        # Drift injection + measured 2 s stabilization on new.  Stop the
        # background reconciler first so the injected drift is observed
        # deterministically and the synchronous stabilize() is what is timed.
        print('-- drift injection: naive copy pushes exhausted job into new queue --', flush=True)
        reconciler.stop(timeout=2)
        new_q.push_job_id(b_id)
        check(new.lpos(cutover.queue_key('new'), b_id) is not None,
              'drift: BIZ-EXHAUST is now wrongly queued')
        converged_new = cutover.stabilize('new', timeout=2.0)
        check(converged_new <= 2.0, 'new retry queue re-stabilizes within 2s of drift',
              f'{converged_new * 1000:.1f} ms')
        check(new.lpos(cutover.queue_key('new'), b_id) is None
              and new.zscore(cutover.registry_key('new', 'failed'), b_id) is not None,
              'drift repaired: terminal job back in FailedJobRegistry only')

        # Symmetric rollback under continued traffic.
        print('-- rollback new -> old under continued healthy traffic --', flush=True)
        rollback_report = cutover.rollback()
        print(rollback_report.summary(), flush=True)
        check(rollback_report.authority == 'old', 'rollback authority marker is old')
        check(rollback_report.convergence_seconds is not None
              and rollback_report.convergence_seconds <= 2.0,
              'rollback retry queue stabilizes within 2 seconds',
              f"{rollback_report.convergence_seconds * 1000:.1f} ms")
        check(old.zscore(cutover.registry_key('old', 'failed'), b_id) is not None
              and old.lpos(cutover.queue_key('old'), b_id) is None,
              'rollback: BIZ-EXHAUST stays terminal on old and out of the old queue')

        old_q.push_job_id(b_id)
        converged_old = cutover.stabilize('old', timeout=2.0)
        check(converged_old <= 2.0, 'old retry queue re-stabilizes within 2s after rollback drift',
              f'{converged_old * 1000:.1f} ms')
        check(old.lpos(cutover.queue_key('old'), b_id) is None,
              'rollback drift repaired on old')

        # Drain healthy load and verify zero failures across both ends.
        load_stop.set()
        load_thread.join(timeout=5)
        expected_healthy = sum(len(ids) for ids in healthy_ids.values())
        print(f'[INFO] healthy submissions: old={len(healthy_ids["old"])} '
              f'new={len(healthy_ids["new"])} total={expected_healthy}', flush=True)
        healthy_failures: list[str] = []

        def drain_healthy():
            for side, ids in healthy_ids.items():
                conn = old if side == 'old' else new
                for job_id in ids:
                    job = Job.fetch(job_id, connection=conn)
                    status = job.get_status()
                    if status in (JobStatus.FAILED, JobStatus.STOPPED):
                        healthy_failures.append(f'{side}:{job_id}:{status.value}')
                    elif status != JobStatus.FINISHED:
                        return False
            return not healthy_failures

        wait_for(drain_healthy, 45.0, 'all healthy jobs finish', interval=0.1)
        check(not healthy_failures, 'healthy work has zero failures through cutover/rollback',
              f'failures={healthy_failures[:5]}')
        check(expected_healthy >= 20, 'continuous traffic volume is meaningful',
              f'healthy jobs={expected_healthy}')

        print('\n===== MAIN QUEUE CROSS-REDIS RECONCILIATION =====', flush=True)
        print(cutover.report_text(), flush=True)
        print('worker report counters:', flush=True)
        for side, conn in (('old', old), ('new', new)):
            print(f'  {side} healthy-executions={counter_value(conn, "healthy-executions")} '
                  f'exhaust-runs:{b_id}={counter_value(conn, f"exhaust-runs:{b_id}")}', flush=True)
        check(cutover.drift_count('old') == 0 and cutover.drift_count('new') == 0,
              'both main queues have zero drift at end')
        print('== DRILL_OK ==', flush=True)
        return 0
    finally:
        load_stop.set()
        reconciler.stop()
        fleet.stop()


if __name__ == '__main__':
    try:
        sys.exit(run())
    except DrillFailure as exc:
        print(f'SCENARIO FAILED: {exc}', flush=True)
        sys.exit(1)
