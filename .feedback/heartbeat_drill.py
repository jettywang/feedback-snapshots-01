#!/usr/bin/env python3
"""End-to-end acceptance drill for online heartbeat-interval adjustment in RQ.

Reproduces the incident mechanics against a real Redis (the Linux lab provides one
via LAB_OLD_HOST/LAB_OLD_PORT) and verifies, with black-box evidence:

  1. A live serving worker can change its report cadence online over the RQ pub/sub
     command bus; the original worker PID is preserved.
  2. A long task crossing the adjustment point stays in the Started registry: its
     registry score / key TTLs are renewed under the new lease, strace shows the
     worker parent still blocked in wait4 for its horse, and the execution record
     remains consistent (Redis TTL + strace + record reconciliation).
  3. Idle report count drops by at least half after lowering frequency.
  4. Short-job P99 latency does not regress by more than 40 ms vs the stable
     high-frequency baseline on the same worker.
  5. A worker/execution that truly stops reporting is reclaimed by patrol cleanup
     after its prescribed lease expires.

The script prints ``DRILL_RESULT <json>`` and ``DRILL_ACCEPTANCE_OK`` on success.
Exit code is non-zero when any acceptance criterion fails.
"""
from __future__ import annotations

import json
import math
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import redis

sys.path.insert(0, '/work')
sys.path.insert(0, str(Path(__file__).resolve().parent))

import drill_jobs  # noqa: E402
from rq import Queue  # noqa: E402
from rq.command import send_shutdown_command  # noqa: E402
from rq.registry import StartedJobRegistry  # noqa: E402
from rq.utils import current_timestamp  # noqa: E402

LOG_DIR = Path('/tmp/drill-logs')
LOG_DIR.mkdir(parents=True, exist_ok=True)

HOST = os.environ.get('LAB_OLD_HOST', os.environ.get('REDIS_HOST', '127.0.0.1'))
PORT = int(os.environ.get('LAB_OLD_PORT', os.environ.get('REDIS_PORT', '6379')))
DB = int(os.environ.get('DRILL_REDIS_DB', '0'))
URL = os.environ.get('RQ_REDIS_URL') or f'redis://{HOST}:{PORT}/{DB}'

MAIN_Q = 'drillq'
VICTIM_Q = 'victimq'
MAIN_NAME = 'drill-main'
VICTIM_NAME = 'drill-victim'
PATROL_NAME = 'drill-patrol'

BASE_INTERVAL = float(os.environ.get('DRILL_BASE_INTERVAL', '1'))
HIGH_INTERVAL = float(os.environ.get('DRILL_HIGH_INTERVAL', '6'))
MAIN_MARGIN = int(os.environ.get('DRILL_MAIN_MARGIN', '60'))
VICTIM_MARGIN = int(os.environ.get('DRILL_VICTIM_MARGIN', '2'))
WINDOW = float(os.environ.get('DRILL_WINDOW', '12'))
LONG_SECONDS = float(os.environ.get('DRILL_LONG_SECONDS', '24'))
P99_N = int(os.environ.get('DRILL_P99_N', '41'))
P99_WARMUP = int(os.environ.get('DRILL_P99_WARMUP', '5'))

checks: list[dict] = []
metrics: dict = {}


def check(name: str, ok: bool, detail: str = '') -> bool:
    checks.append({'name': name, 'ok': bool(ok), 'detail': str(detail)[:600]})
    print(f"[check] {'PASS' if ok else 'FAIL'} {name} {detail}", flush=True)
    return bool(ok)


def log_tail(path: Path, n: int = 40) -> str:
    try:
        lines = path.read_text(errors='replace').splitlines()
        return '\n'.join(lines[-n:])
    except Exception as exc:  # pragma: no cover - diagnostics only
        return f'<no log {path}: {exc}>'


def wait_for(predicate, timeout: float, interval: float = 0.1, desc: str = 'condition'):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            last = predicate()
        except Exception as exc:  # transient Redis hiccup
            last = None
            print(f'[wait] {desc} probe error: {exc}', flush=True)
        if last:
            return last
        time.sleep(interval)
    return last


def wait_job_status(job, targets, timeout=40.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status = job.get_status()
        if status in targets:
            return status
        time.sleep(0.005)
    return job.get_status()


def p99_nearest_rank(latencies_ms: list[float]) -> float:
    ordered = sorted(latencies_ms)
    idx = max(0, math.ceil(0.99 * len(ordered)) - 1)
    return ordered[idx]


def measure_latencies(queue: Queue, label: str):
    for _ in range(P99_WARMUP):
        warm = queue.enqueue(drill_jobs.short_job)
        wait_job_status(warm, {'finished', 'failed', 'stopped'}, timeout=30)
    latencies = []
    for _ in range(P99_N):
        started = time.perf_counter()
        job = queue.enqueue(drill_jobs.short_job)
        status = wait_job_status(job, {'finished', 'failed', 'stopped'}, timeout=30)
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        if status != 'finished':
            raise RuntimeError(f'{label}: short job ended as {status}: {job.exc_info}')
        latencies.append(elapsed_ms)
    p99 = p99_nearest_rank(latencies)
    metrics[label] = {
        'n': len(latencies),
        'p50_ms': round(sorted(latencies)[len(latencies) // 2], 2),
        'p95_ms': round(sorted(latencies)[math.ceil(0.95 * len(latencies)) - 1], 2),
        'p99_ms': round(p99, 2),
        'max_ms': round(max(latencies), 2),
        'samples_ms': [round(x, 2) for x in latencies],
    }
    print(f'[p99] {label}: {metrics[label]}', flush=True)
    return p99


def spawn_worker(name: str, queue_name: str, extra_args: list[str], log_name: str):
    log_path = LOG_DIR / f'{log_name}.log'
    env = dict(os.environ)
    env['RQ_REDIS_URL'] = URL
    env['PYTHONUNBUFFERED'] = '1'
    existing_pythonpath = env.get('PYTHONPATH', '')
    env['PYTHONPATH'] = '/work:/work/.feedback' + (f':{existing_pythonpath}' if existing_pythonpath else '')
    cmd = [sys.executable, '-m', 'rq.cli', 'worker', queue_name, '--name', name, '--url', URL, *extra_args]
    log_fh = open(log_path, 'wb')
    proc = subprocess.Popen(cmd, stdout=log_fh, stderr=subprocess.STDOUT, env=env, cwd='/work')
    print(f'[spawn] worker {name} pid={proc.pid} cmd={" ".join(cmd)} log={log_path}', flush=True)
    return proc, log_path


def worker_key(name: str) -> str:
    return f'rq:worker:{name}'


def wait_worker_registered(conn: redis.Redis, name: str, proc: subprocess.Popen, timeout: float = 25.0):
    key = worker_key(name)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(
                f'worker {name} exited early code={proc.returncode}; log tail:\n'
                f'{log_tail(LOG_DIR / (name + ".log"))}'
            )
        pid = conn.hget(key, 'pid')
        if pid:
            return int(pid)
        time.sleep(0.2)
    raise RuntimeError(f'worker {name} did not register; log tail:\n{log_tail(LOG_DIR / (name + ".log"))}')


def start_monitor(conn_url: str):
    client = redis.Redis.from_url(conn_url)
    events: list[tuple[float, dict]] = []
    stop_event = threading.Event()

    def consume():
        monitor = client.monitor()
        try:
            monitor.__enter__()
        except Exception:
            return
        while not stop_event.is_set():
            try:
                command = monitor.next_command()
                if command:
                    events.append((time.monotonic(), command))
            except Exception:
                # The MONITOR connection can drop under heavy fan-out; rebuild it.
                with __import__('contextlib').suppress(Exception):
                    monitor.__exit__(None, None, None)
                try:
                    monitor = client.monitor()
                    monitor.__enter__()
                except Exception:
                    time.sleep(0.5)

    thread = threading.Thread(target=consume, daemon=True)
    thread.start()
    return client, events, stop_event


def count_idle_heartbeats(events, name: str, t0: float, t1: float) -> int:
    key = worker_key(name)
    needle = f' {key} '
    count = 0
    for mono, command in events:
        if not (t0 <= mono <= t1):
            continue
        text = command.get('command', '')
        if text.startswith('HSET ') and needle in f' {text} ' and ' last_heartbeat ' in text:
            count += 1
    return count


def count_idle_reports_by_poll(conn: redis.Redis, name: str, window: float, poll_interval: float = 0.1):
    """Count distinct ``last_heartbeat`` writes on the worker hash during an idle window.

    Every idle report rewrites the field with a microsecond timestamp; polling faster
    than the shortest cadence catches each distinct value. The value present at window
    start is excluded so boundary reports are not counted.
    """
    key = worker_key(name)
    initial = conn.hget(key, 'last_heartbeat')
    seen: set[bytes] = set()
    deadline = time.monotonic() + window
    while time.monotonic() < deadline:
        value = conn.hget(key, 'last_heartbeat')
        if value and value != initial:
            seen.add(value)
        time.sleep(poll_interval)
    return len(seen), sorted(v.decode(errors='replace') for v in seen)


def kill_tree(pid: int):
    procs: dict[int, int] = {}
    for entry in Path('/proc').iterdir():
        if not entry.name.isdigit():
            continue
        try:
            stat = (entry / 'stat').read_text()
            rest = stat[stat.rfind(')') + 2:].split()
            procs[int(entry.name)] = int(rest[1])
        except Exception:
            continue
    targets = [pid]
    seen = {pid}
    stack = [pid]
    while stack:
        current = stack.pop()
        for child, parent in procs.items():
            if parent == current and child not in seen:
                seen.add(child)
                targets.append(child)
                stack.append(child)
    for target in reversed(targets):
        try:
            os.kill(target, signal.SIGKILL)
            print(f'[kill] SIGKILL {target}', flush=True)
        except ProcessLookupError:
            pass
        except PermissionError:
            pass


def capture_strace(pid: int, out_path: Path, seconds: float):
    tracer = subprocess.Popen(
        ['strace', '-qq', '-p', str(pid), '-e', 'trace=wait4,waitpid', '-o', str(out_path)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    time.sleep(seconds)
    try:
        tracer.terminate()
        tracer.wait(timeout=5)
    except Exception:
        with __import__('contextlib').suppress(Exception):
            tracer.kill()
    try:
        text = out_path.read_text(errors='replace')
    except Exception:
        text = ''
    status = {}
    try:
        for line in Path(f'/proc/{pid}/status').read_text().splitlines():
            if line.startswith(('State:', 'PPid:', 'Threads:')):
                status[line.split(':')[0]] = line.split(':', 1)[1].strip()
    except Exception:
        pass
    return text, status


def reconcile_execution(conn: redis.Redis, queue_name: str, job_id: str, exec_id: str):
    composite = f'{job_id}:{exec_id}'
    wip_key = f'rq:wip:{queue_name}'
    exec_key = f'rq:execution:{composite}'
    score = conn.zscore(wip_key, composite)
    return {
        'composite': composite,
        'wip_score_epoch': score,
        'wip_score_in_seconds': round(score - current_timestamp(), 1) if score is not None else None,
        'execution_pttl': conn.ttl(exec_key),
        'execution_exists': bool(conn.exists(exec_key)),
        'execution_last_heartbeat': conn.hget(exec_key, 'last_heartbeat'),
        'in_wip': conn.zscore(wip_key, composite) is not None,
    }


def main() -> int:
    started_at = time.monotonic()
    conn = redis.Redis(host=HOST, port=PORT, db=DB, socket_timeout=10)
    conn.ping()
    print(f'[drill] Redis {URL} ping ok; lab experiment={os.environ.get("LAB_EXPERIMENT")}', flush=True)
    conn.flushdb()

    mon_client, events, stop_mon = start_monitor(URL)

    main_proc = main_log = None
    victim_proc = victim_log = None
    patrol_proc = patrol_log = None
    cleanup_thread = None
    cleanup_stop = threading.Event()
    try:
        # ---- Phase 1: start the serving worker at the stable high-frequency baseline ----
        main_proc, main_log = spawn_worker(
            MAIN_NAME,
            MAIN_Q,
            [
                '--heartbeat-interval', str(BASE_INTERVAL),
                '--heartbeat-lease-margin', str(MAIN_MARGIN),
                '--job-monitoring-interval', str(int(BASE_INTERVAL)),
                '--maintenance-interval', '600',
            ],
            MAIN_NAME,
        )
        main_pid = wait_worker_registered(conn, MAIN_NAME, main_proc)
        metrics['main_pid'] = main_pid
        check('main_worker_registered_with_original_pid', main_pid == main_proc.pid, f'hash pid={main_pid} proc pid={main_proc.pid}')
        time.sleep(1.5)  # let pub/sub subscription settle

        main_queue = Queue(MAIN_Q, connection=conn)

        # ---- Phase 2: stable-baseline short-job P99 ----
        p99_base = measure_latencies(main_queue, 'p99_baseline_interval_1s')

        # ---- Phase 3: baseline idle report count ----
        time.sleep(1.0)
        m0 = time.monotonic()
        n_base_poll, base_ts = count_idle_reports_by_poll(conn, MAIN_NAME, WINDOW)
        m1 = time.monotonic()
        n_base_mon = count_idle_heartbeats(events, MAIN_NAME, m0, m1)
        n_base = n_base_poll
        rate_base = n_base / WINDOW
        metrics['idle_reports_baseline'] = {
            'count_poll': n_base_poll, 'count_monitor_window': n_base_mon,
            'window_s': WINDOW, 'rate_per_s': round(rate_base, 3), 'timestamps': base_ts[-6:],
        }
        print(f'[idle] baseline reports poll={n_base_poll} monitor~={n_base_mon} in {WINDOW}s (rate {rate_base:.2f}/s)', flush=True)
        check('baseline_idle_reports_frequent_enough', n_base >= max(6, int(WINDOW * BASE_INTERVAL * 0.5)),
              f'poll_count={n_base_poll} monitor_count={n_base_mon} window={WINDOW}s interval={BASE_INTERVAL}')

        # ---- Phase 4: long task crosses the online adjustment point ----
        long_job = main_queue.enqueue(drill_jobs.long_crossing_job, LONG_SECONDS)
        print(f'[cross] enqueued long job {long_job.id} for {LONG_SECONDS}s', flush=True)

        def long_execution():
            execs = long_job.get_executions()
            return execs[0] if execs else None

        execution = wait_for(long_execution, timeout=15, desc='long execution record')
        if execution is None:
            raise RuntimeError(f'long job execution never appeared; log:\n{log_tail(main_log)}')
        exec_id = execution.id
        print(f'[cross] execution {exec_id} registered; recon={reconcile_execution(conn, MAIN_Q, long_job.id, exec_id)}', flush=True)

        # Adversarial patrol-style cleanup running concurrently throughout the crossing.
        def patrol_cleanup_loop():
            registry = StartedJobRegistry(MAIN_Q, connection=redis.Redis(host=HOST, port=PORT, db=DB))
            while not cleanup_stop.is_set():
                try:
                    registry.cleanup()
                except Exception as exc:
                    print(f'[cross] patrol cleanup probe error: {exc}', flush=True)
                cleanup_stop.wait(1.5)

        cleanup_thread = threading.Thread(target=patrol_cleanup_loop, daemon=True)
        cleanup_thread.start()

        time.sleep(3.0)  # several baseline (1s) busy heartbeats

        # Online adjustment through the actual operator CLI surface.
        cli_cmd = [sys.executable, '-m', 'rq.cli', 'set-heartbeat-interval', MAIN_NAME, str(HIGH_INTERVAL), '--url', URL]
        cli = subprocess.run(cli_cmd, capture_output=True, text=True, timeout=30, env=dict(os.environ, PYTHONPATH='/work:/work/.feedback'))
        print(f'[adjust] CLI rc={cli.returncode} stdout={cli.stdout.strip()} stderr={cli.stderr.strip()[-500:]}', flush=True)
        check('cli_set_heartbeat_interval_succeeds', cli.returncode == 0, (cli.stdout + cli.stderr)[-400:])

        def interval_field():
            raw = conn.hget(worker_key(MAIN_NAME), 'heartbeat_interval')
            return float(raw) if raw else None

        applied = wait_for(lambda: interval_field() == HIGH_INTERVAL, timeout=8, desc='interval persisted')
        check('online_interval_persisted_on_worker_hash', applied is True, f'field={interval_field()} expected={HIGH_INTERVAL}')
        pid_after = int(conn.hget(worker_key(MAIN_NAME), 'pid'))
        check('worker_pid_preserved_after_adjustment', pid_after == main_pid == main_proc.pid,
              f'pid before={main_pid} after={pid_after}')
        check('worker_process_still_alive', main_proc.poll() is None, f'poll={main_proc.poll()}')

        # Immediate lease renewal under the new policy must be visible in Redis.
        recon_right_after = reconcile_execution(conn, MAIN_Q, long_job.id, exec_id)
        metrics['recon_right_after_adjust'] = recon_right_after
        lease_horizon = recon_right_after['wip_score_in_seconds']
        expected_lease = math.ceil(HIGH_INTERVAL) + MAIN_MARGIN
        check('lease_renewed_immediately_with_new_ttl',
              lease_horizon is not None and expected_lease - 4 <= lease_horizon <= expected_lease + 4,
              f'wip horizon={lease_horizon} expected~{expected_lease}; recon={recon_right_after}')

        # strace reconciliation of the live parent blocked in wait4 for its horse.
        trace_path = LOG_DIR / 'strace-main-wait.txt'
        trace_text, proc_status = capture_strace(main_pid, trace_path, seconds=9.0)
        metrics['strace_status'] = proc_status
        metrics['strace_wait4_seen'] = 'wait4' in trace_text or 'waitpid' in trace_text
        (LOG_DIR / 'strace-main-wait.txt').write_text(trace_text[-20000:])
        check('strace_shows_live_worker_waiting_for_horse',
              ('wait4' in trace_text or 'waitpid' in trace_text) and proc_status.get('State', '').startswith('S'),
              f"status={proc_status} trace_tail={trace_text[-300:]}")

        # Continuous reconciliation across the rest of the long task. The entry is
        # allowed to disappear only once the job reaches a terminal status (the worker
        # removes the execution record on normal completion); disappearing while the
        # job is still STARTED would be the false-reclaim bug.
        samples = []
        stayed_trackable = True
        premature_loss = None
        terminal_status = None
        recon_deadline = time.monotonic() + LONG_SECONDS + 30
        while time.monotonic() < recon_deadline:
            long_job.refresh()
            status = long_job.get_status(refresh=False)
            recon = reconcile_execution(conn, MAIN_Q, long_job.id, exec_id)
            samples.append({'t': round(time.monotonic() - started_at, 1), 'status': status, **recon})
            if main_proc.poll() is not None:
                stayed_trackable = False
                premature_loss = f'main worker process exited code={main_proc.returncode}'
                break
            if status in ('finished', 'failed', 'stopped'):
                terminal_status = status
                break
            if not recon['in_wip'] or (
                recon['wip_score_in_seconds'] is not None and recon['wip_score_in_seconds'] <= 1
            ):
                stayed_trackable = False
                premature_loss = f'Started entry lost while job status={status}'
                break
            time.sleep(2.0)
        metrics['crossing_samples'] = samples[-10:]
        check('long_task_remains_in_started_through_adjustment', stayed_trackable,
              f'premature={premature_loss}; last_samples={samples[-3:]}')

        final_status = terminal_status or wait_job_status(
            long_job, {'finished', 'failed', 'stopped'}, timeout=LONG_SECONDS + 25
        )
        metrics['long_job_status'] = final_status
        check('crossing_long_job_completes_successfully', final_status == 'finished',
              f'status={final_status} exc={getattr(long_job, "exc_info", "")} log_tail={log_tail(main_log)[-800:]}')
        cleanup_stop.set()
        cleanup_thread.join(timeout=5)

        # ---- Phase 5: lowered idle report count ----
        time.sleep(3.0)  # settle after job completion / extra loop heartbeats
        a0 = time.monotonic()
        n_after_poll, after_ts = count_idle_reports_by_poll(conn, MAIN_NAME, WINDOW)
        a1 = time.monotonic()
        n_after_mon = count_idle_heartbeats(events, MAIN_NAME, a0, a1)
        n_after = n_after_poll
        rate_after = n_after / WINDOW
        metrics['idle_reports_after_lowering'] = {
            'count_poll': n_after_poll, 'count_monitor_window': n_after_mon,
            'window_s': WINDOW, 'rate_per_s': round(rate_after, 3), 'timestamps': after_ts,
        }
        print(f'[idle] after lowering reports poll={n_after_poll} monitor~={n_after_mon} in {WINDOW}s (rate {rate_after:.2f}/s)', flush=True)
        reduction_ok = n_after * 2 <= n_base
        check('idle_report_count_reduced_by_at_least_half', reduction_ok,
              f'before={n_base} after={n_after} windows={WINDOW}s intervals {BASE_INTERVAL}->{HIGH_INTERVAL}')

        # ---- Phase 6: adjusted short-job P99 vs stable baseline ----
        p99_adj = measure_latencies(main_queue, 'p99_after_interval_6s')
        p99_delta = p99_adj - p99_base
        metrics['p99_delta_ms'] = round(p99_delta, 2)
        check('short_job_p99_regression_within_40ms', p99_delta <= 40.0,
              f'p99_base={p99_base:.2f}ms p99_adjusted={p99_adj:.2f}ms delta={p99_delta:.2f}ms')

        # ---- Phase 7: truly silent execution is reclaimed after the lease ----
        victim_queue = Queue(VICTIM_Q, connection=conn)
        victim_proc, victim_log = spawn_worker(
            VICTIM_NAME,
            VICTIM_Q,
            ['--heartbeat-interval', str(BASE_INTERVAL), '--heartbeat-lease-margin', str(VICTIM_MARGIN),
             '--job-monitoring-interval', str(int(BASE_INTERVAL)), '--maintenance-interval', '600'],
            VICTIM_NAME,
        )
        victim_pid = wait_worker_registered(conn, VICTIM_NAME, victim_proc)
        metrics['victim_pid'] = victim_pid

        victim_job = victim_queue.enqueue(drill_jobs.victim_job, 30)

        def victim_execution():
            execs = victim_job.get_executions()
            return execs[0] if execs else None

        vex = wait_for(victim_execution, timeout=15, desc='victim execution')
        if vex is None:
            raise RuntimeError(f'victim execution never appeared; log:\n{log_tail(victim_log)}')
        vex_id = vex.id
        victim_composite = vex.composite_key
        print(f'[victim] job={victim_job.id} exec={vex_id} composite={victim_composite}', flush=True)
        time.sleep(4.0)  # let it report a few times at 1s cadence with a 3s lease
        before_kill = reconcile_execution(conn, VICTIM_Q, victim_job.id, vex_id)
        check('victim_execution_reporting_before_kill', before_kill['in_wip'] and before_kill['execution_pttl'] > 0,
              f'recon={before_kill}')

        # A real patrol worker runs registry cleanup on the victim queue.
        patrol_proc, patrol_log = spawn_worker(
            PATROL_NAME,
            VICTIM_Q,
            ['--heartbeat-interval', '2', '--heartbeat-lease-margin', '30', '--maintenance-interval', '2'],
            PATROL_NAME,
        )
        patrol_pid = wait_worker_registered(conn, PATROL_NAME, patrol_proc)
        time.sleep(2.0)
        # Patrol boot cleanup must NOT reap the still-reporting victim.
        boot_reg = StartedJobRegistry(VICTIM_Q, connection=conn)
        boot_reg.cleanup()
        check('patrol_does_not_reap_live_victim',
              conn.zscore(f'rq:wip:{VICTIM_Q}', victim_composite) is not None,
              'victim still in Started after patrol boot cleanup')

        kill_tree(victim_pid)
        try:
            victim_proc.wait(timeout=10)
        except Exception:
            victim_proc.kill()
        kill_mono = time.monotonic()
        metrics['victim_killed_at_elapsed_s'] = round(kill_mono - started_at, 1)

        # Wait for lease expiry + patrol cleanup to reclaim the silent execution.
        reclaim_deadline = time.monotonic() + 45
        reclaimed = False
        victim_status = None
        while time.monotonic() < reclaim_deadline:
            in_wip = conn.zscore(f'rq:wip:{VICTIM_Q}', victim_composite) is not None
            victim_job.refresh()
            victim_status = victim_job.get_status(refresh=False)
            exec_hash_exists = bool(conn.exists(f'rq:execution:{victim_composite}'))
            if not in_wip and victim_status in ('failed', 'requeued'):
                reclaimed = True
                metrics['victim_reclaim'] = {
                    'in_wip': in_wip, 'status': victim_status, 'exec_hash_exists': exec_hash_exists,
                    'elapsed_since_kill_s': round(time.monotonic() - kill_mono, 1),
                    'exc_info_tail': (victim_job.exc_info or '')[-300:],
                }
                break
            time.sleep(1.0)
        check('silent_execution_reclaimed_after_lease', reclaimed,
              f'status={victim_status} recon={reconcile_execution(conn, VICTIM_Q, victim_job.id, vex_id)} '
              f'patrol_log_tail={log_tail(patrol_log)[-500:]}')
        check('reclaim_recorded_abandoned_failure',
              reclaimed and 'AbandonedJobError' in (victim_job.exc_info or ''),
              f'exc={(victim_job.exc_info or "")[-300:]}')

        # The main worker remains healthy and its PID is still the original one.
        check('main_worker_healthy_at_end', main_proc.poll() is None
              and int(conn.hget(worker_key(MAIN_NAME), 'pid')) == main_pid,
              f'poll={main_proc.poll()}')

    except Exception as exc:
        import traceback
        traceback.print_exc()
        check('drill_harness_exception', False, repr(exc))
        for label, log_path in ((MAIN_NAME, main_log), (VICTIM_NAME, victim_log), (PATROL_NAME, patrol_log)):
            if log_path is not None:
                print(f'[log-tail:{label}]\n{log_tail(log_path, 60)}', flush=True)
    finally:
        stop_mon.set()
        for name, proc in ((PATROL_NAME, patrol_proc), (MAIN_NAME, main_proc)):
            if proc is not None and proc.poll() is None:
                try:
                    send_shutdown_command(conn, name)
                    proc.wait(timeout=8)
                except Exception:
                    with __import__('contextlib').suppress(Exception):
                        proc.terminate()
                        proc.wait(timeout=5)
                if proc.poll() is None:
                    proc.kill()
        if victim_proc is not None and victim_proc.poll() is None:
            kill_tree(victim_proc.pid)
        mon_client.close()

    elapsed = round(time.monotonic() - started_at, 1)
    metrics['elapsed_s'] = elapsed
    passed = all(c['ok'] for c in checks)
    report = {'ok': passed, 'elapsed_s': elapsed, 'checks': checks, 'metrics': metrics}
    print('DRILL_RESULT ' + json.dumps(report, ensure_ascii=False, default=str), flush=True)
    try:
        Path('/work/.feedback/last-drill-result.json').write_text(
            json.dumps(report, ensure_ascii=False, indent=2, default=str), encoding='utf-8'
        )
    except OSError:
        pass
    print('DRILL_ACCEPTANCE_OK' if passed else 'DRILL_ACCEPTANCE_FAILED', flush=True)
    return 0 if passed else 1


if __name__ == '__main__':
    sys.exit(main())
