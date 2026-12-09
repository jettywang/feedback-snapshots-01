#!/usr/bin/env python3
"""End-to-end acceptance for stuck-device isolation and healthy scraping.

Runs the reference ``device_exporter.py`` as a REAL separate process (the
exporter PID is recorded once and must never change) and drives the simulated
device lock through ``flock(2)`` from this parent process:

  1. baseline scrapes see healthy counters and both device items up;
  2. 20-way concurrent healthy scrapes: P99 < 80 ms (several rounds);
  3. one device item is wedged (exclusive flock held): /metrics stays 200,
     healthy counters keep increasing and stay monotonic, the stuck item has
     an independent ``device_collector_up{device=...} 0`` status, its last
     good counter is frozen and emitted exactly once per scrape, and the
     healthy sibling item keeps advancing;
  4. 20-way concurrent scrapes during the wedge all return promptly;
  5. ten hang/recover cycles on the same item: the guard always reports
     exactly two supervised collection threads (one per device item) and
     zero stuck threads after recovery;
  6. a final 20-way healthy P99 round shows no degradation;
  7. the exporter PID is still the original one and the process is alive.

Exit code is 0 only when every check passes.  A JSON report is printed with
the ``ACCEPTANCE_REPORT`` marker and written next to this script when the
workspace is writable.
"""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
EXPORTER = SCRIPT_DIR / 'device_exporter.py'
EVIDENCE_DIR = SCRIPT_DIR / 'evidence'

SAMPLE_RE = re.compile(
    r'^(?P<name>[a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{(?P<labels>[^}]*)\})?\s+(?P<value>[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?|[Nn]aN|[+-]?[Ii]nf)\s*$'
)


@dataclass
class Check:
    name: str
    ok: bool
    detail: str = ''


@dataclass
class Report:
    checks: List[Check] = field(default_factory=list)
    measurements: Dict[str, Any] = field(default_factory=dict)

    def add(self, name: str, ok: bool, detail: str = '') -> bool:
        self.checks.append(Check(name=name, ok=bool(ok), detail=detail))
        print('{} {} {}'.format('PASS' if ok else 'FAIL', name, detail), flush=True)
        return bool(ok)

    @property
    def passed(self) -> bool:
        return all(check.ok for check in self.checks)

    def to_dict(self) -> Dict[str, Any]:
        return {
            'passed': self.passed,
            'checks': [vars(check) for check in self.checks],
            'measurements': self.measurements,
        }


def parse_labels(label_text: str) -> Dict[str, str]:
    labels: Dict[str, str] = {}
    for part in label_text.split(','):
        if not part.strip():
            continue
        key, _, value = part.partition('=')
        labels[key.strip()] = value.strip().strip('"')
    return labels


def find_sample(text: str, name: str, labels: Optional[Dict[str, str]] = None) -> Optional[Tuple[float, Dict[str, str]]]:
    for line in text.splitlines():
        match = SAMPLE_RE.match(line)
        if not match or match.group('name') != name:
            continue
        parsed_labels = parse_labels(match.group('labels') or '')
        if labels is not None and parsed_labels != labels:
            continue
        return float(match.group('value')), parsed_labels
    return None


def count_samples(text: str, name: str, labels: Dict[str, str]) -> int:
    wanted = json.dumps(labels, sort_keys=True)
    count = 0
    for line in text.splitlines():
        match = SAMPLE_RE.match(line)
        if not match or match.group('name') != name:
            continue
        if json.dumps(parse_labels(match.group('labels') or ''), sort_keys=True) == wanted:
            count += 1
    return count


def http_get(url: str, timeout: float = 10.0) -> Tuple[int, str, float]:
    start = time.perf_counter()
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            body = response.read().decode('utf-8', errors='replace')
            status = response.status
    except urllib.error.HTTPError as exc:
        body = exc.read().decode('utf-8', errors='replace')
        status = exc.code
    elapsed = time.perf_counter() - start
    return status, body, elapsed


def wait_for(predicate, timeout: float, interval: float = 0.05) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


def percentile(values: List[float], quantile: float) -> float:
    ordered = sorted(values)
    if not ordered:
        raise ValueError('no values')
    index = min(len(ordered) - 1, int(round(quantile * (len(ordered) - 1))))
    return ordered[index]


class DeviceLock:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self.fd = os.open(str(path), os.O_RDWR | os.O_CREAT, 0o644)
        self.held = False

    def hang(self) -> None:
        fcntl.flock(self.fd, fcntl.LOCK_EX)
        self.held = True

    def release(self) -> None:
        if self.held:
            fcntl.flock(self.fd, fcntl.LOCK_UN)
            self.held = False

    def close(self) -> None:
        self.release()
        os.close(self.fd)


def concurrent_scrapes(base_url: str, concurrency: int, rounds: int) -> Dict[str, Any]:
    round_results: List[Dict[str, Any]] = []
    all_latencies: List[float] = []
    all_errors: List[str] = []

    for round_index in range(rounds):
        barrier = threading.Barrier(concurrency)
        latencies: List[float] = []
        statuses: List[int] = []
        bodies: List[str] = []

        def worker() -> None:
            barrier.wait()
            status, body, elapsed = http_get(base_url + '/metrics', timeout=15.0)
            latencies.append(elapsed * 1000.0)
            statuses.append(status)
            bodies.append(body)
            if status != 200:
                all_errors.append('round {} status {}'.format(round_index, status))
            if 'device_collector_up{device="dev0"}' not in body:
                all_errors.append('round {} missing status'.format(round_index))

        threads = [threading.Thread(target=worker, name='load-{}'.format(i)) for i in range(concurrency)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        if any(thread.is_alive() for thread in threads):
            all_errors.append('round {} scrape thread timeout'.format(round_index))

        round_p99 = percentile(latencies, 0.99) if latencies else float('inf')
        round_results.append({
            'round': round_index,
            'concurrency': concurrency,
            'p99_ms': round_p99,
            'max_ms': max(latencies) if latencies else None,
            'mean_ms': sum(latencies) / len(latencies) if latencies else None,
            'statuses': sorted(set(statuses)),
        })
        all_latencies.extend(latencies)

    return {
        'rounds': round_results,
        'p99_ms': percentile(all_latencies, 0.99),
        'p50_ms': percentile(all_latencies, 0.50),
        'max_ms': max(all_latencies) if all_latencies else None,
        'samples': len(all_latencies),
        'errors': all_errors,
    }


def server_task_count(pid: int) -> Optional[int]:
    task_dir = Path('/proc') / str(pid) / 'task'
    if not task_dir.is_dir():
        return None
    return len([entry for entry in task_dir.iterdir() if entry.is_dir()])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cycles', type=int, default=10)
    parser.add_argument('--concurrency', type=int, default=20)
    parser.add_argument('--rounds', type=int, default=5)
    parser.add_argument('--p99-limit-ms', type=float, default=80.0)
    parser.add_argument('--timeout', type=float, default=0.5)
    parser.add_argument('--keep-state', action='store_true')
    args = parser.parse_args()

    report = Report()
    state_dir = Path(tempfile.mkdtemp(prefix='device-isolation-'))
    lock_dir = state_dir / 'locks'
    lock_dir.mkdir(parents=True, exist_ok=True)
    server_log = open(state_dir / 'server.log', 'wb')

    env = dict(os.environ)
    env['PYTHONPATH'] = str(REPO_ROOT) + os.pathsep + env.get('PYTHONPATH', '')
    server = subprocess.Popen(
        [
            sys.executable, str(EXPORTER),
            '--state-dir', str(state_dir),
            '--devices', 'dev0,dev1',
            '--timeout', str(args.timeout),
            '--poll-interval', '0.05',
            '--port', '0',
        ],
        cwd=str(REPO_ROOT), env=env,
        stdout=server_log, stderr=subprocess.STDOUT,
    )
    report.measurements['state_dir'] = str(state_dir)
    report.measurements['server_pid'] = server.pid

    locks = {
        'dev0': DeviceLock(lock_dir / 'dev0.lock'),
        'dev1': DeviceLock(lock_dir / 'dev1.lock'),
    }
    base_url: Optional[str] = None
    try:
        info_path = state_dir / 'server.json'
        if not wait_for(info_path.is_file, timeout=20.0):
            report.add('server_started', False, 'server.json never appeared')
            _dump_report(report)
            return 1
        info = json.loads(info_path.read_text(encoding='utf-8'))
        base_url = 'http://127.0.0.1:{}'.format(info['port'])
        report.measurements['server_info'] = info

        health_ok = wait_for(
            lambda: http_get(base_url + '/healthz', timeout=3.0)[0] == 200,
            timeout=15.0,
        )
        report.add('healthz_ready', health_ok, base_url or '')
        if not health_ok:
            _dump_report(report)
            return 1

        _, health_body, _ = http_get(base_url + '/healthz')
        health_pid = json.loads(health_body)['pid']
        report.add('pid_stable_at_start', health_pid == server.pid,
                   'healthz pid={} popen pid={}'.format(health_pid, server.pid))

        # Phase 1: baseline availability and initial device counters.
        def baseline_ready() -> bool:
            status, body, _ = http_get(base_url + '/metrics')
            if status != 200:
                return False
            return (
                find_sample(body, 'device_collector_up', {'device': 'dev0'}) == (1.0, {'device': 'dev0'})
                and find_sample(body, 'device_collector_up', {'device': 'dev1'}) == (1.0, {'device': 'dev1'})
                and find_sample(body, 'device_reads_total', {'device': 'dev0'}) is not None
                and find_sample(body, 'device_reads_total', {'device': 'dev1'}) is not None
            )

        baseline = wait_for(baseline_ready, timeout=8.0)
        report.add('baseline_all_items_up', baseline, 'both device items report up with counters')
        if not baseline:
            _dump_report(report, server_log)
            return 1

        _, metrics_text, _ = http_get(base_url + '/metrics')
        dev0_before = find_sample(metrics_text, 'device_reads_total', {'device': 'dev0'})[0]
        dev1_before = find_sample(metrics_text, 'device_reads_total', {'device': 'dev1'})[0]
        health_before = find_sample(metrics_text, 'site_health_events_total')[0]
        report.measurements['baseline'] = {
            'dev0_reads': dev0_before, 'dev1_reads': dev1_before,
            'health_events': health_before,
        }

        # Phase 2: healthy 20-way concurrency P99 gate.
        healthy_load = concurrent_scrapes(base_url, args.concurrency, args.rounds)
        report.measurements['healthy_load'] = healthy_load
        p99_limit_ms = args.p99_limit_ms
        report.add(
            'healthy_p99_under_80ms',
            healthy_load['p99_ms'] < p99_limit_ms and not healthy_load['errors'],
            'p99={:.2f}ms p50={:.2f}ms max={:.2f}ms samples={} errors={}'.format(
                healthy_load['p99_ms'], healthy_load['p50_ms'],
                healthy_load['max_ms'] or -1, healthy_load['samples'],
                len(healthy_load['errors']),
            ),
        )

        # Phase 3: wedge dev0 by holding its device lock.  Sample the latest
        # device counter immediately before the wedge so the frozen last-good
        # generation has a correct reference.
        _, pre_hang_text, _ = http_get(base_url + '/metrics')
        dev0_pre_hang = find_sample(pre_hang_text, 'device_reads_total', {'device': 'dev0'})[0]
        report.measurements['dev0_reads_pre_hang'] = dev0_pre_hang
        locks['dev0'].hang()
        wedge_detected = wait_for(
            lambda: (lambda s, b, _: s == 200 and (
                find_sample(b, 'device_collector_up', {'device': 'dev0'}) == (0.0, {'device': 'dev0'})
            ))(*http_get(base_url + '/metrics')),
            timeout=6.0,
        )
        report.add('wedge_status_independent_down', wedge_detected,
                   'device_collector_up{device="dev0"} transitioned to 0 while locked')

        diag_down = wait_for(
            lambda: (lambda d: any(
                item['name'] == 'dev0' and item['stuck'] and not item['available']
                for item in d['items']
            ))(json.loads(http_get(base_url + '/guard/status')[1])),
            timeout=6.0,
        )
        report.add('guard_reports_stuck_thread', diag_down, '/guard/status marks dev0 attempt past deadline')

        # Raw TCP probe still connects while the collector is wedged.
        connect_ok = False
        try:
            with socket.create_connection(('127.0.0.1', info['port']), timeout=3.0):
                connect_ok = True
        except OSError as exc:
            connect_ok = False
            report.measurements['tcp_connect_error'] = str(exc)
        report.add('tcp_probe_connects_while_wedged', connect_ok, 'listening socket accepts connections')

        # Healthy counters stay readable and monotonic across scrapes.
        health_series: List[float] = []
        dev0_cached: List[float] = []
        dev1_series: List[float] = []
        duplicate_ok = True
        for _ in range(6):
            status, body, _ = http_get(base_url + '/metrics')
            if status != 200:
                report.add('wedge_scrape_200', False, 'status={}'.format(status))
                break
            health_sample = find_sample(body, 'site_health_events_total')
            dev0_sample = find_sample(body, 'device_reads_total', {'device': 'dev0'})
            dev1_sample = find_sample(body, 'device_reads_total', {'device': 'dev1'})
            if health_sample:
                health_series.append(health_sample[0])
            if dev0_sample:
                dev0_cached.append(dev0_sample[0])
            if dev1_sample:
                dev1_series.append(dev1_sample[0])
            if count_samples(body, 'device_reads_total', {'device': 'dev0'}) != 1:
                duplicate_ok = False
            if 'device_collector_up{device="dev0"} 0.0' not in body:
                duplicate_ok = False
            time.sleep(0.15)

        monotonic_health = len(health_series) >= 2 and all(
            b >= a for a, b in zip(health_series, health_series[1:])
        ) and health_series[-1] > health_before
        report.add('health_counters_monotonic_during_wedge', monotonic_health,
                   'health series={}'.format(health_series))
        frozen_value = dev0_cached[0] if dev0_cached else None
        frozen_ok = (
            bool(dev0_cached)
            and len(set(dev0_cached)) == 1
            and frozen_value is not None
            and frozen_value >= dev0_before
            and frozen_value >= dev0_pre_hang
            and duplicate_ok
        )
        report.add('stuck_item_last_good_frozen_and_unique', frozen_ok,
                   'dev0 wedge values={} frozen={} early_baseline={} pre_hang={} unique_per_scrape={}'.format(
                       dev0_cached, frozen_value, dev0_before, dev0_pre_hang, duplicate_ok))
        report.add('healthy_sibling_keeps_counting',
                   len(dev1_series) >= 2 and dev1_series[-1] > dev1_before,
                   'dev1 series={} baseline={}'.format(dev1_series, dev1_before))

        # 20-way concurrent burst during the wedge: every scrape must return.
        wedge_load = concurrent_scrapes(base_url, args.concurrency, rounds=1)
        report.measurements['wedge_load'] = wedge_load
        report.add(
            'concurrent_scrapes_during_wedge_all_return',
            not wedge_load['errors'] and (wedge_load['max_ms'] or 0) < 5000.0,
            'p99={:.2f}ms max={:.2f}ms errors={}'.format(
                wedge_load['p99_ms'], wedge_load['max_ms'] or -1, len(wedge_load['errors'])),
        )

        # Recovery of the long wedge.
        locks['dev0'].release()
        recovered = wait_for(
            lambda: (lambda s, b, _: s == 200 and (
                find_sample(b, 'device_collector_up', {'device': 'dev0'}) == (1.0, {'device': 'dev0'})
                and (find_sample(b, 'device_reads_total', {'device': 'dev0'}) or (0.0, {}))[0] > dev0_before
            ))(*http_get(base_url + '/metrics')),
            timeout=8.0,
        )
        report.add('wedge_recovers_in_place', recovered, 'dev0 status back to 1 and counter advanced')

        # Phase 5: repeated hang/recover cycles and the thread budget.
        cycle_details: List[Dict[str, Any]] = []
        budget_ok = True
        for cycle in range(args.cycles):
            locks['dev0'].hang()
            stuck_seen = wait_for(
                lambda: (lambda d: any(
                    i['name'] == 'dev0' and i['stuck'] for i in d['items']
                ))(json.loads(http_get(base_url + '/guard/status')[1])),
                timeout=6.0,
            )
            diag_while_hung = json.loads(http_get(base_url + '/guard/status')[1])
            threads_while_hung = diag_while_hung['guard_collection_threads']
            stuck_while_hung = diag_while_hung['stuck_threads']
            locks['dev0'].release()
            cycle_recovered = wait_for(
                lambda: (lambda d: d['stuck_threads'] == 0 and d['guard_collection_threads'] == 2
                         and all(i['available'] for i in d['items']))(
                    json.loads(http_get(base_url + '/guard/status')[1])),
                timeout=8.0,
            )
            diag_after = json.loads(http_get(base_url + '/guard/status')[1])
            live_names = sorted(
                t['name'] for t in diag_after['managed_threads'] if t['alive']
            )
            cycle_ok = (
                stuck_seen and cycle_recovered
                and threads_while_hung == 2 and stuck_while_hung == 1
                and diag_after['guard_collection_threads'] == 2
                and diag_after['stuck_threads'] == 0
                and live_names == ['pgdev-dev0', 'pgdev-dev1']
            )
            budget_ok = budget_ok and cycle_ok
            cycle_details.append({
                'cycle': cycle, 'stuck_seen': stuck_seen,
                'threads_while_hung': threads_while_hung,
                'stuck_while_hung': stuck_while_hung,
                'recovered': cycle_recovered,
                'threads_after': diag_after['guard_collection_threads'],
                'stuck_after': diag_after['stuck_threads'],
                'live_thread_names': live_names,
            })
            if not cycle_ok:
                break
            time.sleep(0.05)

        report.measurements['cycles'] = cycle_details
        report.add(
            'thread_budget_after_{}_cycles'.format(args.cycles),
            budget_ok,
            'each cycle: 2 supervised collection threads, <=1 stuck while hung, 0 stuck after recovery',
        )

        time.sleep(0.5)  # let per-request HTTP threads exit before counting tasks
        task_count = server_task_count(server.pid)
        report.measurements['server_task_count_after_cycles'] = task_count
        if task_count is not None:
            report.add('server_os_task_count_bounded', task_count <= 20,
                       '/proc/{}/task count={}'.format(server.pid, task_count))

        # Phase 6: final healthy P99 after repeated recovery.
        final_load = concurrent_scrapes(base_url, args.concurrency, rounds=2)
        report.measurements['final_healthy_load'] = final_load
        report.add(
            'healthy_p99_after_recovery_under_80ms',
            final_load['p99_ms'] < p99_limit_ms and not final_load['errors'],
            'p99={:.2f}ms max={:.2f}ms samples={}'.format(
                final_load['p99_ms'], final_load['max_ms'] or -1, final_load['samples']),
        )

        # Phase 7: PID unchanged and process still serving.
        pid_alive = server.poll() is None
        _, final_health, _ = http_get(base_url + '/healthz')
        final_pid = json.loads(final_health)['pid']
        report.add('exporter_pid_unchanged', pid_alive and final_pid == server.pid,
                   'original pid={} final healthz pid={} alive={}'.format(
                       server.pid, final_pid, pid_alive))

    finally:
        for lock in locks.values():
            lock.close()
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait(timeout=5)
        server_log.close()
        if not args.keep_state:
            try:
                import shutil
                shutil.rmtree(state_dir, ignore_errors=True)
            except OSError:
                pass

    _dump_report(report)
    print('ACCEPTANCE_REPORT ' + json.dumps(report.to_dict(), ensure_ascii=False), flush=True)
    return 0 if report.passed else 1


def _dump_report(report: Report, server_log: Optional[Any] = None) -> None:
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    path = EVIDENCE_DIR / 'acceptance-report.json'
    try:
        path.write_text(json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + '\n',
                        encoding='utf-8')
        print('report written: {}'.format(path), flush=True)
    except OSError as exc:
        print('could not write report file: {}'.format(exc), file=sys.stderr, flush=True)
    if server_log is not None:
        try:
            server_log.flush()
        except OSError:
            pass


if __name__ == '__main__':
    raise SystemExit(main())
