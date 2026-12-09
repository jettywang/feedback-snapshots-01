#!/usr/bin/env python3
"""R10 acceptance simulation for the generation-aware ProcessCollector.

Mirrors the FB-20261209-SS-R10 scenario: a collector follows one service
name across an online cutover where the old process stays alive and PID
numbers are reused. Verifies, over real HTTP traffic:

  * one scrape never mixes CPU/start-time/fd readings of two generations;
  * an attribution-uncertain scrape is an explicit missing state
    (`<prefix>_process_up 0`) with no process_* data samples;
  * health and metrics requests have zero failures during rotation;
  * the exporter process PID stays unchanged;
  * the extra scrape cost is well below 20 ms (p99).

Runs on Linux (all parts) and on macOS (synthetic parts; real /proc part
is skipped). Only the Python standard library plus the local
prometheus_client tree are used.
"""
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from statistics import median
from wsgiref.simple_server import WSGIRequestHandler, make_server

WORK = os.environ.get('R10_WORK', '/work')
sys.path.insert(0, WORK)

from prometheus_client import CollectorRegistry, ProcessCollector, generate_latest  # noqa: E402
from prometheus_client.exposition import make_wsgi_app, ThreadingWSGIServer  # noqa: E402

BTIME = 1418183276.0
TICKS = 100.0
FAILURES = []
CHECKS = []


def check(name, ok, detail=''):
    CHECKS.append((name, bool(ok), detail))
    print('{} {} {}'.format('PASS' if ok else 'FAIL', name, detail), flush=True)
    if not ok:
        FAILURES.append(name)


def parse_exposition(body):
    samples = {}
    for line in body.decode('utf-8', 'replace').splitlines():
        if not line or line.startswith('#'):
            continue
        head, _, value = line.rpartition(' ')
        name = head.split('{', 1)[0]
        try:
            samples[name] = float(value)
        except ValueError:
            pass
    return samples


_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def http_get(port, path, timeout=5.0):
    url = 'http://127.0.0.1:{}{}'.format(port, path)
    with _NO_PROXY_OPENER.open(url, timeout=timeout) as resp:
        return resp.status, resp.read()


def build_generation(base, name, pid, gen_ticks, utime_ticks, stime_ticks,
                     fds, max_fds=2048, btime=BTIME):
    # The collector resolves <proc>/<pid>, so each generation is laid out at
    # the directory named by its PID number; `name` is only a label.
    d = os.path.join(base, str(pid))
    shutil.rmtree(d, ignore_errors=True)
    fd_dir = os.path.join(d, 'fd')
    os.makedirs(fd_dir, exist_ok=True)
    with open(os.path.join(base, 'stat'), 'wb') as stat:
        stat.write('btime {}\n'.format(int(btime)).encode())
    fields = (['R'] + ['0'] * 10 + [str(utime_ticks), str(stime_ticks)]
              + ['0'] * 6 + [str(gen_ticks), '56274944', str(max(1, fds))])
    with open(os.path.join(d, 'stat'), 'wb') as stat:
        stat.write('{} (svc) {}\n'.format(pid, ' '.join(fields)).encode())
    with open(os.path.join(d, 'limits'), 'wb') as limits:
        limits.write(
            b'Limit                     Soft Limit           Hard Limit           Units\n'
            b'Max open files            %d                 %d                 files\n'
            % (max_fds, max_fds))
    for index in range(fds):
        with open(os.path.join(fd_dir, str(index)), 'wb') as entry:
            entry.write(b'')
    return {
        'name': name, 'pid': pid, 'gen': gen_ticks,
        'start': btime + gen_ticks / TICKS,
        'cpu': (utime_ticks + stime_ticks) / TICKS,
        'fds': float(fds), 'max_fds': float(max_fds),
    }


def coherent_with(samples, world, prefix='svc_process_'):
    return (
        samples.get(prefix + 'up') == 1.0
        and abs(samples.get(prefix + 'cpu_seconds_total', -1) - world['cpu']) < 1e-9
        and samples.get(prefix + 'open_fds') == world['fds']
        and samples.get(prefix + 'max_fds') == world['max_fds']
        and abs(samples.get(prefix + 'start_time_seconds', -1) - world['start']) < 1e-6
        and samples.get(prefix + 'virtual_memory_bytes') == 56274944.0
    )


def only_missing_state(samples, prefix='svc_process_'):
    data_names = [n for n in samples if n.startswith(prefix) and n != prefix + 'up']
    return samples.get(prefix + 'up') == 0.0 and not data_names


def percentile(values, p):
    ordered = sorted(values)
    if not ordered:
        return 0.0
    idx = min(len(ordered) - 1, int(round((p / 100.0) * (len(ordered) - 1))))
    return ordered[idx] * 1000.0


def time_collect(collector, runs=1000):
    for _ in range(50):
        list(collector.collect())
    timings = []
    for _ in range(runs):
        start = time.perf_counter()
        list(collector.collect())
        timings.append(time.perf_counter() - start)
    return {
        'p50_ms': percentile(timings, 50),
        'p99_ms': percentile(timings, 99),
        'max_ms': max(timings) * 1000.0,
        'mean_ms': sum(timings) / len(timings) * 1000.0,
    }


def start_inprocess_server(registry):
    metrics_app = make_wsgi_app(registry)

    def app(environ, start_response):
        if environ.get('PATH_INFO') == '/health':
            start_response('200 OK', [('Content-Type', 'text/plain')])
            return [b'health-ok']
        return metrics_app(environ, start_response)

    class QuietHandler(WSGIRequestHandler):
        def log_message(self, *args):
            pass

    server = make_server('127.0.0.1', 0, app,
                         server_class=ThreadingWSGIServer, handler_class=QuietHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, server.server_address[1]


def load_clients(port, duration, stop_event, records, concurrency=8):
    """Hit /health continuously and /metrics at roughly 100 Hz per worker."""
    deadline = time.monotonic() + duration

    def worker(wid):
        next_metrics = 0.0
        while not stop_event.is_set() and time.monotonic() < deadline:
            try:
                status, _ = http_get(port, '/health')
                if status != 200:
                    records['health_fail'] += 1
                records['health_ok'] += 1
            except Exception as exc:  # noqa: BLE001
                records['health_fail'] += 1
                records.setdefault('errors', []).append('health: {}'.format(exc))
            now = time.monotonic()
            if now >= next_metrics:
                next_metrics = now + 0.01
                try:
                    status, body = http_get(port, '/metrics')
                    if status != 200:
                        records['metrics_fail'] += 1
                    else:
                        records['metrics_ok'] += 1
                        records['snapshots'].append((time.monotonic(), parse_exposition(body)))
                except Exception as exc:  # noqa: BLE001
                    records['metrics_fail'] += 1
                    records.setdefault('errors', []).append('metrics: {}'.format(exc))
            time.sleep(0.001)

    threads = [threading.Thread(target=worker, args=(i,), daemon=True)
               for i in range(concurrency)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()


def part1_inprocess_drift_and_latency(root):
    print('\n=== Part 1: in-process HTTP, deterministic drift, load, latency ===', flush=True)
    proc = os.path.join(root, 'proc1')
    os.makedirs(proc, exist_ok=True)
    old = build_generation(proc, 'gen-old', 2001, gen_ticks=1_000_000,
                           utime_ticks=1677, stime_ticks=44, fds=5)
    new = build_generation(proc, 'gen-new', 2002, gen_ticks=2_000_000,
                           utime_ticks=200, stime_ticks=20, fds=3)
    # The resolver follows the service name through a mutable target holder.
    target = {'pid': 2001}
    registry = CollectorRegistry()
    collector = ProcessCollector(namespace='svc', proc=proc,
                                 pid=lambda: target['pid'], registry=registry)
    collector._ticks = TICKS
    exporter_pid = os.getpid()

    server, port = start_inprocess_server(registry)
    try:
        status, body = http_get(port, '/health')
        check('part1 health endpoint 200', status == 200 and body == b'health-ok',
              'status={}'.format(status))
        samples = parse_exposition(http_get(port, '/metrics')[1])
        check('part1 stable old scrape coherent', coherent_with(samples, old),
              'up={} cpu={} fds={} start={}'.format(
                  samples.get('svc_process_up'), samples.get('svc_process_cpu_seconds_total'),
                  samples.get('svc_process_open_fds'), samples.get('svc_process_start_time_seconds')))

        timings = time_collect(collector)
        print('latency collect(): ' + json.dumps(timings), flush=True)
        check('part1 extra scrape p99 < 20 ms', timings['p99_ms'] < 20.0,
              'p99={:.3f}ms max={:.3f}ms'.format(timings['p99_ms'], timings['max_ms']))
        render_timings = []
        for _ in range(300):
            t0 = time.perf_counter()
            generate_latest(registry)
            render_timings.append(time.perf_counter() - t0)
        print('latency generate_latest p99={:.3f}ms'.format(percentile(render_timings, 99)), flush=True)

        # Deterministic intra-scrape generation drift on the verification read.
        # A single sequential client keeps the two marker reads of each scrape
        # paired, so the injected reuse is observed exactly like a PID reuse
        # between the anchor stat and the post-read verification stat.
        real_read_stat = collector._read_stat
        calls = {'n': 0}

        def drifting_read(pid_path):
            calls['n'] += 1
            snapshot = real_read_stat(pid_path)
            if calls['n'] % 2 == 0:
                snapshot = dict(snapshot)
                snapshot['generation'] += 1_000_000
            return snapshot

        collector._read_stat = drifting_read
        drift_responses = 0
        drift_missing = 0
        drift_health_ok = 0
        for _ in range(60):
            status, body = http_get(port, '/metrics')
            if status == 200:
                drift_responses += 1
                snap = parse_exposition(body)
                if only_missing_state(snap):
                    drift_missing += 1
            hstatus, _ = http_get(port, '/health')
            if hstatus == 200:
                drift_health_ok += 1
        collector._read_stat = real_read_stat
        check('part1 deterministic drift over HTTP all missing',
              drift_responses == 60 and drift_missing == 60,
              'responses={} missing={}'.format(drift_responses, drift_missing))
        check('part1 drift window health requests still 200', drift_health_ok == 60,
              'health={}/60'.format(drift_health_ok))

        # Concurrent load against the restored stable world: every scrape must
        # stay coherent and every request must succeed (thread safety).
        records = {'health_ok': 0, 'health_fail': 0, 'metrics_ok': 0,
                   'metrics_fail': 0, 'snapshots': [], 'errors': []}
        load_clients(port, 1.5, threading.Event(), records, concurrency=16)
        bad = [snap for _, snap in records['snapshots'] if not coherent_with(snap, old)]
        check('part1 stable load all scrapes coherent', not bad,
              'snapshots={} bad={}'.format(len(records['snapshots']), len(bad)))
        check('part1 stable load health zero loss', records['health_fail'] == 0,
              'ok={} fail={}'.format(records['health_ok'], records['health_fail']))

        # Online cutover: name moves 2001(old, retained) -> 2002(new).
        target['pid'] = 2002
        time.sleep(0.1)
        cutover_bad = 0
        seen_new = 0
        for _ in range(50):
            snap = parse_exposition(http_get(port, '/metrics')[1])
            if coherent_with(snap, new):
                seen_new += 1
            elif not coherent_with(snap, old):
                cutover_bad += 1
            time.sleep(0.01)
        check('part1 cutover serves new generation coherently', seen_new >= 45 and cutover_bad == 0,
              'new={} bad={}'.format(seen_new, cutover_bad))
        check('part1 exporter PID unchanged', os.getpid() == exporter_pid,
              'pid={}'.format(exporter_pid))
    finally:
        server.shutdown()


EXPORTER_CHILD = r'''
import json, os, sys
from wsgiref.simple_server import make_server, WSGIRequestHandler
sys.path.insert(0, os.environ["R10_WORK"])
from prometheus_client import CollectorRegistry, ProcessCollector
from prometheus_client.exposition import make_wsgi_app, ThreadingWSGIServer

class Quiet(WSGIRequestHandler):
    def log_message(self, *args):
        pass

proc = os.environ["R10_PROC"]
state_file = os.environ["R10_STATE"]

def resolve_pid():
    with open(state_file, "r", encoding="utf-8") as handle:
        return int(json.load(handle)["pid"])

registry = CollectorRegistry()
ProcessCollector(namespace="svc", proc=proc, pid=resolve_pid, registry=registry)
metrics_app = make_wsgi_app(registry)

def app(environ, start_response):
    if environ.get("PATH_INFO") == "/health":
        start_response("200 OK", [("Content-Type", "text/plain")])
        return [b"health-ok"]
    return metrics_app(environ, start_response)

server = make_server("127.0.0.1", 0, app,
                     server_class=ThreadingWSGIServer, handler_class=Quiet)
with open(os.environ["R10_PORTFILE"], "w") as handle:
    handle.write(str(server.server_address[1]))
with open(os.environ["R10_PIDFILE"], "w") as handle:
    handle.write(str(os.getpid()))
server.serve_forever()
'''


def wait_for_file(path, timeout=15.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if os.path.exists(path):
            return True
        time.sleep(0.05)
    return False


def part2_subprocess_cutover(root):
    print('\n=== Part 2: separate exporter process, scripted shift + reuse ===', flush=True)
    proc = os.path.join(root, 'proc2')
    os.makedirs(proc, exist_ok=True)
    old = build_generation(proc, 'gen-old', 2001, gen_ticks=1_000_000,
                           utime_ticks=5000, stime_ticks=500, fds=5)
    new = build_generation(proc, 'gen-new', 2002, gen_ticks=2_000_000,
                           utime_ticks=200, stime_ticks=20, fds=3)
    reused = build_generation(proc, 'gen-reuse', 3003, gen_ticks=3_000_000,
                              utime_ticks=900, stime_ticks=90, fds=7)
    state = os.path.join(root, 'state.json')
    with open(state, 'w') as handle:
        json.dump({'pid': 2001}, handle)
    exporter_py = os.path.join(root, 'exporter.py')
    with open(exporter_py, 'w') as handle:
        handle.write(EXPORTER_CHILD)
    portfile = os.path.join(root, 'port')
    pidfile = os.path.join(root, 'exporter.pid')
    env = dict(os.environ)
    env.update({'R10_WORK': WORK, 'R10_PROC': proc, 'R10_STATE': state,
                'R10_PORTFILE': portfile, 'R10_PIDFILE': pidfile,
                'PYTHONPATH': WORK + os.pathsep + env.get('PYTHONPATH', '')})
    child = subprocess.Popen([sys.executable, exporter_py], env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        if not wait_for_file(pidfile) or not wait_for_file(portfile):
            out, err = child.communicate(timeout=5)
            check('part2 exporter started', False, err.decode('utf-8', 'replace')[-1000:])
            return
        exporter_pid = int(open(pidfile).read().strip())
        port = int(open(portfile).read().strip())
        check('part2 exporter child PID recorded', exporter_pid == child.pid,
              'pidfile={} popen={}'.format(exporter_pid, child.pid))
        deadline = time.monotonic() + 10
        healthy = False
        while time.monotonic() < deadline:
            try:
                if http_get(port, '/health', timeout=2)[0] == 200:
                    healthy = True
                    break
            except Exception:
                time.sleep(0.1)
        check('part2 exporter health becomes available', healthy)

        records = {'health_ok': 0, 'health_fail': 0, 'metrics_ok': 0,
                   'metrics_fail': 0, 'snapshots': [], 'errors': []}
        stop = threading.Event()

        def traffic():
            load_clients(port, 6.0, stop, records, concurrency=10)

        traffic_thread = threading.Thread(target=traffic, daemon=True)
        traffic_thread.start()
        timeline = [
            (1.5, 2002, new, 'cutover name -> new (old 2001 dir retained)'),
            (3.0, 3003, reused, 'PID-number reuse generation appears'),
            (4.5, 2002, new, 'settle on authoritative new instance'),
        ]
        started = time.monotonic()
        for at, pid, world, label in timeline:
            while time.monotonic() - started < at:
                time.sleep(0.02)
            with open(state, 'w') as handle:
                json.dump({'pid': pid}, handle)
            print('  t={:.1f} switch {}'.format(time.monotonic() - started, label), flush=True)
        traffic_thread.join()
        stop.set()

        known = {'old': old, 'new': new, 'reused': reused}
        unsafe = []
        missing = 0
        coherent_counts = {k: 0 for k in known}
        for _, snap in records['snapshots']:
            if only_missing_state(snap):
                missing += 1
                continue
            matched = None
            for key, world in known.items():
                if coherent_with(snap, world):
                    matched = key
                    break
            if matched is None:
                unsafe.append(snap)
            else:
                coherent_counts[matched] += 1
        check('part2 no mixed-generation scrape over whole shift', not unsafe,
              'snapshots={} unsafe={} sample={}'.format(
                  len(records['snapshots']), len(unsafe),
                  {k: unsafe[0].get(k) for k in list(unsafe[0])[:8]} if unsafe else {}))
        check('part2 all generations observed coherently',
              all(v > 0 for v in coherent_counts.values()),
              json.dumps(coherent_counts))
        check('part2 health requests zero loss', records['health_fail'] == 0,
              'ok={} fail={} errors={}'.format(records['health_ok'], records['health_fail'],
                                               records['errors'][:3]))
        check('part2 metrics requests zero failure', records['metrics_fail'] == 0,
              'ok={} fail={}'.format(records['metrics_ok'], records['metrics_fail']))
        check('part2 exporter PID unchanged after shift',
              open(pidfile).read().strip() == str(child.pid) and child.poll() is None,
              'pid={} poll={}'.format(child.pid, child.poll()))
    finally:
        child.terminate()
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=5)
        if child.stdout:
            child.stdout.close()
        if child.stderr:
            err = child.stderr.read().decode('utf-8', 'replace')
            if err.strip():
                print('--- exporter stderr (tail) ---\n' + err[-2000:], flush=True)
            child.stderr.close()


HELPER_SERVICE = r'''
import os, sys, time
nullfd = os.open("/dev/null", os.O_RDONLY)
extra = [os.dup(nullfd) for _ in range(12)]
deadline = time.time() + 0.3
acc = 0
while time.time() < deadline:
    for i in range(20000):
        acc += i
while True:
    time.sleep(3600)
'''


def part3_real_proc_cutover(root):
    print('\n=== Part 3: real /proc processes, old instance kept alive ===', flush=True)
    if not os.path.isdir('/proc') or not os.path.exists('/proc/stat'):
        print('SKIP part3: /proc unavailable on this host', flush=True)
        return
    helpers = []
    try:
        old = subprocess.Popen([sys.executable, '-c', HELPER_SERVICE],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        new = subprocess.Popen([sys.executable, '-c', HELPER_SERVICE],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        helpers = [old, new]
        time.sleep(1.0)  # let CPU burn finish and fds settle
        pidfile = os.path.join(root, 'svc.pid')
        with open(pidfile, 'w') as handle:
            handle.write(str(old.pid))

        registry = CollectorRegistry()
        collector = ProcessCollector(proc='/proc',
                                     pid=lambda: int(open(pidfile).read().strip()),
                                     registry=registry)

        def ground_truth(pid):
            with open('/proc/{}/stat'.format(pid), 'rb') as stat:
                return collector._parse_stat(stat.read())

        def fd_count(pid):
            return len(os.listdir('/proc/{}/fd'.format(pid)))

        def one_snapshot():
            samples = {}
            for metric in registry.collect():
                for sample in metric.samples:
                    samples[sample.name] = sample.value
            return samples

        gt_old = ground_truth(old.pid)
        samples = one_snapshot()
        check('part3 old real process verified up', samples.get('process_up') == 1.0,
              'up={}'.format(samples.get('process_up')))
        check('part3 old start marker matches /proc',
              abs(samples['process_start_time_seconds'] - (
                  collector._btime + gt_old['generation'] / collector._ticks)) < 1e-6,
              'collector={} truth={}'.format(samples.get('process_start_time_seconds'),
                                              collector._btime + gt_old['generation'] / collector._ticks))
        check('part3 old fd count matches live /proc/fd',
              samples['process_open_fds'] == float(fd_count(old.pid)),
              'collector={} truth={}'.format(samples.get('process_open_fds'), fd_count(old.pid)))

        timings = time_collect(collector, runs=1000)
        print('latency real /proc collect(): ' + json.dumps(timings), flush=True)
        check('part3 real /proc p99 < 20 ms', timings['p99_ms'] < 20.0,
              'p99={:.3f}ms max={:.3f}ms'.format(timings['p99_ms'], timings['max_ms']))

        # Cutover: name resolves to the new PID; the old process is still alive.
        with open(pidfile, 'w') as handle:
            handle.write(str(new.pid))
        time.sleep(0.2)
        check('part3 old process still alive after cutover',
              os.kill(old.pid, 0) is None and old.poll() is None, 'old_pid={}'.format(old.pid))
        gt_new = ground_truth(new.pid)
        coherent = 0
        for _ in range(50):
            snap = one_snapshot()
            truth_start = collector._btime + gt_new['generation'] / collector._ticks
            truth_cpu = (gt_new['utime'] + gt_new['stime']) / collector._ticks
            if (snap.get('process_up') == 1.0
                    and abs(snap['process_start_time_seconds'] - truth_start) < 1e-6
                    and abs(snap['process_cpu_seconds_total'] - truth_cpu) < 0.05
                    and snap['process_open_fds'] == float(fd_count(new.pid))):
                coherent += 1
            time.sleep(0.01)
        check('part3 every post-cutover scrape belongs to new process', coherent == 50,
              'coherent={}/50 new_pid={} old_pid={}'.format(coherent, new.pid, old.pid))
        old_after = one_snapshot()
        check('part3 no old-generation values after switch',
              abs(old_after['process_start_time_seconds'] - (
                  collector._btime + gt_new['generation'] / collector._ticks)) < 1e-6,
              'start={}'.format(old_after.get('process_start_time_seconds')))
    finally:
        for helper in helpers:
            helper.terminate()
        for helper in helpers:
            try:
                helper.wait(timeout=5)
            except subprocess.TimeoutExpired:
                helper.kill()


def main():
    root = tempfile.mkdtemp(prefix='r10-accept-')
    print('R10 acceptance workspace: {}'.format(root), flush=True)
    try:
        part1_inprocess_drift_and_latency(root)
        part2_subprocess_cutover(root)
        part3_real_proc_cutover(root)
    finally:
        shutil.rmtree(root, ignore_errors=True)
    print('\n=== SUMMARY ===', flush=True)
    for name, ok, detail in CHECKS:
        print('{} | {} | {}'.format('PASS' if ok else 'FAIL', name, detail), flush=True)
    if FAILURES:
        print('\nR10 ACCEPTANCE: FAIL ({} failed: {})'.format(len(FAILURES), FAILURES), flush=True)
        return 1
    print('\nR10 ACCEPTANCE: ALL CHECKS PASSED ({} checks)'.format(len(CHECKS)), flush=True)
    return 0


if __name__ == '__main__':
    sys.exit(main())
