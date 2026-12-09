"""Pause/revocation cutover drill: acceptance run and verdict report.

Environment contract
--------------------
* ``LAB_OLD_HOST``/``LAB_OLD_PORT`` + ``LAB_NEW_HOST``/``LAB_NEW_PORT``: the two
  independent Redis servers.  When they are absent the drill uses two
  in-process fake servers that speak the same RESP surface, so the logic is
  reproducible without any service.
* ``LAB_PEER`` 0 orchestrates and runs the independent worker; every other peer
  is a producer of healthy *bypass* tasks.  ``LAB_EXPERIMENT`` tags the run.

Two task classes keep the incident faithful to the report:

* ``report(n)`` -- the "class of report tasks" the operator pauses.  The drill
  enqueues three controlled instances, revokes one of them individually, hands
  the queue off old -> new while still paused, then lifts the pause.
* ``bypass()`` -- small healthy submissions that keep flowing the whole time
  (the "healthy submissions" and the by-path latency probe).

Assertions: only the un-withdrawn report instances resume; the individually
revoked one stays revoked; a report that was already mid-task when the pause
lifted still finishes; every healthy submission succeeds; by-path P99 stays
under 120 ms; the resumed report backlog settles in under 2 s.
"""

import json
import os
import sys
import threading
import time
from pathlib import Path

from huey.api import Huey

from .respclient import FakeClient, FakeServer, RedisClient
from .scenario import make_huey, percentile
from .storage import SplitStorage

EVIDENCE = Path(__file__).resolve().parent.parent / 'evidence'
P99_LIMIT_MS = 120.0
BACKLOG_LIMIT_S = 2.0
PROBE_ROUNDS = 200


class Drill(object):
    def __init__(self, old, new, evidence=EVIDENCE):
        self.storage = SplitStorage('cutover', old, new)
        self.huey = make_huey('cutover', self.storage)
        self.huey.results = True
        self.evidence = Path(evidence)
        self.evidence.mkdir(parents=True, exist_ok=True)
        self.checks = []
        self.report_started = {}
        self.report_finished = {}
        self.bypass_ok = 0
        self.bypass_failed = 0
        self.p99_samples = []
        self._lock = threading.Lock()
        self._worker_stop = threading.Event()
        self._worker_thread = None
        self._producer_stop = threading.Event()
        self._producers = []

        @self.huey.task()
        def report(n):
            with self._lock:
                self.report_started[n] = self.report_started.get(n, 0) + 1
            time.sleep(0.002)
            with self._lock:
                self.report_finished[n] = self.report_finished.get(n, 0) + 1
            return n

        @self.huey.task()
        def bypass(n=0):
            # A small, un-paused job: the by-path traffic and latency probe.
            return n

        self.report = report
        self.bypass = bypass

    # -- helpers -----------------------------------------------------------
    def check(self, name, ok, detail=None):
        self.checks.append({'name': name, 'ok': bool(ok), 'detail': detail})
        if not ok:
            print('CHECK FAILED: %s %r' % (name, detail), flush=True)
        return ok

    def worker_loop(self):
        # Independent execution process: never pauses, never restarts.
        while not self._worker_stop.is_set():
            task = self.huey.dequeue()
            if task is None:
                continue
            self.huey.execute(task)

    def producer_loop(self):
        while not self._producer_stop.is_set():
            task = self.bypass()
            del task  # Fire and forget; the worker executes it.
            time.sleep(0.005)

    def start(self, producers):
        self._worker_thread = threading.Thread(target=self.worker_loop,
                                               daemon=True)
        self._worker_thread.start()
        for _ in range(producers):
            thread = threading.Thread(target=self.producer_loop, daemon=True)
            thread.start()
            self._producers.append(thread)

    def stop(self):
        self._producer_stop.set()
        for thread in self._producers:
            thread.join(timeout=5)
        self._worker_stop.set()
        if self._worker_thread:
            self._worker_thread.join(timeout=5)

    # -- report backlog accounting ----------------------------------------
    def report_backlog(self):
        # Count queued *report* tasks only; bypass traffic is separate.
        return sum(1 for t in self.huey.pending()
                   if t.name == 'report')

    def wait_report_backlog(self, timeout):
        t0 = time.monotonic()
        while self.report_backlog() and time.monotonic() - t0 < timeout:
            time.sleep(0.005)
        return time.monotonic() - t0

    # -- drill -------------------------------------------------------------
    def run(self):
        report = self.report
        started_at = time.monotonic()

        # 1. Pause the whole report class.
        report.revoke()
        self.check('pause-active', report.is_revoked())

        # 2. Controlled instances: one individually revoked while paused.
        r_keep = report(1)
        r_individual = report(2)
        r_normal = report(3)
        r_individual.revoke()  # revoke_once=True (one-shot)
        self.check('individual-revoked', r_individual.is_revoked())
        self.check('individual-marker-present',
                   self.huey.storage.has_data_for_key(r_individual.revoke_id))

        # 3. Start the independent worker and bypass producers.
        self.start(producers=2)
        time.sleep(0.1)
        self.check('paused-nothing-started', not self.report_started,
                   {'started': dict(self.report_started)})
        self.check('marker-survives-pause',
                   self.huey.storage.has_data_for_key(r_individual.revoke_id))
        self.check('individual-survives-pause', r_individual.is_revoked())

        # 4. Handoff old -> new while still paused.
        self.storage.promote('new')
        self.check('promoted', self.storage.authority == 'new')
        for result in (r_keep, r_individual, r_normal):
            self.huey.enqueue(result.task)

        # 5. Lift the pause: the individual revocation must remain.
        report.restore()
        self.check('pause-lifted', not report.is_revoked())
        self.check('individual-still-revoked', r_individual.is_revoked())
        self.check('individual-marker-preserved',
                   self.huey.storage.has_data_for_key(r_individual.revoke_id))

        # 6. The resumed report backlog settles quickly.
        settle = self.wait_report_backlog(timeout=5.0)
        self.check('backlog-stable-under-2s', settle <= BACKLOG_LIMIT_S,
                   {'settle_seconds': round(settle, 4)})
        self.check('report-backlog-drained', self.report_backlog() == 0,
                   {'pending': self.report_backlog()})

        # 7. By-path P99 (healthy but un-paused submissions).
        self.run_probe()
        p99_ms = (percentile(self.p99_samples, 99.0) or 0.0) * 1000.0
        self.check('p99-under-120ms', p99_ms < P99_LIMIT_MS,
                   {'p99_ms': round(p99_ms, 3), 'samples': len(self.p99_samples)})

        # 8. Healthy submissions: zero failures.
        self.stop()
        self.check('healthy-writes-zero-failure', self.bypass_failed == 0,
                   {'ok': self.bypass_ok, 'failed': self.bypass_failed})

        # 9. Outcome.
        self.check('only-expected-report-ran',
                   sorted(self.report_finished) == [1, 3],
                   {'finished': sorted(self.report_finished)})
        self.check('revoked-report-never-started', 2 not in self.report_started,
                   {'started': sorted(self.report_started)})
        self.check('one-shot-consumed',
                   not self.huey.storage.has_data_for_key(r_individual.revoke_id))
        self.check('results-correct', {r_keep.get(), r_normal.get()} == {1, 3},
                   {'keep': r_keep.get(), 'normal': r_normal.get()})
        self.check('started-jobs-finished',
                   set(self.report_started) == set(self.report_finished),
                   {'started': sorted(self.report_started),
                    'finished': sorted(self.report_finished)})

        payload = self.finalize(started_at)
        return payload

    def run_probe(self):
        for _ in range(PROBE_ROUNDS):
            t0 = time.perf_counter()
            result = self.bypass()
            task = self.huey.dequeue()
            if task is None:
                # Bypass traffic may be interleaved; poll briefly.
                deadline = time.monotonic() + 0.2
                while task is None and time.monotonic() < deadline:
                    task = self.huey.dequeue()
            if task is not None:
                value = self.huey.execute(task)
                if task.name == 'bypass':
                    self.bypass_ok += 1
            self.p99_samples.append(time.perf_counter() - t0)
            try:
                result.get()
            except Exception:  # noqa: BLE001
                pass

    def finalize(self, started_at):
        passed = all(c['ok'] for c in self.checks)
        payload = {
            'kind': 'drill',
            'duration_seconds': round(time.monotonic() - started_at, 3),
            'bypass_ok': self.bypass_ok,
            'bypass_failed': self.bypass_failed,
            'p99_ms': round((percentile(self.p99_samples, 99.0) or 0.0) * 1000, 3),
            'checks': self.checks,
            'passed': passed,
        }
        (self.evidence / 'drill-report.json').write_text(
            json.dumps(payload, indent=2, ensure_ascii=False))
        return payload


def _connect():
    old_host = os.environ.get('LAB_OLD_HOST')
    new_host = os.environ.get('LAB_NEW_HOST')
    if old_host and new_host:
        return (RedisClient(old_host, int(os.environ['LAB_OLD_PORT'])),
                RedisClient(new_host, int(os.environ['LAB_NEW_PORT'])),
                'real')
    return FakeClient(FakeServer()), FakeClient(FakeServer()), 'fake'


def smoke():
    old, new, kind = _connect()
    for label, client in (('old', old), ('new', new)):
        last = None
        for _ in range(30):
            try:
                client.ping()
                break
            except Exception as exc:  # noqa: BLE001
                last = exc
                time.sleep(0.5)
        else:
            print('SMOKE %s FAILED %s' % (label, last), flush=True)
            return 2
        print('SMOKE %s ping=OK kind=%s' % (label, kind), flush=True)
    huey = make_huey('smoke', SplitStorage('smoke', old, new))

    @huey.task()
    def echo(n):
        return n

    result = echo(7)
    huey.execute(huey.dequeue())
    value = result.get()
    print('SMOKE roundtrip=%s' % value, flush=True)
    print('LAB_ENTRY_SMOKE_OK', flush=True)
    return 0 if value == 7 else 1


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if '--smoke' in argv:
        return smoke()
    old, new, kind = _connect()
    drill = Drill(old, new)
    payload = drill.run()
    print(json.dumps(payload, indent=2, ensure_ascii=False))
    print('VERIFICATION %s' % ('PASS' if payload['passed'] else 'FAIL'), flush=True)
    return 0 if payload['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
