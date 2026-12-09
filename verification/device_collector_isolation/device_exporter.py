#!/usr/bin/env python3
"""Reference device exporter for the stuck-collector isolation exercise.

This is the long-running Python exporter from the incident story:

* a normal registry carries healthy counters/gauge families that must stay
  readable no matter what a device item does;
* one ``GuardedCollectorGroup`` supervises one or more local device items;
* each device is simulated by a lock file (``<state-dir>/locks/<name>.lock``).
  While another process holds an ``flock(2)`` exclusive lock on that file,
  the device worker blocks inside ``fcntl.flock`` exactly like a collector
  waiting on a wedged local device.  Releasing the lock lets the same worker
  continue and the item recover in place (same PID, same port).

The process exposes:

* ``GET /metrics``       - Prometheus exposition from the guarded registry;
* ``GET /healthz``       - tiny liveness document with the exporter PID;
* ``GET /guard/status`` - JSON runtime/thread diagnostics of the guard.

It writes ``<state-dir>/server.json`` with the bound port so the acceptance
harness can use an ephemeral port.
"""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import json
import os
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from prometheus_client import (  # noqa: E402
    CollectorRegistry,
    Counter,
    Gauge,
    GuardedCollectorGroup,
    make_wsgi_app,
)
from prometheus_client.exposition import ThreadingWSGIServer  # noqa: E402
from prometheus_client.metrics_core import Metric  # noqa: E402
from wsgiref.simple_server import make_server  # noqa: E402


class LocalDeviceCollector:
    """A device item whose read blocks on a per-device flock.

    The cumulative read counter lives in the supervisor process and therefore
    keeps increasing across hang/recover cycles of the same worker.
    """

    def __init__(self, name: str, lock_dir: Path) -> None:
        self.name = name
        self.lock_path = lock_dir / '{}.lock'.format(name)
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        self._reads = 0
        self._counter_lock = threading.Lock()

    def collect(self) -> List[Metric]:
        fd = os.open(str(self.lock_path), os.O_RDWR | os.O_CREAT, 0o644)
        try:
            # Blocking exclusive lock: a harness-held lock file simulates a
            # device call that never returns.
            fcntl.flock(fd, fcntl.LOCK_EX)
            with self._counter_lock:
                self._reads += 1
                value = float(self._reads)
            metric = Metric(
                'device_reads',
                'Cumulative successful reads from the local device item.',
                'counter',
            )
            metric.add_sample(
                'device_reads_total', {'device': self.name}, value,
            )
            return [metric]
        finally:
            with contextlib.suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)


class HealthTicker(threading.Thread):
    """Advances an independent healthy counter so scrapes see monotonic data."""

    def __init__(self, counter: Counter, interval: float) -> None:
        super().__init__(name='health-ticker', daemon=True)
        self._counter = counter
        self._interval = interval
        self._stop = threading.Event()

    def run(self) -> None:
        while not self._stop.wait(self._interval):
            self._counter.inc()

    def stop(self) -> None:
        self._stop.set()


def build_exporter(args: argparse.Namespace) -> Dict[str, Any]:
    state_dir = Path(args.state_dir).resolve()
    lock_dir = state_dir / 'locks'
    lock_dir.mkdir(parents=True, exist_ok=True)

    registry = CollectorRegistry()
    health_events = Counter(
        'site_health_events',
        'Events produced by the healthy (non-device) collectors.',
        registry=registry,
    )
    Gauge(
        'exporter_health_up',
        'Always 1 while the exporter process is serving scrapes.',
        registry=registry,
    ).set(1.0)

    device_names = [name.strip() for name in args.devices.split(',') if name.strip()]
    devices = {name: LocalDeviceCollector(name, lock_dir) for name in device_names}
    guard = GuardedCollectorGroup(
        devices,
        status_name='device_collector_up',
        status_label='device',
        timeout=args.timeout,
        poll_interval=args.poll_interval,
    )
    registry.register(guard)

    ticker = HealthTicker(health_events, args.health_interval)
    ticker.start()

    prom_app = make_wsgi_app(registry)

    def app(environ: Dict[str, Any], start_response: Any) -> List[bytes]:
        path = environ.get('PATH_INFO', '')
        if path == '/metrics':
            return prom_app(environ, start_response)
        if path == '/healthz':
            body = json.dumps({
                'pid': os.getpid(),
                'status': 'ok',
                'started_at': _STARTED_AT,
            }).encode('utf-8')
            start_response('200 OK', [
                ('Content-Type', 'application/json'),
                ('Content-Length', str(len(body))),
            ])
            return [body]
        if path == '/guard/status':
            payload = guard.diagnostics()
            body = json.dumps(payload, indent=2, sort_keys=True).encode('utf-8')
            start_response('200 OK', [
                ('Content-Type', 'application/json'),
                ('Content-Length', str(len(body))),
            ])
            return [body]
        body = b'not found\n'
        start_response('404 Not Found', [
            ('Content-Type', 'text/plain'),
            ('Content-Length', str(len(body))),
        ])
        return [body]

    httpd = make_server(
        args.host, args.port, app, ThreadingWSGIServer,
    )
    httpd.daemon_threads = True
    serve_thread = threading.Thread(
        target=httpd.serve_forever, name='exporter-http', daemon=True,
    )
    serve_thread.start()

    host, port = httpd.server_address[:2]
    server_info = {
        'pid': os.getpid(),
        'host': host,
        'port': port,
        'devices': device_names,
        'timeout': args.timeout,
        'started_at': _STARTED_AT,
    }
    (state_dir / 'server.json').write_text(
        json.dumps(server_info, indent=2) + '\n', encoding='utf-8',
    )
    print('device exporter listening on {}:{} pid={} devices={}'.format(
        host, port, os.getpid(), ','.join(device_names),
    ), flush=True)

    return {'httpd': httpd, 'guard': guard, 'ticker': ticker, 'info': server_info}


_STARTED_AT = time.time()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state-dir', required=True)
    parser.add_argument('--devices', default='dev0,dev1')
    parser.add_argument('--host', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=0)
    parser.add_argument('--timeout', type=float, default=0.5)
    parser.add_argument('--poll-interval', type=float, default=0.05)
    parser.add_argument('--health-interval', type=float, default=0.02)
    args = parser.parse_args()

    components = build_exporter(args)
    stop_event = threading.Event()

    def request_stop(signum: int, frame: Any) -> None:
        stop_event.set()

    import signal
    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)

    try:
        while not stop_event.wait(0.2):
            pass
    finally:
        components['httpd'].shutdown()
        components['ticker'].stop()
        components['guard'].close(join_timeout=1.0)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
