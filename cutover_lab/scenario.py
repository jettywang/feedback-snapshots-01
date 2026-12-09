"""End-to-end cutover scenario driver for the live RabbitMQ lab.

Run inside the Linux lab container (the worker injects LAB_OLD_HOST,
LAB_NEW_HOST and credentials) or against any pair of RabbitMQ brokers:

    python3 examples/cutover_lab_scenario.py --publishers 3

The driver starts consumer/verifier connections on both sides, launches
independent publisher processes, floods a dedicated queue on the NEW broker
until the real disk-resource alarm produces Connection.Blocked, holds the
block while the publishers overflow to OLD, purges the fill queue to recover
the target, then aggregates the attribution ledger and the per-process memory
reports and prints the verdict.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any

import pika
from cutover_lab.ledger import (
    JsonlWriter,
    evaluate_run,
    format_report,
    now_wall,
    read_json,
    write_json,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
TRAFFIC_QUEUE_OLD = 'cutover-traffic-old'
TRAFFIC_QUEUE_NEW = 'cutover-traffic-new'
FILL_QUEUE = 'cutover-fill'
MANAGEMENT_PORT = 15672


def _env(name: str, default: str) -> str:
    return os.environ.get(name, default)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--old-host', default=_env('LAB_OLD_HOST', '127.0.0.1'))
    parser.add_argument('--old-port',
                        type=int,
                        default=int(_env('LAB_OLD_PORT', '5672')))
    parser.add_argument('--new-host', default=_env('LAB_NEW_HOST', '127.0.0.1'))
    parser.add_argument('--new-port',
                        type=int,
                        default=int(_env('LAB_NEW_PORT', '5672')))
    parser.add_argument('--user', default=_env('LAB_USER', 'lab'))
    parser.add_argument('--password', default=_env('LAB_PASSWORD', 'lab'))
    parser.add_argument('--publishers',
                        type=int,
                        default=int(_env('CUTOVER_PUBLISHERS', '3')))
    parser.add_argument('--total',
                        type=float,
                        default=120.0,
                        help='publisher load duration in seconds')
    parser.add_argument(
        '--cutover-at',
        type=float,
        default=18.0,
        help='seconds after start when the preferred side becomes NEW')
    parser.add_argument('--rate',
                        type=float,
                        default=100.0,
                        help='messages per second per publisher process')
    parser.add_argument('--body-size', type=int, default=512)
    parser.add_argument('--window-max-messages', type=int, default=512)
    parser.add_argument('--window-max-bytes', type=int, default=4 * 1024 * 1024)
    parser.add_argument(
        '--block-start',
        type=float,
        default=30.0,
        help='seconds after start before the block injector floods NEW')
    parser.add_argument('--block-detect-timeout', type=float, default=50.0)
    parser.add_argument('--block-hold',
                        type=float,
                        default=20.0,
                        help='seconds to keep the block active before purging')
    parser.add_argument('--recovery-settle', type=float, default=28.0)
    parser.add_argument('--fill-bytes', type=int, default=130 * 1024 * 1024)
    parser.add_argument('--fill-body-size', type=int, default=128 * 1024)
    parser.add_argument('--fill-deadline', type=float, default=70.0)
    parser.add_argument('--drain-timeout', type=float, default=45.0)
    parser.add_argument('--ready-timeout', type=float, default=90.0)
    parser.add_argument('--run-base', default=str(REPO_ROOT / '.cutover-run'))
    parser.add_argument('--run-id', default=None)
    parser.add_argument('--quick',
                        action='store_true',
                        help='short timing preset for iteration')
    parser.add_argument(
        '--no-inject',
        action='store_true',
        help='do not trigger the broker block (connectivity smoke)')
    parser.add_argument('--worker', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--peer', type=int, default=0, help=argparse.SUPPRESS)
    parser.add_argument('--config', default=None, help=argparse.SUPPRESS)
    return parser


def apply_quick_preset(args: argparse.Namespace) -> None:
    if not args.quick:
        return
    args.total = 55.0
    args.cutover_at = 10.0
    args.rate = 80.0
    args.block_start = 16.0
    args.block_detect_timeout = 60.0
    args.block_hold = 10.0
    args.recovery_settle = 18.0
    args.fill_bytes = 120 * 1024 * 1024
    args.fill_deadline = 60.0
    args.drain_timeout = 30.0
    args.ready_timeout = 60.0


def endpoint_config(host: str, port: int, user: str, password: str,
                    queue: str) -> dict[str, Any]:
    return {
        'host': host,
        'port': port,
        'username': user,
        'password': password,
        'queue': queue
    }


def check_tcp(host: str, port: int, timeout: float = 5.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError as exc:
        print(f'[PREFLIGHT] TCP {host}:{port} unreachable: {exc}', flush=True)
        return False


def http_management_purge(host: str, port: int, user: str, password: str,
                          queue: str) -> bool:
    url = f'http://{host}:{MANAGEMENT_PORT}/api/queues/%2F/{queue}/contents'
    token = base64.b64encode(f'{user}:{password}'.encode()).decode()
    request = urllib.request.Request(url,
                                     method='DELETE',
                                     headers={
                                         'Authorization': f'Basic {token}',
                                         'Content-Type': 'application/json'
                                     })
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            response.read()
        print(
            f'[RECOVERY] management HTTP purge OK for {queue} on {host}:{MANAGEMENT_PORT}',
            flush=True)
        return True
    except (urllib.error.URLError, OSError) as exc:
        print(f'[RECOVERY] management HTTP purge failed: {exc}', flush=True)
        return False


def amqp_purge(host: str, port: int, user: str, password: str,
               queue: str) -> bool:
    conn = None
    try:
        params = pika.ConnectionParameters(host=host,
                                           port=port,
                                           credentials=pika.PlainCredentials(
                                               user, password),
                                           heartbeat=60,
                                           blocked_connection_timeout=None)
        conn = pika.Connection(params, timeout=15)
        channel = conn.channel(timeout=15)
        channel.queue_purge(queue=queue, timeout=15)
        print(f'[RECOVERY] AMQP queue_purge OK for {queue} on {host}:{port}',
              flush=True)
        return True
    except Exception as exc:
        print(f'[RECOVERY] AMQP purge failed: {type(exc).__name__}: {exc}',
              flush=True)
        return False
    finally:
        if conn is not None:
            try:
                conn.close(timeout=5)
            except Exception:
                pass


class ConsumerSide:
    """Verifier consumer that records every delivered business message."""

    def __init__(self, name: str, ep: dict[str, Any], run_dir: Path) -> None:
        self.name = name
        self.run_dir = run_dir
        self.writer = JsonlWriter(run_dir / f'deliveries-{name}.jsonl')
        params = pika.ConnectionParameters(host=ep['host'],
                                           port=int(ep['port']),
                                           credentials=pika.PlainCredentials(
                                               ep['username'], ep['password']),
                                           heartbeat=60,
                                           blocked_connection_timeout=None)
        self.conn = pika.Connection(params, timeout=20)
        self.channel = self.conn.channel(timeout=20)
        self.channel.queue_declare(queue=ep['queue'], durable=True, timeout=20)
        self.channel.basic_consume(queue=ep['queue'],
                                   on_message_callback=self._on_message,
                                   auto_ack=True,
                                   timeout=20)
        print(
            f'[CONSUMER] {name} consuming {ep["queue"]} at {ep["host"]}:{ep["port"]}',
            flush=True)

    def _on_message(self, _channel: Any, method: Any, properties: Any,
                    body: bytes) -> None:
        try:
            payload = json.loads(body.decode('utf-8'))
        except (UnicodeDecodeError, json.JSONDecodeError):
            payload = {}
        msg_id = getattr(properties, 'message_id',
                         None) or payload.get('msg_id')
        self.writer.write({
            'kind': 'delivery',
            'side': self.name,
            'delivery_tag': getattr(method, 'delivery_tag', None),
            'msg_id': msg_id,
            'peer': payload.get('peer'),
            'epoch': payload.get('epoch'),
            'body_bytes': len(body),
            'ts_mono': time.monotonic(),
            'ts_wall': now_wall(),
        })

    def close(self) -> None:
        try:
            self.conn.close(timeout=10)
        except Exception:
            pass
        if self.writer is not None:
            self.writer.close()


class BlockInjector:
    """Floods the NEW fill queue until the broker reports the block."""

    def __init__(self, ep: dict[str, Any], run_dir: Path) -> None:
        self.ep = ep
        self.run_dir = run_dir
        self.blocked = threading.Event()
        self.bytes_sent = 0
        self.messages_sent = 0
        self._stop = threading.Event()
        params = pika.ConnectionParameters(host=ep['host'],
                                           port=int(ep['port']),
                                           credentials=pika.PlainCredentials(
                                               ep['username'], ep['password']),
                                           heartbeat=60,
                                           blocked_connection_timeout=None)
        self.conn = pika.Connection(params, timeout=20)
        self.channel = self.conn.channel(timeout=20)
        self.channel.queue_declare(queue=FILL_QUEUE, durable=True, timeout=20)
        self.conn.add_on_connection_blocked_callback(self._on_blocked)

    def _on_blocked(self, _connection: Any, method_frame: Any) -> None:
        reason = getattr(method_frame.method, 'reason', '') or ''
        print(
            f'[INJECT] NEW broker sent Connection.Blocked at '
            f'mono={time.monotonic():.3f} reason={reason!r}',
            flush=True)
        self.blocked.set()

    def fill(self, max_bytes: int, body_size: int,
             deadline_seconds: float) -> None:
        body = b'z' * body_size
        properties = pika.BasicProperties(
            content_type='application/octet-stream',
            delivery_mode=pika.DeliveryMode.Persistent)
        deadline = time.monotonic() + deadline_seconds
        while (self.bytes_sent < max_bytes and time.monotonic() < deadline and
               not self.blocked.is_set() and not self._stop.is_set()):
            try:
                self.channel.basic_publish(exchange='',
                                           routing_key=FILL_QUEUE,
                                           body=body,
                                           properties=properties)
            except Exception as exc:
                print(
                    f'[INJECT] fill publish stopped: {type(exc).__name__}: {exc}',
                    flush=True)
                break
            self.bytes_sent += len(body)
            self.messages_sent += 1
        print(
            f'[INJECT] fill done: {self.messages_sent} messages, '
            f'{self.bytes_sent / (1024 * 1024):.1f} MiB, blocked={self.blocked.is_set()}',
            flush=True)

    def stop(self) -> None:
        self._stop.set()
        try:
            self.conn.close(timeout=10)
        except Exception:
            pass


def _worker_command(peer: int, config_path: Path) -> list[str]:
    return [
        sys.executable, '-m', 'cutover_lab.scenario', '--worker', '--peer',
        str(peer), '--config',
        str(config_path)
    ]


def run_driver(args: argparse.Namespace) -> int:
    apply_quick_preset(args)
    run_id = args.run_id or time.strftime(
        '%Y%m%d-%H%M%S') + '-' + uuid.uuid4().hex[:6]
    run_dir = Path(args.run_base) / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    latest = Path(args.run_base) / 'latest.txt'
    latest.parent.mkdir(parents=True, exist_ok=True)
    latest.write_text(str(run_dir), encoding='utf-8')

    old_ep = endpoint_config(args.old_host, args.old_port, args.user,
                             args.password, TRAFFIC_QUEUE_OLD)
    new_ep = endpoint_config(args.new_host, args.new_port, args.user,
                             args.password, TRAFFIC_QUEUE_NEW)
    new_fill_ep = dict(new_ep)
    new_fill_ep['queue'] = FILL_QUEUE

    cfg: dict[str, Any] = {
        'run_dir': str(run_dir),
        'old': old_ep,
        'new': new_ep,
        'total_seconds': args.total,
        'cutover_at': args.cutover_at,
        'rate_per_peer': args.rate,
        'body_size': args.body_size,
        'window_max_messages': args.window_max_messages,
        'window_max_bytes': args.window_max_bytes,
        'drain_timeout': args.drain_timeout,
        'connect_timeout': 20.0,
        'peer_count': args.publishers,
    }
    config_path = run_dir / 'config.json'
    write_json(config_path, cfg)

    print(f'[SCENARIO] run_dir={run_dir}', flush=True)
    print(
        f'[SCENARIO] old={args.old_host}:{args.old_port} new={args.new_host}:{args.new_port} '
        f'publishers={args.publishers} total={args.total}s quick={args.quick}',
        flush=True)

    preflight_ok = True
    for label, host, port in (('old', args.old_host, args.old_port),
                              ('new', args.new_host, args.new_port)):
        if not check_tcp(host, port):
            print(f'[PREFLIGHT] {label} side at {host}:{port} failed',
                  flush=True)
            preflight_ok = False
    if not preflight_ok:
        write_json(
            run_dir / 'timeline.json', {
                'run_id': run_id,
                'publishers': args.publishers,
                'milestones': {
                    'preflight_failed': now_wall()
                },
                'children': []
            })
        print('CUTOVER_VERIFY_FAIL', flush=True)
        return 2

    timeline: dict[str, Any] = {
        'run_id': run_id,
        'started_wall': now_wall(),
        'publishers': args.publishers,
        'schedule': {
            'total': args.total,
            'cutover_at': args.cutover_at,
            'block_start': args.block_start,
            'block_hold': args.block_hold,
            'recovery_settle': args.recovery_settle,
            'rate_per_peer': args.rate,
        },
        'endpoints': {
            'old': {
                k: old_ep[k] for k in ('host', 'port', 'queue')
            },
            'new': {
                k: new_ep[k] for k in ('host', 'port', 'queue')
            }
        },
        'milestones': {},
        'children': [],
    }
    write_json(run_dir / 'timeline.json', timeline)

    consumers: list[ConsumerSide] = []
    try:
        consumers.append(ConsumerSide('old', old_ep, run_dir))
        consumers.append(ConsumerSide('new', new_ep, run_dir))
    except Exception as exc:
        print(f'[SCENARIO] consumer setup failed: {type(exc).__name__}: {exc}',
              flush=True)
        for consumer in consumers:
            consumer.close()
        return 2

    workers: list[subprocess.Popen] = []
    ready_files = [
        run_dir / f'ready-peer-{peer}.json' for peer in range(args.publishers)
    ]
    start_file = run_dir / 'start.go'
    injector: BlockInjector | None = None
    try:
        for peer in range(args.publishers):
            cmd = _worker_command(peer, config_path)
            proc = subprocess.Popen(cmd,
                                    cwd=str(REPO_ROOT),
                                    stdout=sys.stdout,
                                    stderr=sys.stderr)
            workers.append(proc)
        print(f'[SCENARIO] launched {len(workers)} publisher processes',
              flush=True)

        ready_deadline = time.monotonic() + args.ready_timeout
        for peer, ready_path in enumerate(ready_files):
            while time.monotonic() < ready_deadline and not ready_path.exists():
                if workers[peer].poll() is not None:
                    break
                time.sleep(0.2)
            if not ready_path.exists():
                print(f'[SCENARIO] publisher peer {peer} did not become ready',
                      flush=True)
                for proc in workers:
                    proc.terminate()
                return 2
            print(
                f'[SCENARIO] publisher peer {peer} ready: '
                f'{read_json(ready_path, default={})}',
                flush=True)

        t0 = time.monotonic()
        timeline['t0_mono'] = t0
        timeline['milestones']['start'] = now_wall()
        write_json(run_dir / 'timeline.json', timeline)
        start_file.write_text('go\n', encoding='utf-8')
        print(f'[SCENARIO] cutover clock starts at mono={t0:.3f}', flush=True)

        filler_thread: threading.Thread | None = None
        if not args.no_inject:
            wait = max(0.0, args.block_start - (time.monotonic() - t0))
            time.sleep(wait)
            timeline['milestones']['block_inject_mono'] = time.monotonic() - t0
            write_json(run_dir / 'timeline.json', timeline)
            try:
                injector = BlockInjector(new_fill_ep, run_dir)
                filler_thread = threading.Thread(target=injector.fill,
                                                 args=(args.fill_bytes,
                                                       args.fill_body_size,
                                                       args.fill_deadline),
                                                 name='block-injector',
                                                 daemon=True)
                filler_thread.start()
                print('[SCENARIO] block injection started on NEW fill queue',
                      flush=True)
            except Exception as exc:
                print(
                    f'[SCENARIO] injector setup failed: {type(exc).__name__}: {exc}',
                    flush=True)

            if injector is not None:
                detected = injector.blocked.wait(
                    timeout=args.block_detect_timeout)
                timeline['milestones']['filler_blocked_mono'] = time.monotonic(
                ) - t0
                timeline['milestones']['block_detected'] = detected
                write_json(run_dir / 'timeline.json', timeline)
                print(f'[SCENARIO] target block detected={detected}',
                      flush=True)

                time.sleep(args.block_hold)
                timeline['milestones']['purge_mono'] = time.monotonic() - t0
                purged = http_management_purge(args.new_host, args.new_port,
                                               args.user, args.password,
                                               FILL_QUEUE)
                purge_method = 'http'
                if not purged:
                    purged = amqp_purge(args.new_host, args.new_port, args.user,
                                        args.password, FILL_QUEUE)
                    purge_method = 'amqp'
                timeline['milestones']['purge_method'] = purge_method
                timeline['milestones']['purge_ok'] = purged
                write_json(run_dir / 'timeline.json', timeline)

                time.sleep(args.recovery_settle)
                timeline['milestones']['recovery_settle_mono'] = time.monotonic(
                ) - t0
                write_json(run_dir / 'timeline.json', timeline)
        else:
            print('[SCENARIO] --no-inject: skipping broker block injection',
                  flush=True)

        join_timeout = args.total + args.drain_timeout + 90.0
        child_reports: list[dict[str, Any]] = []
        for peer, proc in enumerate(workers):
            try:
                proc.wait(timeout=join_timeout)
            except subprocess.TimeoutExpired:
                print(
                    f'[SCENARIO] publisher peer {peer} timed out, terminating',
                    flush=True)
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
            child_reports.append({
                'peer': peer,
                'pid': proc.pid,
                'exitcode': proc.returncode
            })
        timeline['children'] = child_reports
        timeline['milestones']['children_done'] = now_wall()
        write_json(run_dir / 'timeline.json', timeline)
        print(
            f'[SCENARIO] publisher exit codes: {[c["exitcode"] for c in child_reports]}',
            flush=True)

        time.sleep(5.0)
    finally:
        for consumer in consumers:
            consumer.close()
        if injector is not None:
            injector.stop()
        for proc in workers:
            if proc.poll() is None:
                proc.terminate()

    verdict = evaluate_run(run_dir)
    report = format_report(verdict)
    print(report, flush=True)
    print(f'RUN_DIR={run_dir}', flush=True)
    return 0 if verdict['passed'] else 1


def worker_main(peer: int, config_path: str) -> int:
    from cutover_lab.publisher import PeerPublisher
    cfg = read_json(Path(config_path), default={})
    if not cfg:
        print(f'[WORKER {peer}] missing config {config_path}', flush=True)
        return 2
    run_dir = Path(cfg['run_dir'])
    ready_path = run_dir / f'ready-peer-{peer}.json'
    start_file = run_dir / 'start.go'
    publisher = PeerPublisher(peer, cfg, run_dir)
    ready_path.write_text(json.dumps({
        'peer': peer,
        'pid': os.getpid(),
        'ready_wall': now_wall()
    }),
                          encoding='utf-8')
    deadline = time.monotonic() + 180
    while not start_file.exists() and time.monotonic() < deadline:
        time.sleep(0.1)
    if not start_file.exists():
        print(f'[WORKER {peer}] start signal timeout', flush=True)
        return 2
    start_event = threading.Event()
    start_event.set()
    publisher.run(start_event)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.worker:
        return worker_main(args.peer, args.config or '')
    return run_driver(args)


if __name__ == '__main__':
    raise SystemExit(main())
