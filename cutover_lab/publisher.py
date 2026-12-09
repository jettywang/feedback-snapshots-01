"""One independent publisher process running the dual-side cutover loop.

The scenario driver starts several of these as separate processes. Each owns
two Pika connections (old and new), bounded windows and its own attribution
files. The per-process pending memory is the sum of the bounded window peaks,
which the verdict checks against the 12 MiB limit.
"""

from __future__ import annotations

import json
import resource
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any

from cutover_lab.ledger import JsonlWriter, now_wall
from cutover_lab.router import Endpoint, Message, PeerSink, Side, choose_side
from cutover_lab.window import MSG_OVERHEAD_BYTES, PendingItem


def _rss_peak_kib() -> int:
    usage = resource.getrusage(resource.RUSAGE_SELF)
    # Linux reports ru_maxrss in KiB; macOS reports bytes. The lab runs Linux.
    value = int(usage.ru_maxrss)
    if Path('/proc/self/status').exists():
        return value
    return value // 1024


class PeerPublisher(PeerSink):
    """Sink implementation and load loop for one publisher process."""

    def __init__(self, peer: int, cfg: dict[str, Any], run_dir: Path) -> None:
        self.peer = peer
        self.cfg = cfg
        self.run_dir = Path(run_dir)
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.receipts = JsonlWriter(self.run_dir /
                                    f'receipts-peer-{peer}.jsonl')
        self.events = JsonlWriter(self.run_dir / f'events-peer-{peer}.jsonl')
        self.produced = JsonlWriter(self.run_dir /
                                    f'produced-peer-{peer}.jsonl')
        self.stats_writer = JsonlWriter(self.run_dir /
                                        f'stats-peer-{peer}.jsonl')
        self._inflight_lock = threading.Lock()
        self._inflight: dict[str, Message] = {}
        self._retry: deque[Message] = deque()
        self._reopen: set[str] = set()
        self._reopen_lock = threading.Lock()
        self.old = self._make_side('old', cfg['old'])
        self.new = self._make_side('new', cfg['new'])

    def _make_side(self, name: str, endpoint_cfg: dict[str, Any]) -> Side:
        endpoint = Endpoint(
            name=name,
            host=endpoint_cfg['host'],
            port=int(endpoint_cfg['port']),
            username=endpoint_cfg.get('username', 'lab'),
            password=endpoint_cfg.get('password', 'lab'),
            queue=endpoint_cfg['queue'],
        )
        return Side(endpoint,
                    self.peer,
                    self,
                    max_messages=int(self.cfg.get('window_max_messages', 512)),
                    max_bytes=int(
                        self.cfg.get('window_max_bytes', 4 * 1024 * 1024)),
                    connect_timeout=float(self.cfg.get('connect_timeout',
                                                       20.0)))

    # -- PeerSink callbacks (invoked from Pika worker / IOLoop threads) ----

    def record_receipt(self, record: dict[str, Any]) -> None:
        self.receipts.write(record)

    def record_event(self, record: dict[str, Any]) -> None:
        self.events.write(record)

    def on_settled(self, items: list[PendingItem], ack: bool,
                   side: str) -> None:
        with self._inflight_lock:
            for item in items:
                message = self._inflight.pop(item.msg_id, None)
                if message is not None and not ack:
                    message.attempt += 1
                    self._retry.append(message)

    def on_connection_lost(self, side: str, items: list[PendingItem],
                           reason: BaseException) -> None:
        with self._inflight_lock:
            for item in items:
                message = self._inflight.pop(item.msg_id, None)
                if message is not None:
                    message.attempt += 1
                    self._retry.append(message)
        with self._reopen_lock:
            self._reopen.add(side)

    # -- load loop ----------------------------------------------------------

    def _make_message(self, seq: int, epoch: int, t0: float) -> Message:
        body_size = int(self.cfg.get('body_size', 512))
        payload = json.dumps(
            {
                'msg_id': f'p{self.peer}-{seq:08d}',
                'peer': self.peer,
                'seq': seq,
                'epoch': epoch,
                'born_mono': round(time.monotonic() - t0, 6),
            },
            separators=(',', ':')).encode('utf-8')
        if len(payload) < body_size:
            body = payload + b'x' * (body_size - len(payload))
        else:
            body = payload
        msg_id = f'p{self.peer}-{seq:08d}'
        return Message(
            msg_id=msg_id,
            seq=seq,
            epoch=epoch,
            body=body,
            charged_bytes=len(body) + MSG_OVERHEAD_BYTES,
        )

    def _maybe_reopen(self) -> None:
        with self._reopen_lock:
            names = list(self._reopen)
            self._reopen.clear()
        for name in names:
            side = self.old if name == 'old' else self.new
            try:
                side.reopen()
                self.record_event({
                    'kind': 'event',
                    'event': 'reopened',
                    'peer': self.peer,
                    'side': name,
                    'ts_mono': time.monotonic(),
                    'ts_wall': now_wall(),
                })
            except Exception as exc:
                self.record_event({
                    'kind': 'event',
                    'event': 'reopen_failed',
                    'peer': self.peer,
                    'side': name,
                    'ts_mono': time.monotonic(),
                    'ts_wall': now_wall(),
                    'detail': f'{type(exc).__name__}: {exc}',
                })
                with self._reopen_lock:
                    self._reopen.add(name)
                time.sleep(1.0)

    def _publish_one(self, message: Message, preferred: str,
                     now: float) -> bool:
        states = {'old': self.old.state(), 'new': self.new.state()}
        name = choose_side(preferred, states)
        if name is None:
            self._retry.append(message)
            return False
        side = self.old if name == 'old' else self.new
        message.intended_side = name
        with self._inflight_lock:
            self._inflight[message.msg_id] = message
        try:
            side.publish(message)
            return True
        except Exception as exc:
            with self._inflight_lock:
                self._inflight.pop(message.msg_id, None)
            self._retry.append(message)
            self.record_event({
                'kind': 'event',
                'event': 'publish_error',
                'peer': self.peer,
                'side': name,
                'msg_id': message.msg_id,
                'ts_mono': now,
                'ts_wall': now_wall(),
                'detail': f'{type(exc).__name__}: {exc}',
            })
            return False

    def run(self, start_event: threading.Event) -> None:
        start_event.wait(timeout=120)
        t0 = time.monotonic()
        rate = float(self.cfg.get('rate_per_peer', 100))
        cutover_at = float(self.cfg.get('cutover_at', 18))
        total = float(self.cfg.get('total_seconds', 120))
        deadline = t0 + total
        pace_next = t0
        seq = 0
        last_stats = 0.0
        self.record_event({
            'kind': 'event',
            'event': 'start',
            'peer': self.peer,
            'ts_mono': t0,
            'ts_wall': now_wall(),
            'detail': {
                'rate': rate,
                'cutover_at': cutover_at,
                'total': total
            },
        })
        print(
            f'[PUBLISHER] peer={self.peer} start rate={rate:.0f} '
            f'total={total:.0f}s cutover_at={cutover_at:.0f}s',
            flush=True)

        while time.monotonic() < deadline:
            self._maybe_reopen()
            now = time.monotonic()
            age = now - t0
            epoch = 1 if age >= cutover_at else 0
            preferred = 'new' if epoch == 1 else 'old'

            message: Message | None = self._retry.popleft(
            ) if self._retry else None
            if message is None:
                interval = 1.0 / rate if rate > 0 else 0.0
                wait_for = pace_next - time.monotonic()
                if wait_for > 0:
                    time.sleep(min(wait_for, 0.2))
                    continue
                seq += 1
                message = self._make_message(seq, epoch, t0)
                pace_next = max(pace_next + interval, time.monotonic())
                self.produced.write({
                    'kind': 'produced',
                    'peer': self.peer,
                    'msg_id': message.msg_id,
                    'seq': seq,
                    'epoch': epoch,
                    'intended_side': preferred,
                    'ts_mono': now,
                    'ts_wall': now_wall(),
                    'body_bytes': len(message.body),
                })

            self._publish_one(message, preferred, time.monotonic())

            if now - last_stats >= 2.0:
                last_stats = now
                self._write_stats(t0, age)

        self._drain(t0, float(self.cfg.get('drain_timeout', 45)))
        self._write_stats(t0, total, final=True)
        self._write_memory_report()
        self.record_event({
            'kind': 'event',
            'event': 'stop',
            'peer': self.peer,
            'ts_mono': time.monotonic(),
            'ts_wall': now_wall(),
        })
        for writer in (self.receipts, self.events, self.produced,
                       self.stats_writer):
            writer.close()
        self.old.close()
        self.new.close()
        print(
            f'[PUBLISHER] peer={self.peer} finished seq={seq} '
            f'retry_left={len(self._retry)} inflight={len(self._inflight)}',
            flush=True)

    def _write_stats(self, t0: float, age: float, final: bool = False) -> None:
        old_stats = self.old.stats()
        new_stats = self.new.stats()
        record = {
            'kind': 'stats',
            'peer': self.peer,
            'ts_mono': time.monotonic(),
            'age': round(age, 3),
            'final': final,
            'retry_depth': len(self._retry),
            'inflight_depth': len(self._inflight),
            'old': old_stats,
            'new': new_stats,
        }
        self.stats_writer.write(record)
        if final or int(age) % 5 == 0:
            print(
                f"[QUEUE] peer={self.peer} age={age:6.1f} "
                f"old(depth={old_stats['registry_depth']}, "
                f"pending={old_stats['registry_bytes']}B, blocked={int(old_stats['blocked'])}) "
                f"new(depth={new_stats['registry_depth']}, "
                f"pending={new_stats['registry_bytes']}B, blocked={int(new_stats['blocked'])}) "
                f"retry={len(self._retry)}",
                flush=True)

    def _drain(self, t0: float, timeout: float) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            self._maybe_reopen()
            while self._retry:
                message = self._retry.popleft()
                age = time.monotonic() - t0
                preferred = 'new' if age >= float(self.cfg.get(
                    'cutover_at', 18)) else 'old'
                self._publish_one(message, preferred, time.monotonic())
            if (self.old.registry.depth() == 0 and
                    self.new.registry.depth() == 0 and not self._retry and
                    not self._inflight):
                return
            time.sleep(0.2)
        self.record_event({
            'kind': 'event',
            'event': 'drain_timeout',
            'peer': self.peer,
            'ts_mono': time.monotonic(),
            'ts_wall': now_wall(),
            'detail': {
                'old_pending': self.old.registry.depth(),
                'new_pending': self.new.registry.depth(),
                'retry': len(self._retry),
                'inflight': len(self._inflight),
            },
        })

    def _write_memory_report(self) -> None:
        pending_peak = max(self.old.window.peak_bytes,
                           self.new.window.peak_bytes)
        report = {
            'peer': self.peer,
            'rss_peak_kib': _rss_peak_kib(),
            'pending_peak_bytes': pending_peak,
            'pending_peak_mib': round(pending_peak / (1024 * 1024), 4),
            'old_window_peak': self.old.window.snapshot(),
            'new_window_peak': self.new.window.snapshot(),
            'limit_bytes': 12 * 1024 * 1024,
        }
        (self.run_dir / f'mem-peer-{self.peer}.json').write_text(
            json.dumps(report, indent=2, sort_keys=True), encoding='utf-8')


def run_peer(peer: int, cfg: dict[str, Any], start_event: threading.Event,
             ready_event: threading.Event) -> None:
    """Process entry point used by ``multiprocessing.Process``."""
    publisher = PeerPublisher(peer, cfg, Path(cfg['run_dir']))
    ready_event.set()
    publisher.run(start_event)
