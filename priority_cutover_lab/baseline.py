"""Red-evidence baseline: stock Kombu Redis priority ordering.

The upstream POP_UNACKED script scans ``priority_steps`` in ascending order
(band 0 / lowest first).  With a full low-priority backlog processed by a
slow consumer, newly published priority-9 urgent messages are not popped
until every low-band message is gone.  This probe reproduces that symptom on
a dedicated legacy queue and records the urgent queue wait, giving the fixed
fair schedule a measurable contrast.
"""
from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any

from kombu import Connection, Exchange, Queue

from .config import LabConfig
from .metrics import now_ms, percentile


def _purge_legacy(client, cfg: LabConfig) -> None:
    patterns = [f'{cfg.prefix}-legacy*', f'_kombu.binding.{cfg.prefix}-legacy-ex*']
    for pattern in patterns:
        for key in client.scan_iter(match=pattern, count=500):
            client.delete(key)


class LegacyProbe:
    def __init__(self, cfg: LabConfig, redis_client, *, low_backlog: int = 36,
                 low_work_ms: float = 25.0, urgent_count: int = 12):
        self.cfg = cfg
        self.client = redis_client
        self.low_backlog = low_backlog
        self.low_work_ms = low_work_ms
        self.urgent_count = urgent_count
        self.queue = f'{cfg.prefix}-legacy-tasks'
        self.exchange = f'{cfg.prefix}-legacy-ex'
        self.stops = threading.Event()
        self.thread: threading.Thread | None = None
        self.starts: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self.conn: Connection | None = None
        self.channel = None

    def _record(self, row: dict) -> None:
        with self._lock:
            self.starts.append(row)

    def _consume_loop(self) -> None:
        exchange = Exchange(self.exchange, type='direct', durable=True)
        queue = Queue(self.queue, exchange=exchange, routing_key=self.queue,
                      durable=True)
        self.conn = Connection(self.cfg.old.kombu_url, connect_timeout=5,
                               heartbeat=0)
        self.channel = self.conn.channel()
        queue.declare(channel=self.channel)
        while not self.stops.is_set():
            try:
                message = self.channel.basic_get(self.queue)
            except Exception:  # noqa: BLE001
                time.sleep(0.02)
                continue
            if message is None:
                self.stops.wait(0.002)
                continue
            payload = message.payload if isinstance(message.payload, dict) else {}
            headers = dict(message.headers or {})
            enq = float(headers.get('x-enqueued-ms') or 0)
            wait = now_ms() - enq if enq else 0.0
            self._record({
                'biz': headers.get('x-biz'), 'class': headers.get('x-class'),
                'wait_ms': round(wait, 3), 'start_ms': round(now_ms(), 3),
            })
            work = float(payload.get('work_ms', 0))
            if work:
                time.sleep(work / 1000.0)
            message.ack()

    def run(self, timeout_s: float = 40.0) -> dict[str, Any]:
        _purge_legacy(self.client, self.cfg)
        self.thread = threading.Thread(target=self._consume_loop,
                                        name='pcl-legacy-consumer', daemon=True)
        self.thread.start()
        time.sleep(0.4)  # let the consumer declare and start polling

        conn = Connection(self.cfg.old.kombu_url, connect_timeout=5, heartbeat=0)
        try:
            channel = conn.channel()
            exchange = Exchange(self.exchange, type='direct', durable=True)
            Queue(self.queue, exchange=exchange, routing_key=self.queue,
                  durable=True).declare(channel=channel)
            from kombu import Producer
            producer = Producer(channel)

            def publish(biz: str, cls: str, priority: int, work_ms: float) -> None:
                producer.publish(
                    {'biz': biz, 'kind': f'legacy-{cls}', 'work_ms': work_ms},
                    exchange=self.exchange, routing_key=self.queue,
                    serializer='json', priority=priority, message_id=biz,
                    headers={'x-biz': biz, 'x-class': cls,
                             'x-enqueued-ms': str(round(now_ms(), 3))},
                    delivery_mode=2)

            for i in range(self.low_backlog):
                publish(f'{self.cfg.run_id}-legacy-low-{i:03d}', 'low', 0,
                        self.low_work_ms)
            # Urgent burst arrives while the full low backlog is queued.
            for i in range(self.urgent_count):
                publish(f'{self.cfg.run_id}-legacy-urgent-{i:02d}', 'urgent', 9, 2.0)
        finally:
            try:
                conn.close()
            except Exception:  # noqa: BLE001
                pass

        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            with self._lock:
                done = len(self.starts)
            if done >= self.low_backlog + self.urgent_count:
                break
            time.sleep(0.05)
        self.stops.set()
        if self.thread is not None:
            self.thread.join(timeout=8)
        if self.channel is not None:
            try:
                self.channel.close()
            except Exception:  # noqa: BLE001
                pass
        if self.conn is not None:
            try:
                self.conn.close()
            except Exception:  # noqa: BLE001
                pass

        urgent = [s['wait_ms'] for s in self.starts if '-urgent-' in str(s['biz'])]
        low = [s['wait_ms'] for s in self.starts if '-low-' in str(s['biz'])]
        result = {
            'mode': 'stock-ascending-priority-order',
            'low_backlog': self.low_backlog,
            'low_work_ms': self.low_work_ms,
            'urgent_count': self.urgent_count,
            'urgent_samples': len(urgent),
            'urgent_p99_ms': round(percentile(urgent, 99), 3) if urgent else None,
            'urgent_max_ms': round(max(urgent), 3) if urgent else None,
            'low_max_ms': round(max(low), 3) if low else None,
            'consumed': len(self.starts),
        }
        out = Path(self.cfg.run_dir) / 'baseline.json'
        out.write_text(json.dumps(result, ensure_ascii=False, indent=2),
                       encoding='utf-8')
        (Path(self.cfg.run_dir) / 'baseline-starts.jsonl').write_text(
            '\n'.join(json.dumps(r, ensure_ascii=False) for r in self.starts),
            encoding='utf-8')
        return result
