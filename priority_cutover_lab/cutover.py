"""Dual-Redis publisher with phase routing and failure-bounded retries.

The migration timeline is::

    old        all writes go to the old generation (pre-cutover backlog)
    dual       identical message + headers + enqueue timestamp to BOTH
               generations (dual-write migration window)
    new        writes go to the new generation (cutover complete)
    rollback   dual write again while the route is rolled back
    old        old generation is authoritative again

Every required side publish is retried with reconnect and bounded backoff so
the few seconds of endpoint switching never surface a publish failure to the
caller while the instances are healthy.  The caller collects
:class:`PublishOutcome` rows and the drill treats any failed required write
as an acceptance failure.
"""
from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from kombu import Connection, Producer

from .config import LabConfig, Endpoint
from .metrics import monotonic_ms, now_ms

logger = logging.getLogger('priority_cutover_lab.cutover')

#: phase -> sides that must receive the publication.
SIDES_BY_PHASE: dict[str, tuple[str, ...]] = {
    'old': ('old',),
    'dual': ('old', 'new'),
    'new': ('new',),
    'rollback': ('old', 'new'),
    'old-rollback': ('old',),
}

MAX_ATTEMPTS = 6
BACKOFF_BASE_S = 0.01
BACKOFF_CAP_S = 0.25


@dataclass
class PublishOutcome:
    phase: str
    side: str
    biz: str
    ok: bool
    attempts: int = 1
    latency_ms: float = 0.0
    error: str = ''
    ts_ms: float = field(default_factory=now_ms)

    def as_row(self) -> dict[str, Any]:
        return {
            'phase': self.phase, 'side': self.side, 'biz': self.biz,
            'ok': self.ok, 'attempts': self.attempts,
            'latency_ms': round(self.latency_ms, 3), 'error': self.error,
            'ts_ms': round(self.ts_ms, 3),
        }


class CutoverPublisher:
    """Thread-safe enough for one producer thread; separate instances per process."""

    def __init__(self, cfg: LabConfig, *, max_attempts: int = MAX_ATTEMPTS):
        self.cfg = cfg
        self.max_attempts = max_attempts
        self.phase = 'old'
        self._lock = threading.Lock()
        self._conns: dict[str, Connection] = {}
        self._channels: dict[str, Any] = {}
        self._producers: dict[str, Producer] = {}
        self.outcomes: list[PublishOutcome] = []
        self.failures: list[PublishOutcome] = []

    # ----------------------------------------------------------- connections
    def _endpoint(self, side: str) -> Endpoint:
        return self.cfg.old if side == 'old' else self.cfg.new

    def _get_producer(self, side: str) -> Producer:
        with self._lock:
            producer = self._producers.get(side)
            if producer is not None:
                return producer
            endpoint = self._endpoint(side)
            conn = Connection(
                endpoint.kombu_url,
                connect_timeout=3,
                heartbeat=0,
                transport_options={
                    'socket_connect_timeout': 3,
                    'socket_timeout': 5,
                },
            )
            channel = conn.channel()
            producer = Producer(channel)
            self._conns[side] = conn
            self._channels[side] = channel
            self._producers[side] = producer
            return producer

    def _reset(self, side: str) -> None:
        with self._lock:
            conn = self._conns.pop(side, None)
            channel = self._channels.pop(side, None)
            self._producers.pop(side, None)
        if channel is not None:
            try:
                channel.close()
            except Exception:  # noqa: BLE001
                pass
        if conn is not None:
            try:
                conn.close()
            except Exception:  # noqa: BLE001
                pass

    def declare_topology(self) -> None:
        """Declare the durable direct exchange/queue on both generations."""
        from kombu import Exchange, Queue

        exchange = Exchange(self.cfg.task_exchange, type='direct', durable=True)
        queue = Queue(self.cfg.task_queue, exchange=exchange,
                      routing_key=self.cfg.task_queue, durable=True)
        for side in ('old', 'new'):
            conn = self._conns.get(side)
            if conn is None:
                self._get_producer(side)
                conn = self._conns[side]
            with conn.channel() as channel:
                queue.declare(channel=channel)

    def close(self) -> None:
        for side in list(self._conns):
            self._reset(side)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()

    # ------------------------------------------------------------- publishing
    def set_phase(self, phase: str) -> None:
        if phase not in SIDES_BY_PHASE:
            raise ValueError(f'unknown phase {phase!r}')
        self.phase = phase

    def _publish_one(self, side: str, body: dict, headers: dict,
                     priority: int, biz: str) -> PublishOutcome:
        last_error = ''
        started = monotonic_ms()
        for attempt in range(1, self.max_attempts + 1):
            try:
                producer = self._get_producer(side)
                producer.publish(
                    body,
                    exchange=self.cfg.task_exchange,
                    routing_key=self.cfg.task_queue,
                    serializer='json',
                    priority=priority,
                    message_id=biz,
                    headers=headers,
                    delivery_mode=2,
                    declare=None,
                    retry=False,
                )
                return PublishOutcome(
                    phase=self.phase, side=side, biz=biz, ok=True,
                    attempts=attempt, latency_ms=monotonic_ms() - started)
            except Exception as exc:  # noqa: BLE001 - retry every transport error
                last_error = f'{type(exc).__name__}: {exc}'[:300]
                logger.warning('publish %s -> %s attempt %d failed: %s',
                               biz, side, attempt, last_error)
                self._reset(side)
                if attempt < self.max_attempts:
                    delay = min(BACKOFF_CAP_S, BACKOFF_BASE_S * (2 ** (attempt - 1)))
                    time.sleep(delay + (0.005 * attempt))
        return PublishOutcome(
            phase=self.phase, side=side, biz=biz, ok=False,
            attempts=self.max_attempts,
            latency_ms=monotonic_ms() - started, error=last_error)

    def publish_task(self, task: dict, *, biz: str, priority_class: str,
                     priority: int, phase: str | None = None,
                     extra_headers: dict | None = None) -> list[PublishOutcome]:
        """Publish one business task to every side required by the phase."""
        if phase is not None:
            self.set_phase(phase)
        enqueued_ms = now_ms()
        headers = {
            'x-run': self.cfg.run_id,
            'x-biz': biz,
            'x-priority-class': priority_class,
            'x-task-kind': str(task.get('kind', '')),
            'x-enqueued-ms': str(round(enqueued_ms, 3)),
            'x-phase': self.phase,
        }
        if extra_headers:
            headers.update({k: str(v) for k, v in extra_headers.items()})
        body = dict(task)
        body.setdefault('biz', biz)
        outcomes = [
            self._publish_one(side, body, headers, priority, biz)
            for side in SIDES_BY_PHASE[self.phase]
        ]
        for outcome in outcomes:
            self.outcomes.append(outcome)
            if not outcome.ok:
                self.failures.append(outcome)
        return outcomes

    def failure_count(self) -> int:
        return len(self.failures)

    def latency_summary(self, side: str | None = None) -> dict:
        from .metrics import percentile

        rows = [o.latency_ms for o in self.outcomes
                if o.ok and (side is None or o.side == side)]
        if not rows:
            return {'count': 0, 'p99_ms': 0.0, 'max_ms': 0.0}
        return {
            'count': len(rows),
            'p50_ms': round(percentile(rows, 50), 3),
            'p99_ms': round(percentile(rows, 99), 3),
            'max_ms': round(max(rows), 3),
        }
