"""Independent consumer replica backed by the fair Kombu Redis channel."""
from __future__ import annotations

import json
import logging
import threading
import time
from pathlib import Path
from typing import Any

from kombu import Connection, Exchange, Queue

from .config import LabConfig, Endpoint
from .fair_transport import fair_url, register_fair_transport
from .metrics import now_ms
from .state import StateStore

register_fair_transport()

logger = logging.getLogger('priority_cutover_lab.consumer')


class TaskTransientError(RuntimeError):
    """The task may be retried (fail-first injection / poison until bound)."""


class JsonlSink:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def write(self, row: dict[str, Any]) -> None:
        line = json.dumps(row, ensure_ascii=False, sort_keys=True)
        with self._lock:
            with self.path.open('a', encoding='utf-8') as handle:
                handle.write(line + '\n')


class FairConsumerReplica:
    """One consumer role: own Kombu connection/channel and processing thread."""

    def __init__(self, cfg: LabConfig, role: str, side: Endpoint,
                 store: StateStore, side_client, *,
                 starts_sink: JsonlSink, ledger_sink: JsonlSink,
                 stop_event: threading.Event | None = None,
                 poll_idle_s: float = 0.002,
                 work_scale: float = 1.0):
        self.cfg = cfg
        self.role = role
        self.side = side
        self.store = store
        self.side_client = side_client
        self.starts_sink = starts_sink
        self.ledger_sink = ledger_sink
        self.stop_event = stop_event or threading.Event()
        self.poll_idle_s = poll_idle_s
        self.work_scale = work_scale
        self.thread: threading.Thread | None = None
        self.ready = threading.Event()
        self.stats = {
            'started': 0, 'succeeded': 0, 'requeued': 0, 'dead': 0,
            'duplicate_terminal': 0, 'duplicate_in_flight': 0,
            'errors': 0,
        }
        self._conn: Connection | None = None
        self._channel = None

    # ------------------------------------------------------------- lifecycle
    def start(self) -> 'FairConsumerReplica':
        self.thread = threading.Thread(
            target=self.run, name=f'pcl-consumer-{self.role}', daemon=True)
        self.thread.start()
        return self

    def stop(self, timeout: float = 15.0) -> None:
        self.stop_event.set()
        if self.thread is not None:
            self.thread.join(timeout=timeout)

    def run(self) -> None:
        exchange = Exchange(self.cfg.task_exchange, type='direct', durable=True)
        queue = Queue(self.cfg.task_queue, exchange=exchange,
                      routing_key=self.cfg.task_queue, durable=True)
        self._conn = Connection(
            fair_url(self.side),
            connect_timeout=5,
            heartbeat=0,
            transport_options={
                'socket_connect_timeout': 5,
                'socket_timeout': 10,
                'pcl_promote_after_ms': self.cfg.promote_after_ms,
                'pcl_fair_slice_streak': self.cfg.fair_slice_streak,
                'pcl_fair_enabled': True,
            },
        )
        channel = self._conn.channel()
        self._channel = channel
        queue.declare(channel=channel)
        self.ready.set()
        logger.info('consumer %s on %s started', self.role, self.side.name)
        try:
            while not self.stop_event.is_set() and not self.store.stop_requested():
                try:
                    message = channel.basic_get(self.cfg.task_queue)
                except Exception as exc:  # noqa: BLE001 - reconnect next tick
                    self.stats['errors'] += 1
                    logger.warning('basic_get on %s failed: %s', self.role, exc)
                    time.sleep(0.05)
                    self._reconnect()
                    channel = self._channel
                    continue
                if message is None:
                    self.stop_event.wait(self.poll_idle_s)
                    continue
                try:
                    self._process(message)
                except Exception:  # noqa: BLE001 - never kill a consumer
                    self.stats['errors'] += 1
                    logger.exception('consumer %s handling failed', self.role)
                    self._safe_reject(message)
        finally:
            self._close()
            logger.info('consumer %s stopped stats=%s', self.role, self.stats)

    def _reconnect(self) -> None:
        self._close()
        try:
            self._conn = Connection(
                fair_url(self.side), connect_timeout=5, heartbeat=0,
                transport_options={
                    'socket_connect_timeout': 5, 'socket_timeout': 10,
                    'pcl_promote_after_ms': self.cfg.promote_after_ms,
                    'pcl_fair_slice_streak': self.cfg.fair_slice_streak,
                })
            self._channel = self._conn.channel()
            exchange = Exchange(self.cfg.task_exchange, type='direct', durable=True)
            Queue(self.cfg.task_queue, exchange=exchange,
                  routing_key=self.cfg.task_queue, durable=True).declare(
                      channel=self._channel)
        except Exception:  # noqa: BLE001
            logger.debug('reconnect failed for %s', self.role, exc_info=True)

    def _close(self) -> None:
        if self._channel is not None:
            try:
                self._channel.close()
            except Exception:  # noqa: BLE001
                pass
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:  # noqa: BLE001
                pass
        self._channel = None
        self._conn = None

    def _safe_reject(self, message) -> None:
        try:
            message.reject(requeue=True)
        except Exception:  # noqa: BLE001
            try:
                message.ack()
            except Exception:  # noqa: BLE001
                pass

    # ------------------------------------------------------------- processing
    def _process(self, message) -> None:
        payload = message.payload
        if not isinstance(payload, dict):
            payload = {'raw': payload}
        headers = dict(message.headers or {})
        biz = str(headers.get('x-biz') or payload.get('biz')
                  or message.delivery_tag)
        enqueued = float(headers.get('x-enqueued-ms') or 0.0)
        wait_ms = (now_ms() - enqueued) if enqueued else 0.0
        try:
            priority = int((message.properties or {}).get('priority') or 0)
        except (TypeError, ValueError):
            priority = 0
        redelivered = bool(message.delivery_info.get('redelivered')) or bool(
            headers.get('redelivered'))
        tag = str(message.delivery_tag)

        start_row = {
            'run_id': self.cfg.run_id, 'role': self.role,
            'side': self.side.name, 'biz': biz,
            'priority': priority,
            'priority_class': headers.get('x-priority-class',
                                          payload.get('kind', '')),
            'kind': headers.get('x-task-kind') or payload.get('kind', ''),
            'enqueued_ms': round(enqueued, 3),
            'start_ms': round(now_ms(), 3),
            'wait_ms': round(wait_ms, 3),
            'redelivered': redelivered, 'delivery_tag': tag,
        }
        self.stats['started'] += 1
        self.starts_sink.write(start_row)
        try:
            self.store.record_start(
                start_row, side_client=self.side_client, side=self.side.name)
        except Exception:  # noqa: BLE001 - start evidence must not block work
            logger.debug('record_start failed', exc_info=True)

        claim = self.store.claim(
            biz, self.role, self.side.name,
            redelivered=redelivered, delivery_tag=tag)

        if claim.terminal:
            message.ack()
            self.stats['duplicate_terminal'] += 1
            self.ledger_sink.write({
                'biz': biz, 'role': self.role, 'side': self.side.name,
                'outcome': 'duplicate-terminal', 'attempts': claim.attempts,
                'wait_ms': round(wait_ms, 3), 'ts_ms': round(now_ms(), 3)})
            return

        if claim.in_flight:
            # The dual-write mirror of a business key already owned by another
            # independent consumer: acknowledge the transport copy, the claim
            # gate guarantees the business effect happens exactly once.
            message.ack()
            self.stats['duplicate_in_flight'] += 1
            self.ledger_sink.write({
                'biz': biz, 'role': self.role, 'side': self.side.name,
                'outcome': 'duplicate-in-flight', 'attempts': claim.attempts,
                'wait_ms': round(wait_ms, 3), 'ts_ms': round(now_ms(), 3)})
            return

        attempts = claim.attempts
        kind = str(payload.get('kind', 'task'))
        try:
            work_ms = float(payload.get('work_ms', 0) or 0) * self.work_scale
            if work_ms > 0:
                # Sleep in small slices so stop is responsive.
                deadline = time.monotonic() + work_ms / 1000.0
                while not self.stop_event.is_set():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    time.sleep(min(0.01, remaining))
            if payload.get('poison'):
                raise TaskTransientError(
                    f'poison task {biz} failing on attempt {attempts}')
            if payload.get('fail_first') and attempts < 2:
                raise TaskTransientError(
                    f'fail-first task {biz} failing on attempt {attempts}')

            effect, created = self.store.complete_succeeded(
                biz, owner=self.role, side=self.side.name,
                attempts=attempts, wait_ms=round(wait_ms, 3), kind=kind)
            message.ack()
            self.stats['succeeded'] += 1
            self.ledger_sink.write({
                'biz': biz, 'role': self.role, 'side': self.side.name,
                'outcome': 'executed', 'attempts': attempts,
                'effect_seq': effect.get('seq'), 'effect_created': created,
                'wait_ms': round(wait_ms, 3), 'kind': kind,
                'ts_ms': round(now_ms(), 3)})
        except TaskTransientError as exc:
            max_attempts = int(payload.get('max_attempts', 3) or 3)
            if attempts >= max_attempts:
                self.store.mark_terminal(
                    biz, 'dead', owner=self.role, side=self.side.name,
                    attempts=attempts, wait_ms=round(wait_ms, 3),
                    reason=str(exc), extra={'kind': kind})
                message.ack()
                self.stats['dead'] += 1
                self.ledger_sink.write({
                    'biz': biz, 'role': self.role, 'side': self.side.name,
                    'outcome': 'dead', 'attempts': attempts,
                    'wait_ms': round(wait_ms, 3), 'reason': str(exc),
                    'ts_ms': round(now_ms(), 3)})
            else:
                self.store.record_retry(
                    biz, owner=self.role, side=self.side.name,
                    attempts=attempts, reason=str(exc))
                message.reject(requeue=True)
                self.stats['requeued'] += 1
                self.ledger_sink.write({
                    'biz': biz, 'role': self.role, 'side': self.side.name,
                    'outcome': 'requeued', 'attempts': attempts,
                    'wait_ms': round(wait_ms, 3), 'reason': str(exc),
                    'ts_ms': round(now_ms(), 3)})
        except Exception as exc:  # noqa: BLE001
            self.stats['errors'] += 1
            logger.exception('task %s failed unexpectedly', biz)
            self._safe_reject(message)
            self.ledger_sink.write({
                'biz': biz, 'role': self.role, 'side': self.side.name,
                'outcome': 'error-requeued', 'attempts': attempts,
                'reason': f'{type(exc).__name__}: {exc}'[:200],
                'ts_ms': round(now_ms(), 3)})
