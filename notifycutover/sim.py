"""In-memory model of the stock RabbitMQ TTL + dead-letter delayed topology.

The lab brokers run plain ``rabbitmq:4-management-alpine`` without the delayed
message plugin, so the delay mechanism is per-message ``expiration`` on a delay
queue whose dead-letter exchange routes expired messages to the ready queue.
This simulation mirrors that contract closely enough to exercise the real
runner, its deadline gate and the migration math with real threads and real
timing. It is a test double, not a RabbitMQ replacement.
"""
from __future__ import annotations

import heapq
import itertools
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional

from .model import Notification


@dataclass
class _Message:
    seq: int
    body: bytes
    headers: Dict[str, Any]
    enqueue_mono: float
    expire_mono: Optional[float]
    nid: str


class SimDelivery:
    def __init__(self, broker: 'SimBroker', side: str, tag: int, message: _Message):
        self._broker = broker
        self.side = side
        self.delivery_tag = tag
        self.body = message.body
        self.headers = dict(message.headers)
        self._message = message
        self._settled = False

    def ack(self) -> None:
        if self._settled:
            return
        self._settled = True
        self._broker._ack_delivery(self.side, self.delivery_tag)

    def nack(self, requeue: bool = False) -> None:
        if self._settled:
            return
        self._settled = True
        self._broker._nack_delivery(self.side, self.delivery_tag, requeue)


@dataclass
class SimPeek:
    """A non-destructive view of one delayed message."""

    note: Notification
    headers: Dict[str, Any]


class _SideState:
    def __init__(self, name: str):
        self.name = name
        self.lock = threading.RLock()
        self.delay: Dict[int, _Message] = {}
        self.ready: List[_Message] = []
        self.unacked: Dict[int, _Message] = {}
        self.heap: List[tuple] = []
        self.seq = itertools.count(1)
        self.tag = itertools.count(1)
        self.consumer: Optional[Callable[[SimDelivery], None]] = None
        self.consumer_thread: Optional[threading.Thread] = None
        self.timer_thread: Optional[threading.Thread] = None
        self.stop = threading.Event()
        self.stats = {'publish': 0, 'deliver': 0, 'ack': 0, 'nack': 0,
                      'dead_letter': 0}
        self.delivery_seq = itertools.count(1)


class SimBroker:
    """Two independent simulated brokers (``old`` and ``new``)."""

    def __init__(self, sides: tuple = ('old', 'new')):
        self.sides = tuple(sides)
        self._states = {name: _SideState(name) for name in self.sides}
        self._threads: List[threading.Thread] = []
        self._closed = False

    def _state(self, side: str) -> _SideState:
        return self._states[side]

    # -- topology ---------------------------------------------------------
    def declare_topology(self) -> None:
        for state in self._states.values():
            state.stop.clear()
            timer = threading.Thread(target=self._timer_loop, args=(state,), daemon=True)
            state.timer_thread = timer
            timer.start()
            self._threads.append(timer)

    # -- publishing -------------------------------------------------------
    def open_publisher(self, name: str = 'publisher') -> 'SimPublisher':
        return SimPublisher(self)

    def publish_delay(self, side: str, note: Notification, ttl_ms: int,
                      headers: Optional[Dict[str, Any]] = None) -> None:
        state = self._state(side)
        body = note.to_json().encode('utf-8')
        now = time.monotonic()
        expire = now + max(0, int(ttl_ms)) / 1000.0
        message = _Message(next(state.seq), body, dict(headers or {}), now, expire, note.nid)
        with state.lock:
            state.delay[message.seq] = message
            heapq.heappush(state.heap, (expire, message.seq))
            state.stats['publish'] += 1

    def publish_raw_delay(self, side: str, body: bytes, headers: Dict[str, Any],
                          ttl_ms: int) -> None:
        state = self._state(side)
        now = time.monotonic()
        message = _Message(next(state.seq), body, dict(headers), now,
                           now + max(0, int(ttl_ms)) / 1000.0,
                           headers.get('nid', ''))
        with state.lock:
            state.delay[message.seq] = message
            heapq.heappush(state.heap, (message.expire_mono, message.seq))
            state.stats['publish'] += 1

    def _dead_letter(self, state: _SideState, message: _Message) -> None:
        with state.lock:
            if message.seq not in state.delay:
                return
            del state.delay[message.seq]
            headers = dict(message.headers)
            death = headers.get('x-death') or []
            death.append({'queue': f'nc.delay.{state.name}', 'reason': 'expired',
                          'time_wall_ms': int(time.time() * 1000)})
            headers['x-death'] = death
            moved = _Message(message.seq, message.body, headers, message.enqueue_mono,
                             None, message.nid)
            state.ready.append(moved)
            state.stats['dead_letter'] += 1

    def _timer_loop(self, state: _SideState) -> None:
        while not state.stop.is_set():
            now = time.monotonic()
            due: List[_Message] = []
            with state.lock:
                while state.heap and state.heap[0][0] <= now:
                    _, seq = heapq.heappop(state.heap)
                    message = state.delay.get(seq)
                    if message is not None and message.expire_mono is not None:
                        due.append(message)
            for message in due:
                self._dead_letter(state, message)
            state.stop.wait(0.005)

    # -- consumption ------------------------------------------------------
    def consume_ready(self, side: str, on_delivery: Callable[[SimDelivery], None]) -> None:
        state = self._state(side)
        state.consumer = on_delivery
        thread = threading.Thread(target=self._consumer_loop, args=(state,), daemon=True)
        state.consumer_thread = thread
        thread.start()
        self._threads.append(thread)

    def _consumer_loop(self, state: _SideState) -> None:
        while not state.stop.is_set():
            message: Optional[_Message] = None
            with state.lock:
                if state.ready:
                    message = state.ready.pop(0)
                    tag = next(state.tag)
                    state.unacked[tag] = message
                    state.stats['deliver'] += 1
            if message is None:
                state.stop.wait(0.004)
                continue
            delivery = SimDelivery(self, state.name, tag, message)
            try:
                state.consumer(delivery)  # type: ignore[misc]
            except Exception:
                # A failing handler must not kill the broker consumer; the
                # runner settles deliveries itself in normal operation.
                delivery.nack(requeue=True)

    def _ack_delivery(self, side: str, tag: int) -> None:
        state = self._state(side)
        with state.lock:
            state.unacked.pop(tag, None)
            state.stats['ack'] += 1

    def _nack_delivery(self, side: str, tag: int, requeue: bool) -> None:
        state = self._state(side)
        with state.lock:
            message = state.unacked.pop(tag, None)
            state.stats['nack'] += 1
            if requeue and message is not None:
                state.ready.append(message)

    # -- migration peek (non-destructive) ---------------------------------
    def peek_delay(self, side: str) -> List['SimPeek']:
        """Snapshot delay-queue messages without settling or requeueing them."""
        state = self._state(side)
        with state.lock:
            return [SimPeek(Notification.from_json(message.body), dict(message.headers))
                    for message in list(state.delay.values())]

    # -- observation ------------------------------------------------------
    def snapshot(self, side: str) -> Dict[str, Any]:
        state = self._state(side)
        with state.lock:
            return {
                'publish': state.stats['publish'],
                'deliver': state.stats['deliver'],
                'ack': state.stats['ack'],
                'nack': state.stats['nack'],
                'dead_letter': state.stats['dead_letter'],
                'ready': len(state.ready),
                'delay': len(state.delay),
                'unacked': len(state.unacked),
                'consumers': 1 if state.consumer is not None and not state.stop.is_set() else 0,
            }

    def wait_settled(self, side: str, timeout: float = 10.0) -> bool:
        deadline = time.monotonic() + timeout
        state = self._state(side)
        while time.monotonic() < deadline:
            with state.lock:
                if not state.ready and not state.unacked and not state.delay:
                    return True
            time.sleep(0.02)
        return False

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        for state in self._states.values():
            state.stop.set()
        for thread in self._threads:
            thread.join(timeout=2)


class SimPublisher:
    """Publisher adapter matching the pika publisher surface used by the runner."""

    def __init__(self, broker: 'SimBroker'):
        self.broker = broker

    def publish_delay(self, side: str, note: Notification, ttl_ms: Optional[int] = None,
                      headers: Optional[Dict[str, Any]] = None) -> None:
        self.broker.publish_delay(side, note,
                                  note.delay_ms if ttl_ms is None else ttl_ms, headers)

    def close(self) -> None:
        return None
