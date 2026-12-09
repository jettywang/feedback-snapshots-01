"""Block-aware dual-side routing over the hardened thread-safe Pika Connection.

Each side owns one ``pika.Connection`` and one confirm-enabled channel. The
broker's ``Connection.Blocked`` notification flips the side into a blocked
state; the publisher loop then routes new messages to the other healthy side
instead of queueing unbounded content onto the blocked target. Already
accepted publishes on the blocked side stay in the bounded registry and are
confirmed by the broker once it sends ``Connection.Unblocked``.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Protocol

import pika
from cutover_lab.ledger import now_wall
from cutover_lab.window import BoundedWindow, PendingItem, PendingRegistry
from pika import spec

if TYPE_CHECKING:
    from pika.adapters.thread_safe_connection import Channel as _Channel


@dataclass
class Message:
    """One business message with its stable identity and routing metadata."""

    msg_id: str
    seq: int
    epoch: int
    body: bytes
    charged_bytes: int
    attempt: int = 0
    intended_side: str = ''


@dataclass(frozen=True)
class SideState:
    """Snapshot used by the pure routing policy."""

    open: bool
    blocked: bool


def choose_side(preferred: str, states: dict[str, SideState]) -> str | None:
    """Return the preferred side when usable, otherwise the other side.

    A side is usable only while its connection is open and the broker has not
    reported it blocked. Returns ``None`` when neither side can take traffic.
    """
    fallback = 'new' if preferred == 'old' else 'old'
    for name in (preferred, fallback):
        state = states.get(name)
        if state is not None and state.open and not state.blocked:
            return name
    return None


class PeerSink(Protocol):
    """Callbacks implemented by the publisher process owner."""

    def record_receipt(self, record: dict[str, Any]) -> None:
        ...

    def record_event(self, record: dict[str, Any]) -> None:
        ...

    def on_settled(self, items: list[PendingItem], ack: bool,
                   side: str) -> None:
        ...

    def on_connection_lost(self, side: str, items: list[PendingItem],
                           reason: BaseException) -> None:
        ...


@dataclass
class Endpoint:
    name: str
    host: str
    port: int
    username: str
    password: str
    queue: str


class Side:
    """One broker side: connection, confirm channel, window and registry."""

    def __init__(
        self,
        endpoint: Endpoint,
        peer: int,
        sink: PeerSink,
        max_messages: int = 512,
        max_bytes: int = 4 * 1024 * 1024,
        connect_timeout: float = 20.0,
    ) -> None:
        self.endpoint = endpoint
        self.name = endpoint.name
        self.peer = peer
        self.sink = sink
        self.window = BoundedWindow(max_messages=max_messages,
                                    max_bytes=max_bytes)
        self.registry = PendingRegistry()
        self.blocked = threading.Event()
        self._closing = False
        self.conn: pika.Connection | None = None
        self.channel: _Channel | None = None
        self._connect(connect_timeout)

    def _parameters(self) -> pika.ConnectionParameters:
        return pika.ConnectionParameters(
            host=self.endpoint.host,
            port=self.endpoint.port,
            credentials=pika.PlainCredentials(self.endpoint.username,
                                              self.endpoint.password),
            heartbeat=60,
            blocked_connection_timeout=None,
            connection_attempts=3,
            retry_delay=2.0,
        )

    def _connect(self, timeout: float) -> None:
        self.conn = pika.Connection(
            self._parameters(),
            on_close_callback=self._on_connection_closed,
            timeout=timeout)
        self.channel = self.conn.channel(timeout=timeout)
        self.channel.queue_declare(queue=self.endpoint.queue,
                                   durable=True,
                                   timeout=timeout)
        self.channel.confirm_delivery(self._on_confirm, timeout=timeout)
        self.conn.add_on_connection_blocked_callback(self._on_blocked)
        self.conn.add_on_connection_unblocked_callback(self._on_unblocked)
        self.sink.record_event({
            'kind': 'event',
            'event': 'ready',
            'peer': self.peer,
            'side': self.name,
            'ts_mono': time.monotonic(),
            'ts_wall': now_wall(),
            'detail': f"connected {self.endpoint.host}:{self.endpoint.port}",
        })

    def reopen(self, timeout: float = 20.0) -> None:
        """Rebuild the connection after a terminal close."""
        self.blocked.clear()
        try:
            if self.conn is not None:
                self.conn.close(timeout=5)
        except Exception:
            pass
        self.window = BoundedWindow()
        self.registry = PendingRegistry()
        self._connect(timeout)

    @property
    def is_open(self) -> bool:
        return self.conn is not None and self.conn.is_open

    def state(self) -> SideState:
        return SideState(open=self.is_open, blocked=self.blocked.is_set())

    def publish(self, message: Message, acquire_timeout: float = 60.0) -> None:
        """Reserve window space and publish one persistent confirmed message."""
        if self.channel is None or self.conn is None:
            raise RuntimeError(f'side {self.name} has no channel')
        self.window.acquire(message.charged_bytes, timeout=acquire_timeout)
        try:
            properties = pika.BasicProperties(
                content_type='application/json',
                delivery_mode=pika.DeliveryMode.Persistent,
                message_id=message.msg_id,
                headers={
                    'x-cutover-msg-id':
                        message.msg_id,
                    'x-cutover-peer':
                        self.peer,
                    'x-cutover-epoch':
                        message.epoch,
                    'x-cutover-intended-side':
                        message.intended_side or self.name,
                },
            )

            def remember_tag(tag: int, msg: Message = message) -> None:
                item = PendingItem(
                    msg_id=msg.msg_id,
                    tag=int(tag),
                    charged_bytes=msg.charged_bytes,
                    enqueued_mono=time.monotonic(),
                    epoch=msg.epoch,
                    peer=self.peer,
                )
                self.registry.remember(item)

            self.channel.basic_publish(
                exchange='',
                routing_key=self.endpoint.queue,
                body=message.body,
                properties=properties,
                mandatory=False,
                on_publish=remember_tag,
            )
        except BaseException:
            self.window.release(1, message.charged_bytes)
            raise

    def _on_confirm(self, method_frame: Any) -> None:
        method = method_frame.method
        tag = int(method.delivery_tag)
        multiple = bool(getattr(method, 'multiple', False))
        acked = isinstance(method, spec.Basic.Ack)
        items = self.registry.resolve(tag, multiple)
        settled_mono = time.monotonic()
        for item in items:
            self.window.release(1, item.charged_bytes)
            self.sink.record_receipt({
                'kind':
                    'receipt',
                'peer':
                    self.peer,
                'msg_id':
                    item.msg_id,
                'epoch':
                    item.epoch,
                'side':
                    self.name,
                'tag':
                    item.tag,
                'result':
                    'ack' if acked else 'nack',
                'blocked_at_confirm':
                    self.blocked.is_set(),
                'attempt':
                    1,
                'body_bytes':
                    max(0, item.charged_bytes - 256),
                'latency_ms':
                    round((settled_mono - item.enqueued_mono) * 1000.0, 3),
                'ts_mono':
                    settled_mono,
                'ts_wall':
                    now_wall(),
            })
        self.sink.on_settled(items, acked, self.name)

    def _on_blocked(self, _connection: Any, method_frame: Any) -> None:
        self.blocked.set()
        reason = getattr(method_frame.method, 'reason', '') or ''
        line = (f'[BLOCKED] peer={self.peer} side={self.name} '
                f'ts={time.monotonic():.3f} reason={reason!r}')
        print(line, flush=True)
        self.sink.record_event({
            'kind': 'event',
            'event': 'blocked',
            'peer': self.peer,
            'side': self.name,
            'ts_mono': time.monotonic(),
            'ts_wall': now_wall(),
            'detail': str(reason),
        })

    def _on_unblocked(self, _connection: Any, method_frame: Any) -> None:
        self.blocked.clear()
        line = (f'[UNBLOCKED] peer={self.peer} side={self.name} '
                f'ts={time.monotonic():.3f}')
        print(line, flush=True)
        self.sink.record_event({
            'kind': 'event',
            'event': 'unblocked',
            'peer': self.peer,
            'side': self.name,
            'ts_mono': time.monotonic(),
            'ts_wall': now_wall(),
        })

    def _on_connection_closed(self, _connection: Any,
                              reason: BaseException) -> None:
        if self._closing:
            return
        self.blocked.set()
        items = self.registry.discard_all()
        for item in items:
            self.window.release(1, item.charged_bytes)
        self.sink.record_event({
            'kind': 'event',
            'event': 'connection_closed',
            'peer': self.peer,
            'side': self.name,
            'ts_mono': time.monotonic(),
            'ts_wall': now_wall(),
            'detail': f'{type(reason).__name__}: {reason}',
        })
        self.sink.on_connection_lost(self.name, items, reason)

    def stats(self) -> dict[str, Any]:
        snap = self.window.snapshot()
        return {
            'side': self.name,
            'blocked': self.blocked.is_set(),
            'open': self.is_open,
            'registry_depth': self.registry.depth(),
            'registry_bytes': self.registry.pending_bytes(),
            **{
                f'window_{key}': value for key, value in snap.items()
            },
        }

    def close(self) -> None:
        self._closing = True
        try:
            if self.conn is not None:
                self.conn.close(timeout=10)
        except Exception as exc:
            self.sink.record_event({
                'kind': 'event',
                'event': 'close_error',
                'peer': self.peer,
                'side': self.name,
                'ts_mono': time.monotonic(),
                'ts_wall': now_wall(),
                'detail': f'{type(exc).__name__}: {exc}',
            })
