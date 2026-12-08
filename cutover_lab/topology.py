"""Kombu topology construction for the broadcast cutover drill.

The logical topology is a durable fanout exchange plus one durable queue per
subscription ownership unit:

* independent subscriptions: ``t10-<run>-indep-<id>`` (one queue per
  subscription, every fanout copy is wanted);
* shared groups: ``t10-<run>-group-<id>`` (one queue shared by competing
  replicas).

The same logical names are provisioned independently on the old and new
RabbitMQ generations.  Queue/exchange names stay in ``[A-Za-z0-9._-]`` so
they are safe in management-API paths.
"""
from __future__ import annotations

import threading
import time
from contextlib import closing

from kombu import Connection, Exchange, Queue

from .config import BrokerEndpoint, DrillConfig

FANOUT_TYPE = "fanout"


def fanout_exchange(name: str, durable: bool = True) -> Exchange:
    return Exchange(name=name, type=FANOUT_TYPE, durable=durable)


def durable_queue(name: str, exchange_name: str) -> Queue:
    return Queue(
        name=name,
        exchange=fanout_exchange(exchange_name),
        routing_key="",
        durable=True,
        auto_delete=False,
    )


def connect(endpoint: BrokerEndpoint, heartbeat: int = 60) -> Connection:
    return Connection(heartbeat=heartbeat, **endpoint.amqp_kwargs())


def declare_exchange(endpoint: BrokerEndpoint, exchange_name: str, retries: int = 5) -> None:
    """Idempotently declare the durable fanout exchange on one broker."""
    last_error: Exception | None = None
    for attempt in range(retries):
        try:
            with closing(connect(endpoint)) as conn:
                channel = conn.channel()
                fanout_exchange(exchange_name).declare(channel=channel)
                return
        except Exception as exc:  # broker may still be warming up
            last_error = exc
            time.sleep(0.5 * (attempt + 1))
    raise RuntimeError(f"cannot declare exchange {exchange_name} on {endpoint.label}: {last_error}")


def declare_queue(endpoint: BrokerEndpoint, queue_name: str, exchange_name: str, retries: int = 5) -> None:
    """Declare a durable queue and its fanout binding on one broker."""
    last_error: Exception | None = None
    for attempt in range(retries):
        try:
            with closing(connect(endpoint)) as conn:
                channel = conn.channel()
                durable_queue(queue_name, exchange_name).declare(channel=channel)
                return
        except Exception as exc:
            last_error = exc
            time.sleep(0.5 * (attempt + 1))
    raise RuntimeError(f"cannot declare queue {queue_name} on {endpoint.label}: {last_error}")


def event_payload(config: DrillConfig, seq: int) -> dict:
    return {"seq": seq, "uid": config.uid(seq), "run_id": config.run_id}


def event_headers(config: DrillConfig, seq: int) -> dict:
    return {
        "x-event-uid": config.uid(seq),
        "x-event-seq": seq,
        "x-run-id": config.run_id,
        "x-generation-drill": "t10",
    }


class QueueProbe:
    """Authoritative live queue statistics over the AMQP plane.

    The fixture's management HTTP surface in this exercise exposes topology
    records but not reliable runtime counters, so depth/consumer readiness is
    observed with a passive ``queue.declare`` (``declare-ok`` carries
    ``message_count`` and ``consumer_count``).  One long-lived connection and
    channel per broker is reused by the orchestrator thread.
    """

    def __init__(self, endpoint: BrokerEndpoint):
        self.endpoint = endpoint
        self._conn: Connection | None = None
        self._channel = None
        self._lock = threading.Lock()

    def _ensure_channel(self):
        if self._channel is None:
            self._conn = connect(self.endpoint)
            self._channel = self._conn.channel()
        return self._channel

    def stats(self, queue_name: str) -> tuple[int, int] | None:
        """Return ``(ready_message_count, consumer_count)`` or ``None``."""
        try:
            with self._lock:
                channel = self._ensure_channel()
                result = channel.queue_declare(queue=queue_name, passive=True)
            if isinstance(result, tuple) and len(result) >= 3:
                return int(result[1]), int(result[2])
            return None
        except Exception:
            # A failed passive declare (e.g. NOT_FOUND) can close the channel;
            # drop it so the next call reconnects.
            self.close()
            return None

    def wait_messages_drained(self, queue_name: str, timeout: float = 60.0,
                              interval: float = 0.2) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            stats = self.stats(queue_name)
            if stats is not None and stats[0] == 0:
                return True
            time.sleep(interval)
        stats = self.stats(queue_name)
        return stats is not None and stats[0] == 0

    def wait_consumers(self, queue_name: str, min_count: int, timeout: float = 25.0,
                       interval: float = 0.2) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            stats = self.stats(queue_name)
            if stats is not None and stats[1] >= min_count:
                return True
            time.sleep(interval)
        stats = self.stats(queue_name)
        return stats is not None and stats[1] >= min_count

    def close(self) -> None:
        with self._lock:
            conn = self._conn
            self._channel = None
            self._conn = None
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
