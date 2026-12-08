"""Consumer replicas and role handles for the alignment drill.

A :class:`ConsumerReplica` is one subscriber process equivalent: it owns its
own Kombu connection/channel and runs a blocking drain loop in a thread.
Several replicas of a shared group point at the same durable queue and compete
for messages exactly like separate containers.

A :class:`Role` binds one logical subscription (independent queue or shared
group) to its persistent :class:`DeliveryLedger` and manages its replicas.
Reload stops the replica threads gracefully (the current message is always
acked first) and starts fresh connections against the generation selected by
the cutover controller; the ledger survives the reload.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Callable

from kombu import Consumer

from .config import BrokerEndpoint
from .ledger import DeliveryLedger
from .topology import durable_queue

Handler = Callable[[dict], None]


class ConsumerReplica:
    def __init__(
        self,
        role_key: str,
        replica_id: str,
        endpoint: BrokerEndpoint,
        queue_name: str,
        exchange_name: str,
        ledger: DeliveryLedger,
        handler: Handler | None = None,
        prefetch_count: int = 16,
    ):
        self.role_key = role_key
        self.replica_id = replica_id
        self.endpoint = endpoint
        self.queue_name = queue_name
        self.exchange_name = exchange_name
        self.ledger = ledger
        self.handler = handler
        self.prefetch_count = prefetch_count

        self._stop_event = threading.Event()
        self._ready_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._conn = None
        self._consumer: Consumer | None = None
        self.error: str | None = None
        self.messages_seen = 0

    @property
    def ready(self) -> bool:
        return self._ready_event.is_set()

    def start(self, timeout: float = 20.0) -> None:
        self._thread = threading.Thread(
            target=self._run, name=f"replica-{self.role_key}-{self.replica_id}-{self.endpoint.label}",
            daemon=True,
        )
        self._thread.start()
        if not self._ready_event.wait(timeout):
            raise RuntimeError(
                f"replica {self.replica_id} of {self.role_key} on {self.endpoint.label} "
                f"did not become ready: {self.error}"
            )

    def stop(self, timeout: float = 15.0) -> None:
        self._stop_event.set()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)
            if thread.is_alive():
                # Last resort: close the connection from another thread is not
                # safe with py-amqp; the drain timeout is short so this should
                # never happen in practice.
                self.error = self.error or "replica did not stop in time"

    # ------------------------------------------------------------- internals
    def _on_message(self, body: dict, message) -> None:
        self.messages_seen += 1
        headers = getattr(message, "headers", None) or {}
        uid = headers.get("x-event-uid") or body.get("uid")
        seq = int(body["seq"])
        delivery_info = getattr(message, "delivery_info", {}) or {}
        redelivered = bool(delivery_info.get("redelivered", False))
        should_handle = self.ledger.accept(
            uid=uid,
            seq=seq,
            broker=self.endpoint.label,
            replica=self.replica_id,
            redelivered=redelivered,
        )
        if should_handle and self.handler is not None:
            self.handler(body)
        # Idempotent alignment contract: every delivery is acked after the
        # ledger decision; duplicates are acknowledged and discarded.
        message.ack()

    def _run(self) -> None:
        from kombu import Connection

        conn = None
        try:
            conn = Connection(heartbeat=60, **self.endpoint.amqp_kwargs())
            channel = conn.channel()
            queue = durable_queue(self.queue_name, self.exchange_name)
            consumer = Consumer(
                channel,
                queues=[queue],
                callbacks=[self._on_message],
                prefetch_count=self.prefetch_count,
                auto_declare=True,
            )
            consumer.consume()
            self._conn = conn
            self._consumer = consumer
            self._ready_event.set()

            while not self._stop_event.is_set():
                try:
                    conn.drain_events(timeout=0.2)
                except TimeoutError:
                    continue
                except OSError as exc:
                    # py-amqp surfaces drain timeouts as socket.timeout (an
                    # OSError subclass); anything else is a real link issue.
                    if self._stop_event.is_set():
                        break
                    self.error = f"drain error: {exc!r}"
                    time.sleep(0.2)
                    if conn is not None and not getattr(conn, "connected", True):
                        break
        except Exception as exc:  # pragma: no cover - reported via ready/error
            self.error = f"{type(exc).__name__}: {exc}"
            self._ready_event.set()
        finally:
            try:
                if self._consumer is not None:
                    self._consumer.cancel()
            except Exception:
                pass
            try:
                if conn is not None:
                    conn.close()
            except Exception:
                pass


@dataclass
class Role:
    key: str
    kind: str  # "independent" | "shared"
    queue_name: str
    ledger: DeliveryLedger
    replicas: list[ConsumerReplica] = field(default_factory=list)
    current_broker: str | None = None
    replica_count: int = 1

    def start_on(
        self,
        endpoint: BrokerEndpoint,
        exchange_name: str,
        replica_count: int,
        handler: Handler | None = None,
        prefetch_count: int = 16,
    ) -> list[ConsumerReplica]:
        self.stop_all()
        self.replica_count = replica_count
        self.current_broker = endpoint.label
        replicas: list[ConsumerReplica] = []
        for index in range(replica_count):
            replica_id = f"{endpoint.label[0].upper()}{index + 1}"
            replica = ConsumerReplica(
                role_key=self.key,
                replica_id=replica_id,
                endpoint=endpoint,
                queue_name=self.queue_name,
                exchange_name=exchange_name,
                ledger=self.ledger,
                handler=handler,
                prefetch_count=prefetch_count,
            )
            replica.start()
            replicas.append(replica)
        self.replicas = replicas
        return replicas

    def stop_all(self) -> None:
        for replica in self.replicas:
            replica.stop()
        self.replicas = []
        self.current_broker = None

    def live_replica_count(self) -> int:
        return sum(1 for replica in self.replicas if replica._thread is not None and replica._thread.is_alive())


class ConsumerFleet:
    """Registry of logical subscription roles with shared ledgers."""

    def __init__(self, run_dir, exchange_name: str):
        self.run_dir = run_dir
        self.exchange_name = exchange_name
        self.roles: dict[str, Role] = {}

    def register_role(
        self,
        key: str,
        kind: str,
        queue_name: str,
        ledger_role: str | None = None,
    ) -> Role:
        ledger = DeliveryLedger(role=ledger_role or key, run_dir=self.run_dir)
        role = Role(key=key, kind=kind, queue_name=queue_name, ledger=ledger)
        self.roles[key] = role
        return role

    def start_role(
        self,
        key: str,
        endpoint: BrokerEndpoint,
        replica_count: int = 1,
        handler: Handler | None = None,
    ) -> Role:
        role = self.roles[key]
        role.start_on(endpoint, self.exchange_name, replica_count, handler=handler)
        return role

    def stop_role(self, key: str) -> None:
        self.roles[key].stop_all()

    def reload_role(
        self,
        key: str,
        endpoint: BrokerEndpoint,
        replica_count: int,
        handler: Handler | None = None,
    ) -> Role:
        role = self.roles[key]
        role.ledger.reload()
        role.start_on(endpoint, self.exchange_name, replica_count, handler=handler)
        return role

    def stop_all(self) -> None:
        for role in self.roles.values():
            role.stop_all()
