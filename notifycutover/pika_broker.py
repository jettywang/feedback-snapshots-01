"""Real RabbitMQ transport for the Linux lab, built on the pika client.

Topology per broker side (stock RabbitMQ, no delayed-message plugin):

* ``nc.delay.<side>`` holds notifications with per-message ``expiration``;
  its dead-letter exchange ``nc.dlx`` routes expired messages to
  ``nc.ready.<side>``;
* ``nc.ready.<side>`` is consumed by the service sender with manual acks.

Every application publish uses a publisher-confirm channel so a lost commit is
observed and retried instead of counted as success.
"""
from __future__ import annotations

import base64
import json
import os
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, List, Optional

import pika

from .model import Notification

DELAY_QUEUE = 'nc.delay.{side}'
READY_QUEUE = 'nc.ready.{side}'
DLX_EXCHANGE = 'nc.dlx'
READY_ROUTING_KEY = 'nc.ready.{side}'


def endpoints_from_env() -> Dict[str, Dict[str, Any]]:
    user = os.environ.get('LAB_USER', 'lab')
    password = os.environ.get('LAB_PASSWORD', 'lab')
    mgmt_port = int(os.environ.get('NOTIFY_MGMT_PORT', '15672'))
    endpoints: Dict[str, Dict[str, Any]] = {}
    for side in ('old', 'new'):
        host = (os.environ.get(f'LAB_{side.upper()}_HOST')
                or os.environ.get(f'NOTIFY_{side.upper()}_HOST', '127.0.0.1'))
        port = int(os.environ.get(f'LAB_{side.upper()}_PORT')
                   or os.environ.get(f'NOTIFY_{side.upper()}_PORT', '5672'))
        endpoints[side] = {'host': host, 'port': port, 'mgmt_port': mgmt_port,
                           'user': user, 'password': password}
    return endpoints


def connect_blocking(endpoint: Dict[str, Any], name: str, *, retries: int = 60,
                     delay: float = 0.5) -> pika.BlockingConnection:
    parameters = pika.ConnectionParameters(
        host=endpoint['host'], port=endpoint['port'],
        credentials=pika.PlainCredentials(endpoint['user'], endpoint['password']),
        heartbeat=30, blocked_connection_timeout=10,
        connection_attempts=1, retry_delay=0)
    last_error: Optional[BaseException] = None
    for attempt in range(1, retries + 1):
        try:
            connection = pika.BlockingConnection(parameters)
            return connection
        except (pika.exceptions.AMQPConnectionError, OSError, socket.error) as exc:
            last_error = exc
            time.sleep(delay)
    raise RuntimeError(f'cannot connect to {name} {endpoint["host"]}:{endpoint["port"]}: '
                       f'{last_error!r}')


def declare_topology_on(channel: pika.adapters.blocking_connection.BlockingChannel,
                        side: str) -> None:
    channel.exchange_declare(exchange=DLX_EXCHANGE, exchange_type='direct', durable=True)
    delay = DELAY_QUEUE.format(side=side)
    ready = READY_QUEUE.format(side=side)
    routing_key = READY_ROUTING_KEY.format(side=side)
    channel.queue_declare(
        queue=delay, durable=True, exclusive=False, auto_delete=False,
        arguments={'x-dead-letter-exchange': DLX_EXCHANGE,
                   'x-dead-letter-routing-key': routing_key})
    channel.queue_declare(queue=ready, durable=True, exclusive=False, auto_delete=False)
    channel.queue_bind(exchange=DLX_EXCHANGE, queue=ready, routing_key=routing_key)


class ManagementClient:
    """Minimal RabbitMQ Management HTTP API client (stdlib only)."""

    def __init__(self, endpoint: Dict[str, Any], timeout: float = 2.0):
        self.base = f'http://{endpoint["host"]}:{endpoint["mgmt_port"]}'
        token = base64.b64encode(
            f'{endpoint["user"]}:{endpoint["password"]}'.encode('utf-8')).decode()
        self._headers = {'Authorization': f'Basic {token}'}
        self.timeout = timeout

    def get_json(self, path: str) -> Optional[Any]:
        request = urllib.request.Request(self.base + path, headers=self._headers)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return json.loads(response.read().decode('utf-8'))
        except (urllib.error.URLError, OSError, TimeoutError, json.JSONDecodeError,
                urllib.error.HTTPError):
            return None

    def post_json(self, path: str, payload: Dict[str, Any]) -> Optional[Any]:
        data = json.dumps(payload).encode('utf-8')
        headers = dict(self._headers)
        headers['Content-Type'] = 'application/json'
        request = urllib.request.Request(self.base + path, data=data, headers=headers,
                                          method='POST')
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return json.loads(response.read().decode('utf-8'))
        except (urllib.error.URLError, OSError, TimeoutError, json.JSONDecodeError,
                urllib.error.HTTPError):
            return None

    def wait_ready(self, attempts: int = 60, delay: float = 0.5) -> bool:
        for _ in range(attempts):
            overview = self.get_json('/api/overview')
            if isinstance(overview, dict) and overview.get('rabbitmq_version'):
                return True
            time.sleep(delay)
        return False

    def queue_snapshot(self, queue: str) -> Optional[Dict[str, Any]]:
        path = '/api/queues/' + urllib.parse.quote('/', safe='') + '/' + urllib.parse.quote(queue)
        payload = self.get_json(path)
        return payload if isinstance(payload, dict) else None


class PikaDelivery:
    def __init__(self, channel: Any, method: Any, properties: Any, body: bytes, side: str):
        self._channel = channel
        self.delivery_tag = method.delivery_tag
        self.side = side
        self.body = body
        self.headers = dict(properties.headers or {})
        self._settled = False

    def ack(self) -> None:
        if self._settled:
            return
        self._settled = True
        self._channel.basic_ack(delivery_tag=self.delivery_tag)

    def nack(self, requeue: bool = False) -> None:
        if self._settled:
            return
        self._settled = True
        self._channel.basic_nack(delivery_tag=self.delivery_tag, requeue=requeue)


class _suppress:
    def __enter__(self) -> None:
        return None

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        return True


class PikaBroker:
    """Transport adapter owning consumer threads and management clients."""

    def __init__(self, endpoints: Dict[str, Dict[str, Any]]):
        self.endpoints = endpoints
        self.sides = tuple(endpoints.keys())
        self._stop = threading.Event()
        self._consumer_threads: List[threading.Thread] = []
        self._consumer_connections: Dict[str, pika.BlockingConnection] = {}
        self._management = {side: ManagementClient(ep) for side, ep in endpoints.items()}

    def declare_topology(self) -> None:
        for side, endpoint in self.endpoints.items():
            connection = connect_blocking(endpoint, f'topology-{side}')
            try:
                channel = connection.channel()
                declare_topology_on(channel, side)
                channel.close()
            finally:
                with _suppress():
                    connection.close()
            self._management[side].wait_ready()

    def open_publisher(self, name: str = 'publisher') -> '_SidePublisher':
        # One confirmed connection per broker side, selected per publish.
        return _SidePublisher(self.endpoints, name)

    def consume_ready(self, side: str, on_delivery: Callable[[PikaDelivery], None]) -> None:
        endpoint = self.endpoints[side]

        def run() -> None:
            connection = connect_blocking(endpoint, f'consumer-{side}')
            self._consumer_connections[side] = connection
            channel = connection.channel()
            channel.basic_qos(prefetch_count=32)
            queue = READY_QUEUE.format(side=side)

            def callback(ch: Any, method: Any, properties: Any, body: bytes) -> None:
                delivery = PikaDelivery(ch, method, properties, body, side)
                try:
                    on_delivery(delivery)
                except Exception:
                    delivery.nack(requeue=True)
                    raise

            channel.basic_consume(queue=queue, on_message_callback=callback)
            while not self._stop.is_set() and connection.is_open:
                try:
                    connection.process_data_events(time_limit=0.1)
                except Exception:
                    if self._stop.is_set():
                        break
                    raise
            with _suppress():
                if channel.is_open:
                    channel.close()
            with _suppress():
                if connection.is_open:
                    connection.close()

        thread = threading.Thread(target=run, name=f'pika-consumer-{side}', daemon=True)
        thread.start()
        self._consumer_threads.append(thread)

    def peek_delay(self, side: str) -> List['DelayPeek']:
        """Non-destructive snapshot of the delay queue via the Management API.

        ``ackmode=ack_requeue_true`` returns messages and requeues them without
        touching their TTL timing; migration then republishes relocated copies
        and fences the originals at delivery instead of removing them.
        """
        queue = DELAY_QUEUE.format(side=side)
        path = ('/api/queues/' + urllib.parse.quote('/', safe='') + '/'
                + urllib.parse.quote(queue) + '/get')
        response = self._management[side].post_json(path, {
            'count': 2000, 'ackmode': 'ack_requeue_true',
            'encoding': 'base64', 'truncate': 500000})
        peeks: List[DelayPeek] = []
        if not isinstance(response, list):
            return peeks
        for item in response:
            payload = item.get('payload') or ''
            try:
                if item.get('payload_encoding') == 'base64':
                    body = base64.b64decode(payload)
                else:
                    body = str(payload).encode('utf-8')
                note = Notification.from_json(body)
            except (ValueError, KeyError, json.JSONDecodeError):
                continue
            properties = item.get('properties') or {}
            headers = dict(properties.get('headers') or item.get('headers') or {})
            peeks.append(DelayPeek(note, headers))
        return peeks

    def snapshot(self, side: str) -> Dict[str, Any]:
        delay = self._management[side].queue_snapshot(DELAY_QUEUE.format(side=side)) or {}
        ready = self._management[side].queue_snapshot(READY_QUEUE.format(side=side)) or {}
        delay_stats = delay.get('message_stats') or {}
        ready_stats = ready.get('message_stats') or {}
        overview = self._management[side].get_json('/api/overview')
        version = overview.get('rabbitmq_version') if isinstance(overview, dict) else None
        return {
            'publish': int(delay_stats.get('publish', 0) or 0),
            'deliver': int(ready_stats.get('deliver', ready_stats.get('deliver_get', 0)) or 0),
            'ack': int(ready_stats.get('ack', 0) or 0),
            'dead_letter': int(delay_stats.get('dead_letter', 0) or 0),
            'ready': int(ready.get('messages_ready', 0) or 0),
            'delay': int(delay.get('messages_ready', 0) or 0),
            'unacked': int(ready.get('messages_unacknowledged', 0) or 0),
            'consumers': int(ready.get('consumers', 0) or 0),
            'rabbitmq_version': version,
        }

    def close(self) -> None:
        self._stop.set()
        for thread in self._consumer_threads:
            thread.join(timeout=5)


class DelayPeek:
    """A non-destructive view of one delayed message."""

    def __init__(self, note: Notification, headers: Dict[str, Any]):
        self.note = note
        self.headers = headers


class _SidePublisher:
    """Confirmed publisher connected to one broker side at a time.

    Producer threads each own one of these; ``publish_delay`` selects the
    connection for the envelope's target side by opening the matching channel.
    To keep confirm semantics simple the publisher keeps one connection per
    side lazily and serializes publishes through a lock.
    """

    def __init__(self, endpoints: Dict[str, Dict[str, Any]], name: str):
        self.endpoints = endpoints
        self.name = name
        self._connections: Dict[str, pika.BlockingConnection] = {}
        self._channels: Dict[str, Any] = {}
        self._lock = threading.Lock()

    def _channel_for(self, side: str) -> Any:
        if side not in self._channels or not self._channels[side].is_open:
            connection = connect_blocking(self.endpoints[side], f'{self.name}-{side}')
            channel = connection.channel()
            declare_topology_on(channel, side)
            channel.confirm_delivery()
            self._connections[side] = connection
            self._channels[side] = channel
        return self._channels[side]

    def publish_delay(self, side: str, note: Notification, ttl_ms: int,
                      headers: Optional[Dict[str, Any]] = None) -> None:
        with self._lock:
            channel = self._channel_for(side)
            properties = pika.BasicProperties(
                content_type='application/json',
                content_encoding='utf-8',
                delivery_mode=2,
                message_id=note.nid,
                expiration=str(max(1, int(ttl_ms))),
                headers=dict(headers or {}))
            channel.basic_publish(exchange='',
                                  routing_key=DELAY_QUEUE.format(side=side),
                                  body=note.to_json().encode('utf-8'),
                                  properties=properties)

    def close(self) -> None:
        for channel in self._channels.values():
            with _suppress():
                if channel.is_open:
                    channel.close()
        for connection in self._connections.values():
            with _suppress():
                if connection.is_open:
                    connection.close()
