"""
A cooperative fan-out write service that isolates slow destinations.

This module solves the classic head-of-line blocking problem of a
single writer greenlet that calls :meth:`socket.socket.sendall` against
several downstream targets in turn. When one target stops reading, the
blocking ``sendall`` parks that greenlet inside the hub, and the single
writer can no longer make progress on the other, healthy targets; every
destination then slows down at the same time.

The :class:`WriteService` gives each destination its own writer
greenlet and its own bounded byte queue. Accepted messages are only
ever touched by the destination they belong to:

* a destination that stops reading blocks *its* writer greenlet and
  only applies backpressure to producers sending to *that*
  destination;
* healthy destinations keep draining their queues at full speed, so
  their throughput is independent of the slow one;
* each queue is bounded (8 MiB by default), so an unreadable target
  cannot grow memory without limit;
* messages are dequeued in FIFO order and re-queued at the front when
  a broken connection has to be re-established, so each destination
  sees the accepted messages in the order they were submitted;
* the service never exits or restarts the process while a slow
  destination is still connected. The original process keeps running
  and recovers on its own once the target reads again.

.. versionadded:: 26.9.1
"""
from __future__ import absolute_import, print_function, division

from collections import deque
from time import monotonic

import gevent
from gevent import socket
from gevent.event import Event
from gevent.greenlet import Greenlet
from gevent.lock import RLock, Semaphore
from gevent.queue import Full, Empty

__all__ = [
    'WriteService',
    'Destination',
    'ByteQueue',
    'Full',
]

#: Default upper bound for the bytes waiting for one destination.
DEFAULT_MAX_BUFFER_BYTES = 8 * 1024 * 1024


class _Condition(object):
    """
    A small condition variable built from gevent's own locks.

    Waiting greenlets park on individual semaphores, so notifying them
    only schedules the intended waiters; a slow destination cannot
    interfere with another destination's notifications.
    """
    __slots__ = ('_lock', '_waiters')

    def __init__(self, lock):
        self._lock = lock
        self._waiters = deque()

    def __enter__(self):
        self._lock.acquire()
        return self

    def __exit__(self, *args):
        self._lock.release()

    def wait(self, timeout=None):
        waiter = Semaphore(0)
        self._waiters.append(waiter)
        # Release the lock while parked and re-acquire it on wake-up,
        # exactly like threading.Condition.wait().
        self._lock.release()
        try:
            return waiter.acquire(timeout=timeout)
        finally:
            self._lock.acquire()

    def notify(self, count=1):
        while count > 0 and self._waiters:
            self._waiters.popleft().release()
            count -= 1

    def notify_all(self):
        self.notify(len(self._waiters))


class ByteQueue(object):
    """
    A FIFO queue bounded by the total size in bytes of its items.

    Every item is a bytes-like object. Producers block when adding an
    item would make the queued byte count exceed *max_bytes* and are
    woken as the single consumer drains the queue. A single item larger
    than *max_bytes* cannot be accepted (it could never make progress).
    """
    __slots__ = ('max_bytes', '_bytes', '_items', '_lock', '_not_empty',
                 '_not_full', '_finished')

    def __init__(self, max_bytes=DEFAULT_MAX_BUFFER_BYTES):
        if max_bytes <= 0:
            raise ValueError('max_bytes must be positive')
        self.max_bytes = max_bytes
        self._bytes = 0
        self._items = deque()
        self._finished = False
        self._lock = RLock()
        self._not_empty = _Condition(self._lock)
        self._not_full = _Condition(self._lock)

    def qsize(self):
        return len(self._items)

    def pending_bytes(self):
        return self._bytes

    def empty(self):
        return not self._items

    def full(self):
        return self._bytes >= self.max_bytes

    @property
    def closed(self):
        return self._finished

    def put(self, item, block=True, timeout=None):
        """Queue *item*, blocking while the byte budget is exhausted."""
        size = len(item)
        if size > self.max_bytes:
            raise Full(
                'item of %d bytes exceeds the queue limit of %d bytes'
                % (size, self.max_bytes))
        with self._lock:
            if self._finished:
                raise Full('queue is closed')
            if not block:
                if self._bytes + size > self.max_bytes:
                    raise Full()
            elif timeout is None:
                while self._bytes + size > self.max_bytes:
                    if self._finished:
                        raise Full('queue is closed')
                    self._not_full.wait()
            else:
                if timeout < 0:
                    raise ValueError("'timeout' must be a non-negative number")
                deadline = monotonic() + timeout
                while self._bytes + size > self.max_bytes:
                    if self._finished:
                        raise Full('queue is closed')
                    remaining = deadline - monotonic()
                    if remaining <= 0.0:
                        raise Full()
                    self._not_full.wait(remaining)
            self._items.append(item)
            self._bytes += size
            self._not_empty.notify()

    def put_nowait(self, item):
        self.put(item, block=False)

    def get_nowait(self):
        return self.get(block=False)

    def get(self, block=True, timeout=None):
        with self._lock:
            if not block:
                if not self._items:
                    raise Empty()
            elif timeout is None:
                while not self._items:
                    if self._finished:
                        raise Empty()
                    self._not_empty.wait()
            else:
                if timeout < 0:
                    raise ValueError("'timeout' must be a non-negative number")
                deadline = monotonic() + timeout
                while not self._items:
                    if self._finished:
                        raise Empty()
                    remaining = deadline - monotonic()
                    if remaining <= 0.0:
                        raise Empty()
                    self._not_empty.wait(remaining)
            item = self._items.popleft()
            self._bytes -= len(item)
            self._not_full.notify_all()
            return item

    def get_until_closed(self):
        """
        Block for the next item until the queue is both closed and
        drained. Returns ``None`` only at end of life, so a writer using
        this never dies merely because the queue is momentarily empty.
        """
        with self._lock:
            while not self._items:
                if self._finished:
                    return None
                self._not_empty.wait()
            item = self._items.popleft()
            self._bytes -= len(item)
            self._not_full.notify_all()
            return item

    def _put_front_locked(self, item):
        # Return a message whose send failed so that ordering is
        # preserved; get() already removed its byte budget.
        self._items.appendleft(item)
        self._bytes += len(item)
        self._not_empty.notify()

    def close(self):
        """Stop accepting new items; queued items can still be drained."""
        with self._lock:
            self._finished = True
            self._not_full.notify_all()
            self._not_empty.notify_all()


class Destination(object):
    """
    One downstream TCP target with a dedicated writer greenlet.

    Do not create these directly; use :meth:`WriteService.add_destination`.
    """
    #: Seconds between reconnection attempts, capped at max_reconnect_delay.
    min_reconnect_delay = 0.05
    max_reconnect_delay = 30.0
    #: Upper bound for a single send before the target is declared stuck.
    send_timeout = 30.0

    def __init__(self, name, address, max_buffer_bytes,
                 connect_timeout=5.0, send_timeout=None,
                 send_buffer_size=None):
        self.name = name
        self.address = address
        self.connect_timeout = connect_timeout
        if send_timeout is None:
            send_timeout = self.send_timeout
        self.send_timeout = send_timeout
        self.send_buffer_size = send_buffer_size
        self.queue = ByteQueue(max_buffer_bytes)
        self._sock = None
        self._writer = None
        self._closed = Event()
        self._connected = Event()
        self.statistics = {
            'messages_sent': 0,
            'bytes_sent': 0,
            'reconnects': 0,
            'send_errors': 0,
        }

    # -- introspection --------------------------------------------------

    @property
    def pending_bytes(self):
        return self.queue.pending_bytes()

    @property
    def pending_messages(self):
        return self.queue.qsize()

    @property
    def connected(self):
        return self._connected.is_set()

    def wait_connected(self, timeout=None):
        """Block until the first usable connection is established."""
        return self._connected.wait(timeout)

    # -- lifecycle ------------------------------------------------------

    def start(self):
        if self._writer is None:
            self._writer = Greenlet(self._run)
            self._writer.name = 'WriteService-writer-%s' % (self.name,)
            self._writer.start()

    def close(self):
        if self._closed.is_set():
            return
        self._closed.set()
        self.queue.close()
        self._close_socket()

    def join(self, timeout=None):
        if self._writer is not None:
            self._writer.join(timeout)

    # -- writer greenlet ------------------------------------------------

    def _run(self):
        reconnect_delay = self.min_reconnect_delay
        while True:
            sock = self._connect()
            if sock is None:
                if self._closed.wait(reconnect_delay):
                    return
                reconnect_delay = min(reconnect_delay * 2,
                                      self.max_reconnect_delay)
                continue
            reconnect_delay = self.min_reconnect_delay
            self._sock = sock
            self._connected.set()
            try:
                if self._pump(sock):
                    return
            finally:
                self._connected.clear()
                self._close_socket()
            if self._closed.is_set():
                return
            # The connection broke. The message being sent was put back
            # at the front of the queue, so it is retried first.
            self.statistics['send_errors'] += 1

    def _connect(self):
        try:
            sock = socket.create_connection(self.address,
                                            timeout=self.connect_timeout)
        except OSError:
            return None
        # Individual sends must cooperate (and eventually give up)
        # instead of parking this greenlet forever.
        sock.settimeout(self.send_timeout)
        if self.send_buffer_size is not None:
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF,
                                self.send_buffer_size)
            except OSError:
                pass
        self.statistics['reconnects'] += 1
        return sock

    def _pump(self, sock):
        """Return True when the destination has been shut down."""
        while True:
            item = self.queue.get_until_closed()
            if item is None:
                return True
            offset = 0
            try:
                while offset < len(item):
                    # Track the offset explicitly. socket.sendall would
                    # hide how much was written before a timeout, which
                    # would make a reconnect re-send acknowledged bytes.
                    view = memoryview(item)[offset:]
                    offset += sock.send(view)
            except OSError:
                self._handle_send_error(item[offset:])
                return self._closed.is_set()
            self.statistics['messages_sent'] += 1
            self.statistics['bytes_sent'] += len(item)

    def _handle_send_error(self, item):
        # Preserve ordering: the failed message goes back before the
        # messages that were queued behind it.
        with self.queue._lock:
            if not self.queue._finished:
                self.queue._put_front_locked(item)
        self._close_socket()

    def _close_socket(self):
        sock = self._sock
        self._sock = None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


class WriteService(object):
    """
    Fan out byte messages to several TCP destinations without head-of-line
    blocking.

    A message submitted through :meth:`send` (or :meth:`send_nowait`) is
    buffered in the chosen destination's own :class:`ByteQueue` and sent
    by that destination's own writer greenlet. Each destination is
    therefore isolated: a slow target can only block its own producers
    and never the writers serving healthy targets.

    :param max_buffer_bytes: per-destination cap for buffered, not yet
        sent bytes. Defaults to 8 MiB.
    :param send_timeout: per-send timeout applied to destination
        sockets; a target whose socket cannot accept data for this long
        is treated as stalled and reconnected. Defaults to 30 seconds.
    :param send_buffer_size: optional ``SO_SNDBUF`` value for
        destination sockets. When unset the operating system default is
        used.
    """

    def __init__(self, max_buffer_bytes=DEFAULT_MAX_BUFFER_BYTES,
                 send_timeout=None, send_buffer_size=None):
        self.max_buffer_bytes = max_buffer_bytes
        self.send_timeout = send_timeout
        self.send_buffer_size = send_buffer_size
        self._destinations = {}
        self._lock = RLock()
        self._closed = False

    # -- destination management -----------------------------------------

    def add_destination(self, name, address, connect_timeout=5.0,
                        send_timeout=None, send_buffer_size=None):
        """
        Register a destination.

        *address* is a ``(host, port)`` tuple. The destination starts
        connecting immediately; the writer keeps retrying until the
        target is reachable, so registering it before the peer listens
        is safe.
        """
        with self._lock:
            if self._closed:
                raise RuntimeError('WriteService is closed')
            existing = self._destinations.get(name)
            if existing is not None:
                return existing
            if send_timeout is None:
                send_timeout = self.send_timeout
            if send_buffer_size is None:
                send_buffer_size = self.send_buffer_size
            destination = Destination(
                name, address, self.max_buffer_bytes,
                connect_timeout=connect_timeout,
                send_timeout=send_timeout,
                send_buffer_size=send_buffer_size)
            self._destinations[name] = destination
            destination.start()
            return destination

    def get_destination(self, name):
        return self._destinations.get(name)

    def destinations(self):
        with self._lock:
            return list(self._destinations.values())

    # -- sending --------------------------------------------------------

    def send(self, destination, message, timeout=None):
        """
        Buffer *message* (a bytes-like object) for *destination*.

        Blocks while that destination's buffer is full. Returns when the
        message has been accepted; ordering per destination is
        preserved. Raises :class:`gevent.queue.Full` on timeout or if the
        service was closed, and :class:`KeyError` for an unknown
        destination.
        """
        target = self._resolve(destination)
        target.queue.put(bytes(message), block=True, timeout=timeout)

    def send_nowait(self, destination, message):
        target = self._resolve(destination)
        target.queue.put_nowait(bytes(message))

    def _resolve(self, destination):
        if isinstance(destination, Destination):
            return destination
        target = self._destinations.get(destination)
        if target is None:
            raise KeyError(destination)
        return target

    # -- shutdown / introspection ---------------------------------------

    def close(self):
        """Stop every writer and close their sockets."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            destinations = list(self._destinations.values())
        for destination in destinations:
            destination.close()

    def join(self, timeout=None):
        """Wait for all writer greenlets to finish."""
        for destination in self.destinations():
            destination.join(timeout)

    def statistics(self):
        return {
            name: dict(destination.statistics)
            for name, destination in self._destinations.items()
        }

    def pending_bytes(self, destination):
        return self._resolve(destination).pending_bytes

    def wait_idle(self, destination=None, timeout=10.0):
        """
        Wait until the given destination (or every destination) has
        drained its queue.
        """
        deadline = monotonic() + timeout
        targets = ([self._resolve(destination)] if destination is not None
                   else self.destinations())
        for target in targets:
            while target.pending_bytes:
                if monotonic() >= deadline:
                    raise TimeoutError(
                        'timed out waiting for destination to drain')
                gevent.sleep(0.005)

    def __contains__(self, name):
        return name in self._destinations

    def __len__(self):
        return len(self._destinations)
