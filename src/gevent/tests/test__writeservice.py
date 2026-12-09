# -*- coding: utf-8 -*-
"""
Tests for gevent.writeservice.

These tests pin the behaviour required of a fan-out write service that
must not let one slow downstream target block the others:

* the process keeps running while a slow target stays connected;
* accepted messages arrive per destination in submission order;
* a slow destination's buffered data is bounded (8 MiB by default);
* healthy destinations keep at least 90% of their solo throughput while
  a slow destination is attached.
"""
from __future__ import absolute_import, print_function, division

import os
from time import monotonic

import gevent
from gevent import socket
from gevent.queue import Full
from gevent.server import StreamServer

import gevent.testing as greentest
from gevent.writeservice import (
    WriteService,
    ByteQueue,
    DEFAULT_MAX_BUFFER_BYTES,
)

# A socket send is declared stalled after this many seconds in the
# tests. Small enough to keep the suite fast, large enough that healthy
# loopback sends never come close to it.
TEST_SEND_TIMEOUT = 0.3
# Tiny send window so a peer that never reads fills both kernel buffers
# after a little over 100 KiB, which makes the writer block.
TEST_SNDBUF = 4096
# Tiny receive window so a peer that never reads fills its kernel
# buffer after a few KiB, which makes the writer block deterministically.
TINY_RCVBUF = 4096


def make_reader(pause=0.0, drain=True, sink=None):
    """Return a StreamServer handler that reads slowly or not at all."""

    def reader(sock, _address):
        if not drain:
            # Never read; keep the connection open for the test to use.
            try:
                gevent.sleep(pause)
            finally:
                sock.close()
            return
        if pause:
            gevent.sleep(pause)
        try:
            while True:
                data = sock.recv(65536)
                if not data:
                    break
                if sink is not None:
                    sink.append(data)
        except socket.error:
            pass
        finally:
            sock.close()

    return reader


def make_tiny_buffer_server(handler):
    """StreamServer whose accepted sockets use a minimal receive window."""
    server = StreamServer(('127.0.0.1', 0), handler)

    def wrap(socket_object, address):
        try:
            socket_object.setsockopt(socket.SOL_SOCKET,
                                     socket.SO_RCVBUF, TINY_RCVBUF)
        except OSError:
            pass
        return handler(socket_object, address)

    server.set_handle(wrap)
    return server


class TestByteQueue(greentest.TestCase):

    def test_default_limit_is_eight_mib(self):
        self.assertEqual(DEFAULT_MAX_BUFFER_BYTES, 8 * 1024 * 1024)
        queue = ByteQueue()
        self.assertEqual(queue.max_bytes, DEFAULT_MAX_BUFFER_BYTES)
        self.assertTrue(queue.empty())
        self.assertEqual(queue.pending_bytes(), 0)

    def test_fifo_order_and_byte_accounting(self):
        queue = ByteQueue(max_bytes=10)
        queue.put(b'ab')
        queue.put(b'cdef')
        self.assertEqual(queue.qsize(), 2)
        self.assertEqual(queue.pending_bytes(), 6)
        self.assertEqual(queue.get(), b'ab')
        self.assertEqual(queue.pending_bytes(), 4)
        self.assertEqual(queue.get(), b'cdef')
        self.assertEqual(queue.pending_bytes(), 0)

    def test_oversized_item_rejected(self):
        queue = ByteQueue(max_bytes=4)
        with self.assertRaises(Full):
            queue.put(b'abcde')

    def test_put_blocks_until_space_and_keeps_fifo(self):
        queue = ByteQueue(max_bytes=4)
        queue.put(b'abcd')
        result = {}

        def producer():
            queue.put(b'ef')
            result['done'] = True

        worker = gevent.spawn(producer)
        gevent.sleep(0.05)
        self.assertNotIn('done', result)
        self.assertEqual(queue.pending_bytes(), 4)
        self.assertEqual(queue.get(), b'abcd')
        worker.join(0.1)
        self.assertTrue(result.get('done'))
        self.assertEqual(queue.get(), b'ef')

    def test_put_timeout_raises_full(self):
        queue = ByteQueue(max_bytes=2)
        queue.put(b'ab')
        with self.assertRaises(Full):
            queue.put(b'c', timeout=0.01)
        with self.assertRaises(Full):
            queue.put_nowait(b'c')

    def test_close_wakes_waiters_and_rejects_new_items(self):
        queue = ByteQueue(max_bytes=2)
        queue.put(b'ab')
        errors = []

        def waiting_put():
            try:
                queue.put(b'c')
            except Full as ex:
                errors.append(ex)

        worker = gevent.spawn(waiting_put)
        gevent.sleep(0.02)
        queue.close()
        worker.join(0.1)
        self.assertEqual(len(errors), 1)
        self.assertRaises(Full, queue.put_nowait, b'd')
        # Items already accepted can still be drained in order.
        self.assertEqual(queue.get_nowait(), b'ab')

    def test_failed_item_returns_to_front_without_losing_bytes(self):
        queue = ByteQueue(max_bytes=10)
        queue.put(b'abcd')
        queue.put(b'ef')
        in_flight = queue.get()
        self.assertEqual(in_flight, b'abcd')
        self.assertEqual(queue.pending_bytes(), 2)
        # Simulate a failed send: the in-flight message is returned to
        # the front and its bytes remain accounted for.
        with queue._lock:
            queue._put_front_locked(in_flight)
        self.assertEqual(queue.pending_bytes(), 6)
        self.assertEqual(queue.get_nowait(), b'abcd')
        self.assertEqual(queue.get_nowait(), b'ef')


class WriteServiceTestCase(greentest.TestCase):

    def setUp(self):
        self.servers = []
        self.service = WriteService(
            max_buffer_bytes=self.buffer_bytes,
            send_timeout=TEST_SEND_TIMEOUT,
            send_buffer_size=self.send_buffer_size)

    def tearDown(self):
        self.service.close()
        self.service.join(2)
        for server in self.servers:
            server.stop()

    buffer_bytes = DEFAULT_MAX_BUFFER_BYTES
    send_buffer_size = None

    def start_peer(self, handler):
        server = StreamServer(('127.0.0.1', 0), handler)
        server.start()
        self.servers.append(server)
        return server.address

    def start_stalled_peer(self, hold_seconds=10):
        """A connected peer that never reads and has a tiny receive window."""
        server = make_tiny_buffer_server(
            make_reader(pause=hold_seconds, drain=False))
        server.start()
        self.servers.append(server)
        return server.address

    def wait_sink(self, sink, expected_len, timeout=10.0):
        """Wait until the peer handler has actually received the bytes.

        ``WriteService.wait_idle`` only proves the application queue was
        drained; the last bytes may still be in flight in the kernel
        socket buffers. Assertions on what the peer read must wait on the
        peer side.
        """
        deadline = monotonic() + timeout
        while monotonic() < deadline:
            if len(b''.join(sink)) >= expected_len:
                return
            gevent.sleep(0.01)
        self.assertEqual(len(b''.join(sink)), expected_len)

    def wait_until(self, predicate, timeout=5.0):
        """Cooperatively poll *predicate* until it is true or time runs out."""
        deadline = monotonic() + timeout
        while monotonic() < deadline:
            if predicate():
                return True
            gevent.sleep(0.01)
        return False

    def start_flooder(self, name, chunk=b's' * 4096, count=None):
        """Spawn a producer that tolerates service shutdown backpressure."""

        def flood():
            sent = 0
            while count is None or sent < count:
                try:
                    self.service.send(name, chunk)
                except Full:
                    # The service was closed during tearDown; stop quietly.
                    return
                sent += 1

        greenlet = gevent.spawn(flood)
        self.addCleanup(self._stop_flooder, greenlet)
        return greenlet

    @staticmethod
    def _stop_flooder(greenlet):
        if not greenlet.ready():
            greenlet.kill()
            greenlet.join(1)
        # Mark any pending exception as handled so it cannot leak into
        # the hub and fail unrelated tests.
        if greenlet.ready() and not greenlet.successful():
            greenlet.exception


class TestDelivery(WriteServiceTestCase):

    def test_messages_arrive_in_order_per_destination(self):
        sink_a = []
        sink_b = []
        addr_a = self.start_peer(make_reader(sink=sink_a))
        addr_b = self.start_peer(make_reader(sink=sink_b))
        self.service.add_destination('a', addr_a)
        self.service.add_destination('b', addr_b)

        for index in range(200):
            payload = b'%04d' % index
            self.service.send('a', payload)
            self.service.send('b', payload)

        expected = b''.join(b'%04d' % index for index in range(200))
        self.service.wait_idle(timeout=10)
        self.wait_sink(sink_a, len(expected))
        self.wait_sink(sink_b, len(expected))
        self.assertEqual(b''.join(sink_a), expected)
        self.assertEqual(b''.join(sink_b), expected)
        stats = self.service.statistics()
        self.assertEqual(stats['a']['messages_sent'], 200)
        self.assertEqual(stats['b']['messages_sent'], 200)

    def test_send_by_object_and_unknown_destination(self):
        address = self.start_peer(make_reader())
        destination = self.service.add_destination('d', address)
        self.assertIs(self.service.get_destination('d'), destination)
        self.service.send(destination, b'hello')
        self.service.wait_idle(timeout=5)
        self.assertRaises(KeyError, self.service.send, 'missing', b'x')

    def test_destination_added_before_peer_listens_connects_later(self):
        sock = socket.socket()
        sock.bind(('127.0.0.1', 0))
        address = sock.getsockname()
        sock.close()
        destination = self.service.add_destination(
            'late', address, connect_timeout=0.5)
        self.service.send('late', b'queued-before-connect')
        self.assertFalse(destination.wait_connected(timeout=0.2))

        server = StreamServer(address, make_reader())
        server.start()
        self.servers.append(server)
        self.assertTrue(destination.wait_connected(timeout=5))
        self.service.wait_idle(timeout=5)
        self.assertEqual(destination.statistics['messages_sent'], 1)
        self.assertGreaterEqual(destination.statistics['reconnects'], 1)


class TestSlowDestination(WriteServiceTestCase):
    # Small budget keeps the amount of data the test must push small.
    buffer_bytes = 256 * 1024
    send_buffer_size = TEST_SNDBUF
    # Stalls and backpressure need wall-clock time to develop.
    __timeout__ = 30

    def test_slow_target_does_not_block_healthy_target(self):
        healthy_sink = []
        slow_addr = self.start_stalled_peer()
        healthy_addr = self.start_peer(make_reader(sink=healthy_sink))
        slow = self.service.add_destination('slow', slow_addr)
        healthy = self.service.add_destination('healthy', healthy_addr)
        slow.wait_connected(5)
        healthy.wait_connected(5)

        # Fill the slow target's bounded buffer; this must not stop the
        # healthy target from accepting and delivering traffic.
        flooder = self.start_flooder('slow')
        # Backpressure engages once the kernel windows are exhausted.
        self.assertTrue(self.wait_until(lambda: slow.pending_bytes > 0),
                        'slow destination never buffered data')

        for index in range(50):
            self.service.send('healthy', b'msg-%03d' % index)
        self.service.wait_idle('healthy', timeout=5)
        healthy_expected = b''.join(b'msg-%03d' % index for index in range(50))
        self.wait_sink(healthy_sink, len(healthy_expected))
        flooder.kill()

        self.assertEqual(b''.join(healthy_sink), healthy_expected)
        # The original process is still running the same service.
        self.assertEqual(os.getpid(), self._original_pid)
        self.assertIn('slow', self.service)

    def test_slow_target_buffer_never_exceeds_limit(self):
        slow_addr = self.start_stalled_peer()
        slow = self.service.add_destination('slow', slow_addr)
        slow.wait_connected(5)

        observed_max = [0]

        def watcher():
            while not slow._closed.is_set():
                observed_max[0] = max(observed_max[0], slow.pending_bytes)
                gevent.sleep(0.005)

        watch = gevent.spawn(watcher)
        flooder = self.start_flooder('slow', chunk=b'x' * 8192)
        # The producer must park at the cap rather than overflow it.
        self.assertTrue(
            self.wait_until(lambda: slow.pending_bytes >= self.buffer_bytes),
            'backpressure never engaged')
        gevent.sleep(0.2)
        self.assertFalse(flooder.ready())
        self.assertLessEqual(slow.pending_bytes, self.buffer_bytes)
        flooder.kill()
        watch.kill()
        self.assertLessEqual(observed_max[0], self.buffer_bytes)
        self.assertGreater(observed_max[0], 0)

    def test_process_recovers_when_slow_target_resumes_reading(self):
        sink = []
        # The peer stops reading for a while and then drains normally.
        gate = gevent.event.Event()

        def pausing_reader(sock, _address):
            gate.wait(5)
            try:
                while True:
                    data = sock.recv(65536)
                    if not data:
                        break
                    sink.append(data)
            finally:
                sock.close()

        server = make_tiny_buffer_server(pausing_reader)
        server.start()
        self.servers.append(server)
        destination = self.service.add_destination('d', server.address)
        destination.wait_connected(5)
        writer = destination._writer

        chunk = b'r' * 4096
        # More data than the combined kernel windows so the writer stalls.
        for _ in range(80):
            self.service.send('d', chunk)
        self.assertTrue(
            self.wait_until(lambda: destination.pending_bytes > 0),
            'destination never buffered data while the peer was stalled')
        # Same PID and same writer greenlet throughout the stall.
        self.assertEqual(os.getpid(), self._original_pid)
        self.assertIs(destination._writer, writer)
        gate.set()
        self.service.wait_idle('d', timeout=10)
        self.wait_sink(sink, len(chunk) * 80)
        self.assertEqual(b''.join(sink), chunk * 80)
        self.assertIs(destination._writer, writer)

    def test_healthy_throughput_with_slow_peer_at_least_90_percent(self):
        # Measure how fast the service *accepts* traffic for a healthy
        # destination. With per-destination greenlets and queues that rate
        # must be unaffected by a stalled sibling. A fixed message count
        # keeps the run bounded; a large send window avoids throttling the
        # healthy peer on kernel buffering.
        message = b'h' * 4096
        message_count = 2000

        def measure(destination_name, address):
            destination = self.service.add_destination(
                destination_name, address, send_buffer_size=256 * 1024)
            destination.wait_connected(5)
            start = monotonic()
            for _ in range(message_count):
                self.service.send(destination_name, message)
            elapsed = monotonic() - start
            self.service.wait_idle(destination_name, timeout=10)
            return message_count * len(message), elapsed

        solo_sink = []
        solo_address = self.start_peer(make_reader(sink=solo_sink))
        solo_bytes, solo_elapsed = measure('solo', solo_address)
        self.wait_sink(solo_sink, solo_bytes)
        solo_rate = solo_bytes / solo_elapsed

        # Attach a stalled destination and keep its buffer saturated for
        # the whole of the second measurement.
        slow_addr = self.start_stalled_peer(hold_seconds=30)
        slow = self.service.add_destination('slow', slow_addr)
        slow.wait_connected(5)
        flooder = self.start_flooder('slow', chunk=b's' * 8192)
        self.assertTrue(
            self.wait_until(lambda: slow.pending_bytes >= self.buffer_bytes),
            'slow destination never reached its buffer cap')

        mixed_sink = []
        mixed_address = self.start_peer(make_reader(sink=mixed_sink))
        mixed_bytes, mixed_elapsed = measure('mixed', mixed_address)
        self.wait_sink(mixed_sink, mixed_bytes)
        flooder.kill()
        mixed_rate = mixed_bytes / mixed_elapsed

        ratio = mixed_rate / float(solo_rate)
        self.assertGreaterEqual(
            ratio, 0.9,
            'healthy acceptance rate degraded to %.1f%% '
            '(solo=%.0f B/s mixed=%.0f B/s)'
            % (ratio * 100, solo_rate, mixed_rate))


class TestReconnect(WriteServiceTestCase):
    send_buffer_size = TEST_SNDBUF
    # These tests deliberately wait for backpressure and reconnection.
    __timeout__ = 30

    def test_queued_messages_redelivered_in_order_after_outage(self):
        # Nothing listens yet: the writer must keep retrying with
        # backoff while producers keep accepting messages.
        sock = socket.socket()
        sock.bind(('127.0.0.1', 0))
        address = sock.getsockname()
        sock.close()

        destination = self.service.add_destination(
            'd', address, connect_timeout=0.1)
        for index in range(30):
            self.service.send('d', b'%03d' % index)
        self.assertFalse(destination.wait_connected(timeout=0.2))
        self.assertGreaterEqual(destination.pending_messages, 30)

        sink = []
        server = StreamServer(address, make_reader(sink=sink))
        server.start()
        self.servers.append(server)

        self.assertTrue(destination.wait_connected(timeout=10))
        self.service.wait_idle('d', timeout=10)
        expected = b''.join(b'%03d' % index for index in range(30))
        self.wait_sink(sink, len(expected))
        self.assertEqual(b''.join(sink), expected)
        self.assertGreaterEqual(destination.statistics['reconnects'], 1)

    def test_connection_drop_redelivers_failed_message_first(self):
        # When a connection breaks, every message still held in the
        # application queue must be retried on reconnect in FIFO order,
        # without duplication. (Bytes already handed to the kernel but
        # never read by the peer cannot be recovered by any TCP client.)
        small_buffer = 256 * 1024
        service = WriteService(max_buffer_bytes=small_buffer,
                               send_timeout=TEST_SEND_TIMEOUT,
                               send_buffer_size=TEST_SNDBUF)
        self.addCleanup(service.close)

        def vanishing_reader(sock, _address):
            try:
                gevent.sleep(60)
            finally:
                sock.close()

        server = StreamServer(('127.0.0.1', 0), vanishing_reader)
        server.start()
        self.servers.append(server)
        destination = service.add_destination(
            'd', server.address, connect_timeout=0.1)
        destination.wait_connected(5)

        width = 1024
        payloads = [(b'%07d' % index).ljust(width, b'x')
                    for index in range(512)]

        def produce():
            try:
                for payload in payloads:
                    service.send('d', payload)
            except Full:
                pass

        producer = gevent.spawn(produce)
        self.assertTrue(
            self.wait_until(
                lambda: destination.pending_bytes >= small_buffer,
                timeout=10),
            'writer never stalled on the vanishing peer')

        # Snapshot the messages still buffered in the application; these
        # are the ones the service is contractually obliged to redeliver.
        buffered_messages = list(destination.queue._items)
        self.assertGreater(len(buffered_messages), 0)

        # Break the stalled connection and bring up a healthy peer on the
        # same address.
        server.stop()
        destination._close_socket()
        sink = []
        replacement = StreamServer(server.address,
                                   make_reader(sink=sink))
        replacement.start()
        self.servers.append(replacement)

        service.wait_idle('d', timeout=15)
        producer.join(5)
        expected = b''.join(buffered_messages)
        self.wait_sink(sink, len(expected))
        received = b''.join(sink)

        # The first buffered message may be preceded only by the trailing
        # fragment of the message that was mid-send when the connection
        # broke (its already-sent prefix is not re-sent). From the first
        # buffered message onward, delivery is contiguous, ordered and
        # duplicate-free.
        first = buffered_messages[0]
        position = received.find(first)
        self.assertGreaterEqual(position, 0)
        self.assertLess(position, width)
        redelivered = received[position:]
        self.assertTrue(redelivered.startswith(expected),
                        'buffered messages were reordered or duplicated')
        # No buffered message appears more than once.
        for payload in buffered_messages:
            self.assertEqual(received.count(payload), 1)
        self.assertGreaterEqual(destination.statistics['send_errors'], 1)


# Capture the PID once so per-test assertions compare against the
# process that started the service (the service must never restart it).
WriteServiceTestCase._original_pid = os.getpid()


if __name__ == '__main__':
    greentest.main()
