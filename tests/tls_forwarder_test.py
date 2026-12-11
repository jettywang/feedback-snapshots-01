"""Regression test: shrinking a TLS forwarder's handshake quota must not
disturb established sessions, must keep slot accounting exact, and must not
make unrelated healthy ports wait for handshake capacity.
"""

import os

import eventlet
from eventlet import hubs
from eventlet.green import ssl

import tests
from examples.tls_forwarder import HandshakeQuota, TlsForwarder


CHUNK = 16384


def client_context():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def tls_client(addr):
    return client_context().wrap_socket(
        eventlet.connect(addr), server_hostname='tls-forwarder-test')


def p95(samples):
    assert samples
    ordered = sorted(samples)
    return ordered[max(0, int(len(ordered) * 0.95) - 1)]


def fd_count():
    try:
        return len(os.listdir('/proc/self/fd'))
    except OSError:
        return None


class EchoServer:
    def __init__(self):
        self.listener = eventlet.listen(('127.0.0.1', 0))
        self.address = self.listener.getsockname()
        self._greenthreads = [eventlet.spawn(self._serve)]

    def _serve(self):
        while True:
            conn, _ = self.listener.accept()
            self._greenthreads.append(eventlet.spawn(self._handle, conn))

    @staticmethod
    def _handle(conn):
        try:
            while True:
                data = conn.recv(65536)
                if not data:
                    break
                conn.sendall(data)
        except Exception:
            pass
        finally:
            conn.close()

    def close(self):
        self.listener.close()
        for gt in self._greenthreads:
            gt.kill()
        eventlet.sleep(0)


class TlsForwarderQuotaTest(tests.LimitedTestCase):
    TEST_TIMEOUT = 30

    def setUp(self):
        super().setUp()
        self.echo = EchoServer()
        self.forwarders = []
        self._serve_gts = []

    def tearDown(self):
        for fwd in self.forwarders:
            fwd.close()
        for gt in self._serve_gts:
            gt.kill()
        self.echo.close()
        eventlet.sleep(0)
        eventlet.sleep(0)
        super().tearDown()

    def make_forwarder(self, **kw):
        params = dict(handshake_limit=2, handshake_timeout=1.0,
                      queue_timeout=0.3)
        params.update(kw)
        fwd = TlsForwarder(
            ('127.0.0.1', 0), self.echo.address,
            tests.certificate_file, tests.private_key_file, **params)
        self.forwarders.append(fwd)
        self._serve_gts.append(eventlet.spawn(fwd.serve))
        return fwd

    def wait_for(self, predicate, timeout=5.0):
        with eventlet.Timeout(timeout):
            while not predicate():
                eventlet.sleep(0.01)

    def long_session(self, addr, stop, progress, index):
        """Ping-pong chunks until *stop* is set; returns bytes echoed."""
        conn = tls_client(addr)
        payload = os.urandom(CHUNK)
        echoed = 0
        try:
            while not stop.ready():
                conn.sendall(payload)
                received = b''
                while len(received) < CHUNK:
                    data = conn.recv(CHUNK)
                    assert data, 'session cut off mid-transfer'
                    received += data
                assert received == payload, 'echoed data corrupted'
                echoed += len(received)
                progress[index] = echoed
        finally:
            conn.close()
        return echoed

    def measure_latency(self, addr, samples):
        clock = hubs.get_hub().clock
        latencies = []
        for _ in range(samples):
            start = clock()
            conn = tls_client(addr)
            conn.sendall(b'ping')
            assert conn.recv(4) == b'ping'
            latencies.append(clock() - start)
            conn.close()
        return latencies

    def test_shrink_preserves_established_sessions(self):
        fwd_a = self.make_forwarder()
        fwd_b = self.make_forwarder()
        baseline_fds = fd_count()

        # Healthy-port latency baseline before any incident.
        baseline_p95 = p95(self.measure_latency(fwd_b.address, 10))

        # Two long TLS sessions, already handshaken, pumping both ways.
        stop = eventlet.Event()
        progress = [0, 0]
        sessions = [
            eventlet.spawn(self.long_session, fwd_a.address, stop, progress, i)
            for i in range(2)
        ]
        self.wait_for(lambda: fwd_a.handshakes_succeeded == 2)
        self.assertEqual(fwd_a.quota.inflight, 0)

        # Shrink port A's new-handshake quota while sessions transfer.
        fwd_a.quota.resize(1)
        self.assertEqual(fwd_a.quota.limit, 1)

        # A slow handshake arrives, occupies the single slot, then fails.
        slow = eventlet.connect(fwd_a.address)
        self.wait_for(lambda: fwd_a.quota.inflight == 1)

        # While port A is saturated, the untouched port must not wait.
        incident_p95 = p95(self.measure_latency(fwd_b.address, 10))
        self.assertEqual(fwd_b.queue_timeouts, 0)
        self.assertEqual(fwd_b.quota.inflight, 0)

        # A new handshake on port A finds no slot and is rejected; it does
        # not evict anyone.
        try:
            tls_client(fwd_a.address)
            rejected = None
        except Exception:
            rejected = True
        self.assertTrue(rejected, 'handshake should have been rejected while saturated')
        self.assertGreaterEqual(fwd_a.queue_timeouts, 1)

        # The slow handshake genuinely fails and frees exactly its slot.
        self.wait_for(lambda: fwd_a.handshakes_failed == 1)
        slow.close()
        self.assertEqual(fwd_a.quota.inflight, 0)

        # Old sessions kept pumping through the whole incident.
        self.assertGreater(progress[0], 0)
        self.assertGreater(progress[1], 0)
        mid = (progress[0], progress[1])
        eventlet.sleep(0.1)
        self.assertGreater(progress[0], mid[0])
        self.assertGreater(progress[1], mid[1])

        # With the failure accounted, a fresh handshake fits the new limit.
        conn = tls_client(fwd_a.address)
        conn.sendall(b'after')
        self.assertEqual(conn.recv(5), b'after')
        conn.close()

        # Old sessions finish completely and intact.
        stop.send(None)
        results = [gt.wait() for gt in sessions]
        self.assertTrue(all(r > 0 for r in results))

        # Occupancy kinds stay independent and exactly balanced.
        self.assertEqual(
            fwd_a.handshakes_started,
            fwd_a.handshakes_succeeded + fwd_a.handshakes_failed)
        self.assertEqual(fwd_a.handshakes_failed, 1)
        self.assertLessEqual(fwd_a.peak_inflight, 2)
        # Closing the old sessions released no phantom slots.
        self.assertEqual(fwd_a.quota.inflight, 0)
        eventlet.sleep(0.2)
        self.assertEqual(fwd_a.quota.inflight, 0)

        # Healthy port P95 grew by at most 20 ms.
        self.assertLessEqual(
            incident_p95 - baseline_p95, 0.020,
            'healthy port P95 regressed: %.4fs -> %.4fs' % (
                baseline_p95, incident_p95))

        # Extra file descriptors converge within two seconds.
        if baseline_fds is not None:
            clock = hubs.get_hub().clock
            deadline = clock() + 2.0
            while fd_count() > baseline_fds + 6:
                if clock() > deadline:
                    self.fail('fds did not converge: %d -> %d' % (
                        baseline_fds, fd_count()))
                eventlet.sleep(0.05)

    def test_quota_release_requires_held_slot(self):
        quota = HandshakeQuota(1)
        self.assertTrue(quota.acquire(timeout=0.01))
        self.assertFalse(quota.acquire(timeout=0.01))
        quota.release()
        with tests.assert_raises(RuntimeError):
            quota.release()
        quota.resize(0)
        self.assertFalse(quota.acquire(timeout=0.01))
        quota.resize(2)
        self.assertTrue(quota.acquire(timeout=0.01))
        quota.release()
        with tests.assert_raises(RuntimeError):
            quota.release()


if __name__ == '__main__':
    tests.main()
