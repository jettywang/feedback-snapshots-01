"""
End-to-end cutover guarantees exercised over real loopback TCP sockets.
"""
from twisted.internet import defer, error, protocol, reactor, task
from twisted.internet.endpoints import TCP4ClientEndpoint, connectProtocol
from twisted.trial import unittest

from egress_cutover.forwarder import (
    Egress,
    EgressRouter,
    ForwarderMetrics,
    ProxyServerFactory,
)
from egress_cutover.health import HealthMonitor


class Echo(protocol.Protocol):
    """Persistent echo used for long-lived sessions."""

    def dataReceived(self, data):
        self.transport.write(data)


class HalfCloseEcho(Echo):
    """Echoes then closes so a short proxied session drains completely."""

    def dataReceived(self, data):
        super().dataReceived(data)
        self.transport.loseConnection()


class CountingEchoFactory(protocol.ServerFactory):
    protocol = HalfCloseEcho

    def __init__(self):
        self.connections = 0

    def buildProtocol(self, addr):
        self.connections += 1
        return super().buildProtocol(addr)


class PersistentEchoFactory(CountingEchoFactory):
    protocol = Echo

    def __init__(self):
        super().__init__()
        self.live_protocols = []

    def buildProtocol(self, addr):
        proto = super().buildProtocol(addr)
        self.live_protocols.append(proto)
        return proto


class SilentFactory(protocol.ServerFactory):
    """Accepts the TCP handshake but never sends anything."""

    protocol = protocol.Protocol


class ClientRecorder(protocol.Protocol):
    def __init__(self):
        self.received = []
        self.data_deferred = defer.Deferred()
        self.closed_deferred = defer.Deferred()

    def dataReceived(self, data):
        self.received.append(data)
        if not self.data_deferred.called:
            self.data_deferred.callback(b"".join(self.received))

    def connectionLost(self, reason):
        if not self.closed_deferred.called:
            self.closed_deferred.callback(b"".join(self.received))


def wait_until(predicate, timeout=2.0, interval=0.01):
    """Poll until predicate() is truthy or the timeout elapses."""

    def check():
        if predicate():
            return defer.succeed(None)
        return task.deferLater(reactor, interval, check)

    d = check()

    def on_timeout(_):
        raise AssertionError("condition not met before timeout")

    timeout_call = reactor.callLater(timeout, d.cancel)
    d.addErrback(lambda failure: _handle_cancel(failure, on_timeout))
    d.addBoth(lambda result: (timeout_call.active() and timeout_call.cancel(), result)[1])
    return d


def _handle_cancel(failure, on_timeout):
    failure.trap(defer.CancelledError)
    return on_timeout(None)


class ForwarderHarness:
    """Starts egress servers and the forwarder on ephemeral loopback ports."""

    def __init__(self, old_persistent=False):
        # The "old" egress uses a persistent echo for the long-session cutover
        # test; otherwise both egresses half-close after each round trip so the
        # proxied sessions drain and the reactor stays clean.
        old_factory_cls = PersistentEchoFactory if old_persistent else CountingEchoFactory
        self.old_factory = old_factory_cls()
        self.new_factory = CountingEchoFactory()
        self.silent_factory = SilentFactory()
        self.old_port = None
        self.new_port = None
        self.silent_port = None
        self.listen_port = None
        self.router = None
        self.metrics = ForwarderMetrics()
        self.factory = None

    @defer.inlineCallbacks
    def start(self):
        self.old_port = yield reactor.listenTCP(
            0, self.old_factory, interface="127.0.0.1"
        )
        self.new_port = yield reactor.listenTCP(
            0, self.new_factory, interface="127.0.0.1"
        )
        self.silent_port = yield reactor.listenTCP(
            0, self.silent_factory, interface="127.0.0.1"
        )
        self.old_egress = Egress("old", "127.0.0.1", self.old_port.getHost().port)
        self.new_egress = Egress("new", "127.0.0.1", self.new_port.getHost().port)
        self.dead_egress = Egress(
            "dead", "127.0.0.1", self.silent_port.getHost().port
        )
        self.router = EgressRouter(
            [self.old_egress, self.new_egress], healthy={"old"}
        )
        self.factory = ProxyServerFactory(
            self.router, reactor, connect_timeout=2.0, metrics=self.metrics
        )
        self.listen_port = yield reactor.listenTCP(
            0, self.factory, interface="127.0.0.1"
        )

    @property
    def forwarder_address(self):
        return ("127.0.0.1", self.listen_port.getHost().port)

    @defer.inlineCallbacks
    def open_client(self):
        endpoint = TCP4ClientEndpoint(reactor, *self.forwarder_address)
        client = yield connectProtocol(endpoint, ClientRecorder())
        return client

    @defer.inlineCallbacks
    def echo_roundtrip(self, payload):
        client = yield self.open_client()
        client.transport.write(payload)
        result = yield client.data_deferred
        # Client initiates teardown once the echoed payload is observed.
        client.transport.loseConnection()
        return result

    def stop(self):
        for port in (
            self.old_port,
            self.new_port,
            self.silent_port,
            self.listen_port,
        ):
            if port is not None:
                port.stopListening()


class _CutoverBase(unittest.TestCase):
    persistent_long_session = False

    def setUp(self):
        self.harness = ForwarderHarness(
            old_persistent=self.persistent_long_session
        )
        return self.harness.start()

    def tearDown(self):
        self.harness.stop()


class CutoverTests(_CutoverBase):
    @defer.inlineCallbacks
    def test_new_request_uses_confirmed_healthy_egress(self):
        result = yield self.harness.echo_roundtrip(b"ping-1")
        self.assertEqual(result, b"ping-1")
        self.assertEqual(self.harness.old_factory.connections, 1)
        self.assertEqual(self.harness.new_factory.connections, 0)

    @defer.inlineCallbacks
    def test_late_connection_result_cannot_be_reassigned(self):
        # The healthy reference session must stay open, so serve it from a
        # persistent echo rather than the default self-closing one.
        self.harness.old_factory = PersistentEchoFactory()
        persistent_port = yield reactor.listenTCP(
            0, self.harness.old_factory, interface="127.0.0.1"
        )
        self.addCleanup(persistent_port.stopListening)
        old_egress = Egress("old", "127.0.0.1", persistent_port.getHost().port)
        self.harness.router.apply_preference([old_egress], healthy={"old"})

        # First prove per-request isolation of factories/connectors.
        seen = []

        def spying_build(addr):
            proto = ProxyServerFactory.buildProtocol(self.harness.factory, addr)
            seen.append(proto)
            return proto

        self.harness.factory.buildProtocol = spying_build
        try:
            healthy_client = yield self.harness.open_client()
        finally:
            del self.harness.factory.buildProtocol

        (healthy_request,) = seen
        self.assertIsNotNone(healthy_request._client_factory)
        self.assertIsNotNone(healthy_request._connector)
        self.assertIs(healthy_request._egress, old_egress)

        # Now point preference at a confirmed-healthy-but-unreachable address.
        # The forwarder trusts the health flag by contract, so it dials and the
        # real TCP failure comes back as a *late* result on that request only.
        unreachable = Egress("unreachable", "127.0.0.1", 1)
        self.harness.router.apply_preference([unreachable], healthy={"unreachable"})
        endpoint = TCP4ClientEndpoint(
            reactor, *self.harness.forwarder_address, timeout=2.0
        )
        doomed = ClientRecorder()
        try:
            yield connectProtocol(endpoint, doomed)
        except error.ConnectionDone:
            pass
        yield doomed.closed_deferred

        # The failed attempt is attributed to its own egress/request.
        self.assertEqual(self.harness.metrics.failures, 1)
        self.assertEqual(
            self.harness.metrics.failures_by_egress.get("unreachable"), 1
        )
        # The independently established healthy session is untouched.
        self.assertFalse(healthy_request._closed)
        self.assertIsNotNone(healthy_request._upstream)
        healthy_client.transport.loseConnection()
        yield healthy_client.closed_deferred
        for proto in list(self.harness.old_factory.live_protocols):
            if proto.transport.connected:
                proto.transport.loseConnection()

    @defer.inlineCallbacks
    def test_no_healthy_egress_refuses_without_dialling(self):
        self.harness.router.apply_preference(
            [self.harness.old_egress, self.harness.new_egress]
        )  # nothing healthy
        endpoint = TCP4ClientEndpoint(
            reactor, *self.harness.forwarder_address, timeout=2.0
        )
        client = ClientRecorder()
        try:
            yield connectProtocol(endpoint, client)
        except error.ConnectionDone:
            pass
        # The forwarder closes the accepted socket immediately.
        yield client.closed_deferred
        self.assertEqual(self.harness.metrics.refused_no_egress, 1)
        self.assertEqual(self.harness.old_factory.connections, 0)
        self.assertEqual(self.harness.new_factory.connections, 0)

    @defer.inlineCallbacks
    def test_persistent_old_failure_yields_zero_healthy_failures_and_low_p99(self):
        # Old segment is down; cut preference to the confirmed-healthy new one.
        self.harness.router.apply_preference(
            [self.harness.new_egress, self.harness.old_egress], healthy={"new"}
        )
        samples = 60
        for index in range(samples):
            payload = f"req-{index}".encode()
            result = yield self.harness.echo_roundtrip(payload)
            self.assertEqual(result, payload)

        self.assertEqual(self.harness.metrics.failures, 0)
        self.assertEqual(self.harness.metrics.successes, samples)
        self.assertEqual(self.harness.new_factory.connections, samples)
        self.assertEqual(self.harness.old_factory.connections, 0)
        p99 = self.harness.metrics.percentile(99)
        self.assertIsNotNone(p99)
        # Loopback connect latency must be far under the 90 ms budget.
        self.assertLess(p99, 90.0)

    def test_percentile_nearest_rank(self):
        metrics = ForwarderMetrics()
        for value in range(1, 11):  # 1..10 ms
            metrics.record_success(float(value))
        self.assertAlmostEqual(metrics.percentile(99), 9.91, places=2)
        self.assertEqual(metrics.percentile(50), 5.5)


class LongSessionCutoverTests(_CutoverBase):
    persistent_long_session = True

    @defer.inlineCallbacks
    def test_cutover_keeps_live_session_and_routes_new_requests_to_new_egress(self):
        # 1. Establish a long-lived session while "old" is the healthy egress.
        long_client = yield self.harness.open_client()
        long_client.transport.write(b"before-cutover")
        yield long_client.data_deferred
        self.assertEqual(b"".join(long_client.received), b"before-cutover")
        self.assertEqual(self.harness.old_factory.connections, 1)

        # 2. Preference flips to the healthy new segment, in the same process.
        self.harness.router.apply_preference(
            [self.harness.new_egress, self.harness.old_egress], healthy={"new"}
        )

        # 3. The long session keeps flowing over its original (old) connection.
        long_client.data_deferred = defer.Deferred()
        long_client.transport.write(b"after-cutover")
        yield long_client.data_deferred
        self.assertEqual(
            b"".join(long_client.received), b"before-cutoverafter-cutover"
        )
        # Old egress still serves exactly the one pre-existing session.
        self.assertEqual(self.harness.old_factory.connections, 1)

        # 4. A brand-new request is dialled out via the new healthy egress only.
        result = yield self.harness.echo_roundtrip(b"fresh")
        self.assertEqual(result, b"fresh")
        self.assertEqual(self.harness.new_factory.connections, 1)
        self.assertEqual(self.harness.old_factory.connections, 1)
        long_client.transport.loseConnection()
        yield long_client.closed_deferred
        yield wait_until(lambda: not long_client.transport.connected)
        # Drop the persistent upstream side so no selectable survives the test.
        for proto in list(self.harness.old_factory.live_protocols):
            if proto.transport.connected:
                proto.transport.loseConnection()


class HealthMonitorTests(unittest.TestCase):
    def setUp(self):
        self.harness = ForwarderHarness()
        return self.harness.start()

    def tearDown(self):
        self.monitor.stop()
        self.harness.stop()

    @defer.inlineCallbacks
    def test_monitor_discovers_and_revokes_health(self):
        self.harness.router.apply_preference(
            [self.harness.old_egress, self.harness.new_egress]
        )
        self.monitor = HealthMonitor(
            reactor, self.harness.router, interval=0.05, probe_timeout=1.0
        )
        self.monitor.start()
        yield wait_until(
            lambda: self.harness.router.healthy_names()
            == frozenset({"old", "new"})
        )
        # Stop the new egress; next sweep must mark it down while old stays up.
        self.harness.new_port.stopListening()
        yield wait_until(
            lambda: self.harness.router.healthy_names() == frozenset({"old"}),
            timeout=3.0,
        )
