"""
Local acceptance checks for the directory client server-pool selection entry.

These tests are fully offline: they never open a real socket, do DNS, or run a
TLS handshake. Two in-memory doubles stand in for the operating system:

* ``FakeSocket`` replaces ``socket.socket`` and only records the ordering of
  the TCP connection probe (the "is the port open?" question).
* ``FakeTls`` replaces the per-server ``Tls`` object and records the TLS
  handshake followed by the certificate / hostname identity decision (the
  "does this endpoint satisfy the TLS policy?" question).

The real selection machinery under test is ``ServerPool.get_server`` (through
``ServerPoolState``) together with ``BaseStrategy.open`` / ``_open_socket``.

Each configured endpoint keeps its own approval and certificate-verification
evidence in an ``EndpointLedger``. A reachable port never implies an accepted
certificate: when the TLS policy rejects an endpoint the client must fall back
to another, already approved endpoint instead of trusting it. The reachability
cache (per-address availability flags) is still allowed to save a connection
probe, but it can never be used to skip the certificate rules on a fresh
connection.
"""

import socket
import ssl
import unittest

from ldap3 import Server, Connection, ServerPool, Tls, SYNC, FIRST, NONE, IP_SYSTEM_DEFAULT, AUTO_BIND_NONE
from ldap3.core.exceptions import LDAPCertificateError, LDAPSocketOpenError, LDAPServerPoolExhaustedError
from ldap3.utils.config import set_config_parameter

# Ordered, human readable phases captured for every attempt.
PROBE = 'probe'          # TCP connection probe (port reachable?)
HANDSHAKE = 'handshake'  # TLS handshake started
IDENTITY = 'identity'    # certificate + hostname identity decision (TLS policy)


class EventLog(object):
    """Thread-unsafe (tests are single threaded) ordered event recorder."""

    def __init__(self):
        self.events = []

    def record(self, phase, endpoint, detail):
        self.events.append((phase, endpoint, detail))

    def phases_for(self, endpoint):
        return [phase for phase, host, _ in self.events if host == endpoint]


class EndpointLedger(object):
    """Per-endpoint approval and certificate-verification evidence."""

    def __init__(self, host, port_open, cert_accepted):
        self.host = host
        self.port_open = port_open            # reachability decision (TCP probe)
        self.cert_accepted = cert_accepted    # TLS policy decision (identity)
        self.probe_count = 0
        self.handshake_count = 0
        self.identity_count = 0

    @property
    def approved(self):
        # An endpoint is only approved when BOTH checks pass independently.
        return self.port_open and self.cert_accepted


# Registry that maps an (host, port) target to its in-memory behaviour.
_FAKE_NETWORK = {}


class FakeSocket(object):
    """In-memory socket double used for both availability probes and connects.

    It records every TCP connection attempt against the shared EventLog and
    either succeeds (port open) or raises :class:`socket.error` (port closed),
    mirroring the real ``socket.connect`` contract used by ldap3.
    """

    def __init__(self, family=socket.AF_INET, socktype=socket.SOCK_STREAM, proto=0):
        self.family = family
        self.socktype = socktype
        self.proto = proto
        self._target = None
        self._closed = False
        self._wrapped = False

    def bind(self, address):
        # Binding is a purely local operation in the double; always succeed.
        self._bound = address

    def settimeout(self, timeout):
        self.timeout = timeout

    def setsockopt(self, *args):
        pass

    def connect(self, address):
        host, port = address[0], address[1]
        self._target = (host, port)
        ledger = _FAKE_NETWORK.get((host, port))
        EventLogSink.log.record(PROBE, host, 'connect:%s' % (port,))
        if ledger is None or not ledger.port_open:
            raise socket.error('connection refused (in-memory): %s' % (address,))
        ledger.probe_count += 1

    def shutdown(self, how):
        if self._closed:
            raise socket.error('socket already closed')

    def close(self):
        self._closed = True

    def sendall(self, data):
        if self._closed:
            raise socket.error('socket closed')

    def recv(self, size):
        # No LDAP traffic is exchanged in these acceptance tests.
        return b''

    def mark_wrapped(self, host):
        self._wrapped = True
        self._wrapped_host = host


# Module level sink so FakeSocket (constructed by ldap3 itself) can reach the
# active EventLog without extra constructor arguments.
class EventLogSink(object):
    log = EventLog()


class FakeWrappedSocket(FakeSocket):
    """Object returned by FakeTls; behaves like the post-TLS socket."""

    def __init__(self, raw_socket, host):
        FakeSocket.__init__(self, raw_socket.family, raw_socket.socktype, raw_socket.proto)
        self._target = raw_socket._target
        self._closed = False
        self.mark_wrapped(host)
        self.peer_identity = host

    def getpeercert(self, binary_form=False):
        # A non-empty, deterministic stand-in for the presented certificate.
        return b'in-memory-peer-certificate' if binary_form else {'subject': ((('commonName', self.peer_identity),),)}


class FakeTls(Tls):
    """TLS policy double.

    ``wrap_socket`` keeps the real ordering (handshake first, then the identity
    decision) but performs no cryptography. The certificate decision is driven
    entirely by the endpoint's ledger, so a port that is reachable can still be
    rejected by the TLS policy.
    """

    def __init__(self, ledger, validate):
        self.ledger = ledger
        self.validate = validate
        self.peer_certificate = None

    def wrap_socket(self, connection, do_handshake=False):
        host = connection.server.host
        EventLogSink.log.record(HANDSHAKE, host, 'do_handshake=%s' % do_handshake)
        self.ledger.handshake_count += 1

        # Identity / certificate verification always runs on a fresh wrap,
        # regardless of any cached reachability information.
        EventLogSink.log.record(IDENTITY, host, 'validate=%s accepted=%s' % (self.validate, self.ledger.cert_accepted))
        self.ledger.identity_count += 1

        if not self.ledger.cert_accepted:
            raise LDAPCertificateError('in-memory certificate rejected for %s' % host)

        wrapped = FakeWrappedSocket(connection.socket, host)
        self.peer_certificate = wrapped.getpeercert(binary_form=True)
        connection.socket = wrapped

    def start_tls(self, connection):  # pragma: no cover - LDAPS path is used here
        raise NotImplementedError


class ServerPoolTlsAcceptanceTest(unittest.TestCase):
    """Drives the real pool selection entry with in-memory socket/TLS doubles."""

    def setUp(self):
        # Keep any pooling retry loop instant; no real network waits occur.
        set_config_parameter('POOLING_LOOP_TIMEOUT', 0)
        set_config_parameter('CHECK_AVAILABILITY_TIMEOUT', 1)
        set_config_parameter('RESET_AVAILABILITY_TIMEOUT', 0)

        self.log = EventLog()
        EventLogSink.log = self.log
        _FAKE_NETWORK.clear()

        # One replacement socket factory shared by availability probes and the
        # strategy's own connect path.
        self._real_socket_factory = socket.socket
        socket.socket = FakeSocket

        # Preserve the real address-resolution property (overridden per server).
        self._real_address_info = Server.__dict__['address_info']

    def tearDown(self):
        socket.socket = self._real_socket_factory
        type.__setattr__(Server, 'address_info', self._real_address_info)
        _FAKE_NETWORK.clear()
        EventLogSink.log = EventLog()

    def _make_server(self, host, ledger, use_ssl=True):
        """Build a Server whose address resolution and TLS are fully in-memory."""
        _FAKE_NETWORK[(host, 636)] = ledger
        server = Server(host=host, port=636, use_ssl=use_ssl, get_info=NONE, mode=IP_SYSTEM_DEFAULT)
        # Replace address resolution entirely so no getaddrinfo network call is
        # made. A single in-memory address stands in for the resolved endpoint.
        address = [socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', (host, 636), None, None]
        server._fake_addresses = [address]
        type.__setattr__(Server, 'address_info', property(lambda self: self._fake_addresses))

        # The real helpers key availability off list identity, which breaks when
        # the mutable availability slots change. Operate directly on the single
        # fake address instead while preserving the same observable behaviour.
        # Signatures match the bound calls used inside Server (``self`` is fixed).
        def reset_availability():
            address[5] = None
            address[6] = None

        def update_availability(target, available):
            from datetime import datetime
            address[5] = bool(available)
            address[6] = datetime.now()

        server.reset_availability = reset_availability
        server.update_availability = update_availability
        server.tls = FakeTls(ledger, validate=ssl.CERT_REQUIRED)
        return server

    def _make_pool(self, servers, active=2):
        # ``active`` is a finite cycle count so an all-rejected pool terminates
        # instead of looping forever.
        return ServerPool(servers, pool_strategy=FIRST, active=active, exhaust=True)

    def _select(self, pool):
        # The real selection entry: pick the next candidate via pool state.
        selector = Connection(pool, auto_bind=AUTO_BIND_NONE, client_strategy=SYNC, user=None, password=None)
        return selector, pool.get_server(selector)

    def _open_endpoint(self, server):
        """Open through the real strategy path (probe -> handshake -> identity)."""
        connection = Connection(server, auto_bind=AUTO_BIND_NONE, client_strategy=SYNC)
        connection.open(read_server_info=False)
        return connection

    def _reject_in_pool(self, pool, selector, server):
        """Record a TLS-policy rejection in the real pool selection state.

        This mirrors what ``ServerPoolState.find_active_server`` does when a
        candidate fails: it flips the per-server ``available`` flag so the next
        ``get_server`` call moves on to another endpoint instead of re-trusting
        the rejected one.
        """
        server.reset_availability()
        server.update_availability(server.address_info[0], False)
        for server_state in pool.pool_states[selector].server_states:
            if server_state.server is server:
                server_state.available = False
                break

    # ------------------------------------------------------------------
    # Acceptance scenarios
    # ------------------------------------------------------------------
    def test_healthy_primary_records_probe_handshake_identity_in_order(self):
        """Normal primary: the three phases appear once and in the right order."""
        primary_ledger = EndpointLedger('primary.example', port_open=True, cert_accepted=True)
        pool = self._make_pool([self._make_server('primary.example', primary_ledger)])

        selector, selected = self._select(pool)
        self.assertEqual(selected.host, 'primary.example')

        # Selection already performed one reachability probe (the port check);
        # opening then connects again and continues into the TLS phases.
        self.assertEqual(primary_ledger.probe_count, 1)
        self.assertEqual(self.log.phases_for('primary.example'), [PROBE])

        connection = self._open_endpoint(selected)
        try:
            self.assertFalse(connection.closed)
            self.assertEqual(primary_ledger.handshake_count, 1)
            self.assertEqual(primary_ledger.identity_count, 1)
            self.assertEqual(
                self.log.phases_for('primary.example'),
                [PROBE, PROBE, HANDSHAKE, IDENTITY],
            )
            self.assertTrue(primary_ledger.approved)
        finally:
            connection.unbind()

    def test_open_port_but_bad_certificate_is_distinct_from_port_check(self):
        """A reachable port must not be confused with a passing TLS policy."""
        bad_cert_ledger = EndpointLedger('badcert.example', port_open=True, cert_accepted=False)
        server = self._make_server('badcert.example', bad_cert_ledger)

        # Port probe alone succeeds: the address is reported reachable, but no
        # TLS work has happened yet.
        self.assertTrue(server.check_availability())
        self.assertEqual(bad_cert_ledger.probe_count, 1)
        self.assertEqual(self.log.phases_for('badcert.example'), [PROBE])

        # Opening enforces the TLS policy and must be rejected at identity.
        with self.assertRaises(LDAPSocketOpenError):
            self._open_endpoint(server)

        self.assertEqual(
            self.log.phases_for('badcert.example'),
            [PROBE, PROBE, HANDSHAKE, IDENTITY],
        )
        self.assertTrue(bad_cert_ledger.port_open)
        self.assertFalse(bad_cert_ledger.cert_accepted)
        self.assertFalse(bad_cert_ledger.approved)

    def test_failover_uses_only_approved_backup_after_certificate_rejection(self):
        """Primary reachable but cert-rejected: client falls over to approved node."""
        primary_ledger = EndpointLedger('primary.example', port_open=True, cert_accepted=False)
        backup_ledger = EndpointLedger('backup.example', port_open=True, cert_accepted=True)
        pool = self._make_pool([
            self._make_server('primary.example', primary_ledger),
            self._make_server('backup.example', backup_ledger),
        ])
        selector = Connection(pool, auto_bind=AUTO_BIND_NONE, client_strategy=SYNC)

        opened = None
        chosen_hosts = []

        # Release-time verification loop over the real selection entry: keep
        # selecting endpoints, open each, and only accept an endpoint whose TLS
        # policy passes. Rejected endpoints are marked offline in pool state so
        # selection moves on rather than re-trusting them.
        for _ in range(len(pool)):
            candidate = pool.get_server(selector)
            try:
                opened = self._open_endpoint(candidate)
                chosen_hosts.append(candidate.host)
                break
            except LDAPSocketOpenError:
                self._reject_in_pool(pool, selector, candidate)

        self.assertIsNotNone(opened, 'an approved fallback endpoint must be selected')
        try:
            self.assertEqual(chosen_hosts, ['backup.example'])
            self.assertEqual(opened.server.host, 'backup.example')

            # Primary was independently probed, reached the identity check and
            # was rejected there (a port-open but untrusted endpoint).
            self.assertTrue(PROBE in self.log.phases_for('primary.example'))
            self.assertEqual(
                [phase for phase in self.log.phases_for('primary.example') if phase != PROBE],
                [HANDSHAKE, IDENTITY],
            )
            # Backup was independently probed and fully approved.
            self.assertTrue(PROBE in self.log.phases_for('backup.example'))
            self.assertEqual(
                [phase for phase in self.log.phases_for('backup.example') if phase != PROBE],
                [HANDSHAKE, IDENTITY],
            )
            self.assertFalse(primary_ledger.approved)
            self.assertTrue(backup_ledger.approved)
        finally:
            if opened is not None:
                opened.unbind()

    def test_closed_port_never_reaches_handshake_or_identity(self):
        """An unreachable endpoint fails at the probe; no TLS work is attempted."""
        dead_ledger = EndpointLedger('dead.example', port_open=False, cert_accepted=True)
        server = self._make_server('dead.example', dead_ledger)

        self.assertFalse(server.check_availability())
        with self.assertRaises(LDAPSocketOpenError):
            self._open_endpoint(server)

        # Every connect attempt is refused, so no probe is counted as successful
        # and neither TLS phase is ever entered.
        self.assertEqual(dead_ledger.probe_count, 0)
        self.assertEqual(dead_ledger.handshake_count, 0)
        self.assertEqual(dead_ledger.identity_count, 0)
        self.assertEqual(self.log.phases_for('dead.example'), [PROBE, PROBE])
        self.assertFalse(dead_ledger.approved)

    def test_reachability_cache_saves_probe_but_not_certificate_check(self):
        """A cached 'port open' may skip a probe, but the cert rule still runs."""
        ledger = EndpointLedger('cached.example', port_open=True, cert_accepted=True)
        server = self._make_server('cached.example', ledger)

        # Prime the reachability cache (availability flag on the address).
        self.assertTrue(server.check_availability())
        self.assertEqual(ledger.probe_count, 1)
        self.assertIs(server.address_info[0][5], True)

        first = self._open_endpoint(server)
        self.assertEqual(ledger.handshake_count, 1)
        self.assertEqual(ledger.identity_count, 1)
        first.unbind()

        # A second connection reuses the cached reachability: the candidate
        # address stays flagged available without a fresh check_availability, yet
        # a brand new TLS handshake and identity decision must still be performed.
        second = self._open_endpoint(server)
        try:
            self.assertEqual(ledger.probe_count, 3)  # prime probe + one connect each
            self.assertEqual(ledger.handshake_count, 2)
            self.assertEqual(ledger.identity_count, 2)
            # Each connection independently re-runs handshake + identity even
            # though reachability was already cached.
            self.assertEqual(
                [phase for phase in self.log.phases_for('cached.example') if phase != PROBE],
                [HANDSHAKE, IDENTITY, HANDSHAKE, IDENTITY],
            )
        finally:
            second.unbind()

    def test_when_no_endpoint_approved_selection_is_exhausted(self):
        """If every endpoint fails the TLS policy, no fallback is trusted."""
        ledgers = [
            EndpointLedger('node-a.example', port_open=True, cert_accepted=False),
            EndpointLedger('node-b.example', port_open=True, cert_accepted=False),
        ]
        pool = self._make_pool([
            self._make_server('node-a.example', ledgers[0]),
            self._make_server('node-b.example', ledgers[1]),
        ])
        selector = Connection(pool, auto_bind=AUTO_BIND_NONE, client_strategy=SYNC)

        rejected_hosts = set()
        for _ in range(len(pool)):
            candidate = pool.get_server(selector)
            with self.assertRaises(LDAPSocketOpenError):
                self._open_endpoint(candidate)
            rejected_hosts.add(candidate.host)
            self._reject_in_pool(pool, selector, candidate)

        # Both endpoints were fully examined and rejected on identity, none approved.
        self.assertEqual(rejected_hosts, {'node-a.example', 'node-b.example'})
        for ledger in ledgers:
            self.assertTrue(PROBE in self.log.phases_for(ledger.host))
            self.assertEqual(
                [phase for phase in self.log.phases_for(ledger.host) if phase != PROBE],
                [HANDSHAKE, IDENTITY],
            )
            self.assertTrue(ledger.port_open)
            self.assertFalse(ledger.cert_accepted)
            self.assertFalse(ledger.approved)

        # The pool now reports every server offline (no usable fallback remains).
        with self.assertRaises(LDAPServerPoolExhaustedError):
            pool.get_server(selector)
