# -*- coding: utf-8 -*-
import socket
import ssl
import unittest
from unittest.mock import MagicMock, patch

try:
    from ssl import PROTOCOL_TLS_CLIENT
    tls_proto = PROTOCOL_TLS_CLIENT
except ImportError:
    from ssl import PROTOCOL_TLS
    tls_proto = PROTOCOL_TLS

from ncclient import manager
from ncclient.devices.default import DefaultDeviceHandler
from ncclient.transport import SSHError, TLSError, SessionError
from ncclient.transport.diagnostics import (
    DEVICE_CAPABILITIES, PREFLIGHT, REMOTE_VERIFICATION,
    TRANSPORT_ESTABLISHED,
)
from ncclient.transport.session import HelloHandler
from ncclient.transport.ssh import SSHSession
from ncclient.transport.tls import TLSSession


HOST = '10.10.10.10'
CERT_WITH_KEY = 'test/unit/transport/certs/test.pem'
CERT_WO_KEY = 'test/unit/transport/certs/test.crt'

HELLO = """<hello>
<capabilities>
<capability>urn:ietf:params:netconf:base:1.0</capability>
<capability>urn:ietf:params:netconf:capability:candidate:1.0</capability>
</capabilities>
<session-id>local-test-1</session-id>
</hello>"""


class FakeSSLSocket:
    """Local TLS socket double; selectable so the session thread stays quiet."""

    def __init__(self):
        self.connect_error = None
        self.handshake_error = None
        self._read_sock, self._write_sock = socket.socketpair()

    def settimeout(self, timeout):
        self.timeout = timeout

    def connect(self, address):
        if self.connect_error:
            raise self.connect_error

    def do_handshake(self):
        if self.handshake_error:
            raise self.handshake_error

    def fileno(self):
        return self._read_sock.fileno()

    def close(self):
        self._read_sock.close()
        self._write_sock.close()

    def recv(self, size):
        return self._read_sock.recv(size)


class FakeChannel:
    def __init__(self):
        self._name = 'netconf-subsystem-0'

    def get_id(self):
        return 0

    def set_name(self, name):
        self._name = name

    def get_name(self):
        return self._name

    def invoke_subsystem(self, name):
        self.subsystem = name

    def send_ready(self):
        return True

    def recv(self, size):
        return b''

    def close(self):
        pass


class FakeSSHTransport:
    def __init__(self, channel):
        self._channel = channel
        self._preferred_keys = []

    def set_log_channel(self, name):
        pass

    def start_client(self):
        pass

    def get_remote_server_key(self):
        key = MagicMock()
        key.get_name.return_value = 'ssh-ed25519'
        key.get_fingerprint.return_value = b'\x01\x02\x03\x04'
        return key

    def open_session(self):
        return self._channel

    def is_active(self):
        return True

    def close(self):
        pass


def make_tls_session():
    return TLSSession(DefaultDeviceHandler({'name': 'default'}))


def make_ssh_session():
    return SSHSession(DefaultDeviceHandler({'name': 'default'}))


def hello_start(session):
    """Thread.start double: deliver the local hello through the real handler."""
    def start(*args, **kwargs):
        session._dispatch_message(HELLO)
    return start


class TestConnectionTraceTLS(unittest.TestCase):

    def test_tls_preflight_failure_has_no_confirmed_stage(self):
        session = make_tls_session()
        with self.assertRaises(TLSError) as caught:
            session.connect(host=None, certfile=CERT_WITH_KEY,
                            protocol=tls_proto)
        trace = caught.exception.trace
        self.trace = trace
        self.assertEqual(trace.failed_stage, PREFLIGHT)
        self.assertIsNone(trace.last_confirmed)
        self.assertIn('Missing host', trace.detail)

    def test_tls_bad_certificate_pair_is_remote_verification(self):
        session = make_tls_session()
        with self.assertRaises(TLSError) as caught:
            session.connect(host=HOST, certfile=CERT_WO_KEY,
                            protocol=tls_proto)
        trace = caught.exception.trace
        self.trace = trace
        self.assertEqual(trace.last_confirmed, PREFLIGHT)
        self.assertEqual(trace.failed_stage, REMOTE_VERIFICATION)
        self.assertEqual(trace.evidence['certfile'], CERT_WO_KEY)

    def test_tls_connect_failure_is_transport_established(self):
        session = make_tls_session()
        fake_socket = FakeSSLSocket()
        fake_socket.connect_error = OSError('network unreachable')
        with patch('ssl.SSLContext.wrap_socket', return_value=fake_socket):
            with self.assertRaises(TLSError) as caught:
                session.connect(host=HOST, certfile=CERT_WITH_KEY,
                                protocol=tls_proto)
        trace = caught.exception.trace
        self.trace = trace
        self.assertEqual(trace.last_confirmed, PREFLIGHT)
        self.assertEqual(trace.failed_stage, TRANSPORT_ESTABLISHED)
        self.assertIn('Could not connect', trace.detail)

    def test_tls_handshake_failure_is_remote_verification(self):
        session = make_tls_session()
        fake_socket = FakeSSLSocket()
        verify_error = ssl.SSLError('certificate verify failed')
        verify_error.verify_code = 10
        verify_error.verify_message = 'certificate has expired'
        fake_socket.handshake_error = verify_error
        with patch('ssl.SSLContext.wrap_socket', return_value=fake_socket):
            with self.assertRaises(TLSError) as caught:
                session.connect(host=HOST, certfile=CERT_WITH_KEY,
                                protocol=tls_proto)
        trace = caught.exception.trace
        self.trace = trace
        self.assertEqual(trace.last_confirmed, PREFLIGHT)
        self.assertEqual(trace.failed_stage, REMOTE_VERIFICATION)
        self.assertEqual(trace.evidence['verify_code'], 10)
        self.assertEqual(trace.evidence['verify_message'],
                         'certificate has expired')
        self.assertEqual(trace.evidence['phase'], 'handshake')
        self.assertIn('certificate_sha256', trace.evidence)

    def test_tls_capability_timeout_records_established_transport(self):
        session = make_tls_session()
        fake_socket = FakeSSLSocket()
        with patch('ssl.SSLContext.wrap_socket', return_value=fake_socket), \
                patch('ncclient.transport.session.Thread.start'), \
                patch('ncclient.transport.session.Event.wait', return_value=False):
            with self.assertRaises(SessionError) as caught:
                session.connect(host=HOST, certfile=CERT_WITH_KEY,
                                protocol=tls_proto)
        trace = caught.exception.trace
        self.trace = trace
        self.assertEqual(trace.last_confirmed, TRANSPORT_ESTABLISHED)
        self.assertEqual(trace.failed_stage, DEVICE_CAPABILITIES)
        self.assertEqual(trace.detail, 'capability exchange timed out')
        self.assertEqual(trace.evidence['timeout'], 60)

    def test_tls_capabilities_acquired_control_session(self):
        session = make_tls_session()
        fake_socket = FakeSSLSocket()
        with patch('ssl.SSLContext.wrap_socket', return_value=fake_socket), \
                patch('ncclient.transport.session.Thread.start',
                      hello_start(session)):
            session.connect(host=HOST, certfile=CERT_WITH_KEY,
                            protocol=tls_proto)

        self.trace = session.connection_trace
        self.assertTrue(session.connected)
        self.assertTrue(session.connection_trace.succeeded)
        self.assertEqual(session.connection_trace.last_confirmed,
                         DEVICE_CAPABILITIES)
        self.assertEqual(session.connection_trace.evidence['session_id'],
                         'local-test-1')
        self.assertEqual(session.connection_trace.evidence['capability_count'],
                         2)


class TestConnectionTraceSSH(unittest.TestCase):

    def test_ssh_preflight_failure(self):
        session = make_ssh_session()
        with self.assertRaises(SSHError) as caught:
            session.connect(host=None)
        trace = caught.exception.trace
        self.trace = trace
        self.assertEqual(trace.failed_stage, PREFLIGHT)
        self.assertIsNone(trace.last_confirmed)

    def test_ssh_unknown_host_key_is_remote_verification(self):
        session = make_ssh_session()
        transport = FakeSSHTransport(FakeChannel())
        with patch('paramiko.Transport', return_value=transport), \
                patch('ncclient.transport.SSHSession.load_known_hosts'), \
                patch('ncclient.transport.ssh.SSHSession._auth'):
            with self.assertRaises(SSHError) as caught:
                session.connect(host=HOST, username='user', sock=MagicMock(),
                                hostkey_verify=True, allow_agent=False,
                                look_for_keys=False)
        trace = caught.exception.trace
        self.trace = trace
        self.assertEqual(trace.last_confirmed, PREFLIGHT)
        self.assertEqual(trace.failed_stage, REMOTE_VERIFICATION)
        self.assertEqual(trace.evidence['host_key_type'], 'ssh-ed25519')
        self.assertEqual(trace.evidence['host_key_fingerprint'],
                         '01:02:03:04')
        self.assertEqual(trace.evidence['host'], HOST)

    def test_ssh_hostkey_verify_disabled_is_skipped(self):
        session = make_ssh_session()
        transport = FakeSSHTransport(FakeChannel())
        with patch('paramiko.Transport', return_value=transport), \
                patch('ncclient.transport.SSHSession.load_known_hosts') as load, \
                patch('ncclient.transport.ssh.SSHSession._auth') as auth, \
                patch('ncclient.transport.session.Thread.start',
                      hello_start(session)):
            session.connect(host=HOST, username='user', sock=MagicMock(),
                            hostkey_verify=False, allow_agent=False,
                            look_for_keys=False)
        self.trace = session.connection_trace
        self.assertEqual(session.connection_trace.skipped_stages,
                         [REMOTE_VERIFICATION])
        self.assertEqual(session.connection_trace.last_confirmed,
                         DEVICE_CAPABILITIES)
        self.assertEqual(session.connection_trace.evidence['subsystem'],
                         'netconf')

    def test_ssh_auth_failure_is_transport_established(self):
        session = make_ssh_session()
        transport = FakeSSHTransport(FakeChannel())
        with patch('paramiko.Transport', return_value=transport), \
                patch('ncclient.transport.SSHSession.load_known_hosts'), \
                patch('ncclient.transport.ssh.SSHSession._auth',
                      side_effect=Exception('bad password')):
            with self.assertRaises(Exception) as caught:
                session.connect(host=HOST, username='user', sock=MagicMock(),
                                hostkey_verify=False, allow_agent=False,
                                look_for_keys=False)
        trace = caught.exception.trace
        self.trace = trace
        self.assertEqual(trace.last_confirmed, PREFLIGHT)
        self.assertEqual(trace.failed_stage, TRANSPORT_ESTABLISHED)
        self.assertEqual(trace.detail, 'SSH authentication failed')

    def test_ssh_capability_timeout(self):
        session = make_ssh_session()
        transport = FakeSSHTransport(FakeChannel())
        with patch('paramiko.Transport', return_value=transport), \
                patch('ncclient.transport.SSHSession.load_known_hosts'), \
                patch('ncclient.transport.ssh.SSHSession._auth'), \
                patch('ncclient.transport.session.Thread.start'), \
                patch('ncclient.transport.session.Event.wait',
                      return_value=False):
            with self.assertRaises(SessionError) as caught:
                session.connect(host=HOST, username='user', sock=MagicMock(),
                                hostkey_verify=False, allow_agent=False,
                                look_for_keys=False)
        trace = caught.exception.trace
        self.trace = trace
        self.assertEqual(trace.last_confirmed, TRANSPORT_ESTABLISHED)
        self.assertEqual(trace.failed_stage, DEVICE_CAPABILITIES)

    def test_ssh_capabilities_acquired_control_session(self):
        session = make_ssh_session()
        transport = FakeSSHTransport(FakeChannel())
        with patch('paramiko.Transport', return_value=transport), \
                patch('ncclient.transport.SSHSession.load_known_hosts'), \
                patch('ncclient.transport.ssh.SSHSession._auth'), \
                patch('ncclient.transport.session.Thread.start',
                      hello_start(session)):
            session.connect(host=HOST, username='user', sock=MagicMock(),
                            hostkey_verify=False, allow_agent=False,
                            look_for_keys=False)
        self.trace = session.connection_trace
        self.assertEqual(session.id, 'local-test-1')
        self.assertIn('urn:ietf:params:netconf:capability:candidate:1.0',
                      session.server_capabilities)
        self.assertTrue(session.connection_trace.succeeded)
        self.assertEqual(session.connection_trace.last_confirmed,
                         DEVICE_CAPABILITIES)


class TestControlComparison(unittest.TestCase):

    def test_successful_control_separates_trust_from_capability_failure(self):
        control = make_tls_session()
        control._connected = True
        control._trace.confirm(
            DEVICE_CAPABILITIES,
            detail='received server hello (session-id=control-1)',
            session_id='control-1', capability_count=2,
            certificate_sha256='aa:bb')
        control_trace = control.connection_trace.snapshot()

        failing = make_tls_session()
        with self.assertRaises(TLSError) as caught:
            failing.connect(host=HOST, certfile=CERT_WO_KEY,
                            protocol=tls_proto)
        failure_trace = caught.exception.trace

        self.assertEqual(control_trace.last_confirmed,
                         DEVICE_CAPABILITIES)
        self.assertEqual(failure_trace.last_confirmed, PREFLIGHT)
        self.assertEqual(failure_trace.failed_stage, REMOTE_VERIFICATION)
        self.assertNotEqual(
            control_trace.evidence['session_id'],
            failure_trace.evidence.get('session_id'))
        self.assertEqual(
            failure_trace.evidence['certfile'], CERT_WO_KEY)


class TestManagerTrace(unittest.TestCase):

    def test_failed_manager_connect_keeps_trace_on_error(self):
        with patch('ncclient.transport.TLSSession.connect',
                   side_effect=TLSError('boom')):
            with self.assertRaises(TLSError):
                manager.connect_tls(host=HOST, certfile=CERT_WITH_KEY,
                                    protocol=tls_proto)

    def test_manager_control_session_exposes_trace(self):
        session = make_tls_session()
        session._connected = True
        session._trace.confirm(
            DEVICE_CAPABILITIES,
            detail='received server hello (session-id=local-test-1)',
            session_id='local-test-1', capability_count=2)
        manager_instance = manager.Manager(session, DefaultDeviceHandler(),
                                          timeout=10)
        self.assertTrue(manager_instance.connection_trace.succeeded)
        self.assertEqual(manager_instance.connection_trace.last_confirmed,
                         DEVICE_CAPABILITIES)


if __name__ == '__main__':
    unittest.main()
