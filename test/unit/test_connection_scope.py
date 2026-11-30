import unittest
from unittest.mock import MagicMock, patch

from ncclient import manager
from ncclient.transport import ConnectionScopeError
from ncclient.transport.policy import (
    ConnectionDouble,
    ConnectionPolicy,
    ConnectionScope,
    TransportKind,
    DeviceIdentity,
)


def _private_policy():
    double = ConnectionDouble()
    policy = ConnectionPolicy(double=double)
    # Only the private network may be used through these channels.
    policy.allow(TransportKind.SSH, ConnectionScope.PRIVATE)
    policy.allow(TransportKind.LIBSSH, ConnectionScope.PRIVATE)
    policy.allow(TransportKind.TLS, ConnectionScope.PRIVATE)
    return policy, double


class TestManagerAdmission(unittest.TestCase):

    @patch('ncclient.transport.SSHSession')
    def test_ssh_admitted_on_private_network(self, mock_ssh):
        policy, double = _private_policy()
        mock_ssh.return_value = MagicMock()
        conn = manager.connect(
            host='10.10.10.10', port=22, username='user',
            hostkey_verify=False, allow_agent=False,
            connection_policy=policy,
            connection_scope=ConnectionScope.PRIVATE)
        self.assertTrue(conn.connected)
        self.assertIn(TransportKind.SSH, double.admitted_kinds)
        # libssh is the supported alternative and is evaluated too.
        self.assertIn(TransportKind.LIBSSH, double.kinds)

    @patch('ncclient.transport.SSHSession')
    def test_ssh_rejected_on_public_target_with_clear_reason(self, mock_ssh):
        policy, double = _private_policy()
        with self.assertRaises(ConnectionScopeError) as ctx:
            manager.connect(
                host='8.8.8.8', username='user',
                hostkey_verify=False, allow_agent=False,
                connection_policy=policy,
                connection_scope=ConnectionScope.PRIVATE)
        self.assertFalse(ctx.exception.decision.admitted)
        self.assertTrue(ctx.exception.decision.reason)
        mock_ssh.assert_not_called()
        self.assertIn(TransportKind.LIBSSH, double.rejected_kinds)

    @patch('ncclient.transport.TLSSession')
    def test_tls_admitted_and_recorded(self, mock_tls):
        double = ConnectionDouble()
        policy = ConnectionPolicy(double=double)
        mock_tls.return_value = MagicMock()
        manager.connect_tls(
            host='10.0.0.5', certfile='cert.pem', protocol=1,
            connection_policy=policy,
            connection_scope=ConnectionScope.PRIVATE)
        self.assertEqual(double.admitted_kinds, [TransportKind.TLS])

    @patch('ncclient.transport.TLSSession')
    def test_tls_rejected_for_private_only_policy(self, mock_tls):
        policy, double = _private_policy()
        with self.assertRaises(ConnectionScopeError):
            manager.connect_tls(
                host='1.1.1.1', certfile='cert.pem', protocol=1,
                connection_policy=policy,
                connection_scope=ConnectionScope.PRIVATE)
        mock_tls.assert_not_called()

    @unittest.skipIf(__import__('sys').platform == 'win32',
                     "Unix domain sockets are not supported on Windows")
    @patch('ncclient.transport.UnixSocketSession')
    def test_local_socket_admitted(self, mock_uds):
        double = ConnectionDouble()
        policy = ConnectionPolicy(double=double)
        mock_uds.return_value = MagicMock()
        manager.connect_uds(
            path='/tmp/netconf.sock',
            connection_policy=policy,
            connection_scope=ConnectionScope.LOCAL)
        self.assertEqual(double.admitted_kinds, [TransportKind.LOCAL])

    def test_approved_alternative_can_connect(self):
        identity = DeviceIdentity(host='8.8.8.8', device_name='edge')
        double = ConnectionDouble()
        policy = ConnectionPolicy(double=double)
        policy.allow(TransportKind.SSH, ConnectionScope.PRIVATE)
        policy.allow(TransportKind.LIBSSH, ConnectionScope.PRIVATE)
        policy.approve_alternative(TransportKind.LIBSSH, identity)
        decision = policy.evaluate(
            TransportKind.LIBSSH, identity, ConnectionScope.PRIVATE)
        self.assertTrue(decision.admitted)
        self.assertIn('approved alternative', decision.reason)

    @patch('ncclient.manager.connect_ssh')
    def test_legacy_transport_keyword_ignored_by_policy(self, mock_ssh):
        # The legacy keyword must retain its meaning and never drive admission.
        manager.connect(host='host', transport='legacy-value')
        _, kwargs = mock_ssh.call_args
        self.assertEqual(kwargs.get('transport'), 'legacy-value')
        self.assertNotIn('connection_policy', kwargs)
        self.assertNotIn('connection_scope', kwargs)

    @patch('ncclient.manager.connect_ssh')
    def test_no_policy_keywords_forwarded_by_default(self, mock_ssh):
        manager.connect(host='host')
        _, kwargs = mock_ssh.call_args
        self.assertNotIn('connection_policy', kwargs)
        self.assertNotIn('connection_scope', kwargs)

    @patch('ncclient.transport.SSHSession')
    def test_string_scope_accepted(self, mock_ssh):
        double = ConnectionDouble()
        policy = ConnectionPolicy(double=double)
        mock_ssh.return_value = MagicMock()
        manager.connect(
            host='10.0.0.1', hostkey_verify=False, allow_agent=False,
            connection_policy=policy, connection_scope='private')
        self.assertIn(TransportKind.SSH, double.admitted_kinds)

    @patch('ncclient.transport.SSHSession')
    def test_alternative_recorded_with_same_policy_reason(self, mock_ssh):
        # SSH is the selected channel; libssh is the supported alternative.
        # Both must appear on the double even when only SSH can connect.
        double = ConnectionDouble()
        policy = ConnectionPolicy(double=double)
        mock_ssh.return_value = MagicMock()
        manager.connect(
            host='10.0.0.1', hostkey_verify=False, allow_agent=False,
            connection_policy=policy,
            connection_scope=ConnectionScope.PRIVATE)
        kinds = double.kinds
        self.assertIn(TransportKind.LIBSSH, kinds)
        self.assertIn(TransportKind.SSH, kinds)
        # Every recorded choice carries a reason under the same policy.
        self.assertTrue(all(decision.reason for decision in double.decisions))

    @patch('ncclient.transport.SSHSession')
    def test_approved_alternative_connects_when_ssh_unavailable_policy(
            self, mock_ssh):
        # A policy that only admits libssh still connects when libssh is an
        # explicitly approved alternative for the identity.
        double = ConnectionDouble()
        policy = ConnectionPolicy(double=double)
        identity = DeviceIdentity(host='10.0.0.1')
        policy.approve_alternative(TransportKind.LIBSSH, identity)
        decision = policy.admit(
            TransportKind.LIBSSH, identity, ConnectionScope.ANY)
        self.assertTrue(decision.admitted)
        self.assertIn(TransportKind.LIBSSH, double.admitted_kinds)


if __name__ == "__main__":
    unittest.main()
