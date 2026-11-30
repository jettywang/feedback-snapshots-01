import unittest

from ncclient.transport import policy
from ncclient.transport.policy import (
    AdmissionDecision,
    ConnectionDouble,
    ConnectionPolicy,
    ConnectionScope,
    DeviceIdentity,
    TransportKind,
    classify_host,
    transport_scope,
)


class TestClassifyHost(unittest.TestCase):

    def test_loopback_is_local(self):
        self.assertIs(classify_host("127.0.0.1"), ConnectionScope.LOCAL)
        self.assertIs(classify_host("::1"), ConnectionScope.LOCAL)

    def test_link_local_is_local(self):
        self.assertIs(classify_host("169.254.1.1"), ConnectionScope.LOCAL)

    def test_private_ranges_are_private(self):
        for host in ("10.0.0.5", "172.16.4.2", "192.168.1.1", "fd00::1"):
            self.assertIs(classify_host(host), ConnectionScope.PRIVATE, host)

    def test_public_address_is_remote(self):
        self.assertIs(classify_host("8.8.8.8"), ConnectionScope.REMOTE)

    def test_hostname_and_none_are_remote(self):
        # Names cannot be classified without a lookup; fail closed.
        self.assertIs(classify_host("router.example.com"), ConnectionScope.REMOTE)
        self.assertIs(classify_host(None), ConnectionScope.REMOTE)


class TestTransportScope(unittest.TestCase):

    def test_local_transports_always_local(self):
        identity = DeviceIdentity(host=None)
        self.assertIs(
            transport_scope(TransportKind.LOCAL, identity), ConnectionScope.LOCAL)
        self.assertIs(
            transport_scope(TransportKind.IOPROC, identity), ConnectionScope.LOCAL)

    def test_network_transports_follow_identity(self):
        identity = DeviceIdentity(host="10.1.2.3")
        self.assertIs(
            transport_scope(TransportKind.SSH, identity), ConnectionScope.PRIVATE)
        identity = DeviceIdentity(host="8.8.8.8")
        self.assertIs(
            transport_scope(TransportKind.TLS, identity), ConnectionScope.REMOTE)


class TestConnectionPolicy(unittest.TestCase):

    def setUp(self):
        self.double = ConnectionDouble()
        self.policy = ConnectionPolicy(double=self.double)

    def test_admitted_private_ssh(self):
        decision = self.policy.admit(
            TransportKind.SSH,
            DeviceIdentity(host="10.0.0.5", device_name="router"),
            ConnectionScope.PRIVATE)
        self.assertTrue(decision.admitted)
        self.assertIs(decision.scope, ConnectionScope.PRIVATE)
        self.assertEqual(self.double.kinds, [TransportKind.SSH])

    def test_declared_scope_rejects_public_target(self):
        decision = self.policy.admit(
            TransportKind.TLS,
            DeviceIdentity(host="8.8.8.8"),
            ConnectionScope.PRIVATE)
        self.assertFalse(decision.admitted)
        self.assertIn("declared scope", decision.reason)
        self.assertEqual(self.double.rejected_kinds, [TransportKind.TLS])

    def test_any_scope_admits_remote(self):
        decision = self.policy.admit(
            TransportKind.SSH, DeviceIdentity(host="8.8.8.8"),
            ConnectionScope.ANY)
        self.assertTrue(decision.admitted)

    def test_any_wildcard_does_not_match_itself_as_scope(self):
        # A resolved channel is never literally scope ANY; the wildcard must
        # expand to the concrete local/private/remote scopes.
        policy = ConnectionPolicy(
            allowed={TransportKind.SSH: [ConnectionScope.ANY]})
        for host, expected in (
                ("127.0.0.1", ConnectionScope.LOCAL),
                ("10.0.0.1", ConnectionScope.PRIVATE),
                ("8.8.8.8", ConnectionScope.REMOTE)):
            decision = policy.evaluate(
                TransportKind.SSH, DeviceIdentity(host=host))
            self.assertTrue(decision.admitted, host)
            self.assertIs(decision.scope, expected)

    def test_local_transport_refused_when_remote_declared(self):
        decision = self.policy.admit(
            TransportKind.LOCAL, DeviceIdentity(host=None),
            ConnectionScope.REMOTE)
        self.assertFalse(decision.admitted)
        self.assertIs(decision.scope, ConnectionScope.LOCAL)

    def test_restrict_transport_to_private_only(self):
        custom = ConnectionPolicy(
            allowed={TransportKind.SSH: [ConnectionScope.PRIVATE]},
            double=self.double)
        denied = custom.admit(
            TransportKind.SSH, DeviceIdentity(host="8.8.8.8"))
        self.assertFalse(denied.admitted)
        self.assertIn("not admitted", denied.reason)
        allowed = custom.admit(
            TransportKind.SSH, DeviceIdentity(host="10.0.0.1"))
        self.assertTrue(allowed.admitted)

    def test_approved_alternative_overrides_scope(self):
        identity = DeviceIdentity(host="8.8.8.8", device_name="edge")
        # A remote device would normally be refused under a private declaration.
        self.policy.approve_alternative(TransportKind.LIBSSH, identity)
        decision = self.policy.admit(
            TransportKind.LIBSSH, identity, ConnectionScope.PRIVATE)
        self.assertTrue(decision.admitted)
        self.assertIn("approved alternative", decision.reason)

    def test_unregistered_alternative_gets_clear_rejection(self):
        identity = DeviceIdentity(host="8.8.8.8", device_name="edge")
        decision = self.policy.admit(
            TransportKind.LIBSSH, identity, ConnectionScope.PRIVATE)
        self.assertFalse(decision.admitted)
        self.assertTrue(decision.reason)
        self.assertEqual(self.double.for_kind(TransportKind.LIBSSH)[0], decision)

    def test_evaluate_alternatives_share_policy(self):
        identity = DeviceIdentity(host="10.0.0.9")
        decisions = self.policy.evaluate_alternatives(
            [TransportKind.SSH, TransportKind.LIBSSH], identity,
            ConnectionScope.PRIVATE)
        self.assertEqual(len(decisions), 2)
        self.assertTrue(all(isinstance(d, AdmissionDecision) for d in decisions))
        self.assertTrue(all(d.admitted for d in decisions))

    def test_evaluate_does_not_record(self):
        self.policy.evaluate(
            TransportKind.SSH, DeviceIdentity(host="10.0.0.1"))
        self.assertEqual(self.double.decisions, [])

    def test_string_enum_inputs_normalized(self):
        # Accepts plain strings from callers that do not import the enums.
        decision = self.policy.admit(
            "ssh", DeviceIdentity(host="10.0.0.1"), "private")
        self.assertIs(decision.kind, TransportKind.SSH)
        self.assertTrue(decision.admitted)

    def test_double_records_local_tls_and_ssh_choices(self):
        self.policy.admit(
            TransportKind.LOCAL, DeviceIdentity(host=None),
            ConnectionScope.LOCAL)
        self.policy.admit(
            TransportKind.TLS, DeviceIdentity(host="10.0.0.2"),
            ConnectionScope.PRIVATE)
        self.policy.admit(
            TransportKind.SSH, DeviceIdentity(host="10.0.0.3"),
            ConnectionScope.PRIVATE)
        self.assertEqual(
            self.double.admitted_kinds,
            [TransportKind.LOCAL, TransportKind.TLS, TransportKind.SSH])
        self.assertIs(self.double.last.kind, TransportKind.SSH)


if __name__ == "__main__":
    unittest.main()
