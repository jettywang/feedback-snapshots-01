import unittest

from ncclient import manager
from ncclient.authorization import (
    AuthorizationError,
    AuthorizingSession,
    HelpdeskPolicy,
    enforce_helpdesk,
    inspect_rpc,
)
from ncclient.operations import RaiseMode
from ncclient.xml_ import new_ele, new_ele_ns, sub_ele, to_xml

from test.unit.authorization_support import (
    VENDOR_NS,
    FactoryReset,
    MemorySession,
    SmallDeviceAHandler,
    SmallDeviceBHandler,
    VendorRestart,
    VendorUpgrade,
)


def make_manager(handler, approved):
    """Build a Manager whose session is wrapped by the help-desk policy."""
    memory = MemorySession()
    device_handler = handler({})
    guarded = enforce_helpdesk(memory, approved_operations=approved)
    mgr = manager.Manager(guarded, device_handler,
                          raise_mode=RaiseMode.ALL)
    return mgr, memory, guarded


class TestPolicyMatrix(unittest.TestCase):
    """The decision comes from the real operation + target datastore."""

    def setUp(self):
        self.policy = HelpdeskPolicy(
            approved_operations=[
                "reboot-device", (VENDOR_NS, "upgrade-device")])

    def _request(self, operation, target=None, source=None, namespace=None):
        node = new_ele_ns(operation, namespace) if namespace \
            else new_ele(operation)
        if target is not None:
            target_node = new_ele("target")
            sub_ele(target_node, target)
            node.append(target_node)
        if source is not None:
            source_node = new_ele("source")
            sub_ele(source_node, source)
            node.append(source_node)
        rpc = new_ele("rpc", {"message-id": "m-1"})
        rpc.append(node)
        return inspect_rpc(to_xml(rpc))

    def test_reads_are_allowed(self):
        for op in ("get", "get-config", "get-schema", "get-data"):
            request = self._request(op, source="running")
            allowed, _ = self.policy.decide(request)
            self.assertTrue(allowed, op)

    def test_edit_config_candidate_allowed(self):
        request = self._request("edit-config", target="candidate")
        allowed, reason = self.policy.decide(request)
        self.assertTrue(allowed)
        self.assertIn("candidate", reason)

    def test_edit_config_running_denied_even_though_writable(self):
        request = self._request("edit-config", target="running")
        allowed, reason = self.policy.decide(request)
        self.assertFalse(allowed)
        self.assertIn("candidate", reason)

    def test_edit_config_startup_denied(self):
        request = self._request("edit-config", target="startup")
        allowed, _ = self.policy.decide(request)
        self.assertFalse(allowed)

    def test_write_operations_are_denied(self):
        for op in ("commit", "copy-config", "delete-config",
                   "lock", "unlock", "discard-changes", "validate",
                   "close-session", "kill-session"):
            request = self._request(op, target="candidate")
            allowed, _ = self.policy.decide(request)
            self.assertFalse(allowed, op)

    def test_approved_custom_operations_allowed(self):
        plain = self._request("reboot-device")
        namespaced = self._request("upgrade-device", namespace=VENDOR_NS)
        self.assertTrue(self.policy.decide(plain)[0])
        self.assertTrue(self.policy.decide(namespaced)[0])

    def test_unapproved_custom_operations_denied(self):
        pending_plain = self._request("factory-reset")
        pending_vendor = self._request("restart-device", namespace=VENDOR_NS)
        self.assertFalse(self.policy.decide(pending_plain)[0])
        self.assertFalse(self.policy.decide(pending_vendor)[0])

    def test_qualified_approval_does_not_match_other_namespace(self):
        # Approving upgrade-device only in VENDOR_NS must not bless the same
        # local name in a different namespace.
        request = self._request("upgrade-device",
                                namespace="http://example.com/other")
        self.assertFalse(self.policy.decide(request)[0])

    def test_authorize_raises_and_carries_request(self):
        request = self._request("commit")
        with self.assertRaises(AuthorizationError) as ctx:
            self.policy.authorize(request)
        self.assertIs(ctx.exception.request, request)


class TestInspection(unittest.TestCase):

    def test_extracts_operation_target_and_message_id(self):
        rpc = new_ele("rpc", {"message-id": "abc"})
        edit = new_ele("edit-config")
        target = new_ele("target")
        sub_ele(target, "candidate")
        edit.append(target)
        rpc.append(edit)
        request = inspect_rpc(to_xml(rpc))
        self.assertEqual(request.operation, "edit-config")
        self.assertEqual(request.target, "candidate")
        self.assertEqual(request.message_id, "abc")
        self.assertIsNone(request.source)

    def test_extracts_source_for_read(self):
        rpc = new_ele("rpc", {"message-id": "r"})
        get_config = new_ele("get-config")
        source = new_ele("source")
        sub_ele(source, "running")
        get_config.append(source)
        rpc.append(get_config)
        request = inspect_rpc(to_xml(rpc))
        self.assertEqual(request.operation, "get-config")
        self.assertEqual(request.source, "running")
        self.assertIsNone(request.target)

    def test_non_rpc_message_returns_none(self):
        hello = new_ele("hello")
        caps = sub_ele(hello, "capabilities")
        sub_ele(caps, "capability").text = "urn:ietf:params:netconf:base:1.0"
        self.assertIsNone(inspect_rpc(to_xml(hello)))

    def test_url_datastore_target_is_rejected_for_edit(self):
        rpc = new_ele("rpc", {"message-id": "u"})
        edit = new_ele("edit-config")
        target = new_ele("target")
        sub_ele(target, "url").text = "file:///cfg.xml"
        edit.append(target)
        rpc.append(edit)
        request = inspect_rpc(to_xml(rpc))
        self.assertEqual(request.target, "file:///cfg.xml")
        self.assertFalse(HelpdeskPolicy().decide(request)[0])


class TestEnforcementStage(unittest.TestCase):
    """A denied RPC must never reach the wrapped in-memory transport."""

    def setUp(self):
        self.memory = MemorySession()
        self.guarded = AuthorizingSession(
            self.memory, HelpdeskPolicy(approved_operations=["reboot-device"]))

    def test_allowed_message_is_forwarded(self):
        rpc = new_ele("rpc", {"message-id": "1"})
        rpc.append(new_ele("get"))
        self.guarded.send(to_xml(rpc))
        self.assertEqual(len(self.memory.sent), 1)

    def test_denied_message_is_blocked_before_transport(self):
        rpc = new_ele("rpc", {"message-id": "2"})
        rpc.append(new_ele("commit"))
        with self.assertRaises(AuthorizationError):
            self.guarded.send(to_xml(rpc))
        self.assertEqual(self.memory.sent, [])

    def test_hello_is_forwarded_without_authorization(self):
        hello = new_ele("hello")
        self.guarded.send(to_xml(hello))
        self.assertEqual(len(self.memory.sent), 1)

    def test_attribute_access_delegates_to_wrapped_session(self):
        self.assertTrue(self.guarded.connected)
        self.assertEqual(self.guarded.id, "memory-session-1")
        self.assertIn(":candidate", self.guarded.server_capabilities)

    def test_enforce_helpdesk_returns_proxy_with_policy(self):
        proxy = enforce_helpdesk(MemorySession())
        self.assertIsInstance(proxy, AuthorizingSession)
        self.assertIsInstance(proxy.policy, HelpdeskPolicy)


class TestGenericEntryPoints(unittest.TestCase):
    """The vendor transformation entries all funnel through the same check."""

    def setUp(self):
        self.mgr, self.memory, _ = make_manager(
            SmallDeviceAHandler, approved=["reboot-device"])

    def test_manager_rpc_entry_blocked(self):
        # Unknown attribute -> Manager.__getattr__ builds a generic <rpc>.
        with self.assertRaises(AuthorizationError):
            self.mgr.factory_reset()
        self.assertEqual(self.memory.operations_on_the_wire(), [])

    def test_dispatch_of_denied_operation_blocked(self):
        with self.assertRaises(AuthorizationError):
            self.mgr.dispatch(new_ele("commit"))
        self.assertEqual(self.memory.operations_on_the_wire(), [])

    def test_dispatch_of_allowed_read_reaches_transport(self):
        self.mgr.dispatch(new_ele("get"))
        self.assertEqual(
            self.memory.operations_on_the_wire(), [("get", None)])


class TestSmallDeviceA(unittest.TestCase):
    """First small-device handler: one normal request + one pending action."""

    def setUp(self):
        self.mgr, self.memory, _ = make_manager(
            SmallDeviceAHandler, approved=["reboot-device"])

    def test_normal_requests_reach_transport_with_operation_and_target(self):
        self.mgr.get_config(source="running")
        self.mgr.edit_config(
            target="candidate",
            config=("<config xmlns=\"urn:ietf:params:xml:ns:netconf:"
                    "base:1.0\"><sys/></config>"))
        self.mgr.reboot_device()
        self.assertEqual(self.memory.operations_on_the_wire(), [
            ("get-config", None),
            ("edit-config", "candidate"),
            ("reboot-device", None),
        ])

    def test_pending_actions_are_blocked_and_not_recorded(self):
        with self.assertRaises(AuthorizationError):
            self.mgr.factory_reset()
        with self.assertRaises(AuthorizationError):
            self.mgr.commit()
        with self.assertRaises(AuthorizationError):
            self.mgr.edit_config(target="running", config="<config/>")
        self.assertEqual(self.memory.operations_on_the_wire(), [])

    def test_pending_approved_only_custom_class_is_usable_when_allowed(self):
        # The custom operation class itself always works; authorization is the
        # gate. Directly invoking an un-approved one through the raw RPC class
        # against the guarded session is still blocked at the boundary.
        with self.assertRaises(AuthorizationError):
            FactoryReset(
                self.mgr._session,
                device_handler=self.mgr._device_handler,
                raise_mode=RaiseMode.ALL).request()


class TestSmallDeviceB(unittest.TestCase):
    """Second small-device handler: namespaced vendor operations."""

    def setUp(self):
        self.mgr, self.memory, _ = make_manager(
            SmallDeviceBHandler,
            approved=[(VENDOR_NS, "upgrade-device")])

    def test_normal_requests_reach_transport(self):
        self.mgr.get()
        self.mgr.edit_config(
            target="candidate",
            config=("<config xmlns=\"urn:ietf:params:xml:ns:netconf:"
                    "base:1.0\"><net/></config>"))
        self.mgr.upgrade_device(version="1.2.3")
        self.assertEqual(self.memory.operations_on_the_wire(), [
            ("get", None),
            ("edit-config", "candidate"),
            ("upgrade-device", None),
        ])

    def test_pending_vendor_action_and_writes_blocked(self):
        with self.assertRaises(AuthorizationError):
            self.mgr.restart_device()
        with self.assertRaises(AuthorizationError):
            self.mgr.copy_config(source="running", target="startup")
        self.assertEqual(self.memory.operations_on_the_wire(), [])

    def test_vendor_transformation_is_checked_by_real_operation(self):
        # Even bypassing the manager and driving the vendor RPC class directly,
        # the namespaced <restart-device> element is rejected at the boundary.
        with self.assertRaises(AuthorizationError):
            VendorRestart(
                self.mgr._session,
                device_handler=self.mgr._device_handler,
                raise_mode=RaiseMode.ALL).request()
        self.assertEqual(self.memory.operations_on_the_wire(), [])

    def test_approved_namespaced_class_works_through_raw_rpc(self):
        VendorUpgrade(
            self.mgr._session,
            device_handler=self.mgr._device_handler,
            raise_mode=RaiseMode.ALL).request(version="9.9.9")
        self.assertEqual(
            self.memory.operations_on_the_wire(), [("upgrade-device", None)])


if __name__ == "__main__":
    unittest.main()
