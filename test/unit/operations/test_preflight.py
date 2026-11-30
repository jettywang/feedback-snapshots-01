import copy
import unittest

from lxml import etree

from ncclient.capabilities import Capabilities
from ncclient.operations.retrieve import GetReply
from ncclient.operations.preflight import (
    PublishGuard,
    Precondition,
    PreconditionResult,
    config_fingerprint,
    xpath_precondition,
    publish_fleet,
    STATUS_HELD,
    STATUS_COMMITTED,
    STATUS_APPLIED,
    CANDIDATE,
    RUNNING,
)

BASE_NS = "urn:ietf:params:xml:ns:netconf:base:1.0"

VALIDATE_CAP = "urn:ietf:params:netconf:capability:validate:1.0"
CANDIDATE_CAP = "urn:ietf:params:netconf:capability:candidate:1.0"
WRITABLE_RUNNING_CAP = \
    "urn:ietf:params:netconf:capability:writable-running:1.0"


def _wrap_data(inner_xml):
    return (
        '<rpc-reply xmlns="%s" message-id="1"><data>%s</data></rpc-reply>'
        % (BASE_NS, inner_xml)
    )


class FakeReply:
    """Minimal stand-in exposing the attributes PublishGuard relies on."""

    def __init__(self, ok=True):
        self.ok = ok


class InMemoryDevice:
    """In-memory NETCONF device backing a FakeManager.

    Holds separate ``running`` (effective) and optional ``candidate``
    datastores and records every RPC, so tests can prove that a held device
    never receives a ``commit``.
    """

    def __init__(self, name, capabilities, running_xml, has_candidate=True):
        self.name = name
        self.capabilities = Capabilities(capabilities)
        self.running = etree.fromstring(running_xml)
        if has_candidate:
            self.candidate = etree.fromstring(running_xml)
        else:
            self.candidate = None
        self.rpc_calls = []
        # When set, the effective datastore is replaced with this XML after
        # the next get reply is built, simulating an in-flight baseline change.
        self.pending_drift = None

    def get_reply(self):
        xml = etree.tostring(self.running)
        reply = GetReply(_wrap_data(xml.decode("utf-8")))
        if self.pending_drift is not None:
            self.running = etree.fromstring(self.pending_drift)
            self.pending_drift = None
        return reply

    def edit(self, target, config_xml):
        element = etree.fromstring(config_xml)
        datastore = self.candidate if target == CANDIDATE else self.running
        for child in element:
            existing = datastore.find(child.tag)
            if existing is not None:
                datastore.replace(existing, copy.deepcopy(child))
            else:
                datastore.append(copy.deepcopy(child))

    def commit(self):
        self.running = copy.deepcopy(self.candidate)


class FakeManager:
    """Manager stub driven by an :class:`InMemoryDevice`."""

    def __init__(self, device):
        self._device = device

    @property
    def server_capabilities(self):
        return self._device.capabilities

    def get(self, filter=None, with_defaults=None):
        self._device.rpc_calls.append("get")
        return self._device.get_reply()

    def get_config(self, source, filter=None, with_defaults=None):
        self._device.rpc_calls.append("get-config")
        return self._device.get_reply()

    def edit_config(self, config, format="xml", target="candidate",
                    default_operation=None, test_option=None,
                    error_option=None):
        self._device.rpc_calls.append("edit-config")
        if etree.iselement(config):
            config = etree.tostring(config)
        self._device.edit(target, config)
        return FakeReply()

    def validate(self, source="candidate"):
        self._device.rpc_calls.append("validate")
        return FakeReply()

    def commit(self, confirmed=False, timeout=None, persist=None,
               persist_id=None):
        self._device.rpc_calls.append("commit")
        self._device.commit()
        return FakeReply()

    def discard_changes(self):
        self._device.rpc_calls.append("discard-changes")
        self._device.candidate = copy.deepcopy(self._device.running)
        return FakeReply()


BASELINE_RUNNING = """
<system xmlns="http://example.com/security-baseline">
  <ntp>
    <server>ntp-a.example.com</server>
  </ntp>
  <aaa>
    <server-group>radius-group</server-group>
  </aaa>
</system>
"""

DRIFTED_RUNNING = """
<system xmlns="http://example.com/security-baseline">
  <ntp>
    <server>ntp-rogue.example.net</server>
  </ntp>
  <aaa>
    <server-group>radius-group</server-group>
  </aaa>
</system>
"""

APPROVED_CONFIG = """
<config xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
  <system xmlns="http://example.com/security-baseline">
    <ssh>
      <ciphers>
        <cipher>aes256-gcm</cipher>
      </ciphers>
    </ssh>
  </system>
</config>
"""

NTP_PRECONDITION = xpath_precondition(
    "approved-ntp-server",
    ".//*[local-name()='ntp']/*[local-name()='server']"
    "[text()='ntp-a.example.com']",
)

AAA_PRECONDITION = xpath_precondition(
    "radius-aaa-present",
    ".//*[local-name()='aaa']/*[local-name()='server-group']"
    "[text()='radius-group']",
)


def _fingerprint(device):
    reply = device.get_reply()
    return config_fingerprint(reply.data_ele)


class TestInMemoryPublishGuard(unittest.TestCase):

    def _candidate_device(self):
        device = InMemoryDevice(
            "device-candidate",
            [CANDIDATE_CAP, VALIDATE_CAP],
            BASELINE_RUNNING,
            has_candidate=True,
        )
        return device, FakeManager(device)

    def _running_device(self):
        device = InMemoryDevice(
            "device-running",
            [WRITABLE_RUNNING_CAP, VALIDATE_CAP],
            BASELINE_RUNNING,
            has_candidate=False,
        )
        return device, FakeManager(device)

    def test_candidate_device_is_committed_when_preconditions_hold(self):
        device, fake_manager = self._candidate_device()
        baseline = _fingerprint(device)
        guard = PublishGuard(
            fake_manager,
            preconditions=[NTP_PRECONDITION, AAA_PRECONDITION],
            baseline_fingerprint=baseline,
            device=device.name,
        )

        receipt = guard.publish(APPROVED_CONFIG)

        self.assertEqual(receipt.status, STATUS_COMMITTED)
        self.assertEqual(receipt.allowed_datastore, CANDIDATE)
        self.assertEqual(receipt.commit_datastore, CANDIDATE)
        self.assertTrue(receipt.commit_issued)
        self.assertTrue(receipt.validated)
        self.assertTrue(receipt.effective)
        self.assertEqual(
            device.rpc_calls,
            ["get", "edit-config", "validate", "get", "commit"],
        )
        # The approved change is now part of the effective datastore.
        self.assertIn(
            "aes256-gcm",
            etree.tostring(device.running).decode("utf-8"),
        )

    def test_writable_running_device_applies_directly_without_commit(self):
        device, fake_manager = self._running_device()
        baseline = _fingerprint(device)
        guard = PublishGuard(
            fake_manager,
            preconditions=[NTP_PRECONDITION, AAA_PRECONDITION],
            baseline_fingerprint=baseline,
            device=device.name,
        )

        receipt = guard.publish(APPROVED_CONFIG)

        self.assertEqual(receipt.status, STATUS_APPLIED)
        self.assertEqual(receipt.allowed_datastore, RUNNING)
        self.assertIsNone(receipt.commit_datastore)
        self.assertFalse(receipt.commit_issued)
        self.assertFalse(receipt.candidate_modified)
        self.assertTrue(receipt.effective)
        self.assertNotIn("commit", device.rpc_calls)
        self.assertIn("edit-config", device.rpc_calls)
        self.assertIn(
            "aes256-gcm",
            etree.tostring(device.running).decode("utf-8"),
        )

    def test_inflight_baseline_change_holds_candidate_and_skips_commit(self):
        device, fake_manager = self._candidate_device()
        baseline = _fingerprint(device)
        # Preflight get returns the approved baseline; the re-check sees drift.
        device.pending_drift = DRIFTED_RUNNING
        guard = PublishGuard(
            fake_manager,
            preconditions=[NTP_PRECONDITION, AAA_PRECONDITION],
            baseline_fingerprint=baseline,
            device=device.name,
        )

        receipt = guard.publish(APPROVED_CONFIG)

        self.assertEqual(receipt.status, STATUS_HELD)
        self.assertTrue(receipt.held)
        self.assertIn("baseline drift", receipt.held_reason)
        self.assertTrue(receipt.candidate_modified)
        self.assertTrue(receipt.validated)
        self.assertFalse(receipt.commit_issued)
        self.assertIsNone(receipt.allowed_datastore)
        self.assertNotIn("commit", device.rpc_calls)
        self.assertEqual(
            device.rpc_calls,
            ["get", "edit-config", "validate", "get"],
        )
        # Candidate keeps the staged change; running still reflects the drift.
        self.assertNotIn(
            "aes256-gcm",
            etree.tostring(device.running).decode("utf-8"),
        )
        self.assertIn(
            "ntp-rogue.example.net",
            etree.tostring(device.running).decode("utf-8"),
        )

    def test_unsatisfied_precondition_blocks_edit_and_commit(self):
        device, fake_manager = self._candidate_device()
        guard = PublishGuard(
            fake_manager,
            preconditions=[NTP_PRECONDITION],
            baseline_fingerprint=_fingerprint(device),
            device=device.name,
        )
        device.running = etree.fromstring(DRIFTED_RUNNING)

        receipt = guard.publish(APPROVED_CONFIG)

        self.assertEqual(receipt.status, STATUS_HELD)
        self.assertFalse(receipt.edit_issued)
        self.assertFalse(receipt.commit_issued)
        self.assertNotIn("edit-config", device.rpc_calls)
        self.assertNotIn("commit", device.rpc_calls)
        self.assertFalse(
            all(result.ok for result in receipt.precondition_results)
        )

    def test_missing_validate_capability_holds_after_staging(self):
        device = InMemoryDevice(
            "device-no-validate",
            [CANDIDATE_CAP],
            BASELINE_RUNNING,
            has_candidate=True,
        )
        fake_manager = FakeManager(device)
        guard = PublishGuard(
            fake_manager,
            preconditions=[NTP_PRECONDITION],
            baseline_fingerprint=_fingerprint(device),
            require_validate=True,
            device=device.name,
        )

        receipt = guard.publish(APPROVED_CONFIG)

        self.assertEqual(receipt.status, STATUS_HELD)
        self.assertIn(":validate", receipt.held_reason)
        self.assertTrue(receipt.candidate_modified)
        self.assertFalse(receipt.validated)
        self.assertFalse(receipt.commit_issued)
        self.assertNotIn("commit", device.rpc_calls)
        self.assertNotIn("validate", device.rpc_calls)

    def test_missing_writable_datastore_is_held_without_rpcs(self):
        device = InMemoryDevice(
            "device-readonly",
            [VALIDATE_CAP],
            BASELINE_RUNNING,
            has_candidate=False,
        )
        fake_manager = FakeManager(device)
        guard = PublishGuard(
            fake_manager,
            preconditions=[NTP_PRECONDITION],
            device=device.name,
        )

        receipt = guard.publish(APPROVED_CONFIG)

        self.assertEqual(receipt.status, STATUS_HELD)
        self.assertIsNone(receipt.allowed_datastore)
        self.assertFalse(receipt.edit_issued)
        self.assertEqual(device.rpc_calls, [])

    def test_explicit_running_target_without_capability_is_held(self):
        device, fake_manager = self._candidate_device()
        guard = PublishGuard(fake_manager, device=device.name)

        receipt = guard.publish(APPROVED_CONFIG, target=RUNNING)

        self.assertEqual(receipt.status, STATUS_HELD)
        self.assertIn(":writable-running", receipt.held_reason)
        self.assertNotIn("commit", device.rpc_calls)

    def test_publish_fleet_partitions_committed_and_held_devices(self):
        good_device, good_manager = self._candidate_device()
        drifted_device, drifted_manager = self._candidate_device()
        baseline = _fingerprint(good_device)

        good_guard = PublishGuard(
            good_manager,
            preconditions=[NTP_PRECONDITION],
            baseline_fingerprint=baseline,
            device=good_device.name,
        )

        drifted_guard = PublishGuard(
            drifted_manager,
            preconditions=[NTP_PRECONDITION],
            baseline_fingerprint=baseline,
            device=drifted_device.name,
        )
        drifted_device.running = etree.fromstring(DRIFTED_RUNNING)

        receipts = publish_fleet([
            (good_guard, APPROVED_CONFIG),
            (drifted_guard, APPROVED_CONFIG),
        ])

        self.assertEqual(len(receipts), 2)
        self.assertEqual(receipts[0].status, STATUS_COMMITTED)
        self.assertEqual(receipts[0].allowed_datastore, CANDIDATE)
        self.assertEqual(receipts[1].status, STATUS_HELD)
        self.assertNotIn("commit", drifted_device.rpc_calls)

    def test_custom_callable_precondition_is_supported(self):
        device, fake_manager = self._running_device()

        def check(data_ele):
            servers = data_ele.xpath(
                ".//*[local-name()='ntp']/*[local-name()='server']/text()"
            )
            if "ntp-a.example.com" in servers:
                return PreconditionResult.satisfied("ntp")
            return PreconditionResult.unsatisfied("ntp", "unexpected ntp")

        guard = PublishGuard(
            fake_manager,
            preconditions=[Precondition("ntp", check)],
            device=device.name,
        )

        receipt = guard.publish(APPROVED_CONFIG)

        self.assertEqual(receipt.status, STATUS_APPLIED)
        self.assertTrue(receipt.precondition_results[0].ok)

    def test_receipt_dictionary_round_trip(self):
        device, fake_manager = self._candidate_device()
        guard = PublishGuard(
            fake_manager,
            preconditions=[NTP_PRECONDITION],
            baseline_fingerprint=_fingerprint(device),
            device=device.name,
        )

        receipt = guard.publish(APPROVED_CONFIG)
        payload = receipt.to_dict()

        self.assertEqual(payload["status"], STATUS_COMMITTED)
        self.assertEqual(payload["allowed_datastore"], CANDIDATE)
        self.assertTrue(payload["commit_issued"])
        self.assertEqual(
            payload["precondition_results"][0][0], "approved-ntp-server"
        )


if __name__ == "__main__":
    unittest.main()


class TestManagerPublishChecked(unittest.TestCase):

    def test_manager_publish_checked_returns_receipt_and_commits(self):
        from unittest.mock import MagicMock

        from ncclient import manager as manager_module

        device = InMemoryDevice(
            "device-via-manager",
            [CANDIDATE_CAP, VALIDATE_CAP],
            BASELINE_RUNNING,
            has_candidate=True,
        )
        fake_manager = FakeManager(device)
        session = MagicMock()
        session._server_capabilities = device.capabilities
        mgr = manager_module.Manager(session, device_handler=None)

        # Bind only the operations the guard needs onto the real Manager.
        mgr.get = fake_manager.get
        mgr.edit_config = fake_manager.edit_config
        mgr.validate = fake_manager.validate
        mgr.commit = fake_manager.commit

        receipt = mgr.publish_checked(
            APPROVED_CONFIG,
            preconditions=[NTP_PRECONDITION],
            baseline_fingerprint=_fingerprint(device),
            device=device.name,
        )

        self.assertEqual(receipt.status, STATUS_COMMITTED)
        self.assertEqual(receipt.allowed_datastore, CANDIDATE)
        self.assertIn("commit", device.rpc_calls)
