import os
import unittest
from unittest.mock import patch

import ncclient.transport
from ncclient import manager
from ncclient.capabilities import Capabilities
from ncclient.evidence import (
    EvidenceKind,
    EvidenceRecorder,
    get_recorder,
)
from ncclient.operations.errors import TimeoutExpiredError
from ncclient.operations.rpc import RPC
from ncclient.xml_ import new_ele, sub_ele

PATCH_EVENT = 'ncclient.operations.rpc.Event.is_set'
NOTIF_NS = "urn:ietf:params:xml:ns:netconf:notification:1.0"


def ok_reply(message_id):
    return (
        '<rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" '
        'message-id="%s"><ok/></rpc-reply>' % message_id
    )


def error_reply(message_id):
    return (
        '<rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" '
        'message-id="%s"><rpc-error>'
        '<error-type>application</error-type>'
        '<error-tag>invalid-value</error-tag>'
        '<error-severity>error</error-severity>'
        '<error-message>syntax error</error-message>'
        '</rpc-error></rpc-reply>' % message_id
    )


def notification(event_name="config-change"):
    return (
        '<notification xmlns="%s"><eventTime>2026-12-01T00:00:00Z</eventTime>'
        '<%s xmlns="http://example.com/yang/event"><device>r1</device></%s>'
        '</notification>' % (NOTIF_NS, event_name, event_name)
    )


class FakeHarness:
    """A Session without a live transport thread that can be fed documents."""

    def __init__(self, session_id, max_payload=EvidenceRecorder.DEFAULT_MAX_PAYLOAD):
        # The default handler keeps the namespace sanity check enabled, so the
        # RPCReplyListener ignores notification documents as ncclient does in
        # production interleave use.
        self.device_handler = manager.make_device_handler({'name': 'default'})
        capabilities = Capabilities(self.device_handler.get_capabilities())
        self.session = ncclient.transport.Session(capabilities)
        self.session._id = session_id
        self.recorder = EvidenceRecorder(
            self.session, max_payload=max_payload)

    def new_rpc(self, async_mode=False):
        return RPC(self.session, self.device_handler,
                   raise_mode=0, timeout=0, async_mode=async_mode)

    def feed(self, raw):
        # Mirrors the path the real receive thread takes once a full document
        # has been parsed off the transport.
        self.session._dispatch_message(raw)


class EvidenceTest(unittest.TestCase):

    def _commit_node(self):
        node = new_ele("commit")
        sub_ele(node, "confirmed")
        return node

    def test_recorder_is_opt_in(self):
        capabilities = Capabilities([])
        session = ncclient.transport.Session(capabilities)
        self.assertIsNone(get_recorder(session))

    @patch('ncclient.transport.Session.send')
    @patch(PATCH_EVENT)
    def test_two_sessions_interleaved_replies_are_traceable(self, _evt, _send):
        # Two independent device sessions; their receipts are interleaved.
        first = FakeHarness("1001")
        second = FakeHarness("1002")

        rpc_a = first.new_rpc(async_mode=True)
        rpc_b = second.new_rpc(async_mode=True)
        rpc_c = first.new_rpc(async_mode=True)
        for rpc in (rpc_a, rpc_b, rpc_c):
            rpc._request(self._commit_node())  # records the request, returns now

        # Interleave the two sessions' normal receipts: a, b, c.
        first.feed(ok_reply(rpc_a.id))
        second.feed(ok_reply(rpc_b.id))
        first.feed(ok_reply(rpc_c.id))

        for harness, rpc in ((first, rpc_a), (second, rpc_b), (first, rpc_c)):
            result = harness.recorder.result_for_message(rpc.id)
            self.assertIsNotNone(result)
            self.assertEqual(result.status, "success")
            self.assertEqual(result.session_id, harness.session.id)

            basis = harness.recorder.basis_for(result)
            self.assertIn("request", basis)
            self.assertIn("reply", basis)
            self.assertEqual(basis["request"].kind, EvidenceKind.RPC_REQUEST)
            self.assertEqual(basis["reply"].kind, EvidenceKind.RPC_REPLY)
            self.assertEqual(basis["reply"].message_id, rpc.id)
            # Every conclusion is pinned to the device session that produced it.
            self.assertEqual(basis["reply"].session_id, harness.session.id)

        # Session identity cannot be confused across recorders.
        self.assertEqual(
            first.recorder.result_for_message(rpc_b.id), None)
        self.assertEqual(
            second.recorder.result_for_message(rpc_a.id), None)

    @patch('ncclient.transport.Session.send')
    @patch(PATCH_EVENT)
    def test_unconfirmed_rpc_has_no_reply_basis(self, _evt, _send):
        harness = FakeHarness("2001")
        rpc = harness.new_rpc()
        _evt.return_value = False  # event never set -> no confirmation

        with self.assertRaises(TimeoutExpiredError):
            rpc._request(self._commit_node())

        result = harness.recorder.result_for_message(rpc.id)
        self.assertEqual(result.status, "no_confirmation")
        basis = harness.recorder.basis_for(result)
        self.assertIn("request", basis)          # the request is on record ...
        self.assertNotIn("reply", basis)         # ... but no reply backs it ...
        self.assertNotIn("error", basis)
        # And no stray reply record exists for this message.
        self.assertEqual(
            harness.recorder.records(EvidenceKind.RPC_REPLY), [])

    @patch('ncclient.transport.Session.send')
    def test_async_rpc_records_result_when_reply_later_arrives(self, _send):
        harness = FakeHarness("3001")
        rpc = harness.new_rpc(async_mode=True)
        node = self._commit_node()
        self.assertIs(rpc._request(node), rpc)  # returns immediately

        # Before the reply there is a request but no conclusion yet.
        self.assertIsNone(harness.recorder.result_for_message(rpc.id))
        self.assertEqual(len(harness.recorder.records(EvidenceKind.RPC_REQUEST)), 1)

        harness.feed(ok_reply(rpc.id))  # reply arrives later on the session

        result = harness.recorder.result_for_message(rpc.id)
        self.assertEqual(result.status, "success")
        self.assertIn("reply", harness.recorder.basis_for(result))

    @patch('ncclient.transport.Session.send')
    @patch(PATCH_EVENT)
    def test_rpc_error_reply_is_distinct_from_success(self, _evt, _send):
        harness = FakeHarness("4001")
        rpc = harness.new_rpc(async_mode=True)
        rpc._request(self._commit_node())
        harness.feed(error_reply(rpc.id))

        result = harness.recorder.result_for_message(rpc.id)
        self.assertEqual(result.status, "rpc_error")
        basis = harness.recorder.basis_for(result)
        self.assertEqual(basis["reply"].kind, EvidenceKind.RPC_REPLY)

    @patch('ncclient.transport.Session.send')
    def test_notification_reply_and_result_are_separate_kinds(self, _send):
        harness = FakeHarness("5001")
        rpc = harness.new_rpc(async_mode=True)
        rpc._request(self._commit_node())

        # A notification arrives between request and reply; it must not be
        # mistaken for an rpc-reply.
        harness.feed(notification())
        harness.feed(ok_reply(rpc.id))

        kinds = [r.kind for r in harness.recorder]
        self.assertEqual(kinds.count(EvidenceKind.NOTIFICATION), 1)
        self.assertEqual(kinds.count(EvidenceKind.RPC_REPLY), 1)
        self.assertEqual(kinds.count(EvidenceKind.RPC_REQUEST), 1)
        self.assertEqual(kinds.count(EvidenceKind.OPERATION_RESULT), 1)

        notif = harness.recorder.notifications()[0]
        self.assertIsNone(notif.message_id)
        self.assertEqual(notif.operation, "config-change")
        self.assertEqual(notif.session_id, "5001")

    @patch('ncclient.transport.Session.send')
    def test_transport_error_conclusion_is_grounded_once(self, _send):
        harness = FakeHarness("6001")
        rpc = harness.new_rpc(async_mode=True)
        rpc._request(self._commit_node())

        failure = ConnectionResetError("peer closed the session")
        # Simulate the receive thread dispatching the error to listeners,
        # followed by the RPC layer's own delivery of the same exception.
        harness.session._dispatch_error(failure)
        rpc.deliver_error(failure)

        self.assertEqual(
            len(harness.recorder.records(EvidenceKind.TRANSPORT_ERROR)), 1)
        result = harness.recorder.result_for_message(rpc.id)
        self.assertEqual(result.status, "transport_error")
        basis = harness.recorder.basis_for(result)
        self.assertIn("request", basis)
        self.assertIn("error", basis)
        self.assertNotIn("reply", basis)

    @patch('ncclient.transport.Session.send')
    def test_unsolicited_reply_remains_available_as_evidence(self, _send):
        # The recorder observes messages independently of the RPC registry,
        # so a reply with no matching in-flight RPC is still retained even
        # though no operation can claim it.
        harness = FakeHarness("6501")
        harness.feed(ok_reply("urn:uuid:no-such-rpc"))  # no in-flight RPC

        replies = harness.recorder.records(EvidenceKind.RPC_REPLY)
        self.assertEqual(len(replies), 1)
        self.assertEqual(replies[0].message_id, "urn:uuid:no-such-rpc")
        self.assertEqual(replies[0].session_id, "6501")
        # Without a request there can be no grounded conclusion either.
        self.assertIsNone(
            harness.recorder.result_for_message("urn:uuid:no-such-rpc"))

    @patch('ncclient.transport.Session.send')
    def test_full_business_config_is_not_persisted(self, _send):
        harness = FakeHarness("7001", max_payload=128)
        big_config = "<config>" + ("<vlan>100</vlan>" * 200) + "</config>"
        rpc = harness.new_rpc(async_mode=True)
        # A get-config style reply carrying a large payload.
        raw = (
            '<rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" '
            'message-id="%s"><data>%s</data></rpc-reply>'
            % (rpc.id, big_config)
        )
        harness.feed(raw)

        reply = harness.recorder.records(EvidenceKind.RPC_REPLY)[0]
        self.assertTrue(reply.truncated)
        self.assertLessEqual(len(reply.payload), 128)
        self.assertNotIn(big_config, reply.payload)

    def test_offline_roundtrip_preserves_evidence_and_basis(self):
        harness = FakeHarness("8001")
        rpc = harness.new_rpc(async_mode=True)
        with patch('ncclient.transport.Session.send'):
            rpc._request(self._commit_node())
        harness.feed(notification("link-down"))
        harness.feed(ok_reply(rpc.id))

        path = os.path.join(os.environ.get("TMPDIR", "/tmp"),
                            "ncclient_evidence_%s.json" % os.getpid())
        try:
            count = harness.recorder.save(path)
            self.assertEqual(count, len(harness.recorder))

            offline = EvidenceRecorder.load(path)
            self.assertEqual(len(offline), count)
            result = offline.result_for_message(rpc.id)
            self.assertEqual(result.status, "success")
            basis = offline.basis_for(result)
            self.assertEqual(basis["request"].session_id, "8001")
            self.assertEqual(basis["reply"].message_id, rpc.id)
            self.assertEqual(len(offline.notifications()), 1)
            self.assertIsNone(offline.session)  # not attached to a live session
        finally:
            os.remove(path)


class ManagerEvidenceTest(unittest.TestCase):

    def _manager(self, evidence):
        device_handler = manager.make_device_handler({'name': 'junos'})
        capabilities = Capabilities(device_handler.get_capabilities())
        session = ncclient.transport.Session(capabilities)
        session._id = "9001"
        return manager.Manager(
            session, device_handler, evidence=evidence), session

    def test_manager_without_evidence_raises_on_save(self):
        mgr, _ = self._manager(False)
        self.assertIsNone(mgr.evidence)
        with self.assertRaises(RuntimeError):
            mgr.save_evidence(os.path.join(
                os.environ.get("TMPDIR", "/tmp"), "nope.json"))

    def test_manager_with_evidence_collects_and_saves(self):
        mgr, session = self._manager({"max_payload": 64})
        self.assertIsNotNone(mgr.evidence)
        self.assertIs(get_recorder(session), mgr.evidence)

        rpc = RPC(session, mgr._device_handler, raise_mode=0, timeout=0,
                  async_mode=True)
        with patch('ncclient.transport.Session.send'):
            rpc._request(new_ele("commit"))
        session._dispatch_message(ok_reply(rpc.id))

        path = os.path.join(os.environ.get("TMPDIR", "/tmp"),
                            "mgr_evidence_%s.json" % os.getpid())
        try:
            self.assertGreater(mgr.save_evidence(path), 0)
            offline = EvidenceRecorder.load(path)
            self.assertEqual(
                offline.result_for_message(rpc.id).status, "success")
        finally:
            os.remove(path)


if __name__ == "__main__":
    unittest.main()
