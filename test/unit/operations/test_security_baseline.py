"""Deterministic regressions for a NETCONF security-baseline submission.

The tests deliberately exercise the real ncclient operations (edit-config,
validate and commit) against an in-process NETCONF session.  The fake device
owns both the capability advertisement and the commit state machine, while the
clock is advanced explicitly by the test.  Every RPC is recorded together with
its reply, so the approval decision can be audited without trusting the
workflow object that performed it.
"""

import json
import unittest
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional

from lxml import etree

from ncclient import manager
from ncclient.capabilities import Capabilities
from ncclient.operations import RaiseMode
from ncclient.operations.errors import MissingCapabilityError, OperationError
from ncclient.operations.rpc import RPCError, RPCReply, RPCReplyListener
from ncclient.transport.errors import TransportError
from ncclient.transport.session import Session
from ncclient.xml_ import (
    BASE_NS_1_0,
    new_ele,
    qualify,
    sub_ele,
    to_ele,
    to_xml,
)


CAPABILITY_URIS = {
    "candidate": "urn:ietf:params:netconf:capability:candidate:1.0",
    "validate": "urn:ietf:params:netconf:capability:validate:1.0",
    "confirmed": "urn:ietf:params:netconf:capability:confirmed-commit:1.0",
}
BASE_CAPABILITIES = (
    "urn:ietf:params:netconf:base:1.0",
    CAPABILITY_URIS["candidate"],
    CAPABILITY_URIS["validate"],
    CAPABILITY_URIS["confirmed"],
)


class ManualClock:

    def __init__(self, now=1000000.0):
        self._now = float(now)

    def now(self):
        return self._now

    def advance(self, seconds):
        self._now += float(seconds)
        return self._now


class ApprovalState(str, Enum):
    IDLE = "idle"
    TEMPORARY = "temporary"
    CONFIRMED = "confirmed"
    ROLLED_BACK = "rolled_back"


class ApprovalOutcome(str, Enum):
    REJECTED = "rejected"
    TEMPORARY = "temporary"
    CONFIRMED = "confirmed"


@dataclass(frozen=True)
class PendingCommit:
    previous_running_revision: int
    revision: int
    timeout: int
    deadline: float
    persist_id: Optional[str]


@dataclass(frozen=True)
class RPCTransaction:
    stage: str
    operation: str
    message_id: str
    reply_message_id: str
    clock_now: float
    request_xml: str
    reply_xml: str
    reply_ok: bool
    detail: Dict[str, Any]
    state_before: Dict[str, Any]
    state_after: Dict[str, Any]

    def evidence(self):
        return {
            "stage": self.stage,
            "operation": self.operation,
            "message_id": self.message_id,
            "reply_message_id": self.reply_message_id,
            "clock": self.clock_now,
            "reply_ok": self.reply_ok,
            "reply_detail": self.detail,
            "state_before": self.state_before,
            "state_after": self.state_after,
            "request_xml": self.request_xml,
            "reply_xml": self.reply_xml,
        }


@dataclass
class ApprovalAttempt:
    outcome: ApprovalOutcome
    transactions: List[RPCTransaction]
    device_state: Dict[str, Any]
    persist_id: Optional[str] = None
    timeout: Optional[int] = None
    error: Optional[BaseException] = None

    def evidence(self):
        return {
            "outcome": self.outcome.value,
            "error": None if self.error is None else "%s: %s" % (
                type(self.error).__name__, self.error),
            "rpc_timeline": [transaction.evidence()
                             for transaction in self.transactions],
            "device_state": self.device_state,
        }


class ApprovalEvidenceError(AssertionError):
    pass


def _require(condition, message):
    if not condition:
        raise ApprovalEvidenceError(message)


def _reply_detail(reply_xml):
    root = to_ele(reply_xml)
    detail = {}
    for name in ("candidate-state", "validated-candidate", "commit-status"):
        element = root.find(qualify(name))
        if element is not None:
            detail[name] = dict(element.attrib)
    return detail


class FakeSecurityBaselineDevice:
    """A strict NETCONF device with a manually driven confirmed-commit clock."""

    def __init__(self, clock, capabilities=None):
        self.clock = clock
        self.capabilities = tuple(BASE_CAPABILITIES if capabilities is None
                                  else capabilities)
        self._capabilities = Capabilities(self.capabilities)
        self.running_revision = 1
        self.candidate_revision = 1
        self.validated_revision = None
        self.pending = None
        self.status = ApprovalState.IDLE
        self.candidate_xml = None

    def supports(self, capability):
        return capability in self._capabilities

    def snapshot(self):
        self._expire_if_needed()
        return {
            "status": self.status.value,
            "running_revision": self.running_revision,
            "candidate_revision": self.candidate_revision,
            "validated_revision": self.validated_revision,
            "pending_revision": (None if self.pending is None
                                 else self.pending.revision),
            "pending_deadline": (None if self.pending is None
                                 else self.pending.deadline),
            "pending_persist_id": (None if self.pending is None
                                   else self.pending.persist_id),
            "clock": self.clock.now(),
        }

    def _expire_if_needed(self):
        if self.pending is not None and self.clock.now() >= self.pending.deadline:
            self.running_revision = self.pending.previous_running_revision
            self.candidate_revision = self.running_revision
            self.validated_revision = None
            self.pending = None
            self.status = ApprovalState.ROLLED_BACK

    def _ok(self, message_id, payload=""):
        return (
            '<rpc-reply xmlns="%s" message-id="%s"><ok/>%s</rpc-reply>'
            % (BASE_NS_1_0, message_id, payload)
        )

    def _error(self, message_id, tag, message):
        return (
            '<rpc-reply xmlns="%s" message-id="%s">'
            '<rpc-error><error-type>protocol</error-type>'
            '<error-tag>%s</error-tag><error-severity>error</error-severity>'
            '<error-message>%s</error-message></rpc-error></rpc-reply>'
            % (BASE_NS_1_0, message_id, tag, message)
        )

    @staticmethod
    def _child_text(parent, name):
        child = parent.find(qualify(name))
        return None if child is None else child.text
    def handle(self, operation, request, message_id):
        self._expire_if_needed()
        operation_element = list(request)[0]

        if operation == "edit-config":
            return self._handle_edit_config(
                operation_element, message_id)
        if operation == "validate":
            return self._handle_validate(operation_element, message_id)
        if operation == "commit":
            return self._handle_commit(operation_element, message_id)
        return self._error(message_id, "operation-not-supported",
                           "unsupported operation %s" % operation)

    def _handle_edit_config(self, operation, message_id):
        if not self.supports(":candidate"):
            return self._error(message_id, "operation-not-supported",
                               "candidate datastore is not supported")
        target = operation.find(qualify("target"))
        if target is None or len(target) == 0:
            return self._error(message_id, "missing-element",
                               "edit-config requires a target")
        target_name = etree.QName(target[0]).localname
        if target_name != "candidate":
            return self._error(message_id, "invalid-value",
                               "this baseline only edits the candidate store")
        config = operation.find(qualify("config"))
        if config is None:
            return self._error(message_id, "missing-element",
                               "edit-config requires a config element")

        self.candidate_revision += 1
        self.validated_revision = None
        self.candidate_xml = to_xml(config)
        return self._ok(
            message_id,
            '<candidate-state revision="%d"/>' % self.candidate_revision)

    def _handle_validate(self, operation, message_id):
        if not self.supports(":validate"):
            return self._error(message_id, "operation-not-supported",
                               "validate is not supported")
        source = operation.find(qualify("source"))
        if source is None or len(source) == 0:
            return self._error(message_id, "missing-element",
                               "validate requires a source")
        source_name = etree.QName(source[0]).localname
        if source_name != "candidate":
            return self._error(message_id, "invalid-value",
                               "this baseline only validates the candidate store")

        self.validated_revision = self.candidate_revision
        return self._ok(
            message_id,
            '<validated-candidate revision="%d"/>'
            % self.validated_revision)

    def _handle_commit(self, operation, message_id):
        if not self.supports(":candidate"):
            return self._error(message_id, "operation-not-supported",
                               "candidate datastore is not supported")

        confirmed = operation.find(qualify("confirmed")) is not None
        persist = self._child_text(operation, "persist")
        persist_id = self._child_text(operation, "persist-id")

        if confirmed:
            if not self.supports(":confirmed-commit"):
                return self._error(
                    message_id, "operation-not-supported",
                    "confirmed-commit is not supported")
            if self.validated_revision != self.candidate_revision:
                return self._error(
                    message_id, "operation-failed",
                    "candidate revision must be validated before a confirmed commit")
            timeout_text = self._child_text(operation, "confirm-timeout")
            try:
                timeout = 600 if timeout_text is None else int(timeout_text)
            except ValueError:
                return self._error(message_id, "invalid-value",
                                   "confirm-timeout must be an integer")
            if timeout <= 0:
                return self._error(message_id, "invalid-value",
                                   "confirm-timeout must be positive")

            previous_revision = (self.pending.previous_running_revision
                                 if self.pending is not None
                                 else self.running_revision)
            deadline = self.clock.now() + timeout
            self.running_revision = self.candidate_revision
            self.pending = PendingCommit(
                previous_running_revision=previous_revision,
                revision=self.candidate_revision,
                timeout=timeout,
                deadline=deadline,
                persist_id=persist,
            )
            self.status = ApprovalState.TEMPORARY
            payload = (
                '<commit-status state="temporary" revision="%d" '
                'timeout="%d" deadline="%.6f"%s/>'
                % (self.candidate_revision, timeout, deadline,
                   "" if persist is None
                   else ' persist="%s"' % persist)
            )
            return self._ok(message_id, payload)

        if persist_id is not None:
            if self.pending is None:
                return self._error(
                    message_id, "invalid-value",
                    "no confirmed commit is in progress for this persist-id")
            if self.pending.persist_id != persist_id:
                return self._error(
                    message_id, "invalid-value",
                    "persist-id does not match the pending confirmed commit")

        if self.pending is not None:
            final_revision = self.pending.revision
        else:
            final_revision = self.candidate_revision

        self.running_revision = final_revision
        self.candidate_revision = final_revision
        self.validated_revision = final_revision
        self.pending = None
        self.status = ApprovalState.CONFIRMED
        return self._ok(
            message_id,
            '<commit-status state="confirmed" revision="%d"/>'
            % final_revision)


class FakeNetconfSession(Session):
    """Session double: answers each request from the fake device immediately."""

    def __init__(self, device):
        super().__init__(Capabilities(device.capabilities))
        self._server_capabilities = Capabilities(device.capabilities)
        self._connected = True
        self.device = device
        self.transactions = []

    def send(self, message):
        if not self.connected:
            raise TransportError("Not connected to NETCONF server")

        request = to_ele(message)
        message_id = request.get("message-id")
        operation_element = list(request)[0]
        operation = etree.QName(operation_element).localname
        stage = self._stage_for(operation, operation_element)

        state_before = self.device.snapshot()
        reply_xml = self.device.handle(operation, request, message_id)
        state_after = self.device.snapshot()
        reply_root = to_ele(reply_xml)
        reply_message_id = reply_root.get("message-id")
        reply_ok = RPCReply(reply_xml).ok

        self.transactions.append(RPCTransaction(
            stage=stage,
            operation=operation,
            message_id=message_id,
            reply_message_id=reply_message_id,
            clock_now=self.device.clock.now(),
            request_xml=message,
            reply_xml=reply_xml,
            reply_ok=reply_ok,
            detail=_reply_detail(reply_xml),
            state_before=state_before,
            state_after=state_after,
        ))

        listener = self.get_listener_instance(RPCReplyListener)
        rpc = listener._id2rpc[message_id]
        rpc.deliver_reply(reply_xml)

    @staticmethod
    def _stage_for(operation, operation_element):
        if operation == "commit":
            if operation_element.find(qualify("confirmed")) is not None:
                return "commit-confirmed"
            return "commit-final"
        return operation


class ManagerFinalizer:

    def confirm(self, connection, persist_id):
        return connection.commit(persist_id=persist_id)


class ExpiringFinalizer:

    def __init__(self, clock, seconds):
        self.clock = clock
        self.seconds = seconds

    def confirm(self, connection, persist_id):
        self.clock.advance(self.seconds)
        return connection.commit(persist_id=persist_id)


class WrongTokenFinalizer:

    def confirm(self, connection, persist_id):
        return connection.commit(persist_id=persist_id + "-wrong")


class SkippingFinalizer:
    """A stand-in that pretends the final confirmation succeeded."""

    def __init__(self):
        self.forged_reply = RPCReply(
            '<rpc-reply xmlns="%s" message-id="urn:uuid:forged-final">'
            '<ok/><commit-status state="confirmed" revision="2"/>'
            '</rpc-reply>' % BASE_NS_1_0)

    def confirm(self, connection, persist_id):
        return self.forged_reply


class SecurityBaselineSubmitter:
    """Approval workflow used only to drive and audit the regression."""

    REQUIRED_CAPABILITIES = (":candidate", ":validate", ":confirmed-commit")

    def __init__(self, session, connection):
        self.session = session
        self.connection = connection

    def _new_transactions(self, start):
        return list(self.session.transactions[start:])

    def _missing_capabilities(self):
        return [capability for capability in self.REQUIRED_CAPABILITIES
                if capability not in self.session.server_capabilities]

    def start(self, config, timeout=120, persist_id="baseline-approval"):
        missing = self._missing_capabilities()
        if missing:
            return ApprovalAttempt(
                outcome=ApprovalOutcome.REJECTED,
                transactions=[],
                device_state=self.session.device.snapshot(),
                persist_id=persist_id,
                timeout=timeout,
                error=MissingCapabilityError(
                    "missing capabilities: %s" % ", ".join(missing)),
            )

        start = len(self.session.transactions)
        try:
            self.connection.edit_config(target="candidate", config=config)
            self.connection.validate(source="candidate")
            self.connection.commit(
                confirmed=True, timeout=str(timeout), persist=persist_id)
        except (MissingCapabilityError, RPCError, OperationError) as error:
            return ApprovalAttempt(
                outcome=ApprovalOutcome.REJECTED,
                transactions=self._new_transactions(start),
                device_state=self.session.device.snapshot(),
                persist_id=persist_id,
                timeout=timeout,
                error=error,
            )

        return ApprovalAttempt(
            outcome=ApprovalOutcome.TEMPORARY,
            transactions=self._new_transactions(start),
            device_state=self.session.device.snapshot(),
            persist_id=persist_id,
            timeout=timeout,
        )

    def confirm(self, attempt, finalizer=None):
        if attempt.outcome != ApprovalOutcome.TEMPORARY:
            return attempt

        start = len(self.session.transactions)
        try:
            reply = (finalizer or ManagerFinalizer()).confirm(
                self.connection, attempt.persist_id)
        except (MissingCapabilityError, RPCError, OperationError) as error:
            return ApprovalAttempt(
                outcome=ApprovalOutcome.TEMPORARY,
                transactions=(list(attempt.transactions)
                              + self._new_transactions(start)),
                device_state=self.session.device.snapshot(),
                persist_id=attempt.persist_id,
                timeout=attempt.timeout,
                error=error,
            )

        if not reply.ok:
            return ApprovalAttempt(
                outcome=ApprovalOutcome.TEMPORARY,
                transactions=(list(attempt.transactions)
                              + self._new_transactions(start)),
                device_state=self.session.device.snapshot(),
                persist_id=attempt.persist_id,
                timeout=attempt.timeout,
                error=RPCError(to_ele(reply.xml)),
            )

        return ApprovalAttempt(
            outcome=ApprovalOutcome.CONFIRMED,
            transactions=(list(attempt.transactions)
                          + self._new_transactions(start)),
            device_state=self.session.device.snapshot(),
            persist_id=attempt.persist_id,
            timeout=attempt.timeout,
        )

    def submit(self, config, timeout=120, persist_id="baseline-approval",
               finalizer=None):
        attempt = self.start(config, timeout, persist_id)
        return self.confirm(attempt, finalizer)


def _request_element(transaction):
    return list(to_ele(transaction.request_xml))[0]


def _require_datastore(operation, name, datastore):
    node = operation.find(qualify(name))
    _require(node is not None and len(node) == 1,
             "%s is missing its %s datastore" % (operation.tag, name))
    actual = etree.QName(node[0]).localname
    _require(actual == datastore,
             "%s selected %s, expected %s" % (name, actual, datastore))


def _require_reply_owns_request(transaction):
    _require(transaction.reply_message_id == transaction.message_id,
             "%s reply does not belong to its request" % transaction.stage)


def _require_edit_request(transaction, device_before):
    operation = _request_element(transaction)
    _require_datastore(operation, "target", "candidate")
    _require(operation.find(qualify("config")) is not None,
             "edit-config request is missing the config payload")
    candidate_state = transaction.detail.get("candidate-state", {})
    _require(
        candidate_state.get("revision") == str(
            transaction.state_after["candidate_revision"]),
        "edit-config reply does not describe the candidate it staged")
    _require(
        transaction.state_after["candidate_revision"]
        > device_before["candidate_revision"],
        "edit-config did not advance the candidate revision")


def _require_validate_request(transaction):
    operation = _request_element(transaction)
    _require_datastore(operation, "source", "candidate")
    validated = transaction.detail.get("validated-candidate", {})
    _require(
        validated.get("revision") == str(
            transaction.state_after["candidate_revision"]),
        "validate reply does not describe the candidate it validated")
    _require(
        transaction.state_after["validated_revision"]
        == transaction.state_after["candidate_revision"],
        "validate did not record the candidate revision as validated")


def _require_confirmed_request(transaction, attempt):
    operation = _request_element(transaction)
    _require(operation.find(qualify("confirmed")) is not None,
             "confirmed-commit request is missing <confirmed>")
    timeout = operation.find(qualify("confirm-timeout"))
    _require(timeout is not None and timeout.text == str(attempt.timeout),
             "confirmed-commit request did not carry the requested timeout")
    persist = operation.find(qualify("persist"))
    _require(persist is not None and persist.text == attempt.persist_id,
             "confirmed-commit request did not carry its persist token")
    _require(operation.find(qualify("persist-id")) is None,
             "confirmed-commit request must not carry persist-id")
    confirmed = transaction.detail.get("commit-status", {})
    _require(confirmed.get("state") == "temporary",
             "confirmed-commit reply did not report the temporary state")
    _require(confirmed.get("timeout") == str(attempt.timeout),
             "confirmed-commit reply did not report the requested timeout")
    _require(
        transaction.state_after["status"] == "temporary",
        "confirmed-commit did not leave the device temporarily effective")
    _require(
        abs(float(confirmed["deadline"])
            - transaction.state_after["pending_deadline"]) < 1e-6,
        "confirmed-commit reply deadline does not match device state")


def _require_final_request(transaction, attempt):
    operation = _request_element(transaction)
    _require(operation.find(qualify("confirmed")) is None,
             "final commit must not request another confirmed commit")
    _require(operation.find(qualify("persist")) is None,
             "final commit must not resend persist")
    persist_id = operation.find(qualify("persist-id"))
    _require(
        persist_id is not None and persist_id.text == attempt.persist_id,
        "final commit did not carry the persist-id it confirms")
    final = transaction.detail.get("commit-status", {})
    _require(final.get("state") == "confirmed",
             "final commit reply did not report the confirmed state")
    _require(transaction.state_after["status"] == "confirmed",
             "final commit did not leave the device confirmed")


def verify_approval(attempt, device):
    """Derive the approval verdict from RPC replies and device state.

    The attempt's own ``outcome`` is checked against the evidence instead of
    being trusted.  In particular, a final confirmation is only accepted when
    it has a real commit RPC in the timeline with a matching message-id.
    """

    transactions = list(attempt.transactions)
    live_state = device.snapshot()
    expected_prefix = ["edit-config", "validate", "commit-confirmed"]
    stages = [transaction.stage for transaction in transactions]

    if attempt.outcome == ApprovalOutcome.REJECTED:
        _require(
            not any(transaction.stage == "commit-confirmed"
                    and transaction.reply_ok for transaction in transactions),
            "rejected attempt contains a successful confirmed commit")
        _require(live_state["status"] != ApprovalState.CONFIRMED.value,
                 "rejected attempt left the device in the confirmed state")
        return attempt.evidence()

    _require(stages[:3] == expected_prefix,
             "approval timeline is missing edit/validate/confirmed-commit: %s"
             % stages)
    for transaction in transactions[:3]:
        _require(transaction.reply_ok,
                 "%s was not acknowledged by its own reply" %
                 transaction.stage)
        _require_reply_owns_request(transaction)

    _require_edit_request(transactions[0], transactions[0].state_before)
    _require_validate_request(transactions[1])
    _require_confirmed_request(transactions[2], attempt)

    if attempt.outcome == ApprovalOutcome.TEMPORARY:
        _require(
            len(stages) in (3, 4),
            "temporary approval has an unexpected RPC timeline: %s" % stages)
        if len(stages) == 4:
            _require(stages[3] == "commit-final",
                     "only commit-final may follow commit-confirmed")
            final_transaction = transactions[3]
            _require_reply_owns_request(final_transaction)
            _require(
                not final_transaction.reply_ok
                or live_state["status"] != ApprovalState.CONFIRMED.value,
                "final commit succeeded but the attempt was reported as temporary")
        _require(
            live_state["status"] in (ApprovalState.TEMPORARY.value,
                                     ApprovalState.ROLLED_BACK.value),
            "temporary approval ended in state %s" % live_state["status"])
        evidence = attempt.evidence()
        evidence["device_state"] = live_state
        return evidence

    _require(stages[:3] == expected_prefix
             and len(stages) >= 4
             and stages[3] == "commit-final"
             and all(stage == "commit-final" for stage in stages[3:]),
             "final approval is missing a real commit-final RPC: %s" % stages)
    _require(len(set(transaction.message_id for transaction in transactions))
             == len(transactions), "RPC message-ids are not unique")
    for previous, current in zip(transactions, transactions[1:]):
        _require(previous.clock_now <= current.clock_now,
                 "RPC timeline is not monotonic")

    final_transaction = transactions[-1]
    _require(final_transaction.reply_ok,
             "final commit was not acknowledged by its own reply")
    _require_reply_owns_request(final_transaction)
    _require_final_request(final_transaction, attempt)
    _require(live_state["status"] == ApprovalState.CONFIRMED.value,
             "device is not finally confirmed")
    _require(live_state["pending_revision"] is None,
             "confirmed approval still has a pending rollback")
    _require(live_state["running_revision"] == live_state["candidate_revision"],
             "confirmed running configuration differs from the candidate")

    evidence = attempt.evidence()
    evidence["device_state"] = live_state
    evidence["verified_outcome"] = ApprovalOutcome.CONFIRMED.value
    return evidence


def baseline_config(hostname):
    config = new_ele("config")
    system = sub_ele(config, "system")
    sub_ele(system, "host-name").text = hostname
    return config


class TestSecurityBaselineApproval(unittest.TestCase):

    def setUp(self):
        self.clock = ManualClock()
        self.device = FakeSecurityBaselineDevice(self.clock)
        self.session = FakeNetconfSession(self.device)
        self.connection = manager.Manager(
            self.session,
            manager.make_device_handler({}),
            timeout=1,
            raise_mode=RaiseMode.ALL,
        )
        self.submitter = SecurityBaselineSubmitter(
            self.session, self.connection)

    def test_normal_device_has_complete_rpc_timeline_and_final_state(self):
        attempt = self.submitter.submit(
            baseline_config("baseline-v2"), timeout=120,
            persist_id="baseline-token")

        self.assertEqual(attempt.outcome, ApprovalOutcome.CONFIRMED)
        evidence = verify_approval(attempt, self.device)

        self.assertEqual(evidence["outcome"], "confirmed")
        self.assertEqual(
            [item["stage"] for item in evidence["rpc_timeline"]],
            ["edit-config", "validate", "commit-confirmed", "commit-final"])
        self.assertTrue(all(item["reply_ok"]
                            for item in evidence["rpc_timeline"]))
        self.assertEqual(
            [item["state_after"]["status"]
             for item in evidence["rpc_timeline"]],
            ["idle", "idle", "temporary", "confirmed"])
        self.assertEqual(
            evidence["rpc_timeline"][1]["reply_detail"]
            ["validated-candidate"]["revision"], "2")
        self.assertEqual(
            evidence["rpc_timeline"][2]["reply_detail"]
            ["commit-status"]["state"], "temporary")
        self.assertEqual(
            evidence["rpc_timeline"][3]["reply_detail"]
            ["commit-status"]["state"], "confirmed")
        self.assertEqual(evidence["device_state"]["running_revision"], 2)
        self.assertIsNone(evidence["device_state"]["pending_revision"])

        # The evidence is a self-contained, serializable audit record.
        self.assertEqual(json.loads(json.dumps(evidence)), evidence)

    def test_temporary_commit_expires_using_manual_clock(self):
        attempt = self.submitter.start(
            baseline_config("baseline-v2"), timeout=120,
            persist_id="baseline-token")

        self.assertEqual(attempt.outcome, ApprovalOutcome.TEMPORARY)
        self.assertEqual(self.device.snapshot()["status"], "temporary")
        self.assertEqual(self.device.snapshot()["running_revision"], 2)
        evidence = verify_approval(attempt, self.device)
        self.assertEqual(evidence["outcome"], "temporary")

        self.clock.advance(119)
        self.assertEqual(self.device.snapshot()["status"], "temporary")
        self.clock.advance(1)
        expired = self.device.snapshot()
        self.assertEqual(expired["status"], "rolled_back")
        self.assertEqual(expired["running_revision"], 1)
        self.assertIsNone(expired["pending_revision"])

        attempt = self.submitter.confirm(
            attempt, ExpiringFinalizer(self.clock, 0))
        self.assertEqual(attempt.outcome, ApprovalOutcome.TEMPORARY)
        self.assertIsInstance(attempt.error, RPCError)
        self.assertEqual(attempt.transactions[-1].stage, "commit-final")
        self.assertFalse(attempt.transactions[-1].reply_ok)
        evidence = verify_approval(attempt, self.device)
        self.assertEqual(evidence["device_state"]["status"], "rolled_back")
        self.assertEqual(evidence["device_state"]["running_revision"], 1)

    def test_legacy_device_without_required_capabilities_is_rejected(self):
        for missing_key in ("validate", "confirmed", "candidate"):
            with self.subTest(missing=missing_key):
                clock = ManualClock()
                capabilities = tuple(
                    capability for capability in BASE_CAPABILITIES
                    if capability != CAPABILITY_URIS[missing_key])
                device = FakeSecurityBaselineDevice(clock, capabilities)
                session = FakeNetconfSession(device)
                connection = manager.Manager(
                    session,
                    manager.make_device_handler({}),
                    timeout=1,
                    raise_mode=RaiseMode.ALL,
                )
                attempt = SecurityBaselineSubmitter(
                    session, connection).submit(
                        baseline_config("baseline-v2"),
                        timeout=120,
                        persist_id="baseline-token")

                self.assertEqual(attempt.outcome, ApprovalOutcome.REJECTED)
                self.assertIsInstance(attempt.error, MissingCapabilityError)
                self.assertIn(missing_key, str(attempt.error))
                self.assertEqual(attempt.transactions, [])
                self.assertNotEqual(device.snapshot()["status"], "confirmed")
                self.assertEqual(device.snapshot()["running_revision"], 1)

    def test_final_confirmation_with_wrong_token_stays_temporary(self):
        attempt = self.submitter.submit(
            baseline_config("baseline-v2"), timeout=120,
            persist_id="baseline-token",
            finalizer=WrongTokenFinalizer())

        self.assertEqual(attempt.outcome, ApprovalOutcome.TEMPORARY)
        self.assertIsInstance(attempt.error, RPCError)
        self.assertIn("persist-id does not match", str(attempt.error))
        final_transaction = attempt.transactions[-1]
        self.assertEqual(final_transaction.stage, "commit-final")
        self.assertFalse(final_transaction.reply_ok)
        self.assertEqual(self.device.snapshot()["status"], "temporary")
        evidence = verify_approval(attempt, self.device)
        self.assertEqual(evidence["device_state"]["status"], "temporary")

        # Only the matching token may finish the approval.
        retry = self.submitter.confirm(attempt)
        self.assertEqual(retry.outcome, ApprovalOutcome.CONFIRMED)
        self.assertEqual(
            [transaction.stage for transaction in retry.transactions],
            ["edit-config", "validate", "commit-confirmed",
             "commit-final", "commit-final"])
        evidence = verify_approval(retry, self.device)
        self.assertEqual(evidence["verified_outcome"], "confirmed")

    def test_skipping_final_confirmation_cannot_pass_the_audit(self):
        attempt = self.submitter.submit(
            baseline_config("baseline-v2"), timeout=120,
            persist_id="baseline-token",
            finalizer=SkippingFinalizer())

        # The in-memory workflow can be fooled by the stand-in, but the audit
        # record cannot: there is no commit-final RPC carrying a matching id.
        self.assertEqual(attempt.outcome, ApprovalOutcome.CONFIRMED)
        self.assertEqual(
            [transaction.stage for transaction in attempt.transactions],
            ["edit-config", "validate", "commit-confirmed"])
        with self.assertRaisesRegex(
                ApprovalEvidenceError, "missing a real commit-final RPC"):
            verify_approval(attempt, self.device)
        self.assertEqual(self.device.snapshot()["status"], "temporary")
        self.assertEqual(self.device.snapshot()["running_revision"], 2)


if __name__ == "__main__":
    unittest.main()
