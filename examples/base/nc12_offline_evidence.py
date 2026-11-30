#! /usr/bin/env python
#
# Offline evidence / incident review walk-through.
#
# Unlike the other examples this one does not connect to a real device. It
# drives two in-process fake device sessions through the library's normal
# receive path to show how the optional EvidenceRecorder answers the question:
# "which device session actually confirmed this configuration change?".
#
# It interleaves the normal receipts of two sessions, adds a NETCONF
# notification, and leaves one request without a confirmation, then writes an
# offline JSON evidence file and walks every conclusion back to its basis.
#
# $ ./nc12_offline_evidence.py

import json
import os
import tempfile
from unittest.mock import patch

import ncclient.transport
from ncclient import manager
from ncclient.capabilities import Capabilities
from ncclient.evidence import EvidenceKind, EvidenceRecorder
from ncclient.operations.errors import TimeoutExpiredError
from ncclient.operations.rpc import RPC
from ncclient.xml_ import new_ele

NOTIF_NS = "urn:ietf:params:xml:ns:netconf:notification:1.0"


def ok_reply(message_id):
    return ('<rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" '
            'message-id="%s"><ok/></rpc-reply>' % message_id)


def notification(name):
    return ('<notification xmlns="%s"><eventTime>2026-12-01T00:00:00Z'
            '</eventTime><%s xmlns="http://example.com/event"/>'
            '</notification>' % (NOTIF_NS, name))


class FakeSession:
    def __init__(self, session_id):
        self.handler = manager.make_device_handler({'name': 'default'})
        self.session = ncclient.transport.Session(
            Capabilities(self.handler.get_capabilities()))
        self.session._id = session_id
        self.recorder = EvidenceRecorder(self.session)

    def async_commit(self):
        rpc = RPC(self.session, self.handler, raise_mode=0,
                  timeout=0, async_mode=True)
        rpc._request(new_ele("commit"))
        return rpc

    def feed(self, raw):
        self.session._dispatch_message(raw)


def main():
    device_a = FakeSession("session-1001")
    device_b = FakeSession("session-1002")

    # Three confirmed commits spread over two sessions, interleaved on the wire,
    # plus a fourth request that never gets a confirmation. No real transport
    # exists, so the outgoing send is stubbed while requests are recorded.
    with patch('ncclient.transport.Session.send'):
        rpc_a1 = device_a.async_commit()
        rpc_b1 = device_b.async_commit()
        rpc_a2 = device_a.async_commit()

        # Synchronous RPC with a zero timeout and no reply -> no confirmation.
        rpc_b2 = RPC(device_b.session, device_b.handler, raise_mode=0,
                     timeout=0)
        try:
            rpc_b2._request(new_ele("commit"))
        except TimeoutExpiredError:
            pass

    device_a.feed(ok_reply(rpc_a1.id))
    device_b.feed(notification("config-change"))
    device_b.feed(ok_reply(rpc_b1.id))
    device_a.feed(ok_reply(rpc_a2.id))
    # rpc_b2 is deliberately left without an rpc-reply.

    out = os.path.join(tempfile.gettempdir(), "ncclient_evidence_demo.json")
    device_a.recorder.save(out)
    device_b.recorder.save(out + ".b")

    for label, harness in (("device A", device_a), ("device B", device_b)):
        print("=== %s (NETCONF session %s) ===" % (label, harness.session.id))
        for record in harness.recorder.records(EvidenceKind.OPERATION_RESULT):
            basis = harness.recorder.basis_for(record)
            grounded = sorted(basis)
            print("  message %s" % record.message_id)
            print("    conclusion : %s" % record.status)
            print("    session    : %s" % record.session_id)
            print("    based on   : %s" % grounded)
            if record.status == "no_confirmation":
                print("    note       : no rpc-reply evidence exists")

    print("\nNotification kept separate from rpc-reply evidence:")
    note = device_b.recorder.notifications()[0]
    print("  kind=%s event=%s session=%s"
          % (note.kind, note.operation, note.session_id))

    print("\nOffline evidence written to: %s (+ .b)" % out)
    print(json.dumps(EvidenceRecorder.load(out).to_dict(),
                     indent=2)[:400] + "\n  ...")


if __name__ == "__main__":
    main()
