"""Offline forensic regression for NETCONF notification attribution.

Scenario under test: while reviewing a maintenance window we hold NETCONF
notifications but cannot tell, for some records, which subscription they
came from. The forensic rules pinned down here are:

* The client's own receive facts (session dispatch into the notification
  queue, plus the confirmed subscription windows) are the sole authority
  for session and subscription attribution.
* The device-supplied <eventTime> is event time only. It is kept as
  informational metadata and is never an attribution key.
* A record whose receive evidence has aged beyond the local retention
  window and a record with no receive evidence at all are different
  outcomes and must be classified differently.

Two sessions and a controllable (pausable) consumer arrange three
notifications at the close boundary of a subscription:

1. enqueued on the old session before the old subscription is shut down,
   but only read afterwards;
2. received on a new session under a new subscription, carrying the same
   device <eventTime> as the first;
3. a record claiming an event in the interval where no subscription was
   confirmed, with no client receive evidence at all.

The audit result carries only allowed metadata and must correspond
entry-by-entry with the original notification queues, keyed by receive
order. An implementation that groups by device eventTime and consumption
order cannot reproduce these rows and fails the test.
"""

import unittest

from ncclient.devices.junos import JunosDeviceHandler
from ncclient.operations import RaiseMode
from ncclient.operations.subscribe import CreateSubscription
from ncclient.transport.session import NotificationHandler, Session, SessionListener
from ncclient.xml_ import NETCONF_NOTIFICATION_NS, qualify, to_ele

SHARED_EVENT_TIME = "2026-11-30T23:59:58Z"

NOTIFICATION_TEMPLATE = """
   <notification
      xmlns="urn:ietf:params:xml:ns:netconf:notification:1.0">
      <eventTime>%(event_time)s</eventTime>
      <event xmlns="http://example.com/event/1.0">
         <eventClass>%(event_class)s</eventClass>
         <reportingEntity>
             <card>%(card)s</card>
         </reportingEntity>
         <severity>major</severity>
       </event>
   </notification>
"""

OK_REPLY = """
<rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="%s">
  <ok/>
</rpc-reply>
"""

ERROR_REPLY = """
<rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="%s">
  <rpc-error>
    <error-type>application</error-type>
    <error-tag>operation-failed</error-tag>
    <error-severity>error</error-severity>
    <error-message>subscription denied</error-message>
  </rpc-error>
</rpc-reply>
"""

# Audit rows may carry only this metadata: client-side receive facts and
# informational event time. Never the raw payload, never anything derived
# from the device <eventTime> for attribution.
ALLOWED_AUDIT_FIELDS = frozenset([
    'receive_seq', 'session_id', 'subscription_id', 'event_time',
    'classification',
])

CLASS_ATTRIBUTED = 'attributed'
CLASS_RETENTION_EXPIRED = 'retention_expired'
CLASS_NO_RECEIVE_EVIDENCE = 'no_receive_evidence'


def notification_xml(event_class, event_time=SHARED_EVENT_TIME, card='Ethernet0'):
    return NOTIFICATION_TEMPLATE % {
        'event_time': event_time,
        'event_class': event_class,
        'card': card,
    }


def event_time_of(raw):
    "Informational only: the device-supplied event time of a notification."
    node = to_ele(raw).find(qualify('eventTime', NETCONF_NOTIFICATION_NS))
    return node.text if node is not None else None


class FakeClock:
    def __init__(self, start=0):
        self._now = start

    def now(self):
        return self._now

    def advance(self, delta):
        self._now += delta
        return self._now


class ReceiveFact:
    "One client-side receive event: the atomic piece of forensic evidence."

    def __init__(self, seq, session_id, raw, received_at):
        self.seq = seq
        self.session_id = session_id
        self.raw = raw
        self.received_at = received_at


class ReceiveJournal:
    "Client-side log of every notification dispatched into a session queue."

    def __init__(self, clock):
        self._clock = clock
        self.facts = []

    def record(self, session_id, raw):
        seq = len(self.facts) + 1
        self.facts.append(ReceiveFact(seq, session_id, raw, self._clock.now()))


class ReceiveRecorder(SessionListener):
    "Session listener that writes receive facts into the shared journal."

    def __init__(self, session_id, journal):
        self._session_id = session_id
        self._journal = journal

    def callback(self, root, raw):
        tag, _ = root
        if tag == qualify('notification', NETCONF_NOTIFICATION_NS):
            self._journal.record(self._session_id, raw)

    def errback(self, err):
        pass


class SubscriptionLedger:
    "Client-side record of confirmed subscription windows per session."

    def __init__(self):
        self._windows = []

    def confirm(self, subscription_id, session_id, at):
        self._windows.append({
            'id': subscription_id,
            'session_id': session_id,
            'confirmed_at': at,
            'closed_at': None,
        })

    def close(self, subscription_id, at):
        for window in self._windows:
            if window['id'] == subscription_id and window['closed_at'] is None:
                window['closed_at'] = at

    def subscription_for(self, session_id, at):
        for window in self._windows:
            if (window['session_id'] == session_id
                    and window['confirmed_at'] <= at
                    and (window['closed_at'] is None or at < window['closed_at'])):
                return window['id']
        return None


class ControlledConsumer:
    "Pausable notification consumer; drains a queue only when resumed."

    def __init__(self, clock):
        self._clock = clock
        self.paused = True
        self.consumed = []

    def resume(self):
        self.paused = False

    def poll(self, session):
        if self.paused:
            return None
        note = session.take_notification(block=False, timeout=None)
        if note is not None:
            self.consumed.append({
                'consume_seq': len(self.consumed) + 1,
                'session_id': session.id,
                'notification': note,
                'consumed_at': self._clock.now(),
            })
        return note


class ForensicAuditor:
    """Correlates receive facts with confirmed subscription windows.

    Attribution comes exclusively from client receive facts. The device
    <eventTime> is copied into the audit row as informational event time
    and never used as a key. Records past the local retention window keep
    their attribution but are marked CLASS_RETENTION_EXPIRED; records with
    no receive evidence at all are marked CLASS_NO_RECEIVE_EVIDENCE.
    """

    def __init__(self, journal, ledger, retention):
        self._journal = journal
        self._ledger = ledger
        self._retention = retention

    def audit(self, external_records, audit_at):
        rows = []
        for fact in self._journal.facts:
            if audit_at - fact.received_at > self._retention:
                classification = CLASS_RETENTION_EXPIRED
            else:
                classification = CLASS_ATTRIBUTED
            rows.append({
                'receive_seq': fact.seq,
                'session_id': fact.session_id,
                'subscription_id': self._ledger.subscription_for(
                    fact.session_id, fact.received_at),
                'event_time': event_time_of(fact.raw),
                'classification': classification,
            })
        for record in external_records:
            rows.append({
                'receive_seq': None,
                'session_id': None,
                'subscription_id': None,
                'event_time': record['event_time'],
                'classification': CLASS_NO_RECEIVE_EVIDENCE,
            })
        return rows


class QualifyingDeviceHandler(JunosDeviceHandler):
    "Namespace-qualifying device: the RPC reply listener ignores <notification>."

    def perform_qualify_check(self):
        return True


def build_session(session_id, journal):
    session = Session([':notification'])
    session._device_handler = QualifyingDeviceHandler({'name': 'junos'})
    session._server_capabilities = [':notification']
    session._connected = True
    session._id = session_id
    session.add_listener(NotificationHandler(session._notification_q))
    session.add_listener(ReceiveRecorder(session_id, journal))
    return session


def request_subscription(session):
    op = CreateSubscription(
        session,
        session._device_handler,
        async_mode=True,
        raise_mode=RaiseMode.ALL)
    op.request(stream_name='NETCONF')
    return op


def confirm_subscription(test, session, subscription_id, ledger, clock):
    "A subscription window opens only when the client receives <ok/>."
    op = request_subscription(session)
    session._dispatch_message(OK_REPLY % op.id)
    test.assertTrue(op.event.is_set())
    test.assertTrue(op.reply.ok)
    ledger.confirm(subscription_id, session.id, clock.now())


class TestNotificationForensics(unittest.TestCase):

    def test_close_boundary_attribution(self):
        clock = FakeClock()
        journal = ReceiveJournal(clock)
        ledger = SubscriptionLedger()
        session_old = build_session('session-old', journal)
        session_new = build_session('session-new', journal)
        consumer = ControlledConsumer(clock)

        # t=10: old subscription confirmed on the old session.
        clock.advance(10)
        confirm_subscription(self, session_old, 'sub-old', ledger, clock)

        # t=20: N1 is dispatched and enqueued before the shutdown; the
        # paused consumer does not read it.
        clock.advance(10)
        raw_n1 = notification_xml('fault', card='Ethernet0')
        session_old._dispatch_message(raw_n1)
        self.assertEqual(session_old._notification_q.qsize(), 1)
        self.assertIsNone(consumer.poll(session_old))

        # t=30: old subscription goes down while N1 sits unread.
        clock.advance(10)
        self.assertEqual(session_old._notification_q.qsize(), 1)
        ledger.close('sub-old', clock.now())

        # t=40: new subscription confirmed on the other session. The
        # interval (30, 40) has no confirmed subscription anywhere.
        clock.advance(10)
        confirm_subscription(self, session_new, 'sub-new', ledger, clock)
        self.assertIsNone(ledger.subscription_for('session-old', 35))
        self.assertIsNone(ledger.subscription_for('session-new', 35))

        # t=50: N2 arrives on the new session with the same device
        # <eventTime> as N1.
        clock.advance(10)
        raw_n2 = notification_xml('config-change', card='Ethernet1')
        session_new._dispatch_message(raw_n2)

        # t=60: consumer resumes and drains the new session first, so N1
        # (received first) is consumed last.
        clock.advance(10)
        consumer.resume()
        self.assertEqual(
            consumer.poll(session_new).notification_xml, raw_n2)
        self.assertEqual(
            consumer.poll(session_old).notification_xml, raw_n1)
        self.assertIsNone(session_new.take_notification(False, None))
        self.assertIsNone(session_old.take_notification(False, None))

        # Record 3: claims an event inside the confirmation gap; the
        # client has no receive evidence for it.
        external_records = [{
            'event_time': '2026-11-30T23:59:59Z',
            'source': 'device-maintenance-log',
        }]

        # t=70: audit. Retention is 25, so N1 (received at t=20) is beyond
        # the local retention window while N2 (t=50) is still inside it.
        clock.advance(10)
        auditor = ForensicAuditor(journal, ledger, retention=25)
        rows = auditor.audit(external_records, clock.now())

        # Audit rows carry only allowed metadata.
        for row in rows:
            self.assertLessEqual(set(row), ALLOWED_AUDIT_FIELDS)

        # Entry-by-entry correspondence with the receive journal, in
        # receive order -- not consumption order.
        received_rows = [r for r in rows if r['receive_seq'] is not None]
        self.assertEqual([r['receive_seq'] for r in received_rows], [1, 2])
        self.assertEqual(
            [c['session_id'] for c in consumer.consumed],
            ['session-new', 'session-old'])

        # Every entry drained from the original notification queues maps
        # to exactly one audit row via its receive fact.
        rows_by_seq = {r['receive_seq']: r for r in received_rows}
        for entry in consumer.consumed:
            raw = entry['notification'].notification_xml
            fact = [f for f in journal.facts if f.raw == raw]
            self.assertEqual(len(fact), 1)
            row = rows_by_seq[fact[0].seq]
            self.assertEqual(row['session_id'], entry['session_id'])

        row_n1 = rows_by_seq[1]
        row_n2 = rows_by_seq[2]

        # N1: enqueued before the old subscription shut down, so it keeps
        # its old-session/old-subscription attribution even though it was
        # consumed after the shutdown and after N2. Its receive evidence
        # is beyond the retention window.
        self.assertEqual(row_n1['session_id'], 'session-old')
        self.assertEqual(row_n1['subscription_id'], 'sub-old')
        self.assertEqual(row_n1['classification'], CLASS_RETENTION_EXPIRED)

        # N2: attributed to the new subscription on the new session.
        self.assertEqual(row_n2['session_id'], 'session-new')
        self.assertEqual(row_n2['subscription_id'], 'sub-new')
        self.assertEqual(row_n2['classification'], CLASS_ATTRIBUTED)

        # N1 and N2 share the device <eventTime>; a grouping keyed on
        # eventTime collapses them into one bucket and cannot reproduce
        # these two rows, and a grouping keyed on consumption order
        # reverses them. Attribution follows receive facts only.
        self.assertEqual(row_n1['event_time'], SHARED_EVENT_TIME)
        self.assertEqual(row_n2['event_time'], SHARED_EVENT_TIME)
        self.assertNotEqual(
            row_n1['subscription_id'], row_n2['subscription_id'])

        # Record 3: no receive evidence at all -- a different result from
        # "evidence aged out beyond retention".
        external_rows = [r for r in rows if r['receive_seq'] is None]
        self.assertEqual(len(external_rows), 1)
        row_n3 = external_rows[0]
        self.assertEqual(row_n3['classification'], CLASS_NO_RECEIVE_EVIDENCE)
        self.assertIsNone(row_n3['session_id'])
        self.assertIsNone(row_n3['subscription_id'])
        self.assertNotEqual(
            row_n1['classification'], row_n3['classification'])

    def test_confirmation_window_and_failed_confirmation(self):
        clock = FakeClock()
        journal = ReceiveJournal(clock)
        ledger = SubscriptionLedger()
        session = build_session('session-solo', journal)

        # A create-subscription answered with <rpc-error> must not open a
        # subscription window: the client never received a confirmation.
        clock.advance(10)
        op = request_subscription(session)
        session._dispatch_message(ERROR_REPLY % op.id)
        self.assertTrue(op.event.is_set())
        self.assertFalse(op.reply.ok)
        self.assertIsNone(ledger.subscription_for('session-solo', clock.now()))

        # A confirmed subscription covers [confirmed_at, closed_at).
        clock.advance(10)
        confirm_subscription(self, session, 'sub-solo', ledger, clock)
        self.assertIsNone(ledger.subscription_for('session-solo', 19))
        self.assertEqual(
            ledger.subscription_for('session-solo', 20), 'sub-solo')
        clock.advance(10)
        ledger.close('sub-solo', clock.now())
        self.assertEqual(
            ledger.subscription_for('session-solo', 29), 'sub-solo')
        self.assertIsNone(ledger.subscription_for('session-solo', 30))


if __name__ == '__main__':
    unittest.main()
