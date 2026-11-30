from ncclient.operations.lock import *
from ncclient.operations.lock import LockContext, LockState
from ncclient.operations.rpc import RPCError
from ncclient.transport.errors import TransportError
import threading
import time
import unittest
try:
    from unittest.mock import patch  # Python 3.4 and later
except ImportError:
    from mock import patch
from ncclient import manager
import ncclient.manager
import ncclient.transport
from ncclient.xml_ import *
from ncclient.operations import RaiseMode
from xml.etree import ElementTree


class TestLock(unittest.TestCase):

    def setUp(self):
        self.device_handler = manager.make_device_handler({'name': 'junos'})

    @patch('ncclient.transport.SSHSession')
    @patch('ncclient.operations.RPC._request')
    def test_lock_default_param(self, mock_request, mock_session):
        session = ncclient.transport.SSHSession(self.device_handler)
        obj = Lock(session, self.device_handler, raise_mode=RaiseMode.ALL)
        obj.request()
        node = new_ele("lock")
        sub_ele(sub_ele(node, "target"), "candidate")
        xml = ElementTree.tostring(node)
        call = mock_request.call_args_list[0][0][0]
        call = ElementTree.tostring(call)
        self.assertEqual(call, xml)

    @patch('ncclient.transport.SSHSession')
    @patch('ncclient.operations.RPC._request')
    def test_lock(self, mock_request, mock_session):
        session = ncclient.transport.SSHSession(self.device_handler)
        obj = Lock(session, self.device_handler, raise_mode=RaiseMode.ALL)
        obj.request(target="running")
        node = new_ele("lock")
        sub_ele(sub_ele(node, "target"), "running")
        xml = ElementTree.tostring(node)
        call = mock_request.call_args_list[0][0][0]
        call = ElementTree.tostring(call)
        self.assertEqual(call, xml)

    @patch('ncclient.transport.SSHSession')
    @patch('ncclient.operations.RPC._request')
    def test_unlock_default_param(self, mock_request, mock_session):
        session = ncclient.transport.SSHSession(self.device_handler)
        obj = Unlock(session, self.device_handler, raise_mode=RaiseMode.ALL)
        obj.request()
        node = new_ele("unlock")
        sub_ele(sub_ele(node, "target"), "candidate")
        xml = ElementTree.tostring(node)
        call = mock_request.call_args_list[0][0][0]
        call = ElementTree.tostring(call)
        self.assertEqual(call, xml)

    @patch('ncclient.transport.SSHSession')
    @patch('ncclient.operations.RPC._request')
    def test_unlock(self, mock_request, mock_session):
        session = ncclient.transport.SSHSession(self.device_handler)
        obj = Unlock(session, self.device_handler, raise_mode=RaiseMode.ALL)
        obj.request(target="running")
        node = new_ele("unlock")
        sub_ele(sub_ele(node, "target"), "running")
        xml = ElementTree.tostring(node)
        call = mock_request.call_args_list[0][0][0]
        call = ElementTree.tostring(call)
        self.assertEqual(call, xml)

    @patch('ncclient.transport.SSHSession')
    @patch('ncclient.operations.RPC._request')
    def test_lock_context_enter(self, mock_request, mock_session):
        session = ncclient.transport.SSHSession(self.device_handler)
        obj = LockContext(session, self.device_handler, "candidate")
        self.assertEqual(obj.__enter__(), obj)
        node = new_ele("lock")
        sub_ele(sub_ele(node, "target"), "candidate")
        xml = ElementTree.tostring(node)
        call = mock_request.call_args_list[0][0][0]
        call = ElementTree.tostring(call)
        self.assertEqual(call, xml)

    @patch('ncclient.transport.SSHSession')
    @patch('ncclient.operations.RPC._request')
    def test_lock_context_exit(self, mock_request, mock_session):
        session = ncclient.transport.SSHSession(self.device_handler)
        obj = LockContext(session, self.device_handler, "running")
        obj.__enter__()
        self.assertFalse(obj.__exit__(None, None, None))
        node = new_ele("unlock")
        sub_ele(sub_ele(node, "target"), "running")
        xml = ElementTree.tostring(node)
        call = mock_request.call_args_list[1][0][0]
        call = ElementTree.tostring(call)
        self.assertEqual(call, xml)


class ControlledSession(object):
    """A controllable stand-in for a NETCONF session.

    Records every RPC sent on it. Replies are either produced immediately
    through the `responder` hook or delivered by the test at the exact
    moment it chooses, so disconnects and late replies can be scripted.
    """

    def __init__(self, session_id):
        self.id = session_id
        self.connected = True
        self.sent = []
        self._listeners = set()
        self.responder = self._ok_responder

    # Session API used by RPC / RPCReplyListener

    def add_listener(self, listener):
        self._listeners.add(listener)

    def remove_listener(self, listener):
        self._listeners.discard(listener)

    def get_listener_instance(self, cls):
        for listener in self._listeners:
            if isinstance(listener, cls):
                return listener
        return None

    def send(self, message):
        if not self.connected:
            raise TransportError("session %s is disconnected" % self.id)
        self.sent.append(message)
        if self.responder is not None:
            reply = self.responder(message)
            if reply is not None:
                self.deliver(reply)

    # Test controls

    def disconnect(self):
        self.connected = False

    def deliver(self, raw):
        root = parse_root(raw)
        for listener in list(self._listeners):
            listener.callback(root, raw)

    def sent_ops(self):
        return [to_ele(message)[0].tag for message in self.sent]

    @staticmethod
    def message_id(message):
        return to_ele(message).get("message-id")

    def _ok_responder(self, message):
        return self.ok_reply(self.message_id(message))

    @staticmethod
    def ok_reply(message_id):
        return ('<rpc-reply message-id="%s" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">'
                '<ok/></rpc-reply>' % message_id)

    @staticmethod
    def rpc_error_reply(message_id):
        return ('<rpc-reply message-id="%s" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">'
                '<rpc-error>'
                '<error-type>protocol</error-type>'
                '<error-tag>lock-denied</error-tag>'
                '<error-severity>error</error-severity>'
                '<error-message>lock is held by another session</error-message>'
                '</rpc-error></rpc-reply>' % message_id)


class TestLockContextSessionStates(unittest.TestCase):

    def setUp(self):
        self.device_handler = manager.make_device_handler({'name': 'junos'})

    def test_single_session_states(self):
        session = ControlledSession(10)
        with LockContext(session, self.device_handler, "candidate") as ctx:
            self.assertEqual(ctx.state, LockState.ACQUIRED)
            self.assertIs(ctx.lock_session, session)
            self.assertEqual(ctx.lock_session_id, 10)
            self.assertIsNone(ctx.release_error)
        self.assertEqual(ctx.state, LockState.RELEASED)
        self.assertEqual(session.sent_ops(), [qualify("lock"), qualify("unlock")])

    def test_reconnect_and_late_reply(self):
        # Session A acquires the lock on the candidate datastore.
        session_a = ControlledSession(1)
        ctx_a = LockContext(session_a, self.device_handler, "candidate")
        self.assertIs(ctx_a.__enter__(), ctx_a)
        self.assertEqual(ctx_a.state, LockState.ACQUIRED)
        self.assertEqual(ctx_a.lock_session_id, 1)

        # A starts its release, but the confirmation will arrive late.
        session_a.responder = None
        exit_thread = threading.Thread(target=ctx_a.__exit__, args=(None, None, None))
        exit_thread.start()
        deadline = time.time() + 5
        while len(session_a.sent) < 2 and time.time() < deadline:
            time.sleep(0.01)
        # The old context did issue its release on its own session.
        self.assertEqual(session_a.sent_ops(), [qualify("lock"), qualify("unlock")])
        self.assertEqual(ctx_a.state, LockState.RELEASE_PENDING)

        # A's session drops while the release is still unconfirmed.
        session_a.disconnect()

        # B reconnects and must get its own confirmation for the same datastore.
        session_b = ControlledSession(2)
        ctx_b = LockContext(session_b, self.device_handler, "candidate")
        with ctx_b:
            self.assertEqual(ctx_b.state, LockState.ACQUIRED)
            self.assertIs(ctx_b.lock_session, session_b)
            self.assertEqual(ctx_b.lock_session_id, 2)
        self.assertEqual(ctx_b.state, LockState.RELEASED)
        self.assertEqual(session_b.sent_ops(), [qualify("lock"), qualify("unlock")])

        # A's late reply finally confirms the old context's release.
        session_a.deliver(ControlledSession.ok_reply(ControlledSession.message_id(session_a.sent[1])))
        exit_thread.join(5)
        self.assertFalse(exit_thread.is_alive())
        self.assertEqual(ctx_a.state, LockState.RELEASED)
        self.assertIsNone(ctx_a.release_error)

    def test_exit_without_acquire_sends_no_unlock(self):
        session = ControlledSession(3)
        ctx = LockContext(session, self.device_handler, "candidate")
        self.assertFalse(ctx.__exit__(None, None, None))
        self.assertEqual(session.sent, [])
        self.assertIsNone(ctx.state)

    def test_failed_acquire_sends_no_unlock_on_exit(self):
        session = ControlledSession(4)
        session.responder = lambda message: session.rpc_error_reply(session.message_id(message))
        ctx = LockContext(session, self.device_handler, "candidate")
        with self.assertRaises(RPCError):
            ctx.__enter__()
        self.assertIsNone(ctx.state)
        self.assertFalse(ctx.__exit__(None, None, None))
        self.assertEqual(session.sent_ops(), [qualify("lock")])

    def test_exit_only_releases_on_acquiring_session(self):
        session_a = ControlledSession(5)
        ctx = LockContext(session_a, self.device_handler, "candidate")
        ctx.__enter__()
        session_b = ControlledSession(6)
        ctx.session = session_b
        self.assertFalse(ctx.__exit__(None, None, None))
        self.assertEqual(session_b.sent, [])
        self.assertEqual(ctx.state, LockState.ACQUIRED)

    def test_body_error_and_release_error_together(self):
        session = ControlledSession(7)

        def responder(message):
            message_id = session.message_id(message)
            if to_ele(message)[0].tag == qualify("unlock"):
                return session.rpc_error_reply(message_id)
            return session.ok_reply(message_id)

        session.responder = responder
        ctx = LockContext(session, self.device_handler, "candidate")
        with self.assertRaises(ValueError):
            with ctx:
                raise ValueError("boom")
        # The original error propagated; the failed release is still queryable.
        self.assertIsInstance(ctx.release_error, RPCError)
        self.assertEqual(ctx.state, LockState.ACQUIRED)
        self.assertEqual(session.sent_ops(), [qualify("lock"), qualify("unlock")])

    def test_release_error_without_body_error_raises(self):
        session = ControlledSession(8)

        def responder(message):
            message_id = session.message_id(message)
            if to_ele(message)[0].tag == qualify("unlock"):
                return session.rpc_error_reply(message_id)
            return session.ok_reply(message_id)

        session.responder = responder
        ctx = LockContext(session, self.device_handler, "candidate")
        ctx.__enter__()
        with self.assertRaises(RPCError):
            ctx.__exit__(None, None, None)
        self.assertIsInstance(ctx.release_error, RPCError)
        self.assertEqual(ctx.state, LockState.ACQUIRED)
