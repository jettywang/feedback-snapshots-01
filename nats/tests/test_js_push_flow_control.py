"""Regression tests for push consumer flow-control reply ownership and pacing.

These tests drive ``Client._process_msg`` with wire-shaped control frames and
never open a socket, so they run in any environment.  They lock the invariants
behind the T30 cutover scenario:

* a Flow Control reply is only emitted after the preceding data messages have
  been processed by the subscription callback (back-pressure alignment);
* the reply is published on the exact connection that received the control
  frame and to the reply subject carried by that frame (instance ownership);
* control-reply I/O runs on a background pump and never blocks read dispatch;
* a failing reply send is isolated and does not stop later dispatch;
* closing the pump cancels its task and drops pending replies.
"""

from __future__ import annotations

import asyncio
import contextlib
import unittest
from unittest import mock

import nats
from nats.aio.subscription import Subscription
from nats.js import api
from nats.js.client import JetStreamContext


def status_header(status: str, description: str | None = None, extra: dict[str, str] | None = None) -> bytes:
    line = f"NATS/1.0 {status}"
    if description:
        line += f" {description}"
    block = line + "\r\n"
    for key, value in (extra or {}).items():
        block += f"{key}: {value}\r\n"
    return (block + "\r\n").encode()


FLOW_HEADER = status_header("100", "FlowControl")
IDLE_STALLED_HEADER = status_header(
    "100",
    "Idle Heartbeat",
    {"Nats-Consumer-Stalled": "_INBOX.STALLED.REPLY", "Nats-Last-Consumer": "9", "Nats-Last-Stream": "9"},
)
# Valid V2 JetStream ACK reply: $JS.ACK.<domain>.<acc>.<stream>.<consumer>
# .<delivered>.<stream-seq>.<consumer-seq>.<timestamp-ns>.<pending>.
ACK_REPLY = b"$JS.ACK.old.ACC.EVENTS.READER.1.10.3.1700000000000000000.0"


class PushFlowControlHarness:
    def __init__(self, domain: str, sid: int = 1, error_sink: list | None = None):
        self.domain = domain
        self.nc = nats.NATS()
        # The harness drives dispatch directly without a socket; mark the
        # client connected so the pump's connection-state branches match a
        # live receiver.
        self.nc._status = nats.NATS.CONNECTED
        self.errors: list[Exception] = error_sink if error_sink is not None else []

        async def error_cb(error):
            self.errors.append(error)

        self.nc._error_cb = error_cb
        self.js = JetStreamContext(self.nc, domain=domain)
        self.events: list[tuple[str, bytes]] = []
        self.gate = asyncio.Event()
        self.cb_started = asyncio.Event()
        self.published: list[str] = []

        async def callback(msg):
            self.cb_started.set()
            self.events.append(("start", msg.data))
            await self.gate.wait()
            self.events.append(("done", msg.data))

        self.sub = Subscription(
            self.nc,
            id=sid,
            subject=f"_INBOX.DELIVER.{domain}",
            cb=callback,
            pending_msgs_limit=1024,
            pending_bytes_limit=1 << 20,
        )
        self.sub._start(self.nc._run_error_callback)
        self.nc._subs[sid] = self.sub

        self.config = api.ConsumerConfig(
            flow_control=True,
            idle_heartbeat=0.5,
            deliver_subject=f"_INBOX.DELIVER.{domain}",
        )
        self.psub = JetStreamContext.PushSubscription(self.js, self.sub, "EVENTS", "READER")
        self.jsi = JetStreamContext._JSI(
            js=self.js,
            conn=self.nc,
            stream="EVENTS",
            ordered=False,
            psub=self.psub,
            sub=self.sub,
            ccreq=self.config,
        )
        self.sub._jsi = self.jsi
        self.jsi.start_flow_control()

        self.nc.publish = mock.AsyncMock(side_effect=self._record_publish)

    async def _record_publish(self, subject, payload=b"", reply="", headers=None):
        self.published.append(subject)

    async def data_frame(self, payload: bytes = b"evt"):
        await self.nc._process_msg(
            self.sub._id,
            self.sub._subject.encode(),
            ACK_REPLY if self.domain == "old" else ACK_REPLY.replace(b".old.", b".new."),
            payload,
            None,
        )

    async def flow_frame(self, reply: str, header: bytes = FLOW_HEADER, reply_field: str | None = None):
        frame_reply = reply_field if reply_field is not None else reply
        await self.nc._process_msg(
            self.sub._id,
            self.sub._subject.encode(),
            frame_reply.encode(),
            b"",
            header,
        )

    async def idle_stalled_frame(self):
        await self.flow_frame("_INBOX.UNUSED", header=IDLE_STALLED_HEADER, reply_field="")

    def release_callback(self):
        self.gate.set()

    async def wait_published(self, count: int = 1, timeout: float = 1.0):
        async def wait():
            while len(self.published) < count:
                await asyncio.sleep(0.005)

        await asyncio.wait_for(wait(), timeout)

    async def aclose(self):
        self.gate.set()
        self.jsi.close_flow_control()
        task = self.sub._wait_for_msgs_task
        if task is not None and not task.done():
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task
        await asyncio.sleep(0)


class PushFlowControlTests(unittest.IsolatedAsyncioTestCase):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.harnesses: list[PushFlowControlHarness] = []

    async def asyncTearDown(self):
        for harness in self.harnesses:
            await harness.aclose()

    def harness(self, domain: str) -> PushFlowControlHarness:
        item = PushFlowControlHarness(domain)
        self.harnesses.append(item)
        return item

    async def test_flow_reply_waits_for_callback_completion(self):
        h = self.harness("old")
        await h.data_frame(b"evt-1")
        await asyncio.wait_for(h.cb_started.wait(), 1.0)

        # The Flow control frame is read while the business callback is blocked.
        dispatch = asyncio.create_task(h.flow_frame("_INBOX.FC.OLD.1"))
        await asyncio.sleep(0.05)
        # Read dispatch returns immediately; the reply is still gated.
        self.assertTrue(dispatch.done(), "control-frame dispatch must not block on reply I/O")
        self.assertEqual(h.published, [], "FC reply must not be sent before the batch is processed")

        h.release_callback()
        await asyncio.wait_for(dispatch, 1.0)
        await h.wait_published()

        self.assertEqual(h.published, ["_INBOX.FC.OLD.1"])
        self.assertEqual(h.events[-1], ("done", b"evt-1"))

    async def test_read_dispatch_stays_free_when_reply_write_blocks(self):
        h = self.harness("old")
        await h.data_frame(b"evt-1")
        await asyncio.wait_for(h.cb_started.wait(), 1.0)
        h.release_callback()
        await asyncio.sleep(0.05)  # let the callback finish and advance the watermark

        write_gate = asyncio.Event()

        async def blocked_publish(subject, payload=b"", reply="", headers=None):
            await write_gate.wait()

        h.nc.publish = mock.AsyncMock(side_effect=blocked_publish)

        # The FC reply pump now blocks on the (simulated) stalled write.
        await h.flow_frame("_INBOX.FC.BLOCKED")
        await asyncio.sleep(0.05)

        # A subsequent control frame must still be dispatched by the read loop.
        dispatch = asyncio.create_task(h.idle_stalled_frame())
        await asyncio.wait_for(dispatch, 1.0)
        self.assertTrue(dispatch.done())

        write_gate.set()
        await asyncio.sleep(0.05)

    async def test_idle_stalled_reply_is_routed_through_pump(self):
        h = self.harness("new")
        await h.idle_stalled_frame()
        await h.wait_published()
        self.assertEqual(h.published, ["_INBOX.STALLED.REPLY"])

    async def test_replies_stay_bound_to_their_own_instance(self):
        old = self.harness("old")
        new = self.harness("new")

        await old.data_frame(b"old-event")
        await new.data_frame(b"new-event")
        await asyncio.gather(old.cb_started.wait(), new.cb_started.wait())

        await old.flow_frame("_INBOX.FC.OLD")
        await new.flow_frame("_INBOX.FC.NEW")
        await asyncio.sleep(0.05)
        self.assertEqual(old.published, [])
        self.assertEqual(new.published, [])

        old.release_callback()
        new.release_callback()
        await asyncio.gather(old.wait_published(), new.wait_published())

        self.assertEqual(old.published, ["_INBOX.FC.OLD"])
        self.assertEqual(new.published, ["_INBOX.FC.NEW"])
        self.assertIs(old.jsi._conn, old.nc)
        self.assertIs(new.jsi._conn, new.nc)

    async def test_failing_reply_send_is_isolated(self):
        h = self.harness("old")
        calls = 0

        async def flaky_publish(subject, payload=b"", reply="", headers=None):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise OSError("simulated stalled connection write")
            h.published.append(subject)

        h.nc.publish = mock.AsyncMock(side_effect=flaky_publish)

        await h.data_frame(b"evt-1")
        await asyncio.wait_for(h.cb_started.wait(), 1.0)
        await h.flow_frame("_INBOX.FC.FAIL")
        h.release_callback()
        await asyncio.sleep(0.1)

        # The pump reported the failure through the connection error callback
        # and stayed alive: a later control reply is still attempted.
        self.assertTrue(any(isinstance(err, OSError) for err in h.errors), h.errors)
        await h.idle_stalled_frame()
        await h.wait_published(count=1)
        self.assertEqual(h.published, ["_INBOX.STALLED.REPLY"])

    async def test_close_pump_cancels_task_and_drops_pending(self):
        h = self.harness("old")
        await h.data_frame(b"evt-1")
        await asyncio.wait_for(h.cb_started.wait(), 1.0)
        await h.flow_frame("_INBOX.FC.PENDING")
        await asyncio.sleep(0.05)
        pump_task = h.jsi._fc_task
        self.assertIsNotNone(pump_task)
        self.assertFalse(pump_task.done())

        h.jsi.close_flow_control()
        with contextlib.suppress(asyncio.CancelledError):
            await pump_task
        self.assertTrue(pump_task.cancelled() or pump_task.done())
        self.assertEqual(len(h.jsi._fc_pending), 0)

        # Releasing the callback afterwards must not emit the stale reply.
        h.release_callback()
        await asyncio.sleep(0.05)
        self.assertEqual(h.published, [])


if __name__ == "__main__":
    unittest.main()
