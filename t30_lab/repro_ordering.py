"""Mock-driven ordering demonstration (no sockets).

Drives _process_msg with a data frame and a FlowControl frame while the
business callback is blocked, then releases it.  On the fixed library the FC
reply is published by the JSI pump only after the callback completes.
"""

import asyncio
from unittest import mock

from test_js_push_flow_control import ACK_REPLY, FLOW_HEADER  # noqa: E402

import nats
from nats.aio.subscription import Subscription
from nats.js import api
from nats.js.client import JetStreamContext


async def main() -> int:
    nc = nats.NATS()
    js = JetStreamContext(nc, domain="old")
    gate = asyncio.Event()
    started = asyncio.Event()
    order: list[str] = []

    async def cb(msg):
        started.set()
        order.append("cb-start")
        await gate.wait()
        order.append("cb-done")

    sub = Subscription(nc, id=1, subject="_INBOX.D", cb=cb)
    sub._start(nc._run_error_callback)
    nc._subs[1] = sub
    cfg = api.ConsumerConfig(flow_control=True, idle_heartbeat=0.5, deliver_subject="_INBOX.D")
    psub = JetStreamContext.PushSubscription(js, sub, "EVENTS", "R")
    jsi = JetStreamContext._JSI(js=js, conn=nc, stream="EVENTS", ordered=False, psub=psub, sub=sub, ccreq=cfg)
    sub._jsi = jsi
    jsi.start_flow_control()

    async def fake_pub(subject, payload=b"", reply="", headers=None):
        order.append(f"FC-PUBLISH:{subject}")

    nc.publish = mock.AsyncMock(side_effect=fake_pub)

    await nc._process_msg(1, b"_INBOX.D", ACK_REPLY, b"evt-1", None)
    await asyncio.wait_for(started.wait(), 1)
    await nc._process_msg(1, b"_INBOX.D", b"_INBOX.FC.1", b"", FLOW_HEADER)
    await asyncio.sleep(0.05)
    print("while callback blocked:", order)
    blocked_ok = not any(x.startswith("FC-PUBLISH") for x in order)

    gate.set()
    await asyncio.sleep(0.2)
    print("after release:", order)
    fixed_ok = order.index("cb-done") < order.index("FC-PUBLISH:_INBOX.FC.1")
    print("ORDERING_FIXED" if blocked_ok and fixed_ok else "ORDERING_BAD")

    jsi.close_flow_control()
    sub._wait_for_msgs_task.cancel()
    return 0 if blocked_ok and fixed_ok else 1


raise SystemExit(asyncio.run(main()))
