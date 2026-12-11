#!/usr/bin/env python

"""Announcement service: broadcast progress to many clients over websockets.

Every announcement group keeps its own sequence counter and subscriber
set, so groups living in the same process never interfere. Subscribers
pick a backlog policy per group:

* "complete" promises full delivery: the subscriber sees continuous
  sequence numbers, or the connection is closed — never silent loss.
* "drop_oldest" bounds memory: when the backlog overflows, the oldest
  queued messages are dropped and the subscriber receives its own gap
  range before delivery resumes.

A single relay task per subscriber preserves ordering, and removing a
subscriber never interrupts the rest of its group.
"""

import asyncio
import json
import logging
import sys

from websockets.asyncio.server import serve
from websockets.exceptions import ConnectionClosed


logger = logging.getLogger("announce")

POLICIES = ["complete", "drop_oldest"]


def progress_frame(group, seq, payload):
    return json.dumps(
        {"type": "progress", "group": group, "seq": seq, "payload": payload}
    )


def gap_frame(group, first, last):
    return json.dumps({"type": "gap", "group": group, "first": first, "last": last})


class Subscriber:
    """Per-connection state: a bounded backlog and one relay task."""

    def __init__(self, group, websocket, policy):
        self.group = group
        self.websocket = websocket
        self.policy = policy
        self.queue = asyncio.Queue(maxsize=group.backlog)
        self.buffered_bytes = 0
        self.gap_first = None  # first missed sequence number
        self.gap_last = None  # last missed sequence number
        self.relay_task = asyncio.get_running_loop().create_task(self.relay())

    def offer(self, seq, frame):
        """Queue a message; called synchronously by Group.publish()."""
        service = self.group.service
        size = len(frame)
        if self.policy == "complete":
            if (
                self.queue.full()
                or service.buffered_bytes + size > service.max_buffered_bytes
            ):
                # The complete-delivery promise cannot be kept: close this
                # subscriber instead of silently dropping a message.
                logger.info("%s: closing slow complete subscriber", self.group.name)
                self.stop()
                asyncio.get_running_loop().create_task(
                    self.websocket.close(1011, "backlog overflow")
                )
                return
        else:
            while (
                self.queue.full()
                or service.buffered_bytes + size > service.max_buffered_bytes
            ):
                if self.queue.empty():
                    # Budget too small for this frame: skip the message.
                    self.record_gap(seq)
                    return
                dropped_seq, dropped_frame = self.queue.get_nowait()
                self.release(len(dropped_frame))
                self.record_gap(dropped_seq)
        self.queue.put_nowait((seq, frame))
        self.buffered_bytes += size
        service.buffered_bytes += size

    def record_gap(self, seq):
        # Dropped sequence numbers are always contiguous per subscriber.
        if self.gap_first is None:
            self.gap_first = seq
        self.gap_last = seq

    def release(self, size):
        self.buffered_bytes -= size
        self.group.service.buffered_bytes -= size

    async def relay(self):
        """Deliver queued messages in order; report gaps before resuming."""
        try:
            while True:
                seq, frame = await self.queue.get()
                self.release(len(frame))
                if self.gap_first is not None:
                    await self.websocket.send(
                        gap_frame(self.group.name, self.gap_first, self.gap_last)
                    )
                    self.gap_first = self.gap_last = None
                await self.websocket.send(frame)
        except (ConnectionClosed, asyncio.CancelledError):
            pass
        finally:
            self.stop()

    def stop(self):
        """Detach from the group without disturbing other subscribers."""
        if (
            self.relay_task is not None
            and asyncio.current_task() is not self.relay_task
        ):
            self.relay_task.cancel()
        while not self.queue.empty():
            seq, frame = self.queue.get_nowait()
            self.release(len(frame))
        self.group.subscribers.discard(self)


class AnnouncementGroup:
    """One broadcast group, independent from others in the same process."""

    def __init__(self, service, name, backlog):
        self.service = service
        self.name = name
        self.backlog = backlog
        self.seq = 0
        self.subscribers = set()

    def publish(self, payload):
        """Number a progress update and queue it for all subscribers."""
        self.seq += 1
        frame = progress_frame(self.name, self.seq, payload)
        for subscriber in list(self.subscribers):
            subscriber.offer(self.seq, frame)
        return self.seq

    def join(self, websocket, policy):
        assert policy in POLICIES
        subscriber = Subscriber(self, websocket, policy)
        self.subscribers.add(subscriber)
        return subscriber


class AnnouncementService:
    """Registry of independent announcement groups in one process."""

    def __init__(self, *, backlog=256, max_buffered_bytes=16 * 1024 * 1024):
        self.groups = {}
        self.backlog = backlog
        self.max_buffered_bytes = max_buffered_bytes
        self.buffered_bytes = 0

    def group(self, name):
        if name not in self.groups:
            self.groups[name] = AnnouncementGroup(self, name, self.backlog)
        return self.groups[name]

    async def handler(self, websocket):
        try:
            request = json.loads(await websocket.recv())
            group = self.group(request["group"])
            policy = request["policy"]
            assert policy in POLICIES
        except Exception:
            await websocket.close(1008, "expected: subscribe request")
            return
        subscriber = group.join(websocket, policy)
        try:
            await websocket.wait_closed()
        finally:
            subscriber.stop()


async def main(port, interval):
    service = AnnouncementService()
    async with serve(service.handler, "localhost", port, compression=None):
        group = service.group("progress")
        while True:
            await asyncio.sleep(interval)
            logger.info(
                "progress %d -> %d subscribers", group.seq + 1, len(group.subscribers)
            )
            group.publish(f"progress {group.seq + 1}")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    try:
        port = int(sys.argv[1])
        interval = float(sys.argv[2]) if len(sys.argv) > 2 else 1.0
    except (IndexError, ValueError):
        print(f"Usage: {sys.argv[0]} port [interval]")
        print("    Serve announcement groups on <port>")
        print("    Publish a progress update every <interval> seconds (default: 1)")
        print("    Clients subscribe with: {'group': name, 'policy': policy}")
        print(f"    Policies: {', '.join(POLICIES)}")
    else:
        asyncio.run(main(port, interval))
