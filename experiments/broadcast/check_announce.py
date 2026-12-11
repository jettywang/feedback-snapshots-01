#!/usr/bin/env python

"""Acceptance checks for the announcement service (announce.py).

Covers, for broadcast groups living in the same process:

1. groups are independent: separate sequences and subscriber sets;
2. "complete" subscriptions see continuous sequence numbers;
3. a subscriber that falls behind receives its own gap range;
4. a subscriber leaving doesn't interrupt healthy groups;
5. extra memory stays below 16 MiB;
6. active small-packet P99 latency increases by at most 15 ms.

Run with: python check_announce.py
"""

import asyncio
import json
import os
import statistics
import sys
import time
import tracemalloc


sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from announce import AnnouncementService
from websockets.asyncio.client import connect
from websockets.asyncio.server import serve
from websockets.exceptions import ConnectionClosed


class FakeWebSocket:
    """In-memory websocket double with a pause gate and a failure switch."""

    def __init__(self):
        self.frames = []
        self.gate = asyncio.Event()
        self.gate.set()
        self.fail = False
        self.closed = False

    def pause(self):
        self.gate.clear()

    def resume(self):
        self.gate.set()

    async def send(self, frame):
        await self.gate.wait()
        if self.fail:
            raise ConnectionClosed(None, None)
        self.frames.append(json.loads(frame))

    async def close(self, code=1000, reason=""):
        self.closed = True


async def drain(service):
    """Let relay tasks deliver everything their gates allow."""
    stable = 0
    for _ in range(1000):
        await asyncio.sleep(0.001)
        blocked = any(
            not subscriber.queue.empty() and subscriber.websocket.gate.is_set()
            for group in service.groups.values()
            for subscriber in group.subscribers
        )
        stable = 0 if blocked else stable + 1
        if stable == 3:
            return
    raise AssertionError("relays didn't drain")


async def stop_all(service):
    """Detach every subscriber so no relay task leaks across checks."""
    for group in service.groups.values():
        for subscriber in list(group.subscribers):
            subscriber.stop()
    await asyncio.sleep(0.01)


def progress_seqs(fake):
    return [frame["seq"] for frame in fake.frames if frame["type"] == "progress"]


def gap_ranges(fake):
    return [
        (frame["first"], frame["last"])
        for frame in fake.frames
        if frame["type"] == "gap"
    ]


def check_reconciled(frames, last_seq):
    """Received progress + gap ranges account for every sequence number."""
    expected = 1
    for frame in frames:
        if frame["type"] == "gap":
            assert frame["first"] == expected, (frame, expected)
            expected = frame["last"] + 1
        else:
            assert frame["seq"] == expected, (frame, expected)
            expected += 1
    assert expected == last_seq + 1, (expected, last_seq)


async def check_independence():
    service = AnnouncementService()
    alpha, beta = service.group("alpha"), service.group("beta")
    fake_a, fake_b = FakeWebSocket(), FakeWebSocket()
    alpha.join(fake_a, "complete")
    beta.join(fake_b, "complete")
    for _ in range(3):
        alpha.publish("a")
    for _ in range(2):
        beta.publish("b")
    await drain(service)
    assert alpha.seq == 3 and beta.seq == 2
    assert progress_seqs(fake_a) == [1, 2, 3]
    assert all(frame["group"] == "alpha" for frame in fake_a.frames)
    assert progress_seqs(fake_b) == [1, 2]
    assert all(frame["group"] == "beta" for frame in fake_b.frames)
    await stop_all(service)
    print("ok - groups in the same process are independent")


async def check_complete_delivery():
    service = AnnouncementService()
    group = service.group("progress")
    actives = [FakeWebSocket() for _ in range(3)]
    for fake in actives:
        group.join(fake, "complete")
    paused = FakeWebSocket()
    paused.pause()
    group.join(paused, "drop_oldest")  # laggard sharing the group
    for i in range(300):
        group.publish(f"update {i}")
        if i % 8 == 0:
            await asyncio.sleep(0)  # realistic publisher yields
    await drain(service)
    for fake in actives:
        assert progress_seqs(fake) == list(range(1, 301))
        assert gap_ranges(fake) == []
    await stop_all(service)
    print("ok - complete subscriptions see continuous sequence numbers")


async def check_gap_range():
    service = AnnouncementService(backlog=256)
    group = service.group("progress")
    active, paused = FakeWebSocket(), FakeWebSocket()
    group.join(active, "drop_oldest")
    group.join(paused, "drop_oldest")
    group.publish("before pause")
    await drain(service)
    paused.pause()
    for i in range(300):
        group.publish(f"update {i}")
        if i % 8 == 0:
            await asyncio.sleep(0)  # active subscriber keeps up
    await drain(service)  # paused relay stays blocked, its backlog overflows
    assert gap_ranges(paused) == []  # nothing reported while paused
    paused.resume()
    await drain(service)
    # Active subscriber: continuous sequence, no gap, undisturbed.
    assert progress_seqs(active) == list(range(1, 302))
    assert gap_ranges(active) == []
    # Paused subscriber: its own gap range, then continuous delivery.
    check_reconciled(paused.frames, 301)
    (gap,) = gap_ranges(paused)
    assert 1 < gap[0] <= gap[1] < 301
    assert progress_seqs(paused)[-1] == 301
    await stop_all(service)
    print(f"ok - lagging subscriber receives its own gap range {gap}")


async def check_departure():
    service = AnnouncementService()
    group = service.group("progress")
    healthy = FakeWebSocket()
    group.join(healthy, "complete")
    failing = FakeWebSocket()
    failing.fail = True
    group.join(failing, "complete")
    leaving = FakeWebSocket()
    group.join(leaving, "complete")
    group.publish("one")
    await drain(service)
    for subscriber in list(group.subscribers):
        if subscriber.websocket is leaving:
            subscriber.stop()  # explicit departure
    for _ in range(5):
        group.publish("more")
        await asyncio.sleep(0)
    await drain(service)
    assert progress_seqs(healthy) == list(range(1, 7))
    remaining = [subscriber.websocket for subscriber in group.subscribers]
    assert remaining == [healthy], remaining
    await stop_all(service)
    print("ok - departure and failures don't interrupt healthy groups")


async def check_memory():
    limit = 8 * 1024 * 1024  # service budget, half the accepted 16 MiB
    service = AnnouncementService(backlog=4096, max_buffered_bytes=limit)
    groups = [service.group(f"group-{i}") for i in range(4)]
    fakes = []
    for group in groups:
        for _ in range(8):
            fake = FakeWebSocket()
            fake.pause()  # 32 stalled subscribers, worst case for buffering
            fakes.append(fake)
            group.join(fake, "drop_oldest")
    tracemalloc.start()
    baseline, _ = tracemalloc.get_traced_memory()
    payload = "x" * 1024
    for i in range(2000):
        for group in groups:
            group.publish(payload)
        if i % 64 == 0:
            await asyncio.sleep(0)
    await asyncio.sleep(0.01)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    extra = peak - baseline
    assert service.buffered_bytes <= limit, service.buffered_bytes
    assert extra < 16 * 1024 * 1024, extra
    print(f"ok - extra memory {extra / 2**20:.1f} MiB stays below 16 MiB")
    for fake in fakes:
        fake.resume()
    await drain(service)
    assert service.buffered_bytes == 0
    await stop_all(service)


async def check_wire_reconciliation():
    """Over real websockets: gaps reconcile sender and receiver counts."""
    service = AnnouncementService(backlog=64)
    frames = []
    covered = 0
    total = 2000
    async with serve(service.handler, "127.0.0.1", 0, compression=None) as server:
        port = server.sockets[0].getsockname()[1]

        async def client():
            nonlocal covered
            async with connect(f"ws://127.0.0.1:{port}", compression=None) as ws:
                await ws.send(json.dumps({"group": "net", "policy": "drop_oldest"}))
                async for raw in ws:
                    frame = json.loads(raw)
                    frames.append(frame)
                    if frame["type"] == "gap":
                        covered += frame["last"] - frame["first"] + 1
                    else:
                        covered += 1
                    if len(frames) == 10:
                        # Stop reading for 1s: ~16 MB pile up in flight, far
                        # beyond kernel buffers, so the server-side backlog
                        # overflows and drops messages.
                        await asyncio.sleep(1)
                    if covered >= total:
                        return

        task = asyncio.create_task(client())
        await asyncio.sleep(0.1)
        group = service.group("net")
        payload = "x" * 16384
        for _ in range(total):
            group.publish(payload)
            await asyncio.sleep(0.001)
        await asyncio.wait_for(task, timeout=20)
    check_reconciled(frames, total)
    assert any(frame["type"] == "gap" for frame in frames)
    print("ok - network-side and receiver-side counts reconcile via gaps")


async def latency_phase(service, group_name, port, laggards, churn):
    """Measure active-client latency while laggards and churn run."""
    latencies = []
    received = asyncio.Event()

    async def active():
        async with connect(f"ws://127.0.0.1:{port}", compression=None) as ws:
            await ws.send(json.dumps({"group": group_name, "policy": "complete"}))
            async for raw in ws:
                frame = json.loads(raw)
                if frame["type"] == "progress":
                    latencies.append(time.time_ns() - int(frame["payload"]))
                    if len(latencies) >= 500:
                        received.set()
                        return

    async def laggard():
        async with connect(f"ws://127.0.0.1:{port}", compression=None) as ws:
            await ws.send(json.dumps({"group": group_name, "policy": "drop_oldest"}))
            await asyncio.sleep(10)  # never reads: backlog overflows

    async def churner():
        for _ in range(20):
            try:
                async with connect(f"ws://127.0.0.1:{port}", compression=None) as ws:
                    await ws.send(
                        json.dumps({"group": group_name, "policy": "complete"})
                    )
                    await asyncio.sleep(0.02)  # leaves shortly after joining
            except ConnectionClosed:
                pass

    tasks = [asyncio.create_task(active())]
    tasks += [asyncio.create_task(laggard()) for _ in range(laggards)]
    if churn:
        tasks.append(asyncio.create_task(churner()))
    await asyncio.sleep(0.1)  # let everyone subscribe
    group = service.group(group_name)
    for _ in range(10000):  # safety bound: 20s
        if received.is_set():
            break
        group.publish(str(time.time_ns()))
        await asyncio.sleep(0.002)
    assert received.is_set(), "active client didn't receive 500 messages"
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)
    return statistics.quantiles(latencies, n=100)[98] / 1e6


async def check_latency():
    service = AnnouncementService()
    async with serve(service.handler, "127.0.0.1", 0, compression=None) as server:
        port = server.sockets[0].getsockname()[1]
        base = await latency_phase(service, "calm", port, laggards=0, churn=False)
        loaded = await latency_phase(service, "busy", port, laggards=5, churn=True)
    increase = loaded - base
    assert increase <= 15, (base, loaded)
    print(
        f"ok - active small-packet p99 {base:.1f} -> {loaded:.1f} ms (+{increase:.1f})"
    )


async def main():
    await check_independence()
    await check_complete_delivery()
    await check_gap_range()
    await check_departure()
    await check_memory()
    await check_wire_reconciliation()
    await check_latency()
    print("all acceptance checks passed")


if __name__ == "__main__":
    asyncio.run(main())
