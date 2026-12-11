from __future__ import annotations

import asyncio
import re
from collections.abc import Awaitable, Callable

import pytest

from litestar.response.sse_subscriptions import (
    HubConfig,
    SubscriptionHub,
    SubscriptionSSEResponse,
    parse_last_event_id,
)
from litestar.testing import AsyncTestClient
from litestar.testing.life_span_handler import LifeSpanHandler
from test_apps.sse.subscription_hub_app import create_subscription_app

_ID_RE = re.compile(rb"^id: (\d+)\r?$", re.MULTILINE)


def frame_id(frame: bytes) -> int | None:
    match = _ID_RE.search(frame)
    return int(match.group(1)) if match else None


class RecordingSend:
    """ASGI send double that records SSE body frames and can gate one id."""

    def __init__(self, gate_id: int | None = None, gate: asyncio.Event | None = None) -> None:
        self.frames: list[bytes] = []
        self.starts: list[dict] = []
        self.gate_id = gate_id
        self.gate = gate
        self.in_send = asyncio.Event()
        self._gate_used = False

    async def __call__(self, message: dict) -> None:
        if message["type"] == "http.response.start":
            self.starts.append(message)
            return
        body = message.get("body", b"")
        if not body:
            return
        seq = frame_id(body)
        if self.gate is not None and seq == self.gate_id and not self._gate_used:
            self._gate_used = True
            self.in_send.set()
            await self.gate.wait()
        self.frames.append(body)


class NeverReceive:
    async def __call__(self) -> dict:
        await asyncio.Event().wait()
        return {"type": "http.disconnect"}


class DisconnectReceive:
    def __init__(self, delay: float = 0.05) -> None:
        self.delay = delay

    async def __call__(self) -> dict:
        await asyncio.sleep(self.delay)
        return {"type": "http.disconnect"}


async def run_response(
    hub: SubscriptionHub,
    subscription,
    send: RecordingSend,
    receive: Callable[[], Awaitable[dict]] | None = None,
    *,
    ping_interval: float | None = None,
) -> asyncio.Task:
    response = SubscriptionSSEResponse(
        subscription=subscription,
        hub=hub,
        ping_interval=ping_interval,
        media_type="text/event-stream",
        status_code=200,
        headers={"Cache-Control": "no-cache"},
    )
    task = asyncio.create_task(response.send_body(send, receive or NeverReceive()))
    return task


async def wait_for(predicate: Callable[[], bool], timeout: float = 3.0) -> None:
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        if predicate():
            return
        await asyncio.sleep(0.005)
    raise AssertionError("condition not reached before timeout")


def test_parse_last_event_id() -> None:
    assert parse_last_event_id("5") == 5
    assert parse_last_event_id(" 42 ") == 42
    assert parse_last_event_id(7) == 7
    assert parse_last_event_id("") is None
    assert parse_last_event_id("abc") is None
    assert parse_last_event_id("-1") is None
    assert parse_last_event_id(None) is None


async def test_reconnect_resumes_strictly_after_confirmed_id() -> None:
    hub = SubscriptionHub()
    for seq in range(1, 6):
        hub.publish(f"e{seq}")
    sub = hub.register("peer", last_event_id=3)
    assert sub.confirmed_id == 3 and sub.written_seq == 3
    delivered: list[int] = []
    for _ in range(2):
        event = await asyncio.wait_for(hub.wait_next(sub), 1)
        assert event is not None
        delivered.append(event.seq)
        sub.mark_written(event.seq)
    assert delivered == [4, 5]
    hub.release(sub, "test")


async def test_fresh_subscription_starts_at_tip() -> None:
    hub = SubscriptionHub()
    hub.publish("old-1")
    hub.publish("old-2")
    sub = hub.register("peer", None)
    assert sub.written_seq == 2
    hub.publish("new")
    event = await asyncio.wait_for(hub.wait_next(sub), 1)
    assert event is not None and event.seq == 3
    hub.release(sub, "test")


async def test_publish_is_sync_and_does_not_block_on_slow_subscriber() -> None:
    hub = SubscriptionHub(HubConfig(write_timeout=10))
    slow = hub.register("slow", None)
    gate = asyncio.Event()
    send = RecordingSend(gate_id=1, gate=gate)
    hub.publish("bulk-1")
    task = await run_response(hub, slow, send)
    await wait_for(send.in_send.is_set)
    # The writer is stuck inside send; publishing many events must return at once.
    loop = asyncio.get_running_loop()
    started = loop.time()
    for seq in range(2, 200):
        hub.publish(f"bulk-{seq}")
    assert loop.time() - started < 0.5
    assert slow.written_seq == 0
    gate.set()
    await wait_for(lambda: len(send.frames) >= 199)
    ids = [frame_id(frame) for frame in send.frames]
    assert ids == list(range(1, 200))
    assert len(set(ids)) == len(ids)
    hub.release(slow, "test")
    await asyncio.wait_for(task, 2)
    assert hub.active_count == 0


async def test_gated_send_advances_cursor_only_after_write_completes() -> None:
    hub = SubscriptionHub(HubConfig(write_timeout=10))
    sub = hub.register("paused", last_event_id=0)
    for seq in range(1, 4):
        hub.publish(f"m{seq}")
    gate = asyncio.Event()
    send = RecordingSend(gate_id=2, gate=gate)
    task = await run_response(hub, sub, send)
    await wait_for(lambda: frame_id(send.frames[0]) == 1 if send.frames else False)
    await wait_for(send.in_send.is_set)
    assert sub.written_seq == 1
    gate.set()
    await wait_for(lambda: len(send.frames) == 3)
    ids = [frame_id(frame) for frame in send.frames]
    assert ids == [1, 2, 3]
    assert sub.written_seq == 3
    hub.release(sub, "test")
    await asyncio.wait_for(task, 2)


async def test_write_timeout_releases_stalled_subscription_within_2s() -> None:
    hub = SubscriptionHub(HubConfig(write_timeout=0.05))
    sub = hub.register("stalled", None)
    hub.publish("one")
    gate = asyncio.Event()  # never set
    send = RecordingSend(gate_id=1, gate=gate)
    task = await run_response(hub, sub, send)
    await wait_for(send.in_send.is_set)
    deadline = asyncio.get_running_loop().time() + 2.0
    while hub.active_count and asyncio.get_running_loop().time() < deadline:
        await asyncio.sleep(0.01)
    assert hub.active_count == 0
    assert sub.state == "closed"
    assert sub.close_reason == "write_timeout"
    await asyncio.wait_for(task, 2)


async def test_disconnect_releases_subscription_promptly() -> None:
    hub = SubscriptionHub()
    sub = hub.register("leaving", None)
    send = RecordingSend()
    task = await run_response(hub, sub, send, receive=DisconnectReceive(delay=0.05))
    await asyncio.wait_for(task, 2)
    assert hub.active_count == 0
    assert sub.close_reason == "client_disconnect"


class SlowRecordingSend(RecordingSend):
    """Send double that delays every frame to simulate a slow-but-reading peer."""

    def __init__(self, delay: float) -> None:
        super().__init__()
        self.delay = delay

    async def __call__(self, message: dict) -> None:
        if message["type"] == "http.response.body" and message.get("body"):
            await asyncio.sleep(self.delay)
        await super().__call__(message)


async def test_backlog_grace_reaps_only_persistently_lagging_subscription() -> None:
    hub = SubscriptionHub(HubConfig(write_timeout=5, max_pending_events=2, max_pending_bytes=10**9, backlog_grace=0.05))
    slow = hub.register("slow", None)
    healthy = hub.register("healthy", None)
    slow_send = SlowRecordingSend(delay=0.06)
    healthy_send = RecordingSend()
    slow_task = await run_response(hub, slow, slow_send)
    healthy_task = await run_response(hub, healthy, healthy_send)
    for seq in range(1, 7):
        hub.publish(f"x{seq}")
    # The slow peer stays over the cap for longer than the grace window and is reaped.
    await wait_for(lambda: slow.state == "closed", timeout=3)
    assert slow.close_reason == "backlog_limit"
    await asyncio.wait_for(slow_task, 3)
    # The fast peer drains the same burst and is untouched by the per-sub cap.
    await wait_for(lambda: len(healthy_send.frames) == 6)
    assert [frame_id(frame) for frame in healthy_send.frames] == [1, 2, 3, 4, 5, 6]
    assert healthy.state == "active"
    hub.release(healthy, "test")
    await asyncio.wait_for(healthy_task, 2)
    assert hub.active_count == 0


async def test_large_synchronous_burst_does_not_reap_progressing_clients() -> None:
    """Regression: a single synchronous publish burst must not kill healthy
    connections whose writers are actively draining, even with a small cap."""
    hub = SubscriptionHub(
        HubConfig(write_timeout=5, max_pending_events=128, max_pending_bytes=10**9, backlog_grace=1.0)
    )
    first = hub.register("h1", None)
    second = hub.register("h2", None)
    send_one = RecordingSend()
    send_two = RecordingSend()
    task_one = await run_response(hub, first, send_one)
    task_two = await run_response(hub, second, send_two)
    for seq in range(1, 241):
        hub.publish(f"burst-{seq}")
    await wait_for(lambda: len(send_one.frames) == 240, timeout=5)
    await wait_for(lambda: len(send_two.frames) == 240, timeout=5)
    assert first.state == "active" and second.state == "active"
    assert [frame_id(frame) for frame in send_one.frames] == list(range(1, 241))
    assert [frame_id(frame) for frame in send_two.frames] == list(range(1, 241))
    hub.release(first, "test")
    hub.release(second, "test")
    await asyncio.gather(task_one, task_two, return_exceptions=True)
    assert hub.active_count == 0


async def test_config_tighten_and_rollback_is_runtime_and_validated() -> None:
    hub = SubscriptionHub()
    hub.configure(write_timeout=0.1, max_pending_events=3)
    assert hub.config.write_timeout == 0.1
    with pytest.raises(ValueError):
        hub.configure(write_timeout=-1)
    with pytest.raises(ValueError):
        hub.configure(not_a_real_option=1)
    hub.configure(write_timeout=2.0, max_pending_events=10_000)
    assert hub.config.write_timeout == 2.0


async def test_snapshot_correspondence_invariants() -> None:
    hub = SubscriptionHub()
    sub_a = hub.register("a", last_event_id=2)
    sub_b = hub.register("b", None)
    for seq in range(1, 5):
        hub.publish(f"n{seq}")
    sub_a.written_seq = 4
    sub_b.written_seq = 4
    snap = hub.snapshot()
    assert snap["event_seq"] == 4
    assert snap["active_subscriptions"] == 2 == len(snap["subscriptions"])
    by_id = {item["id"]: item for item in snap["subscriptions"]}
    assert by_id[sub_a.sid]["written_seq"] == 4
    assert by_id[sub_a.sid]["pending_events"] == 0
    assert by_id[sub_b.sid]["written_seq"] == 4
    assert by_id[sub_b.sid]["pending_events"] == 0
    hub.release(sub_a, "x")
    hub.release(sub_b, "x")


async def test_app_admin_api_end_to_end() -> None:
    import os

    hub = SubscriptionHub(HubConfig(ping_interval=None))
    app = create_subscription_app(hub)
    async with AsyncTestClient(app=app, raise_server_exceptions=True) as client:
        health = await client.get("/health")
        assert health.status_code == 200
        assert health.json()["pid"] == os.getpid()

        for seq in range(1, 4):
            response = await client.post("/admin/publish", json={"data": f"event-{seq}"})
            assert response.status_code == 201
            assert response.json()["seq"] == seq

        config_response = await client.post("/admin/config", json={"write_timeout": 0.7, "max_pending_events": 50})
        assert config_response.json()["config"]["write_timeout"] == 0.7

        bad = await client.post("/admin/config", json={"write_timeout": -1})
        assert bad.status_code == 400

        state = await client.get("/admin/state")
        body = state.json()
        assert body["event_seq"] == 3
        assert body["active_subscriptions"] == 0
        subs = await client.get("/admin/subscriptions")
        assert subs.json() == []


class ASGIStreamHarness:
    """Drive a Litestar ASGI app with a streaming send queue (no socket)."""

    def __init__(self, app, path: str, headers: dict[str, str] | None = None) -> None:
        self.app = app
        self.path = path
        self.headers = headers or {}
        self.frames: asyncio.Queue[bytes] = asyncio.Queue()
        self.started = asyncio.Event()
        self.status: int | None = None
        self.response_headers: list[tuple[bytes, bytes]] = []
        self._disconnect = asyncio.Event()
        self._request_sent = False
        self.task: asyncio.Task | None = None
        self.lifespan = LifeSpanHandler(app)

    def scope(self) -> dict:
        raw_headers = [
            (b"host", b"testserver"),
            *[(key.lower().encode(), value.encode()) for key, value in self.headers.items()],
        ]
        return {
            "type": "http",
            "asgi": {"version": "3.0", "spec_version": "2.4"},
            "http_version": "1.1",
            "method": "GET",
            "scheme": "http",
            "path": self.path,
            "raw_path": self.path.encode(),
            "query_string": b"",
            "root_path": "",
            "headers": raw_headers,
            "client": ("testclient", 50000),
            "server": ("testserver", 80),
            "extensions": {"http.response.template": {}},
        }

    async def receive(self) -> dict:
        if not self._request_sent:
            self._request_sent = True
            return {"type": "http.request", "body": b"", "more_body": False}
        await self._disconnect.wait()
        return {"type": "http.disconnect"}

    async def send(self, message: dict) -> None:
        if message["type"] == "http.response.start":
            self.status = message["status"]
            self.response_headers = list(message["headers"])
            self.started.set()
        elif message["type"] == "http.response.body":
            body = message.get("body", b"")
            if body:
                await self.frames.put(body)

    async def start(self) -> None:
        await self.lifespan.__aenter__()
        self.task = asyncio.create_task(self.app(self.scope(), self.receive, self.send))
        await asyncio.wait_for(self.started.wait(), 3)

    async def next_frame_id(self, timeout: float = 3.0) -> int:
        frame = await asyncio.wait_for(self.frames.get(), timeout)
        seq = frame_id(frame)
        assert seq is not None, frame
        return seq

    async def close(self) -> None:
        self._disconnect.set()
        if self.task is not None:
            await asyncio.wait_for(self.task, 3)
        await self.lifespan.__aexit__(None, None, None)


async def test_sse_route_resumes_after_last_event_id_through_asgi() -> None:
    hub = SubscriptionHub(HubConfig(ping_interval=None, write_timeout=5))
    app = create_subscription_app(hub)
    for seq in range(1, 6):
        hub.publish(f"event-{seq}")
    harness = ASGIStreamHarness(app, "/sse", {"Last-Event-ID": "2"})
    await harness.start()
    assert harness.status == 200
    content_type = dict(harness.response_headers).get(b"content-type", b"").decode()
    assert content_type.startswith("text/event-stream")
    ids = [await harness.next_frame_id() for _ in range(3)]
    assert ids == [3, 4, 5]
    assert hub.active_count == 1
    await harness.close()
    await wait_for(lambda: hub.active_count == 0)
    sub = hub.subscriptions[0] if hub.subscriptions else None
    assert sub is None or sub.close_reason == "client_disconnect"


async def test_sse_route_gapless_burst_on_same_connection_through_asgi() -> None:
    hub = SubscriptionHub(HubConfig(ping_interval=None, write_timeout=5))
    app = create_subscription_app(hub)
    harness = ASGIStreamHarness(app, "/events")
    await harness.start()
    for seq in range(1, 13):
        hub.publish(f"burst-{seq}")
    ids = [await harness.next_frame_id(timeout=5) for _ in range(12)]
    assert ids == list(range(1, 13))
    await harness.close()
    await wait_for(lambda: hub.active_count == 0)


async def test_sse_route_disconnect_releases_registration() -> None:
    hub = SubscriptionHub(HubConfig(ping_interval=None))
    app = create_subscription_app(hub)
    harness = ASGIStreamHarness(app, "/sse")
    await harness.start()
    hub.publish("only")
    assert await harness.next_frame_id() == 1
    await harness.close()
    await wait_for(lambda: hub.active_count == 0, timeout=2.0)
    assert hub.released_total == 1
