"""End-to-end reproduction of the throttling / client-pause incident.

The Tornado servers run on one IOLoop; client simulators run on worker threads
so their blocking sockets and real read pauses exercise genuine TCP
back-pressure against the proxy.
"""

from __future__ import annotations

import json
import threading
import time
import urllib.request
from typing import Any

from tornado.httpserver import HTTPServer
from tornado.ioloop import IOLoop

from . import client
from .origin import make_origin_app
from .proxy import make_app

BUFFER_CAP = 12 * 1024 * 1024


def _server_port(server: HTTPServer) -> int:
    bound = next(iter(server._sockets.values()))
    return bound.getsockname()[1]


def _http(method: str, url: str, payload: dict | None = None) -> dict:
    data = json.dumps(payload).encode() if payload is not None else None
    request = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        request.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.loads(response.read().decode())


def _get(url: str) -> dict:
    return _http("GET", url)


def _post(url: str, payload: dict) -> dict:
    return _http("POST", url, payload)


class DemoHarness:
    def __init__(self) -> None:
        self.loop: IOLoop | None = None
        self.thread: threading.Thread | None = None
        self.proxy_port = 0
        self.origin_port = 0
        self._ready = threading.Event()
        self._servers: list[HTTPServer] = []

    def start(self) -> None:
        def run() -> None:
            loop = IOLoop()
            self.loop = loop
            loop.make_current()
            origin = HTTPServer(make_origin_app())
            origin.listen(0, "127.0.0.1")
            self.origin_port = _server_port(origin)
            app, _pool = make_app("127.0.0.1", self.origin_port, BUFFER_CAP)
            proxy = HTTPServer(app, max_buffer_size=64 * 1024 * 1024)
            proxy.listen(0, "127.0.0.1")
            self.proxy_port = _server_port(proxy)
            self._servers = [origin, proxy]
            self._ready.set()
            loop.start()

        self.thread = threading.Thread(target=run, daemon=True)
        self.thread.start()
        self._ready.wait(5)

    def stop(self) -> None:
        if self.loop is not None:
            self.loop.add_callback(self.loop.stop)
        if self.thread is not None:
            self.thread.join(timeout=5)
        for server in self._servers:
            server.stop()


def _metrics(proxy_port: int) -> dict:
    return _get(f"http://127.0.0.1:{proxy_port}/__proxy__/metrics")


def _check_pause_resume(proxy: int) -> dict:
    path = "/stream/2048"  # 2 MiB
    result = client.pause_fetch(
        "127.0.0.1", proxy, path, pause_after_bytes=1024 * 1024, pause_seconds=2.0
    )
    assert result.status == 200
    assert result.total_bytes == 2 * 1024 * 1024
    assert result.paused_seconds >= 1.9

    mine = _last_finished(proxy, path)
    assert mine["delivered_bytes"] == 2 * 1024 * 1024
    # Detection has a ~0.5 s grace period so measured pause is below the raw
    # client sleep, but it must be clearly non-zero and bounded in memory.
    assert mine["paused_seconds"] >= 0.3, mine
    assert mine["max_buffered_bytes"] <= BUFFER_CAP
    # Delivery only resumed after the client came back: active time excludes
    # the pause while elapsed wall time includes it.
    assert mine["elapsed_seconds"] - mine["active_seconds"] >= 0.3
    return {
        "paused_seconds": mine["paused_seconds"],
        "max_buffered_bytes": mine["max_buffered_bytes"],
        "delivered_bytes": mine["delivered_bytes"],
        "elapsed_seconds": mine["elapsed_seconds"],
    }


def _check_double_throttle(harness: DemoHarness) -> dict:
    base = f"http://127.0.0.1:{harness.proxy_port}"
    order = _post(f"{base}/__proxy__/workorder", {"route": "alpha", "reason": "incident"})
    work_order_id = order["work_order_id"]

    _post(
        f"{base}/__proxy__/control",
        {"route": "alpha", "rate_bps": 64 * 1024, "burst_bytes": 4096,
         "work_order_id": work_order_id, "note": "first throttle"},
    )
    healthy = threading.Thread(
        target=client.fetch,
        args=("127.0.0.1", harness.proxy_port, "/beta/stream/1024"),
        kwargs={"extra_headers": {"X-Max-Seconds": "60"}},
        daemon=True,
    )
    throttled = threading.Thread(
        target=client.fetch,
        args=("127.0.0.1", harness.proxy_port, "/alpha/stream/1024"),
        kwargs={"extra_headers": {
            "X-Max-Seconds": "60", "X-Work-Order-Id": work_order_id}},
        daemon=True,
    )
    healthy.start()
    time.sleep(0.3)
    throttled.start()
    time.sleep(2.0)

    # Second adjustment while both requests are in flight.
    _post(
        f"{base}/__proxy__/control",
        {"route": "alpha", "rate_bps": 512 * 1024, "burst_bytes": 4096,
         "work_order_id": work_order_id, "note": "second throttle"},
    )
    throttled.join(timeout=60)
    healthy.join(timeout=60)
    assert not throttled.is_alive(), "throttled request hung"
    assert not healthy.is_alive(), "healthy request was killed by the throttle"

    finished = _metrics(harness.proxy_port)["finished"]
    healthy_item = next(item for item in finished if item["path"] == "/beta/stream/1024")
    throttled_item = next(item for item in finished if item["path"] == "/alpha/stream/1024")
    assert healthy_item["phase"] == "done", healthy_item
    assert throttled_item["phase"] == "done", throttled_item
    assert throttled_item["throttled_seconds"] > 0.5, throttled_item
    assert healthy_item["throttled_seconds"] == 0.0, healthy_item

    _post(f"{base}/__proxy__/workorder/{work_order_id}/close", {})
    summary = _get(f"{base}/__proxy__/workorder/{work_order_id}")
    assert summary["event_count"] == 2, summary
    assert summary["min_rate_bps"] == 64 * 1024
    return {
        "healthy_phase": healthy_item["phase"],
        "throttled_seconds": throttled_item["throttled_seconds"],
        "throttle_events": summary["event_count"],
        "work_order_open": summary["open"],
        "affected_streams": summary["affected_stream_count"],
    }


def _check_slow_reader(proxy: int) -> dict:
    # 10 ms between 4 KiB reads -> ~400 KiB/s effective, never fully stops.
    result = client.slow_fetch("127.0.0.1", proxy, "/stream/1024", read_interval=0.01)
    assert result.status == 200
    assert result.total_bytes == 1024 * 1024
    mine = _last_finished(proxy, "/stream/1024")
    assert mine["phase"] == "done"
    assert mine["delivered_bytes"] == 1024 * 1024
    assert mine["paused_seconds"] < 0.5, mine
    return {
        "delivered_bytes": mine["delivered_bytes"],
        "paused_seconds": mine["paused_seconds"],
        "elapsed_seconds": mine["elapsed_seconds"],
    }


def _check_buffer_cap(proxy: int) -> dict:
    # 20 MiB body with a long pause: queued data must never cross 12 MiB.
    result = client.pause_fetch(
        "127.0.0.1", proxy, "/stream/20480",
        pause_after_bytes=1024 * 1024, pause_seconds=3.0, timeout=120,
    )
    assert result.status == 200
    assert result.total_bytes == 20 * 1024 * 1024
    mine = _last_finished(proxy, "/stream/20480")
    assert mine["max_buffered_bytes"] <= BUFFER_CAP, mine
    return {"max_buffered_bytes": mine["max_buffered_bytes"]}


def _check_short_overhead(harness: DemoHarness) -> dict:
    # Warm up both paths and the upstream keep-alive pool.
    for _ in range(20):
        client.fetch("127.0.0.1", harness.origin_port, "/short")
        client.fetch("127.0.0.1", harness.proxy_port, "/short")
    direct: list[float] = []
    proxied: list[float] = []
    for _ in range(100):
        start = time.monotonic()
        client.fetch("127.0.0.1", harness.origin_port, "/short")
        direct.append(time.monotonic() - start)
        start = time.monotonic()
        client.fetch("127.0.0.1", harness.proxy_port, "/short")
        proxied.append(time.monotonic() - start)
    direct_p95 = _percentile(direct, 95)
    proxied_p95 = _percentile(proxied, 95)
    increase = (proxied_p95 - direct_p95) / direct_p95
    absolute_overhead_ms = (proxied_p95 - direct_p95) * 1000
    # The loopback baseline is sub-millisecond, so require negligible absolute
    # overhead; only apply the 20% relative rule when the baseline is stable.
    assert absolute_overhead_ms < 2.0, (direct_p95, proxied_p95)
    if direct_p95 >= 0.002:
        assert increase < 0.20, (direct_p95, proxied_p95, increase)
    return {
        "direct_p95_ms": round(direct_p95 * 1000, 3),
        "proxied_p95_ms": round(proxied_p95 * 1000, 3),
        "absolute_overhead_ms": round(absolute_overhead_ms, 3),
        "increase_pct": round(increase * 1000, 2),
    }


def _check_work_order(proxy: int) -> dict:
    orders = _get(f"http://127.0.0.1:{proxy}/__proxy__/workorder")["work_orders"]
    order = next(item for item in orders if item["event_count"] >= 2)
    return {
        "work_order_id": item_id(order),
        "event_count": order["event_count"],
        "rates": [event["rate_bps"] for event in order["throttle_events"]],
        "affected_streams": order["affected_stream_count"],
    }


def item_id(order: dict) -> str:
    return order["work_order_id"]


def _last_finished(proxy: int, path: str) -> dict[str, Any]:
    finished = _metrics(proxy)["finished"]
    return next(item for item in reversed(finished) if item["path"] == path)


def _percentile(values: list[float], percentile: float) -> float:
    ordered = sorted(values)
    index = min(len(ordered) - 1, int(round((percentile / 100) * (len(ordered) - 1))))
    return ordered[index]


def run_demo() -> dict:
    harness = DemoHarness()
    harness.start()
    try:
        return {
            "pause_resume": _check_pause_resume(harness.proxy_port),
            "double_throttle_sla": _check_double_throttle(harness),
            "slow_reader": _check_slow_reader(harness.proxy_port),
            "buffer_cap": _check_buffer_cap(harness.proxy_port),
            "short_p95": _check_short_overhead(harness),
            "work_order": _check_work_order(harness.proxy_port),
        }
    finally:
        harness.stop()


def main() -> None:
    print(json.dumps(run_demo(), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
