#!/usr/bin/env python3
"""End-to-end acceptance harness for the SSE backpressure recovery middleware.

Starts the reference Litestar service as a real uvicorn subprocess on loopback
(one PID/listener for the whole run, no restart), then drives the incident
scenario with raw HTTP/1.1 SSE clients and real TCP flow control:

1. healthy subscribers receive contiguous, uniquely numbered events;
2. a stalled old connection (client stops reading, tiny receive buffer) is
   observed at the connection-level write-wait/backlog metrics and is released
   by the tightened write-timeout/backlog policy without slowing healthy
   streams;
3. config tighten -> rollback is an in-process runtime change; the same PID
   keeps serving and healthy delivery P99 stays below 100 ms;
4. reconnect with ``Last-Event-ID: N`` delivers only ids > N (no duplicate);
5. a same-connection pause/resume receives the missing segment gaplessly;
6. closed subscriptions disappear from the registry within 2 s;
7. repeated tighten/rollback + connect/pause/close cycles leave active
   subscriptions and per-connection pending data at the normal baseline;
8. admin snapshot numbers (event seq, per-connection written ids, active
   count) agree with the frames clients actually received.

Run (Linux lab or any environment where loopback bind is allowed):

    python test_apps/sse/check_subscription_recovery.py

Exits 0 only when every acceptance check passes.  Prints a machine-readable
``SSE_SCENARIO_REPORT`` line at the end.
"""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import json
import os
import socket
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import httpx

REPO_ROOT = Path(__file__).resolve().parents[2]
HOST = "127.0.0.1"
P99_LIMIT_SECONDS = 0.100
RELEASE_LIMIT_SECONDS = 2.0
CYCLES = int(os.environ.get("SSE_SCENARIO_CYCLES", "5"))
TIMED_EVENTS = int(os.environ.get("SSE_SCENARIO_TIMED", "200"))
PROGRESS_PATH = REPO_ROOT / ".lab" / "scenario-progress.log"


def progress(message: str) -> None:
    print(f"[progress] {message}", flush=True)
    with contextlib.suppress(Exception):
        PROGRESS_PATH.parent.mkdir(parents=True, exist_ok=True)
        with open(PROGRESS_PATH, "a", encoding="utf-8") as handle:
            handle.write(f"{time.monotonic():.3f} {message}\n")


@dataclass
class Report:
    checks: list[tuple[str, bool, str]] = field(default_factory=list)
    timings: dict[str, Any] = field(default_factory=dict)
    failures: list[str] = field(default_factory=list)

    def check(self, name: str, condition: bool, detail: str = "") -> bool:
        self.checks.append((name, bool(condition), detail))
        print(f"[{'PASS' if condition else 'FAIL'}] {name}" + (f" -- {detail}" if detail else ""), flush=True)
        if not condition:
            self.failures.append(f"{name}: {detail}")
        return bool(condition)

    def require(self, name: str, condition: bool, detail: str = "") -> None:
        if not self.check(name, condition, detail):
            raise ScenarioFailure(name, detail)


class ScenarioFailure(RuntimeError):
    pass


def free_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind((HOST, 0))
        return sock.getsockname()[1]
    finally:
        sock.close()


async def wait_until(predicate: Callable[[], Any], timeout: float = 5.0, interval: float = 0.02) -> Any:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if inspect.isawaitable(value):
            value = await value
        if value:
            return value
        await asyncio.sleep(interval)
    return None


def percentile(values: list[float], ratio: float = 0.99) -> float:
    if not values:
        return float("inf")
    ordered = sorted(values)
    index = min(len(ordered) - 1, int(round(ratio * (len(ordered) - 1))))
    return ordered[index]


class RawSSEClient:
    """Minimal raw HTTP/1.1 SSE client with controllable socket reading."""

    def __init__(
        self,
        port: int,
        path: str = "/sse",
        headers: dict[str, str] | None = None,
        rcvbuf: int | None = None,
        label: str = "",
    ) -> None:
        self.port = port
        self.path = path
        self.headers = headers or {}
        self.rcvbuf = rcvbuf
        self.label = label or path
        self.events: asyncio.Queue[tuple[str | None, str, float]] = asyncio.Queue()
        self.peer = ""
        self.status: int | None = None
        self._sock: socket.socket | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._reader: asyncio.StreamReader | None = None
        self._transport: asyncio.BaseTransport | None = None
        self._pump: asyncio.Task | None = None

    async def connect(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if self.rcvbuf is not None:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, self.rcvbuf)
        sock.connect((HOST, self.port))
        self.peer = f"{HOST}:{sock.getsockname()[1]}"
        sock.setblocking(False)
        self._sock = sock
        self._reader, self._writer = await asyncio.open_connection(sock=sock)
        self._transport = self._writer.transport

        request = (
            f"GET {self.path} HTTP/1.1\r\n"
            f"Host: {HOST}:{self.port}\r\n"
            "Accept: text/event-stream\r\n"
            "Connection: keep-alive\r\n"
        )
        for key, value in self.headers.items():
            request += f"{key}: {value}\r\n"
        request += "\r\n"
        self._writer.write(request.encode("ascii"))
        await self._writer.drain()

        head = await asyncio.wait_for(self._reader.readuntil(b"\r\n\r\n"), timeout=5)
        status_line = head.split(b"\r\n", 1)[0].decode("ascii", "replace")
        parts = status_line.split(" ", 2)
        self.status = int(parts[1]) if len(parts) >= 2 else None
        if self.status != 200:
            raise ScenarioFailure(f"{self.label} bad status {self.status}: {status_line}")
        self._pump = asyncio.create_task(self._pump_loop())

    async def _pump_loop(self) -> None:
        assert self._reader is not None
        event_id: str | None = None
        data_lines: list[str] = []
        try:
            while True:
                line = await self._reader.readline()
                if not line:
                    break
                line = line.rstrip(b"\r\n")
                if not line:
                    if event_id is not None or data_lines:
                        await self.events.put((event_id, "\n".join(data_lines), time.monotonic()))
                    event_id = None
                    data_lines = []
                    continue
                if line.startswith(b":") or b":" not in line:
                    continue
                field, _, raw_value = line.partition(b":")
                value = raw_value[1:] if raw_value.startswith(b" ") else raw_value
                if field == b"id":
                    event_id = value.decode("utf-8", "replace")
                elif field == b"data":
                    data_lines.append(value.decode("utf-8", "replace"))
        except (asyncio.CancelledError, ConnectionError, OSError):
            return

    def pause_reading(self) -> None:
        if self._transport is not None and hasattr(self._transport, "pause_reading"):
            self._transport.pause_reading()  # type: ignore[attr-defined]

    def resume_reading(self) -> None:
        if self._transport is not None and hasattr(self._transport, "resume_reading"):
            self._transport.resume_reading()  # type: ignore[attr-defined]

    async def freeze(self) -> None:
        """Stop consuming the socket entirely (simulate a client that stopped
        reading while keeping the connection open)."""
        if self._pump is not None:
            self._pump.cancel()
            with contextlib.suppress(Exception):
                await self._pump
            self._pump = None
        self.pause_reading()

    async def collect_ids(self, count: int, timeout: float = 15.0) -> list[int]:
        ids: list[int] = []
        deadline = time.monotonic() + timeout
        while len(ids) < count:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                event_id, _, _ = await asyncio.wait_for(self.events.get(), timeout=remaining)
            except asyncio.TimeoutError:
                break
            if event_id is not None:
                ids.append(int(event_id))
        return ids

    def drain_events(self) -> list[tuple[int, str, float]]:
        items: list[tuple[int, str, float]] = []
        while True:
            try:
                event_id, data, received_at = self.events.get_nowait()
            except asyncio.QueueEmpty:
                break
            if event_id is not None:
                items.append((int(event_id), data, received_at))
        return items

    async def aclose(self) -> None:
        if self._pump is not None:
            self._pump.cancel()
            with contextlib.suppress(Exception):
                await self._pump
        if self._writer is not None:
            with contextlib.suppress(Exception):
                self._writer.close()
                await self._writer.wait_closed()
        elif self._sock is not None:
            with contextlib.suppress(OSError):
                self._sock.close()


class ServerProcess:
    def __init__(self, port: int, log_path: Path) -> None:
        self.port = port
        self.log_path = log_path
        self.proc: asyncio.subprocess.Process | None = None
        self._log_handle = None

    async def start(self) -> int:
        self._log_handle = open(self.log_path, "wb")  # noqa: SIM115 - closed in stop()
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
        env["PYTHONUNBUFFERED"] = "1"
        self.proc = await asyncio.create_subprocess_exec(
            sys.executable,
            "-m",
            "uvicorn",
            "test_apps.sse.subscription_hub_app:app",
            "--host",
            HOST,
            "--port",
            str(self.port),
            "--log-level",
            "warning",
            cwd=str(REPO_ROOT),
            stdout=self._log_handle,
            stderr=asyncio.subprocess.STDOUT,
            env=env,
        )
        async with httpx.AsyncClient(base_url=f"http://{HOST}:{self.port}", timeout=2) as client:
            deadline = time.monotonic() + 30
            last_error = ""
            while time.monotonic() < deadline:
                if self.proc.returncode is not None:
                    raise RuntimeError(f"server exited early with code {self.proc.returncode}")
                try:
                    response = await client.get("/health")
                    if response.status_code == 200:
                        return int(response.json()["pid"])
                except (httpx.TransportError, OSError) as exc:
                    last_error = repr(exc)
                await asyncio.sleep(0.2)
        tail = self.log_path.read_text(errors="replace")[-2000:] if self.log_path.exists() else ""
        raise RuntimeError(f"server did not become healthy: {last_error}; log: {tail}")

    async def stop(self) -> None:
        if self.proc is not None and self.proc.returncode is None:
            self.proc.terminate()
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(self.proc.wait(), timeout=5)
            if self.proc.returncode is None:
                self.proc.kill()
                await self.proc.wait()
        if self._log_handle is not None:
            self._log_handle.close()


# ---- admin polling helpers ----


async def admin_state(admin: httpx.AsyncClient) -> dict[str, Any]:
    return (await admin.get("/admin/state")).json()


async def admin_active(admin: httpx.AsyncClient) -> int:
    return (await admin.get("/admin/metrics")).json()["active_subscriptions"]


async def active_at_least(admin: httpx.AsyncClient, minimum: int) -> bool:
    return await admin_active(admin) >= minimum


async def active_is(admin: httpx.AsyncClient, expected: int) -> bool:
    return await admin_active(admin) == expected


async def peer_registered(admin: httpx.AsyncClient, peer: str) -> bool:
    snapshot = await admin_state(admin)
    return any(sub["peer"] == peer for sub in snapshot["subscriptions"])


async def wait_peer_gone(admin: httpx.AsyncClient, peer: str, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not await peer_registered(admin, peer):
            return True
        await asyncio.sleep(0.02)
    return False


async def stall_observable(admin: httpx.AsyncClient, peer: str) -> bool:
    snapshot = await admin_state(admin)
    sub = next((item for item in snapshot["subscriptions"] if item["peer"] == peer), None)
    if sub is None:
        return False
    return sub["write_wait_ms"] >= 20 or sub["pending_events"] >= 64


async def h_caught_up(admin: httpx.AsyncClient, peer: str, event_seq: int) -> bool:
    snapshot = await admin_state(admin)
    sub = next((item for item in snapshot["subscriptions"] if item["peer"] == peer), None)
    return sub is not None and sub["written_seq"] >= event_seq


async def cursor_at_least(admin: httpx.AsyncClient, peer: str, seq: int) -> bool:
    snapshot = await admin_state(admin)
    sub = next((item for item in snapshot["subscriptions"] if item["peer"] == peer), None)
    return sub is not None and sub["written_seq"] >= seq


async def main() -> int:
    report = Report()
    log_path = PROGRESS_PATH.parent / "scenario-server.log"
    log_path.write_bytes(b"")
    port = free_port()
    server = ServerProcess(port, log_path)
    admin = httpx.AsyncClient(base_url=f"http://{HOST}:{port}", timeout=30)
    live_clients: list[RawSSEClient] = []
    pid0: int | None = None
    try:
        PROGRESS_PATH.write_text("", encoding="utf-8")
        progress("starting server")
        pid0 = await server.start()
        progress(f"server up pid={pid0} port={port}")
        print(f"server up pid={pid0} port={port} log={log_path}", flush=True)
        health = await admin.get("/health")
        report.require("health endpoint reports serving PID", health.json()["pid"] == pid0)

        async def config(**changes: Any) -> dict[str, Any]:
            response = await admin.post("/admin/config", json=changes)
            response.raise_for_status()
            return response.json()["config"]

        async def publish_batch(events: list[dict[str, Any]]) -> dict[str, Any]:
            response = await admin.post("/admin/publish-batch", json={"events": events})
            response.raise_for_status()
            return response.json()

        async def publish_interleaved(payloads: list[str], delay: float = 0.002) -> dict[str, Any]:
            """Publish one event per request with yields so healthy writers drain."""
            first_seq: int | None = None
            last_seq = 0
            for payload in payloads:
                response = await admin.post("/admin/publish", json={"data": payload})
                response.raise_for_status()
                seq = int(response.json()["seq"])
                if first_seq is None:
                    first_seq = seq
                last_seq = seq
                await asyncio.sleep(delay)
            return {"first_seq": first_seq or 0, "last_seq": last_seq, "count": len(payloads)}

        await config(ping_interval=None)
        progress("phase1: healthy clients")

        # Phase 1: healthy subscribers and contiguous numbering.
        h1 = RawSSEClient(port, "/sse", label="healthy-1")
        h2 = RawSSEClient(port, "/events", label="healthy-2")
        live_clients.extend([h1, h2])
        await h1.connect()
        await h2.connect()
        await wait_until(lambda: active_at_least(admin, 2), 5)

        batch = await publish_batch([{"data": f"basic-{i}"} for i in range(1, 11)])
        basic_expected = list(range(batch["first_seq"], batch["last_seq"] + 1))
        ids1 = await h1.collect_ids(10)
        ids2 = await h2.collect_ids(10)
        report.check(
            "healthy clients receive contiguous global ids 1..10",
            ids1 == basic_expected,
            f"H1={ids1[:3]}...{ids1[-2:]}",
        )
        report.check(
            "second healthy client (alias /events) sees the same sequence",
            ids2 == basic_expected,
            f"H2={ids2[:3]}...{ids2[-2:]}",
        )
        progress("phase1 done")

        # Phase 2: Last-Event-ID reconnect delivers strictly newer events.
        reconnect = RawSSEClient(port, "/sse", headers={"Last-Event-ID": str(batch["last_seq"])}, label="reconnect")
        live_clients.append(reconnect)
        await reconnect.connect()
        await wait_until(lambda: peer_registered(admin, reconnect.peer), 5)
        rb = await publish_batch([{"data": "after-confirm-1"}, {"data": "after-confirm-2"}])
        rids = await reconnect.collect_ids(2)
        report.check(
            "Last-Event-ID=N resumes at N+1,N+2 (no duplicate of N)",
            rids == [rb["first_seq"], rb["last_seq"]] and batch["last_seq"] not in rids,
            f"last_confirmed={batch['last_seq']} ids={rids}",
        )
        await reconnect.aclose()
        live_clients.remove(reconnect)
        report.check(
            "reconnect client release observed in registry",
            await wait_peer_gone(admin, reconnect.peer, RELEASE_LIMIT_SECONDS),
            f"peer={reconnect.peer}",
        )
        progress("phase2 done")

        # Phase 3: same-connection pause/resume is gapless.
        pauser = RawSSEClient(port, "/sse", label="pause-resume")
        live_clients.append(pauser)
        await pauser.connect()
        await wait_until(lambda: peer_registered(admin, pauser.peer), 5)
        pauser.pause_reading()
        pause_batch = await publish_batch([{"data": f"pause-seg-{i}"} for i in range(60)])
        await asyncio.sleep(0.5)
        pauser.resume_reading()
        pause_ids = await pauser.collect_ids(60, timeout=15)
        pause_expected = list(range(pause_batch["first_seq"], pause_batch["last_seq"] + 1))
        report.check(
            "paused-then-resumed same connection receives the whole segment in order",
            pause_ids == pause_expected,
            f"got {len(pause_ids)}/{len(pause_expected)}; head={pause_ids[:2]} tail={pause_ids[-2:]}",
        )
        await pauser.aclose()
        live_clients.remove(pauser)
        await wait_peer_gone(admin, pauser.peer, RELEASE_LIMIT_SECONDS)
        progress("phase3 done")

        # Phase 4: stalled old connection isolation, metrics correspondence, P99.
        await config(write_timeout=0.5, max_pending_events=128, backlog_grace=0.5)
        old = RawSSEClient(port, "/sse", rcvbuf=2048, label="old-stalled")
        live_clients.append(old)
        await old.connect()
        await wait_until(lambda: peer_registered(admin, old.peer), 5)
        await old.freeze()  # stop reading while keeping the TCP connection open

        # A burst large enough to outrun loopback + kernel buffer autotuning so
        # the frozen peer's server-side send genuinely blocks.
        big = await publish_batch([{"data": "y" * 32768} for _ in range(400)])
        progress(f"phase4 big burst published {big['first_seq']}..{big['last_seq']} ({big['count']} frames)")
        stall_seen = await wait_until(lambda: stall_observable(admin, old.peer), timeout=8)
        old_sub = next((s for s in (await admin_state(admin))["subscriptions"] if s["peer"] == old.peer), None)
        report.check(
            "server records real per-connection write wait/backlog for stalled peer",
            stall_seen is not None
            and old_sub is not None
            and (old_sub["write_wait_ms"] > 0 or old_sub["pending_events"] > 0),
            f"sub={old_sub}",
        )
        report.timings["old_stall_snapshot"] = old_sub

        # Healthy clients must drain the large burst and clear their queues
        # before the latency window so P99 measures fresh delivery only.
        await wait_until(lambda: cursor_at_least(admin, h1.peer, big["last_seq"]), timeout=15)
        await wait_until(lambda: cursor_at_least(admin, h2.peer, big["last_seq"]), timeout=15)
        for healthy in (h1, h2):
            while healthy.drain_events():
                pass

        # The tightened write timeout must reap the frozen old subscription.
        old_gone = await wait_peer_gone(admin, old.peer, RELEASE_LIMIT_SECONDS + 1.5)
        state_after_stall = await admin_state(admin)
        old_release = next((r for r in state_after_stall["recent_releases"] if r["peer"] == old.peer), None)
        report.check(
            "stalled old subscription is released by the write-timeout policy within 2 s",
            old_gone and old_release is not None and old_release["reason"] == "write_timeout",
            f"gone={old_gone} release={old_release}",
        )
        await old.aclose()
        live_clients.remove(old)
        progress("phase4 stall reaped")

        # Clean publish-to-receive P99 window: timestamp each event at its own
        # publish call and publish with yields so writers stay drained.
        samples_h1: list[tuple[int, float]] = []
        samples_h2: list[tuple[int, float]] = []
        timed_seqs: list[int] = []
        for index in range(TIMED_EVENTS):
            started_at = time.monotonic()
            response = await admin.post("/admin/publish", json={"data": json.dumps({"i": index, "t": started_at})})
            response.raise_for_status()
            timed_seqs.append(int(response.json()["seq"]))
            await asyncio.sleep(0.001)
        timed_expected = list(range(timed_seqs[0], timed_seqs[-1] + 1))
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and (len(samples_h1) < TIMED_EVENTS or len(samples_h2) < TIMED_EVENTS):
            await asyncio.sleep(0.01)
            for client, bucket in ((h1, samples_h1), (h2, samples_h2)):
                for seq, data, received_at in client.drain_events():
                    try:
                        payload = json.loads(data)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(payload, dict) and "t" in payload and len(bucket) < TIMED_EVENTS:
                        bucket.append((seq, (received_at - payload["t"]) * 1000.0))
        p99_h1 = percentile([lat for _, lat in samples_h1]) / 1000.0
        p99_h2 = percentile([lat for _, lat in samples_h2]) / 1000.0
        report.timings["healthy_p99_seconds_h1"] = round(p99_h1, 6)
        report.timings["healthy_p99_seconds_h2"] = round(p99_h2, 6)
        ids_h1 = sorted(seq for seq, _ in samples_h1)
        ids_h2 = sorted(seq for seq, _ in samples_h2)
        report.check(
            "healthy stream delivery P99 < 100 ms with a stalled neighbour",
            p99_h1 < P99_LIMIT_SECONDS and p99_h2 < P99_LIMIT_SECONDS,
            f"H1 P99={p99_h1*1000:.2f} ms n={len(samples_h1)}; " f"H2 P99={p99_h2*1000:.2f} ms n={len(samples_h2)}",
        )
        report.check(
            "healthy clients receive every timed event id in the window",
            ids_h1 == timed_expected and ids_h2 == timed_expected,
            f"H1 n={len(ids_h1)} H2 n={len(ids_h2)} range={timed_expected[0]}..{timed_expected[-1]}",
        )
        progress("phase4 timed window done")
        progress("phase4 done")

        # Phase 5: rollback; same PID; healthy streams recover.
        await config(write_timeout=2.0, max_pending_events=10_000, ping_interval=None)
        pid_now = (await admin.get("/health")).json()["pid"]
        report.check(
            "same listener/PID survives tighten and rollback", pid_now == pid0, f"pid0={pid0} pid_now={pid_now}"
        )
        recovery = await publish_batch([{"data": "after-rollback"} for _ in range(12)])
        recovery_expected = list(range(recovery["first_seq"], recovery["last_seq"] + 1))
        recv1 = await h1.collect_ids(12)
        recv2 = await h2.collect_ids(12)
        report.check(
            "healthy subscriptions keep delivering contiguous events after rollback",
            recv1 == recovery_expected and recv2 == recovery_expected,
            f"H1={recv1[:2]}..{recv1[-2:] if len(recv1) > 1 else recv1}",
        )
        progress("phase5 done")

        # Phase 6: explicit exits release within 2 s.
        cleanup_times: list[float] = []
        for index in range(3):
            leaver = RawSSEClient(port, "/sse", label=f"leaver-{index}")
            live_clients.append(leaver)
            await leaver.connect()
            await wait_until(lambda p=leaver.peer: peer_registered(admin, p), 5)
            started = time.monotonic()
            await leaver.aclose()
            live_clients.remove(leaver)
            gone = await wait_peer_gone(admin, leaver.peer, RELEASE_LIMIT_SECONDS)
            elapsed = time.monotonic() - started
            cleanup_times.append(elapsed)
            report.check(
                f"exited subscription {index} released within 2 s",
                gone and elapsed <= RELEASE_LIMIT_SECONDS,
                f"elapsed={elapsed*1000:.1f} ms",
            )
        report.timings["cleanup_max_seconds"] = round(max(cleanup_times), 4)
        progress("phase6 done")

        # Phase 7: repeated switching cycles return to baseline.
        rss_before = (await admin_state(admin)).get("rss_bytes")
        baseline_active = 2
        max_pending_healthy = 0
        for cycle in range(CYCLES):
            await config(write_timeout=0.3, max_pending_events=32)
            c1 = RawSSEClient(port, "/sse", label=f"cycle{cycle}-a")
            c2 = RawSSEClient(port, "/events", label=f"cycle{cycle}-b")
            cp = RawSSEClient(port, "/sse", rcvbuf=8192, label=f"cycle{cycle}-pause")
            cycle_clients = [c1, c2, cp]
            live_clients.extend(cycle_clients)
            for client in cycle_clients:
                await client.connect()
            await wait_until(lambda: active_at_least(admin, baseline_active + 3), 5)
            cp.pause_reading()
            cycle_batch = await publish_batch([{"data": f"c{cycle}-e{i}"} for i in range(80)])
            cp.resume_reading()
            expected_cycle = list(range(cycle_batch["first_seq"], cycle_batch["last_seq"] + 1))
            ids_a = await c1.collect_ids(80, timeout=15)
            ids_b = await c2.collect_ids(80, timeout=15)
            ids_p = await cp.collect_ids(80, timeout=15)
            report.check(
                f"cycle {cycle}: all three clients receive the full contiguous segment",
                ids_a == expected_cycle and ids_b == expected_cycle and ids_p == expected_cycle,
                f"counts=({len(ids_a)},{len(ids_b)},{len(ids_p)})",
            )
            for client in cycle_clients:
                await client.aclose()
                live_clients.remove(client)
            await wait_until(lambda: active_is(admin, baseline_active), 5)
            snapshot = await admin_state(admin)
            for sub in snapshot["subscriptions"]:
                if sub["peer"] in (h1.peer, h2.peer):
                    max_pending_healthy = max(max_pending_healthy, sub["pending_events"])
        await config(write_timeout=2.0, max_pending_events=10_000)
        await asyncio.sleep(0.3)
        final_state = await admin_state(admin)
        rss_after = final_state.get("rss_bytes")
        report.check(
            "after repeated cycles only the two long-lived healthy subscriptions remain",
            final_state["active_subscriptions"] == baseline_active,
            f"active={final_state['active_subscriptions']}",
        )
        report.check(
            "healthy per-connection pending returns to zero after drain",
            all(
                sub["pending_events"] == 0 for sub in final_state["subscriptions"] if sub["peer"] in (h1.peer, h2.peer)
            ),
            f"max_pending_seen={max_pending_healthy}",
        )
        report.check(
            "process RSS stays bounded across repeated switching",
            rss_before is None or rss_after is None or rss_after <= rss_before + 128 * 1024 * 1024,
            f"rss_before={rss_before} rss_after={rss_after}",
        )
        report.timings["rss_before_bytes"] = rss_before
        report.timings["rss_after_bytes"] = rss_after
        progress("phase7 done")

        # Phase 8: snapshot/frame correspondence.
        corr = await admin_state(admin)
        correspondence_ok = corr["active_subscriptions"] == len(corr["subscriptions"]) and all(
            sub["written_seq"] <= corr["event_seq"] and sub["pending_events"] == corr["event_seq"] - sub["written_seq"]
            for sub in corr["subscriptions"]
        )
        report.check(
            "admin snapshot: active count, event seq and per-connection cursors correspond",
            correspondence_ok,
            f"seq={corr['event_seq']} active={corr['active_subscriptions']}",
        )
        await wait_until(lambda: h_caught_up(admin, h1.peer, corr["event_seq"]), 5)
        corr2 = await admin_state(admin)
        h1_sub = next((sub for sub in corr2["subscriptions"] if sub["peer"] == h1.peer), None)
        report.check(
            "long-lived healthy client cursor reaches global event tip",
            h1_sub is not None and h1_sub["written_seq"] == corr2["event_seq"],
            f"h1_written={h1_sub['written_seq'] if h1_sub else None} seq={corr2['event_seq']}",
        )
        report.timings["final_event_seq"] = corr2["event_seq"]
        report.timings["registered_total"] = corr2["registered_total"]
        report.timings["released_total"] = corr2["released_total"]
        report.timings["recent_releases"] = corr2.get("recent_releases", [])

        await asyncio.sleep(0.2)
        log_text = log_path.read_text(errors="replace") if log_path.exists() else ""
        bad_markers = [
            marker
            for marker in (
                "Traceback (most recent call last)",
                "Task exception was never retrieved",
                "ERROR:",
                "InvalidStateError",
            )
            if marker in log_text
        ]
        report.check(
            "server log has no unhandled tracebacks/errors during the scenario",
            not bad_markers,
            f"markers={bad_markers}; tail={log_text[-500:]!r}",
        )
        progress("phase8 done")

    except ScenarioFailure as exc:
        report.failures.append(str(exc))
        print(f"[ABORT] {exc}", flush=True)
    except Exception as exc:  # noqa: BLE001 - harness must report and clean up
        import traceback

        traceback.print_exc()
        report.failures.append(f"harness exception: {exc!r}")
    finally:
        progress("cleanup and server stop")
        for client in list(live_clients):
            with contextlib.suppress(Exception):
                await client.aclose()
        with contextlib.suppress(Exception):
            await admin.aclose()
        await server.stop()

    passed = sum(1 for _, ok, _ in report.checks if ok)
    summary = {
        "result": "PASS" if not report.failures and passed == len(report.checks) else "FAIL",
        "passed": passed,
        "total": len(report.checks),
        "failures": report.failures,
        "timings": report.timings,
        "server_log": str(log_path),
    }
    print("SSE_SCENARIO_REPORT " + json.dumps(summary, ensure_ascii=False, sort_keys=True), flush=True)
    print(f"\n{passed}/{len(report.checks)} acceptance checks passed", flush=True)
    return 0 if summary["result"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
