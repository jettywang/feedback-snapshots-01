#!/usr/bin/env python3
"""End-to-end live verification for runtime-reconfigurable Uvicorn WS keepalive.

Scenario (all in one process, real TCP sockets on 127.0.0.1):

* A Uvicorn ``Server`` runs the legacy ``websockets`` implementation with the
  keepalive policy from ``P0``.
* Healthy clients answer every server PING, but with a slow, jitter-like delay
  that exceeds the initial (tight) PONG timeout. They also exchange numbered
  business messages whose ACK sequence must stay gap-free.
* Dead clients never answer PINGs and must be reclaimed with close code 1011
  under whatever policy is currently in effect.
* The operator (this driver) applies THREE consecutive policy adjustments via
  ``Server.update_websocket_keepalive`` at timeline points where some PINGs are
  already in flight and some connections are still waiting for their next
  PING. Each adjustment must reuse the same single keepalive scheduler task.

The script samples the asyncio timer heap and keepalive tasks at 20 Hz and
records server PING/PONG/policy/close events plus client frame records, then
cross-checks them and writes ``report.json`` / JSONL artifacts. Exit code is 0
only when every criterion holds.

Timing constants are scaled by ``--scale`` (or ``KA_SCALE``) so the same
scenario runs fast during development (e.g. ``KA_SCALE=0.2``) and at full
timing in the Linux fixture (default 1.0, ~35 s).
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import contextlib
import json
import os
import struct
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

# Make the workspace importable when run as a plain script from any cwd.
WORKSPACE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(WORKSPACE))

from uvicorn.config import Config  # noqa: E402
from uvicorn.server import Server  # noqa: E402

# ---------------------------------------------------------------------------
# Scenario timing (base seconds at scale=1)
# ---------------------------------------------------------------------------

P0 = {"ping_interval": 1.0, "ping_timeout": 2.0}
ADJUSTMENTS = [
    {"at": 2.0, "ping_interval": 2.5, "ping_timeout": 6.0, "label": "relax-1"},
    {"at": 9.0, "ping_interval": 1.2, "ping_timeout": 4.0, "label": "adjust-2"},
    {"at": 16.0, "ping_interval": 1.0, "ping_timeout": 4.5, "label": "restore-3"},
]
SLOW_PONG_DELAY = 3.0          # healthy clients delay PONG this long (> P0 timeout)
CONNECT_STAGGER = 0.4
HEALTHY_COUNT = 4
DEAD_COUNT_EARLY = 2
DEAD_COUNT_LATE = 2
LATE_DEAD_AT = 19.0
BUSINESS_INTERVAL = 0.2
BUSINESS_STOP_AT = 24.0
END_AT = 28.0
DRAIN_AFTER_END = 3.0
SAMPLE_INTERVAL = 0.05
CLOSE_GRACE = 1.2              # extra slack when asserting reclamation deadlines


def scaled(value: float, scale: float) -> float:
    return value * scale


# ---------------------------------------------------------------------------
# Raw WebSocket client (stdlib only, masked client frames, precise records)
# ---------------------------------------------------------------------------

@dataclass
class ClientRecord:
    t: float
    wall: float
    name: str
    kind: str
    detail: dict[str, Any] = field(default_factory=dict)


class RawWSClient:
    def __init__(
        self,
        name: str,
        port: int,
        *,
        pong_delay: float | None,
        answer_pings: bool,
        send_business: bool,
        scale: float,
        records: list[ClientRecord],
        loop: asyncio.AbstractEventLoop,
    ) -> None:
        self.name = name
        self.port = port
        self.pong_delay = pong_delay
        self.answer_pings = answer_pings
        self.send_business = send_business
        self.scale = scale
        self.records = records
        self.loop = loop

        self.reader: asyncio.StreamReader | None = None
        self.writer: asyncio.StreamWriter | None = None
        self.buf = b""
        self.client_port: int | None = None
        self.acks: list[int] = []
        self.sent_seq = 0
        self.ping_count = 0
        self.pong_sent_count = 0
        self.close_code: int | None = None
        self.closed_at: float | None = None
        self.eof_at: float | None = None
        self.tasks: set[asyncio.Task[None]] = set()
        self._write_lock = asyncio.Lock()
        self._stop = asyncio.Event()
        # Stopping business traffic must not stop PONG replies: keepalive
        # answering is part of the connection lifecycle until teardown.
        self.business_stop = asyncio.Event()

    def _log(self, kind: str, **detail: Any) -> None:
        self.records.append(
            ClientRecord(
                t=self.loop.time(), wall=time.time(), name=self.name, kind=kind, detail=detail
            )
        )

    async def _read_n(self, n: int) -> bytes:
        assert self.reader is not None
        while len(self.buf) < n:
            chunk = await self.reader.read(65536)
            if not chunk:
                raise ConnectionError("connection closed by peer")
            self.buf += chunk
        out = self.buf[:n]
        self.buf = self.buf[n:]
        return out

    async def _read_frame(self) -> tuple[int, int, bytes]:
        b0, b1 = await self._read_n(2)
        opcode = b0 & 0x0F
        length = b1 & 0x7F
        if length == 126:
            length = struct.unpack("!H", await self._read_n(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", await self._read_n(8))[0]
        # Server frames are unmasked; drain a mask if ever present.
        if b1 & 0x80:
            await self._read_n(4)
        payload = await self._read_n(length) if length else b""
        return b0 & 0x80, opcode, payload

    async def _send_frame(self, opcode: int, payload: bytes = b"") -> None:
        assert self.writer is not None
        mask = os.urandom(4)
        masked = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))
        length = len(payload)
        if length < 126:
            header = struct.pack("!BB", 0x80 | opcode, 0x80 | length)
        elif length < 65536:
            header = struct.pack("!BBH", 0x80 | opcode, 0x80 | 126, length)
        else:
            header = struct.pack("!BBQ", 0x80 | opcode, 0x80 | 127, length)
        async with self._write_lock:
            self.writer.write(header + mask + masked)
            await self.writer.drain()

    async def _send_pong_later(self, payload: bytes) -> None:
        delay = 0.0 if self.pong_delay is None else scaled(self.pong_delay, self.scale)
        await asyncio.sleep(delay)
        if self._stop.is_set():
            return
        with contextlib.suppress(Exception):
            await self._send_frame(0x0A, payload)
        self.pong_sent_count += 1
        self._log("client_pong_sent", payload=payload.hex(), delay=delay)

    async def _business_sender(self) -> None:
        interval = scaled(BUSINESS_INTERVAL, self.scale)
        try:
            while not self.business_stop.is_set():
                seq = self.sent_seq
                self.sent_seq += 1
                await self._send_frame(0x1, str(seq).encode())
                self._log("business_sent", seq=seq)
                await asyncio.sleep(interval)
        except (ConnectionError, asyncio.IncompleteReadError, ConnectionResetError):
            return

    async def run(self, start_delay: float) -> None:
        await asyncio.sleep(scaled(start_delay, self.scale))
        try:
            self.reader, self.writer = await asyncio.open_connection("127.0.0.1", self.port)
            sock = self.writer.get_extra_info("sockname")
            self.client_port = sock[1] if sock else None
            key = base64.b64encode(os.urandom(16)).decode("ascii")
            handshake = (
                f"GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\n"
                "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
            )
            self.writer.write(handshake.encode())
            await self.writer.drain()

            head = b""
            while b"\r\n\r\n" not in head:
                chunk = await self.reader.read(4096)
                if not chunk:
                    raise ConnectionError("handshake EOF")
                head += chunk
            header_block, leftover = head.split(b"\r\n\r\n", 1)
            status_line = header_block.split(b"\r\n", 1)[0].decode("latin-1")
            if " 101 " not in status_line:
                raise RuntimeError(f"bad handshake status: {status_line}")
            self.buf = leftover
            self._log("connected", status=status_line, client_port=self.client_port)

            if self.send_business:
                sender = asyncio.create_task(self._business_sender())
                self.tasks.add(sender)

            while not self._stop.is_set():
                _fin, opcode, payload = await self._read_frame()
                now = self.loop.time()
                if opcode == 0x9:  # PING
                    self.ping_count += 1
                    self._log("client_ping_recv", t=now, payload=payload.hex())
                    if self.answer_pings:
                        task = asyncio.create_task(self._send_pong_later(payload))
                        self.tasks.add(task)
                        task.add_done_callback(self.tasks.discard)
                elif opcode == 0x0A:  # PONG (unsolicited, not expected)
                    self._log("client_pong_recv", payload=payload.hex())
                elif opcode == 0x1:  # TEXT business ACK
                    text = payload.decode("utf-8", errors="replace")
                    if text.startswith("ACK:"):
                        try:
                            self.acks.append(int(text[4:]))
                        except ValueError:
                            self._log("bad_ack", text=text)
                elif opcode == 0x8:  # CLOSE
                    code = struct.unpack("!H", payload[:2])[0] if len(payload) >= 2 else None
                    reason = payload[2:].decode("utf-8", errors="replace") if len(payload) > 2 else ""
                    self.close_code = code
                    self.closed_at = now
                    self._log("client_close_recv", code=code, reason=reason, t=now)
                    with contextlib.suppress(Exception):
                        await self._send_frame(0x8, payload[:2] if payload else b"")
                    break
                elif opcode == 0x2:
                    self._log("binary_frame", length=len(payload))
                else:
                    self._log("other_frame", opcode=opcode, length=len(payload))
        except (ConnectionError, asyncio.IncompleteReadError, ConnectionResetError, OSError) as exc:
            self.eof_at = self.loop.time()
            self._log("client_eof", error=type(exc).__name__, detail=str(exc))
        finally:
            self._stop.set()
            if self.writer is not None:
                self.writer.close()
                try:
                    await self.writer.wait_closed()
                except (OSError, RuntimeError):
                    pass

    def stop(self) -> None:
        self._stop.set()
        if self.writer is not None:
            self.writer.close()


# ---------------------------------------------------------------------------
# Server ASGI app: accept and echo numbered business messages.
# ---------------------------------------------------------------------------

async def echo_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
    await send({"type": "websocket.accept"})
    while True:
        message = await receive()
        if message["type"] == "websocket.disconnect":
            return
        if message["type"] == "websocket.receive":
            if "text" in message and message["text"] is not None:
                await send({"type": "websocket.send", "text": f"ACK:{message['text']}"})
            elif message.get("bytes") is not None:
                await send({"type": "websocket.send", "bytes": message["bytes"]})


# ---------------------------------------------------------------------------
# Timer sampler (perf-style periodic sampling of the asyncio timer heap)
# ---------------------------------------------------------------------------

def _callback_name(callback: Any) -> str:
    func = getattr(callback, "__func__", callback)
    qualname = getattr(func, "__qualname__", None) or repr(callback)
    self_obj = getattr(callback, "__self__", None)
    if self_obj is not None:
        return f"{type(self_obj).__name__}.{getattr(callback, '__name__', qualname)}"
    return qualname


async def timer_sampler(
    loop: asyncio.AbstractEventLoop,
    stop: asyncio.Event,
    samples: list[dict[str, Any]],
    interval: float,
) -> None:
    while not stop.is_set():
        timers: list[dict[str, Any]] = []
        for handle in list(getattr(loop, "_scheduled", ())):
            try:
                if handle.cancelled():
                    continue
                timers.append({"when": handle.when(), "cb": _callback_name(getattr(handle, "_callback", None))})
            except Exception:  # pragma: no cover - sampling must never perturb the run
                continue
        keepalive_tasks: list[str] = []
        for task in asyncio.all_tasks(loop):
            coro = task.get_coro()
            qualname = getattr(coro, "__qualname__", repr(coro))
            if "keepalive_ping" in qualname:
                keepalive_tasks.append(qualname)
        samples.append({"t": loop.time(), "timers": timers, "keepalive_tasks": keepalive_tasks})
        await asyncio.sleep(interval)


# ---------------------------------------------------------------------------
# Experiment
# ---------------------------------------------------------------------------

async def run_experiment(scale: float, evidence_dir: Path, ws: str = "websockets") -> dict[str, Any]:
    evidence_dir.mkdir(parents=True, exist_ok=True)
    loop = asyncio.get_running_loop()
    t0 = loop.time()
    wall_t0 = time.time()

    config = Config(
        app=echo_app,
        ws=ws,
        loop="asyncio",
        host="127.0.0.1",
        port=0,
        log_level="warning",
        ws_ping_interval=scaled(P0["ping_interval"], scale),
        ws_ping_timeout=scaled(P0["ping_timeout"], scale),
    )

    server = Server(config)
    server_task = asyncio.create_task(server.serve())
    while not server.started:
        await asyncio.sleep(0.01)
    port = server.servers[0].sockets[0].getsockname()[1]  # type: ignore[union-attr]

    server_events: list[dict[str, Any]] = []
    server.server_state.keepalive_recorder.add_listener(lambda event: server_events.append(event.as_dict()))

    client_records: list[ClientRecord] = []
    clients: dict[str, RawWSClient] = {}
    client_tasks: list[asyncio.Task[None]] = []

    def make_client(name: str, *, pong_delay: float | None, answer: bool, business: bool, start_delay: float) -> RawWSClient:
        client = RawWSClient(
            name, port, pong_delay=pong_delay, answer_pings=answer,
            send_business=business, scale=scale, records=client_records, loop=loop,
        )
        clients[name] = client
        client_tasks.append(asyncio.create_task(client.run(start_delay)))
        return client

    # Healthy slow-PONG clients, staggered so their first PINGs land in
    # different phases at adjustment #1.
    for index in range(HEALTHY_COUNT):
        make_client(
            f"H{index}",
            pong_delay=SLOW_PONG_DELAY,
            answer=True,
            business=True,
            start_delay=0.2 + index * CONNECT_STAGGER,
        )
    # Early dead clients: silent from the first PING.
    for index in range(DEAD_COUNT_EARLY):
        make_client(
            f"D{index}",
            pong_delay=None,
            answer=False,
            business=False,
            start_delay=0.35 + index * CONNECT_STAGGER,
        )
    # Late dead clients are introduced only after the final adjustment.
    late_dead: list[RawWSClient] = []
    for index in range(DEAD_COUNT_LATE):
        late_dead.append(
            RawWSClient(
                f"L{index}", port, pong_delay=None, answer_pings=False,
                send_business=False, scale=scale, records=client_records, loop=loop,
            )
        )

    samples: list[dict[str, Any]] = []
    sampler_stop = asyncio.Event()
    sampler_task = asyncio.create_task(
        timer_sampler(loop, sampler_stop, samples, scaled(SAMPLE_INTERVAL, scale) if scale < 1 else SAMPLE_INTERVAL)
    )

    adjustment_snapshots: list[dict[str, Any]] = []
    same_task_identity: dict[str, int] = {}
    resource_checks: list[dict[str, Any]] = []

    def scheduler_resource_audit(stage: str) -> dict[str, Any]:
        per_conn: dict[str, Any] = {}
        total_ka_tasks = 0
        for connection in list(server.server_state.connections):
            label = connection._keepalive_label() if hasattr(connection, "_keepalive_label") else str(id(connection))
            status = connection.keepalive_status().as_dict() if hasattr(connection, "keepalive_status") else None
            legacy_task = getattr(connection, "keepalive_ping_task", None)
            if legacy_task is not None:
                # Legacy websockets implementation: one long-lived keepalive task
                # per connection whose identity must survive every update.
                resource_kind = "task"
                alive = not legacy_task.done()
                resource_id = id(legacy_task)
                if alive:
                    total_ka_tasks += 1
                previous = same_task_identity.get(label)
                same = previous is None or previous == resource_id
                same_task_identity[label] = resource_id
            else:
                # Timer-chain implementations (sansio/wsproto): at most one
                # ping timer and one pong timer slot; handles are re-armed in
                # place by an update, so the invariant is a single active chain.
                resource_kind = "timers"
                ping_timer = getattr(connection, "ping_timer", None)
                pong_timer = getattr(connection, "pong_timer", None)
                alive = ping_timer is not None or pong_timer is not None
                resource_id = id(pong_timer) if pong_timer is not None else id(ping_timer)
                same = True
            per_conn[label] = {
                "resource_kind": resource_kind,
                "task_alive": alive,
                "resource_id": resource_id,
                "same_task_as_before": same,
                "status": status,
            }
        ka_tasks_in_loop = sum(1 for task in asyncio.all_tasks(loop) if "keepalive_ping" in getattr(task.get_coro(), "__qualname__", ""))
        audit = {"stage": stage, "t": loop.time() - t0, "per_connection": per_conn,
                 "alive_keepalive_tasks_on_protocols": total_ka_tasks,
                 "keepalive_tasks_in_event_loop": ka_tasks_in_loop}
        resource_checks.append(audit)
        return audit

    async def sleep_scaled(seconds: float) -> None:
        await asyncio.sleep(scaled(seconds, scale))

    # Timeline driver.
    next_adjustment = 0
    late_started = False
    business_stopped = False
    while True:
        elapsed = loop.time() - t0
        if next_adjustment < len(ADJUSTMENTS) and elapsed >= scaled(ADJUSTMENTS[next_adjustment]["at"], scale):
            spec = ADJUSTMENTS[next_adjustment]
            result = server.update_websocket_keepalive(
                ping_interval=scaled(spec["ping_interval"], scale),
                ping_timeout=scaled(spec["ping_timeout"], scale),
            )
            audit = scheduler_resource_audit(f"after-{spec['label']}")
            adjustment_snapshots.append({
                "label": spec["label"],
                "at_base": spec["at"],
                "t": elapsed,
                "policy": {"ping_interval": result.ping_interval, "ping_timeout": result.ping_timeout},
                "connections": [status.as_dict() for status in result.connections],
                "resource_audit": {
                    "alive_keepalive_tasks_on_protocols": audit["alive_keepalive_tasks_on_protocols"],
                    "keepalive_tasks_in_event_loop": audit["keepalive_tasks_in_event_loop"],
                },
            })
            next_adjustment += 1
        if not late_started and elapsed >= scaled(LATE_DEAD_AT, scale):
            late_started = True
            for index, client in enumerate(late_dead):
                client_tasks.append(asyncio.create_task(client.run(0.05 * index)))
                clients[f"L{index}"] = client
        if not business_stopped and elapsed >= scaled(BUSINESS_STOP_AT, scale):
            business_stopped = True
            for client in clients.values():
                client.business_stop.set()
        if elapsed >= scaled(END_AT, scale):
            break
        await asyncio.sleep(0.05)

    # Give in-flight slow PONGs and ACKs time to settle before teardown.
    await sleep_scaled(DRAIN_AFTER_END)
    scheduler_resource_audit("final")
    sampler_stop.set()
    await sampler_task

    # Stop the client frame loops; server shutdown closes the sockets next.
    for client in clients.values():
        client._stop.set()

    shutdown_t = loop.time() - t0
    await server.shutdown()
    server_task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await server_task
    client_results = await asyncio.gather(*client_tasks, return_exceptions=True)
    client_task_errors = [
        f"{name}: {result!r}"
        for name, result in zip(list(clients), client_results)
        if isinstance(result, BaseException) and not isinstance(result, asyncio.CancelledError)
    ]
    for client in clients.values():
        for background in list(client.tasks):
            background.cancel()
        await asyncio.gather(*list(client.tasks), return_exceptions=True)

    # ------------------------------------------------------------------
    # Persist raw artifacts
    # ------------------------------------------------------------------
    (evidence_dir / "server_events.jsonl").write_text(
        "\n".join(json.dumps(event, ensure_ascii=False) for event in server_events) + "\n",
        encoding="utf-8",
    )
    (evidence_dir / "client_frames.jsonl").write_text(
        "\n".join(json.dumps(asdict(record), ensure_ascii=False) for record in client_records) + "\n",
        encoding="utf-8",
    )
    (evidence_dir / "timer_samples.jsonl").write_text(
        "\n".join(json.dumps(sample, ensure_ascii=False) for sample in samples) + "\n",
        encoding="utf-8",
    )

    report = build_report(
        scale=scale, t0=t0, wall_t0=wall_t0, port=port,
        server_events=server_events, client_records=client_records,
        clients=clients, late_dead=late_dead,
        adjustment_snapshots=adjustment_snapshots, resource_checks=resource_checks,
        samples=samples, shutdown_t=shutdown_t, client_task_errors=client_task_errors,
    )
    (evidence_dir / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    (evidence_dir / "correlation.md").write_text(render_markdown(report), encoding="utf-8")
    return report


# ---------------------------------------------------------------------------
# Analysis / assertions
# ---------------------------------------------------------------------------

def _server_events_for(server_events: list[dict[str, Any]], label: str) -> list[dict[str, Any]]:
    return [event for event in server_events if event.get("connection") == label]


def build_report(**kwargs: Any) -> dict[str, Any]:
    scale = kwargs["scale"]
    server_events: list[dict[str, Any]] = kwargs["server_events"]
    client_records: list[ClientRecord] = kwargs["client_records"]
    clients: dict[str, RawWSClient] = kwargs["clients"]
    adjustment_snapshots = kwargs["adjustment_snapshots"]
    resource_checks = kwargs["resource_checks"]
    shutdown_t = kwargs["shutdown_t"]
    t0 = kwargs["t0"]
    wall_t0 = kwargs["wall_t0"]

    checks: list[dict[str, Any]] = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    # Map client name -> server connection label via the client ephemeral port.
    label_by_name: dict[str, str] = {}
    for name, client in clients.items():
        if client.client_port is not None:
            label_by_name[name] = f"127.0.0.1:{client.client_port}"

    # ---- 1. Healthy connections: zero disconnect before server shutdown ----
    healthy_names = [f"H{i}" for i in range(HEALTHY_COUNT)]
    healthy_summary = []
    zero_disconnect = True
    for name in healthy_names:
        client = clients[name]
        early_close = [
            record for record in client_records
            if record.name == name and record.kind in ("client_close_recv", "client_eof")
            and (record.t - t0) < shutdown_t - 0.5
        ]
        connected = any(r.name == name and r.kind == "connected" for r in client_records)
        ok = connected and not early_close
        zero_disconnect &= ok
        healthy_summary.append({
            "name": name,
            "client_port": client.client_port,
            "connected": connected,
            "pings_recv": client.ping_count,
            "pongs_sent": client.pong_sent_count,
            "acks": len(client.acks),
            "sent": client.sent_seq,
            "early_close_events": [asdict(r) for r in early_close],
        })
    check("healthy_zero_disconnect_before_switch_window_end", zero_disconnect,
          f"{HEALTHY_COUNT} healthy clients stayed online until server shutdown at t={shutdown_t:.2f}s")

    # ---- 2. Business sequence numbers have no gaps -------------------------
    seq_ok = True
    seq_details = []
    for name in healthy_names:
        client = clients[name]
        expected = list(range(client.sent_seq))
        # The sender is stopped at BUSINESS_STOP_AT and we drain 1.5 s; every
        # sent message must have been echoed in order.
        ok = client.acks == expected and client.sent_seq > 10
        seq_ok &= ok
        seq_details.append({"name": name, "sent": client.sent_seq, "acked": len(client.acks),
                            "in_order_complete": client.acks == expected})
    check("business_sequence_no_gap", seq_ok, json.dumps(seq_details, ensure_ascii=False))

    # ---- 3. Slow PONGs survive the relaxed limit; no timeout on H labels --
    h_timeout_events = [e for e in server_events
                        if e.get("kind") == "pong_timeout"
                        and any(e.get("connection") == label_by_name.get(n) for n in healthy_names)]
    check("healthy_connections_no_pong_timeout", not h_timeout_events,
          f"healthy pong_timeout events={len(h_timeout_events)}")

    saved_in_flight = []
    for snap in adjustment_snapshots[:1]:  # adjustment #1 is the tight->relax switch
        adj_t = snap["t"]
        new_timeout = snap["policy"]["ping_timeout"]
        for conn in snap["connections"]:
            label = conn["connection"]
            name = next((n for n, lbl in label_by_name.items() if lbl == label and n.startswith("H")), None)
            if name is None or conn["phase"] != "pong_wait":
                continue
            # ``ping_sent_at`` is the protocol's send clock for the PING that
            # was already on the wire when the adjustment landed. Match it to
            # the recorded ping_sent event (the record is taken just after the
            # frame write, within a few milliseconds).
            in_flight_at = conn.get("ping_sent_at")
            events_for_label = _server_events_for(server_events, label)
            pings = [e for e in events_for_label if e["kind"] == "ping_sent"]
            pongs = [e for e in events_for_label if e["kind"] == "pong_received"]
            if not pings or in_flight_at is None:
                continue
            ping_event = min(pings, key=lambda e: abs(e["loop_time"] - in_flight_at))
            if abs(ping_event["loop_time"] - in_flight_at) > 0.2:
                continue
            pong_event = min(
                (e for e in pongs if e["loop_time"] >= ping_event["loop_time"]),
                key=lambda e: e["loop_time"],
                default=None,
            )
            if pong_event is None:
                continue
            ping_rel = ping_event["loop_time"] - t0
            old_deadline = ping_event["loop_time"] + scaled(P0["ping_timeout"], scale)
            new_deadline = ping_event["loop_time"] + new_timeout
            pong_t = pong_event["loop_time"]
            # The PING must genuinely predate the switch, and its slow PONG
            # must miss the old tight deadline but land inside the new one.
            saved = (
                ping_rel <= adj_t + 0.2
                and pong_t > old_deadline
                and pong_t <= new_deadline + 0.5
            )
            saved_in_flight.append({
                "name": name, "label": label,
                "ping_t": round(ping_rel, 3),
                "switch_t": round(adj_t, 3),
                "old_deadline_t": round(old_deadline - t0, 3),
                "new_deadline_t": round(new_deadline - t0, 3),
                "pong_t": round(pong_t - t0, 3),
                "saved_by_new_limit": saved,
            })
    check("inflight_pong_applies_new_limit", bool(saved_in_flight) and all(row["saved_by_new_limit"] for row in saved_in_flight),
          f"in-flight PINGs rescued by the relaxed timeout: {len(saved_in_flight)}")

    # ---- 4. Truly dead connections are reclaimed with 1011 in time --------
    dead_summary = []
    dead_ok = True
    for name in [f"D{i}" for i in range(DEAD_COUNT_EARLY)] + [f"L{i}" for i in range(DEAD_COUNT_LATE)]:
        client = clients.get(name)
        if client is None or client.client_port is None:
            dead_ok &= False
            dead_summary.append({"name": name, "missing": True})
            continue
        label = f"127.0.0.1:{client.client_port}"
        events = _server_events_for(server_events, label)
        timeouts = [e for e in events if e["kind"] == "pong_timeout"]
        closes = [e for e in events if e["kind"] == "closed"]
        client_close = next((r for r in client_records if r.name == name and r.kind == "client_close_recv"), None)
        reclaimed = bool(timeouts and closes and client_close and client_close.detail.get("code") == 1011)
        timing_ok = False
        reap_detail = {}
        if timeouts:
            timeout_event = timeouts[-1]
            preceding_pings = [e for e in events if e["kind"] == "ping_sent" and e["loop_time"] <= timeout_event["loop_time"]]
            if preceding_pings:
                ping_event = preceding_pings[-1]
                reap_delay = timeout_event["loop_time"] - ping_event["loop_time"]
                effective_timeout = timeout_event.get("ping_timeout")
                tolerance = CLOSE_GRACE * scale + 0.6
                timing_ok = reap_delay <= (effective_timeout or 0) + tolerance
                reap_detail = {
                    "ping_t": round(ping_event["loop_time"] - t0, 3),
                    "timeout_event_t": round(timeout_event["loop_time"] - t0, 3),
                    "reap_delay": round(reap_delay, 3),
                    "effective_timeout": effective_timeout,
                    "timing_ok": timing_ok,
                }
        dead_ok &= bool(reclaimed and timing_ok)
        dead_summary.append({
            "name": name, "label": label,
            "server_timeout": bool(timeouts), "server_closed": bool(closes),
            "client_close_code": client_close.detail.get("code") if client_close else None,
            **reap_detail,
            "reclaimed": reclaimed, "timing_ok": timing_ok,
        })
    check("dead_connections_reclaimed_within_timeout", dead_ok, json.dumps(dead_summary, ensure_ascii=False))

    # ---- 5. Three adjustments: one scheduler resource per live conn -------
    resource_ok = True
    resource_details = []
    for audit in resource_checks:
        per = audit["per_connection"]
        bad = []
        for label, info in per.items():
            status = info.get("status") or {}
            if not info["task_alive"]:
                bad.append((label, "task-not-alive"))
            if status.get("scheduler_resources") not in (0, 1):
                bad.append((label, f"resources={status.get('scheduler_resources')}"))
            if info.get("same_task_as_before") is False:
                bad.append((label, "task-recreated"))
        if audit["keepalive_tasks_in_event_loop"] != audit["alive_keepalive_tasks_on_protocols"]:
            bad.append(("<loop>", "task-count-mismatch"))
        if bad:
            resource_ok = False
        resource_details.append({"stage": audit["stage"], "t": round(audit["t"], 2),
                                 "protocol_tasks": audit["alive_keepalive_tasks_on_protocols"],
                                 "loop_ka_tasks": audit["keepalive_tasks_in_event_loop"],
                                 "bad": bad})
    # Specifically assert the three post-adjustment audits happened.
    post_adjust_stages = {a["stage"] for a in resource_checks if a["stage"].startswith("after-")}
    check("three_adjustments_single_scheduler_each", resource_ok and len(post_adjust_stages) == 3,
          json.dumps(resource_details, ensure_ascii=False))

    # ---- 6. Policy actually propagated to config and live connections -----
    final_snap = adjustment_snapshots[-1] if adjustment_snapshots else {}
    first_snap = adjustment_snapshots[0] if adjustment_snapshots else {}
    policy_ok = (
        len(adjustment_snapshots) == 3
        # Switch #1 happens while all six initial connections are alive and
        # captures a mix of pong_wait / interval_wait phases.
        and len(first_snap.get("connections", [])) >= HEALTHY_COUNT + DEAD_COUNT_EARLY
        and {conn["phase"] for conn in first_snap.get("connections", [])}
        >= {"pong_wait", "interval_wait"}
        # Every adjustment reaches all four healthy connections.
        and all(len(snap.get("connections", [])) >= HEALTHY_COUNT for snap in adjustment_snapshots)
        and final_snap.get("policy", {}).get("ping_timeout") == scaled(ADJUSTMENTS[-1]["ping_timeout"], scale)
        and final_snap.get("policy", {}).get("ping_interval") == scaled(ADJUSTMENTS[-1]["ping_interval"], scale)
    )
    phases_at_first = {conn["phase"] for conn in first_snap.get("connections", [])}
    check("policy_propagated_in_process", policy_ok,
          f"adjustments={len(adjustment_snapshots)} phases_at_first={phases_at_first} final={final_snap.get('policy')}")

    # ---- 7. Timer sampling correlated with records --------------------------
    sample_count = len(kwargs["samples"])
    timer_observation_count = sum(len(s["timers"]) for s in kwargs["samples"])
    ka_task_samples = sum(len(s["keepalive_tasks"]) for s in kwargs["samples"])
    ka_timer_samples = sum(
        sum(1 for timer in sample["timers"] if "keepalive" in timer["cb"])
        for sample in kwargs["samples"]
    )
    correlation = build_correlation_rows(server_events, client_records, label_by_name, t0, adjustment_snapshots)
    check(
        "timer_samples_correlated",
        sample_count > 100
        and timer_observation_count > 500
        and (ka_task_samples > 0 or ka_timer_samples > 0),
        f"samples={sample_count} timer_observations={timer_observation_count} "
        f"ka_task_sample_points={ka_task_samples} ka_timer_callback_points={ka_timer_samples}",
    )

    # ---- 8. The verification harness itself must not error -----------------
    client_task_errors = kwargs.get("client_task_errors", [])
    check("client_harness_tasks_clean", not client_task_errors, json.dumps(client_task_errors, ensure_ascii=False))

    all_ok = all(check["ok"] for check in checks)
    report = {
        "ok": all_ok,
        "scale": scale,
        "started_wall": wall_t0,
        "duration_s": round(shutdown_t, 3),
        "port": kwargs["port"],
        "checks": checks,
        "adjustments": adjustment_snapshots,
        "healthy": healthy_summary,
        "seq_details": seq_details,
        "saved_in_flight": saved_in_flight,
        "dead": dead_summary,
        "resource_audits": resource_details,
        "timer_sampling": {"samples": sample_count, "timer_observations": timer_observation_count,
                           "keepalive_task_sample_points": ka_task_samples,
                           "keepalive_timer_callback_points": ka_timer_samples,
                           "sample_interval": SAMPLE_INTERVAL},
        "event_counts": {
            "server": count_kinds(server_events),
            "client": count_client_kinds(client_records),
        },
        "client_task_errors": kwargs.get("client_task_errors", []),
        "correlation": correlation,
    }
    return report


def count_kinds(events: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for event in events:
        counts[event["kind"]] = counts.get(event["kind"], 0) + 1
    return counts


def count_client_kinds(records: list[ClientRecord]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for record in records:
        counts[record.kind] = counts.get(record.kind, 0) + 1
    return counts


def build_correlation_rows(
    server_events: list[dict[str, Any]],
    client_records: list[ClientRecord],
    label_by_name: dict[str, str],
    t0: float,
    adjustment_snapshots: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Align adjustment points with per-connection PING/PONG/close records."""
    rows: list[dict[str, Any]] = []
    name_by_label = {label: name for name, label in label_by_name.items()}
    for event in server_events:
        if event["kind"] not in ("ping_sent", "pong_received", "pong_timeout", "closed", "policy_updated"):
            continue
        label = event.get("connection", "")
        rows.append({
            "t": round(event["loop_time"] - t0, 3),
            "source": "server",
            "connection": name_by_label.get(label, label),
            "event": event["kind"],
            "payload": event.get("payload"),
            "rtt": round(event["rtt"], 3) if event.get("rtt") is not None else None,
            "timeout": event.get("ping_timeout"),
            "detail": event.get("detail"),
        })
    for record in client_records:
        if record.kind not in ("client_ping_recv", "client_pong_sent", "client_close_recv", "client_eof", "connected"):
            continue
        rows.append({
            "t": round(record.t - t0, 3),
            "source": "client",
            "connection": record.name,
            "event": record.kind,
            "payload": record.detail.get("payload"),
            "code": record.detail.get("code"),
            "delay": record.detail.get("delay"),
        })
    rows.sort(key=lambda row: (row["t"], 0 if row["source"] == "server" else 1))
    return rows


def render_markdown(report: dict[str, Any]) -> str:
    lines = ["# WebSocket keepalive hot-switch verification", "",
             f"- result: **{'PASS' if report['ok'] else 'FAIL'}**",
             f"- scale: `{report['scale']}`, duration: `{report['duration_s']}s`, port: `{report['port']}`",
             f"- server event counts: `{json.dumps(report['event_counts']['server'], ensure_ascii=False)}`",
             f"- client event counts: `{json.dumps(report['event_counts']['client'], ensure_ascii=False)}`",
             "", "## Checks", ""]
    for check in report["checks"]:
        lines.append(f"- [{'x' if check['ok'] else ' '}] **{check['name']}** — {check['detail']}")
    lines += ["", "## Adjustments", ""]
    for snap in report["adjustments"]:
        phases = {}
        for conn in snap["connections"]:
            phases[conn["phase"]] = phases.get(conn["phase"], 0) + 1
        lines.append(f"- t={snap['t']:.2f}s `{snap['label']}` policy={snap['policy']} phases={phases} "
                     f"ka_tasks={snap['resource_audit']['keepalive_tasks_in_event_loop']}")
    lines += ["", "## In-flight PONG rescue (switch #1)", ""]
    lines.append("| client | ping t | switch t | old deadline | new deadline | pong t | saved |")
    lines.append("|---|---|---|---|---|---|---|")
    for row in report["saved_in_flight"]:
        lines.append(f"| {row['name']} | {row['ping_t']} | {row['switch_t']} | {row['old_deadline_t']} | "
                     f"{row['new_deadline_t']} | {row['pong_t']} | {row['saved_by_new_limit']} |")
    lines += ["", "## Dead connection reclamation", ""]
    lines.append("| client | server timeout | client close code | reap delay | effective timeout | timing ok |")
    lines.append("|---|---|---|---|---|---|")
    for row in report["dead"]:
        lines.append(f"| {row['name']} | {row.get('server_timeout')} | {row.get('client_close_code')} | "
                     f"{row.get('reap_delay')} | {row.get('effective_timeout')} | {row.get('timing_ok')} |")
    lines += ["", "## Correlation timeline (first 120 rows)", ""]
    lines.append("| t | source | connection | event | payload | extra |")
    lines.append("|---|---|---|---|---|---|")
    for row in report["correlation"][:120]:
        extra = row.get("rtt") if row.get("rtt") is not None else (row.get("code") or row.get("detail") or "")
        lines.append(f"| {row['t']} | {row['source']} | {row['connection']} | {row['event']} | "
                     f"{row.get('payload') or ''} | {extra} |")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--scale", type=float, default=float(os.environ.get("KA_SCALE", "1.0")))
    parser.add_argument("--ws", default=os.environ.get("KA_WS", "websockets"),
                        help="Uvicorn ws implementation: websockets (legacy), websockets-sansio, wsproto, auto")
    parser.add_argument(
        "--evidence-dir",
        type=Path,
        default=Path(os.environ.get("KA_EVIDENCE_DIR", str(WORKSPACE / "verification" / "hot_keepalive_switch" / "evidence" / "run"))),
    )
    args = parser.parse_args()
    report = asyncio.run(run_experiment(args.scale, args.evidence_dir, args.ws))
    print(f"WS_IMPLEMENTATION={args.ws}")
    print(f"EVIDENCE_DIR={args.evidence_dir}")
    print(f"REPORT={args.evidence_dir / 'report.json'}")
    print(f"RESULT={'PASS' if report['ok'] else 'FAIL'} scale={args.scale} duration={report['duration_s']}s")
    for check in report["checks"]:
        print(f"[{'PASS' if check['ok'] else 'FAIL'}] {check['name']} :: {check['detail'][:400]}")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
