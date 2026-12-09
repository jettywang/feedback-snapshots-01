"""T24 acceptance probe: iterator close boundary during a two-broker cutover.

Modes
-----
fidelity: deterministic in-process race against a fake AMQP layer but with
          the real Queue/QueueIterator/IncomingMessage/nack machinery.
live:     real RabbitMQ brokers from the batch Linux lab via
          LAB_OLD_HOST/LAB_NEW_HOST (see .feedback/LAB.md). Run inside the
          lab client with ``python tests/t24_cutover_probe.py live``.

The live scenario keeps two independent brokers ingesting for the whole run,
closes the OLD iterator while one business message is still being processed
and a prefetch batch sits in the iterator buffer, hands the returned buffer
to an OLD successor reader, switches the main reader to the NEW broker, and
watches a low-traffic bypass queue for latency. It prints one
``T24_VERDICT`` JSON line and exits non-zero when a criterion fails.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import contextlib
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import aio_pika
from aio_pika import ExchangeType, Message
from aiormq.abc import DeliveredMessage
from pamqp.commands import Basic
from pamqp.header import ContentHeader

from aio_pika.queue import Queue, QueueIterator
from aio_pika.robust_queue import RobustQueueIterator


# ---------------------------------------------------------------------------
# Offline high-fidelity boundary race
# ---------------------------------------------------------------------------

class FakeUnderlay:
    """Stand-in for aiormq.Channel recording protocol frames."""

    def __init__(self) -> None:
        self.nacks: list[tuple[int, bool]] = []
        self.cancels: list[str] = []
        self.consume_callback: Any = None
        self.is_closed = False
        self.connection = SimpleNamespace(basic_nack=True)

    async def basic_consume(
        self, queue: str, consumer_callback: Any, **kw: Any
    ):
        self.consume_callback = consumer_callback
        return SimpleNamespace(consumer_tag="ctag-t24")

    async def basic_cancel(self, consumer_tag: str, **kw: Any):
        self.cancels.append(consumer_tag)
        await asyncio.sleep(0)
        return SimpleNamespace()

    async def basic_nack(self, delivery_tag: int, multiple: bool = False,
                         requeue: bool = True, wait: bool = True):
        self.nacks.append((delivery_tag, requeue))
        await asyncio.sleep(0)


class FakeAioChannel:
    def __init__(self, underlay: FakeUnderlay, loop: asyncio.AbstractEventLoop):
        self._underlay = underlay
        self._closed = loop.create_future()
        self.is_closed = False
        self._connection = SimpleNamespace(
            closed=lambda: self._closed, is_closed=False, close_called=False)

    async def get_underlay_channel(self) -> FakeUnderlay:
        return self._underlay

    def closed(self) -> asyncio.Future:
        return self._closed


def delivered(tag: int, body: bytes, channel: FakeUnderlay) -> DeliveredMessage:
    return DeliveredMessage(
        delivery=Basic.Deliver(
            consumer_tag="ctag-t24", delivery_tag=tag, redelivered=False,
            exchange="", routing_key="t24"),
        header=ContentHeader(), body=body, channel=channel,
    )


async def run_fidelity() -> int:
    loop = asyncio.get_running_loop()
    failures: list[str] = []

    for iterator_cls in (QueueIterator, RobustQueueIterator):
        # Phase 1: settled buffer, explicit close, then a delivery reaching
        # on_message only after the close boundary.
        underlay = FakeUnderlay()
        channel = FakeAioChannel(underlay, loop)
        queue = Queue(channel=channel, name="t24.main", durable=True,
                      exclusive=False, auto_delete=False, arguments=None)
        iterator = iterator_cls(queue)
        iterator._consumer_tag = "ctag-t24"
        for tag in (1, 2, 3):
            await iterator.on_message(
                aio_pika.IncomingMessage(delivered(tag, f"m{tag}".encode(),
                                                   underlay)))
        await iterator.close()
        await iterator.on_message(
            aio_pika.IncomingMessage(delivered(4, b"late", underlay)))

        tags = sorted(tag for tag, _ in underlay.nacks)
        if tags != [1, 2, 3, 4]:
            failures.append(f"{iterator_cls.__name__} phase1 nacks={tags}")
        if any(not requeue for _, requeue in underlay.nacks):
            failures.append(f"{iterator_cls.__name__} nack without requeue")
        if not iterator._queue.empty():
            failures.append(f"{iterator_cls.__name__} buffer stranded")
        if underlay.cancels != ["ctag-t24"]:
            failures.append(
                f"{iterator_cls.__name__} cancels={underlay.cancels}"
            )

        # Phase 2: emulated aiormq per-delivery task dispatch racing close.
        u2 = FakeUnderlay()
        ch2 = FakeAioChannel(u2, loop)
        q2 = Queue(channel=ch2, name="t24.main", durable=True,
                  exclusive=False, auto_delete=False, arguments=None)
        it2 = iterator_cls(q2)
        it2._consumer_tag = "ctag-t24"
        for tag in (10, 11):
            await it2.on_message(
                aio_pika.IncomingMessage(delivered(tag, b"x", u2)))
        dispatch = asyncio.create_task(u2.consume_callback(
            delivered(12, b"race", u2))) if u2.consume_callback else None
        # u2.consume_callback is only set after a real consume(); in this
        # direct-drive phase emulate the scheduled task with on_message.
        if dispatch is not None:
            await dispatch
        race_task = asyncio.create_task(it2.on_message(
            aio_pika.IncomingMessage(delivered(12, b"race", u2))))
        await it2.close()
        await race_task
        await asyncio.sleep(0)
        tags2 = sorted(tag for tag, _ in u2.nacks)
        if tags2 != [10, 11, 12]:
            failures.append(f"{iterator_cls.__name__} phase2 nacks={tags2}")
        if not it2._queue.empty():
            failures.append(f"{iterator_cls.__name__} phase2 stranded")

    result = {"mode": "fidelity", "passed": not failures, "failures": failures}
    print("T24_VERDICT " + json.dumps(result, ensure_ascii=False))
    return 0 if not failures else 1


# ---------------------------------------------------------------------------
# Live two-broker scenario
# ---------------------------------------------------------------------------

@dataclass
class Endpoint:
    side: str
    host: str
    port: int
    user: str
    password: str
    mgmt_port: int = 15672

    @property
    def url(self) -> str:
        return f"amqp://{self.user}:{self.password}@{self.host}:{self.port}/"


class Management:
    def __init__(self, ep: Endpoint, timeout: float = 3.0):
        self.ep = ep
        self.timeout = timeout
        token = base64.b64encode(
            f"{ep.user}:{ep.password}".encode()).decode()
        self.headers = {"Authorization": f"Basic {token}"}

    def _get(self, path: str) -> Any:
        req = urllib.request.Request(
            f"http://{self.ep.host}:{self.ep.mgmt_port}{path}",
            headers=self.headers)
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode())

    async def get(self, path: str) -> Any:
        return await asyncio.to_thread(self._get, path)

    async def wait_ready(self) -> None:
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            try:
                if (await self.get("/api/overview")).get("rabbitmq_version"):
                    return
            except (urllib.error.URLError, OSError, TimeoutError,
                    json.JSONDecodeError):
                pass
            await asyncio.sleep(0.25)
        raise RuntimeError(f"management API not ready: {self.ep.side}")

    async def queue_metrics(self, name: str) -> dict[str, int]:
        vhost = urllib.parse.quote("/", safe="")
        q = urllib.parse.quote(name, safe="")
        try:
            snap = await self.get(f"/api/queues/{vhost}/{q}")
        except Exception:
            return {"ready": -1, "unacked": -1, "consumers": -1}
        return {
            "ready": int(snap.get("messages_ready") or 0),
            "unacked": int(snap.get("messages_unacknowledged") or 0),
            "consumers": int(snap.get("consumers") or 0),
        }

    async def delete_queue(self, name: str) -> None:
        vhost = urllib.parse.quote("/", safe="")
        q = urllib.parse.quote(name, safe="")
        req = urllib.request.Request(
            f"http://{self.ep.host}:{self.ep.mgmt_port}/api/queues/{vhost}/{q}",
            headers=self.headers, method="DELETE")
        try:
            await asyncio.to_thread(
                lambda: urllib.request.urlopen(
                    req, timeout=self.timeout).read())
        except Exception:
            pass


@dataclass
class Ledger:
    terminals: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    async def record(self, message_id: str, **extra: Any) -> None:
        async with self.lock:
            self.terminals.setdefault(message_id, []).append(
                {"mono": time.monotonic(), **extra})


def endpoints_from_env() -> dict[str, Endpoint]:
    user = os.environ.get("LAB_USER", "lab")
    password = os.environ.get("LAB_PASSWORD", "lab")
    return {
        side: Endpoint(
            side=side,
            host=os.environ[f"LAB_{side.upper()}_HOST"],
            port=int(os.environ.get(f"LAB_{side.upper()}_PORT", "5672")),
            user=user, password=password)
        for side in ("old", "new")
    }


async def consumer_loop(
    iterator: QueueIterator,
    ledger: Ledger,
    side: str,
    reader: str,
    *,
    delay: float = 0.0,
    hold_arm: asyncio.Event | None = None,
    hold_reached: asyncio.Event | None = None,
    release_gate: asyncio.Event | None = None,
    held_box: dict[str, str] | None = None,
    latencies: list[float] | None = None,
) -> None:
    """Drive an explicit iterator; ack every yielded message exactly once."""
    async with iterator:
        while True:
            try:
                message = await iterator.__anext__()
            except StopAsyncIteration:
                return
            try:
                payload = json.loads(message.body.decode())
            except Exception:
                payload = {}
            mid = message.message_id or payload.get("id", "")
            if latencies is not None and payload.get("pub_mono"):
                latencies.append(max(0.0, time.monotonic()
                                      - float(payload["pub_mono"])))
            if (
                hold_arm is not None and hold_arm.is_set()
                and held_box is not None
            ):
                held_box["id"] = mid
                if hold_reached is not None:
                    hold_reached.set()
                if release_gate is not None:
                    await release_gate.wait()
            if delay:
                await asyncio.sleep(delay)
            await message.ack()
            await ledger.record(mid, side=side, reader=reader,
                                 redelivered=bool(message.redelivered))


async def run_live(args: argparse.Namespace) -> int:
    eps = endpoints_from_env()
    run_id = os.environ.get("LAB_EXPERIMENT") or uuid.uuid4().hex[:12]
    exchange = f"t24.tasks.{run_id}"
    main_q = f"t24.main.{run_id}"
    bypass_q = f"t24.bypass.{run_id}"
    out_dir = Path(os.environ.get("T24_OUT", "t24-out")) / run_id
    out_dir.mkdir(parents=True, exist_ok=True)

    mgmt = {side: Management(ep) for side, ep in eps.items()}
    for m in mgmt.values():
        await m.wait_ready()
    for m in mgmt.values():
        await m.delete_queue(main_q)
        await m.delete_queue(bypass_q)

    old_conn = await aio_pika.connect_robust(
        eps["old"].url, reconnect_interval=0.2, timeout=10)
    new_conn = await aio_pika.connect_robust(
        eps["new"].url, reconnect_interval=0.2, timeout=10)
    pub_tasks: list[asyncio.Task] = []
    try:
        old_admin = await old_conn.channel()
        old_ex = await old_admin.declare_exchange(
            exchange, ExchangeType.DIRECT, durable=True)
        await (await old_admin.declare_queue(main_q, durable=True)).bind(
            old_ex, "main")
        await (await old_admin.declare_queue(bypass_q, durable=True)).bind(
            old_ex, "bypass")

        new_admin = await new_conn.channel()
        new_ex = await new_admin.declare_exchange(
            exchange, ExchangeType.DIRECT, durable=True)
        await (await new_admin.declare_queue(main_q, durable=True)).bind(
            new_ex, "main")

        old_main_ch = await old_conn.channel()
        await old_main_ch.set_qos(prefetch_count=args.prefetch)
        old_main_queue = await old_main_ch.declare_queue(main_q, durable=True)

        old_bypass_ch = await old_conn.channel()
        await old_bypass_ch.set_qos(prefetch_count=1)
        old_bypass_queue = await old_bypass_ch.declare_queue(
            bypass_q, durable=True)

        new_main_ch = await new_conn.channel()
        await new_main_ch.set_qos(prefetch_count=args.prefetch)
        new_main_queue = await new_main_ch.declare_queue(main_q, durable=True)

        ledger = Ledger()
        latencies: list[float] = []
        publish_failures: list[dict[str, Any]] = []
        sent: dict[str, set[str]] = {"old": set(), "new": set(),
                                     "bypass": set()}
        samples: list[dict[str, Any]] = []
        timeline: list[dict[str, Any]] = []

        hold_arm = asyncio.Event()
        hold_reached = asyncio.Event()
        release_gate = asyncio.Event()
        held_box: dict[str, str] = {}

        old_iter = old_main_queue.iterator()
        old_primary = asyncio.create_task(consumer_loop(
            old_iter, ledger, "old", "old-primary",
            delay=args.handler_delay, hold_arm=hold_arm,
            hold_reached=hold_reached, release_gate=release_gate,
            held_box=held_box))
        bypass_iter = old_bypass_queue.iterator()
        bypass_task = asyncio.create_task(consumer_loop(
            bypass_iter, ledger, "bypass", "bypass", latencies=latencies))

        stop_publish = asyncio.Event()
        start_mono = time.monotonic()
        cutover_mono: float | None = None
        old_closed_mono: float | None = None
        new_started_mono: float | None = None

        async def publisher() -> None:
            tick = 0
            main_interval = 1.0 / args.rate
            bypass_interval = 1.0 / args.bypass_rate
            next_main = start_mono
            next_bypass = start_mono
            while not stop_publish.is_set():
                now = time.monotonic()
                if now >= next_main:
                    tick += 1
                    for side, ex in (("old", old_ex), ("new", new_ex)):
                        mid = f"{side}-{run_id}-{tick:06d}"
                        body = json.dumps(
                            {"id": mid, "seq": tick, "source": side}).encode()
                        try:
                            await ex.publish(
                                Message(body, message_id=mid, delivery_mode=2),
                                routing_key="main", timeout=5)
                            sent[side].add(mid)
                        except Exception as exc:
                            publish_failures.append(
                                {"side": side, "id": mid,
                                 "error": f"{type(exc).__name__}: {exc}"[:200]})
                    next_main += main_interval
                if now >= next_bypass:
                    bid = f"bypass-{run_id}-{tick:06d}"
                    body = json.dumps(
                        {"id": bid, "pub_mono": time.monotonic()}).encode()
                    try:
                        await old_ex.publish(
                            Message(body, message_id=bid, delivery_mode=2),
                            routing_key="bypass", timeout=5)
                        sent["bypass"].add(bid)
                    except Exception as exc:
                        publish_failures.append(
                            {"side": "bypass", "id": bid,
                             "error": f"{type(exc).__name__}: {exc}"[:200]})
                    next_bypass += bypass_interval
                await asyncio.sleep(0.005)

        pub_task = asyncio.create_task(publisher())
        pub_tasks.append(pub_task)

        async def sampler() -> None:
            while not stop_publish.is_set():
                for side, m in mgmt.items():
                    metrics = await m.queue_metrics(main_q)
                    samples.append({"mono": time.monotonic(), "side": side,
                                    **metrics})
                await asyncio.sleep(0.1)

        sample_task = asyncio.create_task(sampler())

        await asyncio.sleep(args.settle)
        hold_arm.set()
        try:
            await asyncio.wait_for(hold_reached.wait(), timeout=5)
        except asyncio.TimeoutError:
            timeline.append({"event": "hold-not-reached"})
        await asyncio.sleep(args.hold_window)

        # ---- The cutover: close the OLD iterator boundary explicitly ----
        cutover_mono = time.monotonic()
        timeline.append({"event": "cutover-start",
                         "held_id": held_box.get("id")})
        await old_iter.close()
        old_closed_mono = time.monotonic()
        timeline.append({"event": "old-iterator-closed",
                         "elapsed_ms": round(
                             (old_closed_mono - cutover_mono) * 1000, 1)})
        release_gate.set()
        await asyncio.wait_for(old_primary, timeout=10)
        timeline.append({"event": "old-primary-finished"})

        # OLD successor takes over the returned buffer and ongoing OLD writes.
        old_successor_queue = await old_main_ch.declare_queue(
            main_q, durable=True)
        old_successor_iter = old_successor_queue.iterator()
        old_successor_task = asyncio.create_task(consumer_loop(
            old_successor_iter, ledger, "old", "old-successor",
            delay=0.001))

        # NEW endpoint becomes the active reader.
        new_iter = new_main_queue.iterator()
        new_consumer_task = asyncio.create_task(consumer_loop(
            new_iter, ledger, "new", "new-primary", delay=0.001))
        new_started_mono = time.monotonic()
        timeline.append({"event": "new-reader-started"})

        # Keep both brokers ingesting until the run duration elapses.
        remaining = args.duration - (time.monotonic() - start_mono)
        await asyncio.sleep(max(1.0, remaining))

        stop_publish.set()
        await asyncio.gather(pub_task, return_exceptions=True)
        sample_task.cancel()
        await asyncio.gather(sample_task, return_exceptions=True)

        # Give consumers time to drain every accepted message.
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            metrics = {s: await mgmt[s].queue_metrics(main_q)
                       for s in ("old", "new")}
            bypass_metrics = await mgmt["old"].queue_metrics(bypass_q)
            counted = set(ledger.terminals)
            expected = sent["old"] | sent["new"] | sent["bypass"]
            if (all(m["ready"] == 0 and m["unacked"] == 0
                   for m in metrics.values())
                    and bypass_metrics["ready"] == 0
                    and bypass_metrics["unacked"] == 0
                    and expected <= counted):
                break
            await asyncio.sleep(0.25)

        for it in (old_successor_iter, new_iter, bypass_iter):
            await it.close()
        for task in (old_successor_task, new_consumer_task, bypass_task):
            await asyncio.gather(task, return_exceptions=True)

        final_metrics = {
            "old_main": await mgmt["old"].queue_metrics(main_q),
            "new_main": await mgmt["new"].queue_metrics(main_q),
            "old_bypass": await mgmt["old"].queue_metrics(bypass_q),
        }

        # ---- Verdict computation ----
        failures: list[str] = []
        if publish_failures:
            failures.append(
                f"publish failures: {len(publish_failures)} "
                f"e.g. {publish_failures[:2]}")
        for side in ("old", "new", "bypass"):
            missing = sorted(sent[side] - set(ledger.terminals))
            if missing:
                failures.append(f"{side} missing terminals: {missing[:5]}")
        duplicates = {mid: len(rows) for mid, rows in ledger.terminals.items()
                      if len(rows) > 1}
        if duplicates:
            failures.append(f"duplicate terminal records: "
                            f"{list(duplicates.items())[:5]}")
        if any(m["unacked"] != 0 for m in final_metrics.values()):
            failures.append(f"non-zero unacked at end: {final_metrics}")

        def recovery_seconds(side: str, anchor: float | None) -> float | None:
            if anchor is None:
                return None
            points = [p for p in samples if p["side"] == side
                      and p["mono"] >= anchor and p["ready"] >= 0]
            for p in points:
                if p["ready"] <= 8:
                    # require the next sample to stay low
                    idx = points.index(p)
                    if idx + 1 < len(points) and points[idx + 1]["ready"] <= 8:
                        return p["mono"] - anchor
            return None

        new_recover = recovery_seconds("new", new_started_mono)
        old_recover = recovery_seconds("old", old_closed_mono)
        if new_recover is None or new_recover > 2.0:
            failures.append(f"new backlog recovery {new_recover}s > 2s")
        if old_recover is None or old_recover > 2.0:
            failures.append(f"old return backlog recovery {old_recover}s > 2s")

        lat_sorted = sorted(latencies)
        bypass_p99 = (lat_sorted[int(len(lat_sorted) * 0.99) - 1]
                      if lat_sorted else 0.0)
        bypass_max = max(latencies, default=0.0)
        if bypass_p99 > 1.0 or bypass_max > 3.0:
            failures.append(
                f"bypass latency p99={bypass_p99:.3f} max={bypass_max:.3f}")

        verdict = {
            "mode": "live", "run_id": run_id, "passed": not failures,
            "failures": failures,
            "sent": {k: len(v) for k, v in sent.items()},
            "terminal_messages": len(ledger.terminals),
            "terminal_records": sum(len(v) for v in ledger.terminals.values()),
            "publish_failures": len(publish_failures),
            "recovery_seconds": {"old": old_recover, "new": new_recover},
            "bypass_latency_ms": {
                "count": len(latencies),
                "p99": round(bypass_p99 * 1000, 1),
                "max": round(bypass_max * 1000, 1),
            },
            "final_metrics": final_metrics,
            "timeline": timeline,
        }
        (out_dir / "verdict.json").write_text(
            json.dumps(verdict, ensure_ascii=False, indent=2), encoding="utf-8")
        (out_dir / "samples.jsonl").write_text(
            "\n".join(json.dumps(p) for p in samples), encoding="utf-8")
        print("T24_VERDICT " + json.dumps(verdict, ensure_ascii=False))
        return 0 if not failures else 1
    finally:
        stop_publish.set()
        for task in pub_tasks:
            task.cancel()
        for conn in (old_conn, new_conn):
            with contextlib.suppress(Exception):
                await conn.close()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["fidelity", "live"])
    parser.add_argument("--rate", type=float, default=60.0)
    parser.add_argument("--bypass-rate", type=float, default=2.0)
    parser.add_argument("--duration", type=float, default=26.0)
    parser.add_argument("--settle", type=float, default=5.0)
    parser.add_argument("--hold-window", type=float, default=0.8)
    parser.add_argument("--prefetch", type=int, default=32)
    parser.add_argument("--handler-delay", type=float, default=0.003)
    args = parser.parse_args()
    if args.mode == "fidelity":
        return asyncio.run(run_fidelity())
    return asyncio.run(run_live(args))


if __name__ == "__main__":
    raise SystemExit(main())
