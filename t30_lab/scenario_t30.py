"""T30 acceptance workload: two JetStream domains, online cutover and rollback.

Runs one receiver process against two real JetStream instances (old/new) and
checks the observable contract of FB-20261209-SS-T30:

* both instances keep accepting producers and delivering to their own consumers
  throughout cutover (old -> new) and rollback (new -> old);
* every delivered event keeps its instance attribution; each published id is
  delivered at least once on its owning side after the run;
* flow-control replies are recorded per connection and a reply subject never
  appears on the other instance's connection (control replies only act on the
  owning instance);
* the authoritative side's event lag returns below 200 ms p99 within 1 s after
  a cutover disturbance;
* health publishes have zero failures and the health path keeps delivering;
* the receiver process extra RSS stays below 16 MiB.

Endpoints come from LAB_OLD_HOST/LAB_OLD_PORT/LAB_OLD_DOMAIN and the matching
LAB_NEW_* variables (the .feedback/lab.py fixture), or from --old-url/--new-url.

The process prints a single `T30_REPORT <json>` line and exits 0 only when all
checks pass.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import os
import resource
import sys
import time
from collections import deque
from pathlib import Path
from typing import Optional

import nats
from nats.js import api

MIB = 1024 * 1024
LAG_LIMIT_S = 0.2
RECOVERY_BUDGET_S = 1.0
RSS_LIMIT_MIB = 16.0


def log(message: str) -> None:
    print(f"[t30 {time.monotonic():8.2f}] {message}", flush=True)


def rss_mib() -> float:
    if Path("/proc/self/status").is_file():
        for line in Path("/proc/self/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1]) / 1024.0
    usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    # macOS reports bytes, Linux reports KiB.
    return usage / MIB if sys.platform == "darwin" else usage / 1024.0


def p99(values: list[float]) -> Optional[float]:
    if not values:
        return None
    ordered = sorted(values)
    idx = min(len(ordered) - 1, int(round(0.99 * (len(ordered) - 1))))
    return ordered[idx]


async def ensure_streams(js) -> None:
    for name, subjects in (("EVENTS", ["events"]), ("HEALTH", ["health"])):
        try:
            await js.add_stream(name=name, subjects=subjects, storage="memory")
        except nats.js.errors.APIError as exc:
            # Several tasks/connections converge on the same stream; creation is
            # idempotent for this workload when the stream already exists.
            message = str(exc)
            code = getattr(exc, "err_code", None)
            if "already in use" in message or code in (10058, 10059):
                continue
            raise


class Side:
    def __init__(self, name: str, url: str, domain: str, rate: float, health_rate: float):
        self.name = name
        self.url = url
        self.domain = domain
        self.rate = rate
        self.health_rate = health_rate

        self.prod_nc: Optional[nats.NATS] = None
        self.recv_nc: Optional[nats.NATS] = None

        self.published_ids: list[str] = []
        self.health_published = 0
        self.pub_failures: list[str] = []
        self.health_pub_failures = 0
        self.delivered_ids: set[str] = set()
        self.deliveries = 0
        self.duplicate_deliveries = 0
        self.health_delivered = 0
        self.health_lag: deque[float] = deque(maxlen=20000)
        self.event_lag: deque[tuple[float, float]] = deque(maxlen=120000)
        self.fc_replies: list[str] = []
        self.published_subjects: list[str] = []
        self.errors: list[str] = []

        self.stall_gate = asyncio.Event()
        self.stall_enabled = False
        self.receiver_generation = 0

    def record_error(self, err: Exception) -> None:
        self.errors.append(f"{type(err).__name__}: {str(err)[:200]}")
        log(f"{self.name} error_cb: {self.errors[-1]}")

    async def on_client_error(self, err: Exception) -> None:
        self.record_error(err)


async def connect_client(url: str, side: Side) -> nats.NATS:
    return await nats.connect(
        url,
        connect_timeout=10,
        allow_reconnect=True,
        max_reconnect_attempts=60,
        reconnect_time_wait=0.2,
        error_cb=side.on_client_error,
    )


def instrument_publish(side: Side, nc: nats.NATS) -> None:
    original_publish = nc.publish

    async def spy_publish(subject, payload=b"", reply="", headers=None):
        side.published_subjects.append(subject)
        return await original_publish(subject, payload, reply=reply, headers=headers)

    nc.publish = spy_publish


async def start_receiver(side: Side) -> None:
    side.receiver_generation += 1
    generation = side.receiver_generation
    nc = await connect_client(side.url, side)
    side.recv_nc = nc
    js = nc.jetstream(domain=side.domain)
    instrument_publish(side, nc)
    await ensure_streams(js)

    async def event_cb(msg):
        try:
            payload = json.loads(msg.data.decode())
            born = float(payload["born"])
            event_id = str(payload["id"])
            side.event_lag.append((time.monotonic(), max(0.0, time.time() - born)))
            side.deliveries += 1
            if event_id in side.delivered_ids:
                side.duplicate_deliveries += 1
            side.delivered_ids.add(event_id)
            if str(payload.get("side")) != side.name:
                side.errors.append(f"cross-attribution {event_id} on {side.name}")
            if side.stall_enabled:
                # Hold the callback so a batch and its flow-control replies queue
                # behind unprocessed data on this connection.
                with contextlib.suppress(asyncio.TimeoutError):
                    await asyncio.wait_for(side.stall_gate.wait(), timeout=3.0)
            await msg.ack()
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - keep the consumer loop alive
            side.record_error(exc)

    async def health_cb(msg):
        try:
            born = float(json.loads(msg.data.decode()).get("born", time.time()))
            side.health_lag.append(max(0.0, time.time() - born))
            side.health_delivered += 1
            await msg.ack()
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            side.record_error(exc)

    event_sub = await js.subscribe(
        "events",
        durable=f"t30-events-{side.name}",
        cb=event_cb,
        manual_ack=True,
        flow_control=True,
        idle_heartbeat=0.5,
        deliver_policy=api.DeliverPolicy.NEW,
        pending_msgs_limit=200_000,
        pending_bytes_limit=64 * MIB,
    )
    await js.subscribe(
        "health",
        durable=f"t30-health-{side.name}",
        cb=health_cb,
        manual_ack=True,
        idle_heartbeat=1.0,
        deliver_policy=api.DeliverPolicy.NEW,
        pending_msgs_limit=50_000,
        pending_bytes_limit=16 * MIB,
    )

    jsi = event_sub._sub._jsi
    original_enqueue = jsi.enqueue_flow_control

    def record_fc_reply(reply: str) -> None:
        side.fc_replies.append(reply)
        original_enqueue(reply)

    jsi.enqueue_flow_control = record_fc_reply
    log(f"{side.name} receiver generation {generation} started")


async def event_producer(side: Side, stop: asyncio.Event, ready: asyncio.Event) -> None:
    nc = await connect_client(side.url, side)
    side.prod_nc = nc
    js = nc.jetstream(domain=side.domain)
    await ensure_streams(js)
    ready.wait()
    seq = 0
    interval = 1.0 / side.rate
    next_at = time.monotonic()
    while not stop.is_set():
        seq += 1
        event_id = f"{side.name}-{seq}"
        payload = json.dumps({"id": event_id, "side": side.name, "born": time.time()}).encode()
        try:
            await js.publish("events", payload, timeout=10)
            side.published_ids.append(event_id)
        except Exception as exc:  # noqa: BLE001
            side.pub_failures.append(f"{event_id}: {type(exc).__name__}")
        next_at += interval
        delay = next_at - time.monotonic()
        if delay > 0:
            try:
                await asyncio.wait_for(stop.wait(), timeout=delay)
            except asyncio.TimeoutError:
                pass
        else:
            next_at = time.monotonic()
    with contextlib.suppress(Exception):
        await nc.close()


async def health_producer(side: Side, stop: asyncio.Event, ready: asyncio.Event) -> None:
    nc = await connect_client(side.url, side)
    js = nc.jetstream(domain=side.domain)
    await ensure_streams(js)
    await ready.wait()
    interval = 1.0 / side.health_rate
    while not stop.is_set():
        payload = json.dumps({"born": time.time(), "side": side.name}).encode()
        try:
            await js.publish("health", payload, timeout=10)
            side.health_published += 1
        except Exception:  # noqa: BLE001
            side.health_pub_failures += 1
        try:
            await asyncio.wait_for(stop.wait(), timeout=interval)
        except asyncio.TimeoutError:
            pass
    with contextlib.suppress(Exception):
        await nc.close()


async def rss_sampler(stop: asyncio.Event, samples: list[float], baseline: list[float]) -> None:
    await asyncio.sleep(2.0)
    baseline.append(rss_mib())
    while not stop.is_set():
        samples.append(rss_mib())
        try:
            await asyncio.wait_for(stop.wait(), timeout=0.2)
        except asyncio.TimeoutError:
            pass


async def run(args: argparse.Namespace) -> dict:
    old_host = args.old_host or os.environ.get("LAB_OLD_HOST")
    old_port = args.old_port or os.environ.get("LAB_OLD_PORT", "4222")
    old_domain = args.old_domain or os.environ.get("LAB_OLD_DOMAIN", "old")
    new_host = args.new_host or os.environ.get("LAB_NEW_HOST")
    new_port = args.new_port or os.environ.get("LAB_NEW_PORT", "4222")
    new_domain = args.new_domain or os.environ.get("LAB_NEW_DOMAIN", "new")
    if not old_host or not new_host:
        raise SystemExit("need LAB_OLD_HOST/LAB_NEW_HOST or --old-url/--new-url")
    old_url = args.old_url or f"nats://{old_host}:{old_port}"
    new_url = args.new_url or f"nats://{new_host}:{new_port}"

    quick = args.quick or os.environ.get("T30_QUICK") == "1"
    duration = args.duration or (26.0 if quick else 78.0)
    rate = args.rate or (60.0 if quick else 140.0)
    health_rate = args.health_rate or (20.0 if quick else 50.0)
    cutover_at = 10.0 if quick else 14.0
    rollback_at = cutover_at + (10.0 if quick else 26.0)

    old = Side("old", old_url, old_domain, rate, health_rate)
    new = Side("new", new_url, new_domain, rate, health_rate)
    sides = [old, new]

    stop = asyncio.Event()
    ready = asyncio.Event()
    rss_samples: list[float] = []
    rss_baseline: list[float] = []
    milestones = {"cutover": None, "rollback": None}

    producer_tasks = [
        asyncio.create_task(event_producer(old, stop, ready), name="prod-old-events"),
        asyncio.create_task(event_producer(new, stop, ready), name="prod-new-events"),
        asyncio.create_task(health_producer(old, stop, ready), name="health-old"),
        asyncio.create_task(health_producer(new, stop, ready), name="health-new"),
        asyncio.create_task(rss_sampler(stop, rss_samples, rss_baseline), name="rss"),
    ]

    await start_receiver(old)
    await start_receiver(new)
    ready.set()
    t0 = time.monotonic()
    log(f"workload start duration={duration}s rate={rate}/s cutover@{cutover_at} rollback@{rollback_at}")

    async def timeline() -> None:
        await asyncio.sleep(cutover_at)
        milestones["cutover"] = time.monotonic()
        log("CUTOVER old -> new: stall old callback, queue control replies, drop old receiver")
        old.stall_enabled = True
        await asyncio.sleep(1.0)
        old.stall_gate.set()
        if old.recv_nc is not None:
            with contextlib.suppress(Exception):
                await old.recv_nc.close()
        log("old receiver connection closed; old producers keep publishing")

        target = t0 + rollback_at
        wait_s = target - time.monotonic()
        if wait_s > 0:
            await asyncio.sleep(wait_s)
        milestones["rollback"] = time.monotonic()
        log("ROLLBACK new -> old: rebuild old receiver on a fresh connection")
        old.stall_enabled = False
        old.stall_gate.clear()
        await start_receiver(old)

        wait_s = t0 + duration - time.monotonic()
        if wait_s > 0:
            await asyncio.sleep(wait_s)

    timeline_task = asyncio.create_task(timeline(), name="timeline")
    await timeline_task

    stop.set()

    # Wait for receivers to reconcile the full published set (the old side was
    # rebuilt after the fault and may have a redelivery catch-up window).
    converge_deadline = time.monotonic() + max(args.drain, 12.0 if quick else 25.0)
    while time.monotonic() < converge_deadline:
        missing_now = {s.name: set(s.published_ids) - s.delivered_ids for s in sides}
        if all(not values for values in missing_now.values()):
            break
        await asyncio.sleep(0.5)
    else:
        log(f"convergence timeout; missing={ {k: len(v) for k, v in missing_now.items()} }")

    for side in sides:
        if side.recv_nc is not None and not side.recv_nc.is_closed:
            with contextlib.suppress(Exception):
                await side.recv_nc.close()
        if side.prod_nc is not None and not side.prod_nc.is_closed:
            with contextlib.suppress(Exception):
                await side.prod_nc.close()
    for task in producer_tasks:
        task.cancel()
    await asyncio.gather(*producer_tasks, return_exceptions=True)

    checks: list[dict] = []

    def check(name: str, ok: bool, detail) -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})
        log(f"CHECK {'PASS' if ok else 'FAIL'} {name}: {json.dumps(detail, ensure_ascii=False)[:600]}")

    check(
        "events_publish_zero_failures",
        all(not s.pub_failures for s in sides),
        {s.name: len(s.pub_failures) for s in sides},
    )
    check(
        "health_publish_zero_failures",
        all(s.health_pub_failures == 0 for s in sides),
        {s.name: s.health_pub_failures for s in sides},
    )

    attribution_ok = all(not any("cross-attribution" in e for e in s.errors) for s in sides)
    check(
        "event_attribution_complete",
        attribution_ok,
        {s.name: {"delivered_unique": len(s.delivered_ids), "errors": s.errors[:5]} for s in sides},
    )

    missing = {s.name: sorted(set(s.published_ids) - s.delivered_ids) for s in sides}
    check(
        "every_published_event_delivered_on_owner",
        all(not m for m in missing.values()),
        {k: len(v) for k, v in missing.items()},
    )

    # Control-reply ownership / isolation across the two instances.
    fc_detail: dict = {}
    fc_ok = True
    for side in sides:
        other = sides[1] if side.name == "old" else sides[0]
        own_replies = set(side.fc_replies)
        leaked = sorted(subj for subj in own_replies if subj in set(other.published_subjects))
        duplicate_sends = {
            subj: side.published_subjects.count(subj) for subj in own_replies if side.published_subjects.count(subj) > 1
        }
        sent_on_owner = sum(1 for subj in own_replies if subj in set(side.published_subjects))
        fc_detail[side.name] = {
            "fc_control_frames": len(side.fc_replies),
            "replies_sent_on_owner": sent_on_owner,
            "duplicate_sends": duplicate_sends,
            "leaked_to_other_instance": leaked,
        }
        if leaked or duplicate_sends:
            fc_ok = False
    check("control_replies_bound_to_own_instance", fc_ok, fc_detail)

    # New (target) side lag recovery after the cutover disturbance.
    c1 = milestones["cutover"] or (t0 + cutover_at)
    new_samples = sorted(new.event_lag)
    recover_offset = None
    for ts, _lag in new_samples:
        offset = ts - c1
        if offset < 0 or offset > 6:
            continue
        window = [lg for t, lg in new_samples if ts <= t <= ts + 0.5]
        if window and (p99(window) or float("inf")) < LAG_LIMIT_S:
            recover_offset = offset
            break
    new_after = [lg for ts, lg in new.event_lag if ts >= c1 + RECOVERY_BUDGET_S]
    new_p99_after = p99(new_after)
    lag_ok = (
        recover_offset is not None
        and recover_offset <= RECOVERY_BUDGET_S
        and (new_p99_after is None or new_p99_after < LAG_LIMIT_S)
    )
    check(
        "new_side_lag_recovers_under_200ms_within_1s",
        lag_ok,
        {
            "recover_offset_s": None if recover_offset is None else round(recover_offset, 3),
            "p99_after_s": None if new_p99_after is None else round(new_p99_after, 4),
        },
    )

    c2 = milestones["rollback"] or (t0 + rollback_at)
    old_after_rollback = [lg for ts, lg in old.event_lag if ts >= c2]
    old_p99 = p99(old_after_rollback[-3000:])
    check(
        "old_side_lag_healthy_after_rollback",
        old_p99 is not None and old_p99 < LAG_LIMIT_S,
        {"p99_s": None if old_p99 is None else round(old_p99, 4), "samples": len(old_after_rollback)},
    )

    health_ok = all(s.health_delivered > 0 for s in sides)
    health_lag_p99 = {s.name: p99(list(s.health_lag)[-2000:]) for s in sides}
    check(
        "health_events_delivered",
        health_ok,
        {
            s.name: {
                "published": s.health_published,
                "delivered": s.health_delivered,
                "lag_p99_s": None if health_lag_p99[s.name] is None else round(health_lag_p99[s.name], 4),
            }
            for s in sides
        },
    )

    baseline_rss = rss_baseline[0] if rss_baseline else rss_mib()
    peak_rss = max(rss_samples + [rss_mib(), baseline_rss])
    extra_rss = max(0.0, peak_rss - baseline_rss)
    check(
        "receiver_extra_rss_under_16mib",
        extra_rss < RSS_LIMIT_MIB,
        {
            "baseline_mib": round(baseline_rss, 1),
            "peak_mib": round(peak_rss, 1),
            "extra_mib": round(extra_rss, 2),
            "samples": len(rss_samples),
        },
    )

    report = {
        "question_id": "FB-20261209-SS-T30",
        "profile": {"duration_s": duration, "rate_per_s": rate, "health_rate": health_rate, "quick": quick},
        "milestones": {k: (None if v is None else round(v - t0, 2)) for k, v in milestones.items()},
        "sides": {
            s.name: {
                "domain": s.domain,
                "published": len(s.published_ids),
                "delivered_unique": len(s.delivered_ids),
                "deliveries": s.deliveries,
                "duplicate_deliveries": s.duplicate_deliveries,
                "pub_failures": len(s.pub_failures),
                "health_published": s.health_published,
                "health_delivered": s.health_delivered,
                "health_pub_failures": s.health_pub_failures,
                "fc_control_frames": len(s.fc_replies),
                "errors": s.errors[:10],
            }
            for s in sides
        },
        "metrics": {
            "new_lag_recover_offset_s": recover_offset,
            "new_lag_p99_after_s": new_p99_after,
            "old_lag_p99_after_rollback_s": old_p99,
            "health_lag_p99_s": health_lag_p99,
            "rss_baseline_mib": round(baseline_rss, 2),
            "rss_peak_mib": round(peak_rss, 2),
            "rss_extra_mib": round(extra_rss, 2),
        },
        "checks": checks,
        "passed": all(c["ok"] for c in checks),
    }
    print("T30_REPORT " + json.dumps(report, ensure_ascii=False, sort_keys=True), flush=True)
    if args.report:
        Path(args.report).write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        log(f"report written to {args.report}")
    return report


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--old-url")
    parser.add_argument("--new-url")
    parser.add_argument("--old-host")
    parser.add_argument("--new-host")
    parser.add_argument("--old-port")
    parser.add_argument("--new-port")
    parser.add_argument("--old-domain")
    parser.add_argument("--new-domain")
    parser.add_argument("--duration", type=float, default=0.0)
    parser.add_argument("--rate", type=float, default=0.0)
    parser.add_argument("--health-rate", type=float, default=0.0)
    parser.add_argument("--drain", type=float, default=4.0)
    parser.add_argument("--quick", action="store_true")
    parser.add_argument("--report", default=os.environ.get("T30_REPORT_PATH", ""))
    return parser.parse_args(argv)


def main() -> int:
    args = parse_args()
    try:
        report = asyncio.run(run(args))
    except Exception as exc:  # noqa: BLE001
        print("T30_FATAL " + json.dumps({"error": f"{type(exc).__name__}: {exc}"}, ensure_ascii=False), flush=True)
        return 2
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
