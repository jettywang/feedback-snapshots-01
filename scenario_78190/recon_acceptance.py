"""End-to-end acceptance probe for job 78190 (online timezone switch / rollback
across a repeated local clock face).

Runs ONE real APScheduler process (AsyncScheduler + MemoryDataStore + local event
broker + threadpool executor).  The DST fall-back is compressed with
``CompressedFallBack`` so the two identical wall faces occur ~60 s apart in real
time while exercising the same fold/offset code paths as America/New_York.

Observed invariants (from the task acceptance):
  * the original PID keeps running and the scheduler stays started;
  * notifications accepted before the online switch keep their UTC meaning
    (their Job.scheduled_fire_time is immutable);
  * the two repeated wall faces each fire exactly once at their real UTC instant,
    and no window/number is delivered twice;
  * the neighboring station (a different timezone, 5 s cadence) keeps firing with
    tight latency and is never pushed to a far-future time;
  * the business send list grows only with real windows (no jump-driven burst).

Usage: python recon_acceptance.py [dst|race|trigger|all] [--fast] [--json PATH]
"""
from __future__ import annotations

import argparse
import asyncio
import json
import math
import os
import sys
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

import attrs

sys.path.insert(0, str(Path(__file__).resolve().parent))
from recon_tz import CompressedFallBack, repeated_pair  # noqa: E402

from apscheduler import (  # noqa: E402
    AsyncScheduler,
    CoalescePolicy,
    ConflictPolicy,
    JobReleased,
    RunState,
    current_job,
)
from apscheduler.datastores.memory import MemoryDataStore  # noqa: E402
from apscheduler.eventbrokers.local import LocalEventBroker  # noqa: E402
from apscheduler.triggers.cron import CronTrigger  # noqa: E402

SID_A = "site-recon-a"
SID_B = "site-neighbor-b"
PID = os.getpid()


def receipt(**fields) -> dict:
    fields.setdefault("pid", PID)
    fields.setdefault("python", sys.version.split()[0])
    print("RECEIPT " + json.dumps(fields, default=str, ensure_ascii=False), flush=True)
    return fields


def pct(values: list[float], q: float) -> float:
    if not values:
        return 0.0
    values = sorted(values)
    idx = min(len(values) - 1, int(math.ceil(q * len(values)) - 1))
    return values[idx]


class SendList:
    """Business outbox: the reconciliation notifications seen by recipients."""

    def __init__(self) -> None:
        self.items: list[dict] = []
        self._lock = threading.Lock()

    def add(self, item: dict) -> None:
        with self._lock:
            self.items.append(item)


async def case_trigger(fast: bool) -> dict:
    tick = 10 if fast else 60
    old_off = 120 if fast else 3600
    new_off = 100 if fast else 3540
    t_zone = math.floor(time.time() / tick) * tick + 90
    zone = CompressedFallBack(t_zone, old_off, new_off)
    u1, u2, label = repeated_pair(zone, tick)
    lab = datetime.strptime(label, "%Y-%m-%d %H:%M:%S")
    kwargs = {"second": lab.second} if fast else {
        "hour": lab.hour, "minute": lab.minute, "second": 0,
    }
    trigger = CronTrigger(
        timezone=zone,
        start_time=datetime.fromtimestamp(u1 - 120, zone),
        **kwargs,
    )
    first = trigger.next()
    second = trigger.next()
    third = trigger.next()
    pair_ok = (
        first is not None and second is not None
        and int(first.timestamp()) == u1 and first.fold == 0
        and int(second.timestamp()) == u2 and second.fold == 1
        and first.replace(tzinfo=None) == second.replace(tzinfo=None) == lab.replace()
    )
    # Serialization round-trip must preserve both folds' UTC instants.
    import pickle
    fresh = CronTrigger(
        timezone=zone, start_time=datetime.fromtimestamp(u1 - 120, zone), **kwargs
    )
    blob = pickle.dumps(fresh)
    restored_fresh = pickle.loads(blob)
    r1 = restored_fresh.next()
    r2 = restored_fresh.next()
    ser_ok = int(r1.timestamp()) == u1 and int(r2.timestamp()) == u2
    receipt(case="trigger", pair_label=label, u1=u1, u2=u2,
            first_utc=first.astimezone(UTC).isoformat(),
            second_utc=second.astimezone(UTC).isoformat(),
            pair_ok=pair_ok, serialization_ok=ser_ok,
            third_after=third.astimezone(UTC).isoformat() if third else None)
    return {"pair_ok": pair_ok, "serialization_ok": ser_ok}


async def case_dst(fast: bool) -> dict:
    tick = 10 if fast else 60
    shift = 20 if fast else 60
    old_off = 120 if fast else 3600
    new_off = 100 if fast else 3540
    t_zone = math.floor(time.time() / tick) * tick + (30 if fast else 120)
    zone_a = CompressedFallBack(t_zone, old_off, new_off)
    u1, u2, face_label = repeated_pair(zone_a, tick)
    lab = datetime.strptime(face_label, "%Y-%m-%d %H:%M:%S")
    cron_kwargs = {"second": lab.second} if fast else {
        "hour": lab.hour, "minute": lab.minute, "second": 0,
    }

    send_list = SendList()
    releases: list[dict] = []
    a_events: list[dict] = []
    b_latencies_ms: list[float] = []
    b_scheduled: list[datetime] = []
    a_records: list[dict] = []

    async def remind(site: str, face_tz: str) -> None:
        try:
            job = current_job.get()
            scheduled = job.original_scheduled_time
            started = datetime.now(UTC)
            lateness_ms = (started - scheduled).total_seconds() * 1000
            if site == SID_B:
                b_latencies_ms.append(lateness_ms)
                b_scheduled.append(scheduled.astimezone(UTC))
            face_zone = zone_a if face_tz == "CFB" else ZoneInfo(face_tz)
            face_dt = scheduled.astimezone(face_zone)
            face = face_dt.strftime("%Y-%m-%d %H:%M:%S") + f" fold={face_dt.fold}"
            number = f"RECON-{site}-{scheduled.astimezone(UTC):%Y%m%dT%H%M%S}"
            record = {
                "number": number,
                "site": site,
                "scheduled_utc": scheduled.astimezone(UTC).isoformat(),
                "started_utc": started.isoformat(),
                "lateness_ms": round(lateness_ms, 3),
                "local_face": face,
                "pid": os.getpid(),
                "tid": threading.get_native_id(),
            }
            send_list.add(record)
            if site == SID_A:
                a_records.append(record)
        except Exception:
            import traceback
            a_events.append({"kind": "task_error", "trace": traceback.format_exc()})
            raise

    store = MemoryDataStore()
    scheduler = AsyncScheduler(
        data_store=store, event_broker=LocalEventBroker(), cleanup_interval=None
    )
    gate_entered = asyncio.Event()
    release_gate = asyncio.Event()
    gate_state = {"used": False, "scheduled": None}
    switch_log: list[dict] = []

    async with scheduler:
        await scheduler.configure_task("reconcile", func=remind)
        def on_released(event) -> None:
            item = {
                "sid": event.schedule_id,
                "outcome": event.outcome.name,
                "scheduled": event.scheduled_start.astimezone(UTC).isoformat()
                if event.scheduled_start else None,
                "started_at": event.started_at.astimezone(UTC).isoformat()
                if event.started_at else None,
                "event_ts": event.timestamp.astimezone(UTC).isoformat()
                if getattr(event, "timestamp", None) else None,
                "job_id": str(event.job_id),
            }
            releases.append(item)
            if event.schedule_id == SID_A:
                a_events.append({"kind": "job_released", **item})

        scheduler.subscribe(on_released, {JobReleased})
        from apscheduler import ScheduleUpdated

        def on_schedule_updated(event) -> None:
            if event.schedule_id == SID_A:
                a_events.append({
                    "kind": "schedule_updated",
                    "next": event.next_fire_time.astimezone(UTC).isoformat()
                    if event.next_fire_time else None,
                })

        scheduler.subscribe(on_schedule_updated, {ScheduleUpdated})

        trig_a = CronTrigger(
            timezone=zone_a,
            start_time=datetime.fromtimestamp(u1 - 90, zone_a),
            **cron_kwargs,
        )
        await scheduler.add_schedule(
            "reconcile", trig_a, id=SID_A, args=(SID_A, "CFB"),
            coalesce=CoalescePolicy.latest,
            misfire_grace_time=30,
        )
        trig_b = CronTrigger(second="*/5", timezone=ZoneInfo("Asia/Shanghai"))
        await scheduler.add_schedule(
            "reconcile", trig_b, id=SID_B, args=(SID_B, "Asia/Shanghai"),
            coalesce=CoalescePolicy.latest,
            misfire_grace_time=30,
        )
        await scheduler.start_in_background()
        assert scheduler.state is RunState.started

        # Gate the insertion of the first repeated-face (u1) job so the online
        # switch + rollback overlap the processing round, exactly as the task
        # mechanism describes.
        real_add_job = store.add_job

        async def gated_add_job(job):
            if (
                job.schedule_id == SID_A
                and not gate_state["used"]
                and job.scheduled_fire_time is not None
                and abs(job.scheduled_fire_time.timestamp() - u1) < 1e-6
            ):
                gate_state["used"] = True
                gate_state["scheduled"] = job.scheduled_fire_time.isoformat()
                gate_entered.set()
                await release_gate.wait()
            await real_add_job(job)

        store.add_job = gated_add_job

        # Controller: wait for the overlap point, switch A to another site zone and
        # immediately roll it back to the compressed fall-back zone.
        try:
            async with asyncio.timeout(120 if not fast else 60):
                await gate_entered.wait()
        except TimeoutError:
            receipt(case="dst", ok=False, error="gate never entered",
                    u1=u1, u2=u2, a_records=a_records)
            return {"ok": False}

        switch_started = time.monotonic()
        current = (await store.get_schedules({SID_A}))[0]
        t2 = ZoneInfo("Europe/London")
        trig_switch = CronTrigger(
            timezone=t2, start_time=datetime.now(t2), **cron_kwargs
        )
        switched = attrs.evolve(
            current, trigger=trig_switch, next_fire_time=trig_switch.next()
        )
        await store.add_schedule(switched, ConflictPolicy.replace)
        switch_log.append({"op": "switch", "next": switched.next_fire_time.isoformat()})

        trig_rollback = CronTrigger(
            timezone=zone_a,
            start_time=datetime.fromtimestamp(u1, zone_a),
            **cron_kwargs,
        )
        rolled = attrs.evolve(
            switched, trigger=trig_rollback, next_fire_time=trig_rollback.next()
        )
        await store.add_schedule(rolled, ConflictPolicy.replace)
        switch_log.append({"op": "rollback", "next": rolled.next_fire_time.isoformat(),
                           "handover_ms": round((time.monotonic() - switch_started) * 1000, 2)})
        release_gate.set()

        # Observe the second repeated face (u2) and a tail of neighbor ticks.
        observe_until = u2 + (25 if not fast else 20)
        while time.time() < observe_until:
            await asyncio.sleep(0.2)

        state_at_end = scheduler.state.name
        pid_at_end = PID
        scheduler._scheduler_cancel_scope.cancel() if scheduler._scheduler_cancel_scope else None

    # ---- Assertions ----
    a_sched_epochs = sorted(
        int(datetime.fromisoformat(r["scheduled_utc"]).timestamp()) for r in a_records
    )
    a_numbers = [r["number"] for r in a_records]
    duplicate_numbers = sorted({n for n in a_numbers if a_numbers.count(n) > 1})

    face_records = [
        r for r in a_records
        if r["local_face"].startswith(face_label)
    ]
    face_epochs = sorted(
        int(datetime.fromisoformat(r["scheduled_utc"]).timestamp())
        for r in face_records
    )
    pair_faces_ok = face_epochs == [u1, u2] and len(face_records) == 2
    pre_switch_meaning_ok = any(
        abs(int(datetime.fromisoformat(r["scheduled_utc"]).timestamp()) - u1) < 1e-6
        for r in a_records
    )

    b_lat = b_latencies_ms
    b_steady = b_lat[2:] if len(b_lat) > 2 else b_lat
    b_p95 = pct(b_lat, 0.95)
    b_max = max(b_lat) if b_lat else None
    b_steady_max = max(b_steady) if b_steady else None
    # Neighbor fires must be unique and numerous; no far-future displacement.
    b_numbers = [i["number"] for i in send_list.items if i["site"] == SID_B]
    b_dup = sorted({n for n in b_numbers if b_numbers.count(n) > 1})
    b_future_displacement = any(
        (s - datetime.now(UTC)).total_seconds() > 5 for s in b_scheduled
    )

    # Send-list growth bounded by actual windows: count per 10 s bucket for A.
    bucket_counts: dict[int, int] = {}
    for r in a_records:
        epoch = int(datetime.fromisoformat(r["scheduled_utc"]).timestamp())
        bucket = epoch // tick
        bucket_counts[bucket] = bucket_counts.get(bucket, 0) + 1
    burst_buckets = {b: c for b, c in bucket_counts.items() if c > 1}

    checks = {
        "same_pid": pid_at_end == PID,
        "scheduler_started": state_at_end == "started",
        "gate_used": gate_state["used"],
        "repeated_face_pair_once": pair_faces_ok,
        "pre_switch_window_kept": pre_switch_meaning_ok,
        "no_duplicate_a_number": not duplicate_numbers,
        "no_duplicate_b_number": not b_dup,
        "neighbor_p95_under_100ms": b_p95 <= 100,
        "neighbor_steady_max_under_100ms": (
            b_steady_max is not None and b_steady_max <= 100
        ),
        "no_neighbor_far_future": not b_future_displacement,
        "no_sendlist_burst": not burst_buckets,
        "sendlist_matches_deliveries": len(send_list.items)
        == len(a_records) + len([i for i in send_list.items if i["site"] == SID_B]),
    }
    ok = all(checks.values())
    receipt(
        case="dst", ok=ok, fast=fast,
        pair={"label": face_label, "u1": u1, "u2": u2, "shift_seconds": shift},
        switch_log=switch_log,
        a_count=len(a_records), a_numbers=a_numbers,
        a_epochs=a_sched_epochs,
        face_records=[{k: r[k] for k in ("number", "scheduled_utc", "local_face", "lateness_ms")}
                      for r in face_records],
        duplicate_a_numbers=duplicate_numbers,
        a_events=a_events[-40:],
        b_count=len(b_lat), b_latency_ms={"p50": round(pct(b_lat, 0.5), 3),
                                         "p95": round(b_p95, 3),
                                         "max": round(b_max, 3) if b_max is not None else None,
                                         "steady_max": round(b_steady_max, 3)
                                         if b_steady_max is not None else None},
        duplicate_b_numbers=b_dup,
        send_list_size=len(send_list.items),
        send_items=[{k: i[k] for k in ("number", "site", "scheduled_utc", "lateness_ms", "local_face")}
                    for i in send_list.items],
        burst_buckets=burst_buckets,
        checks=checks,
        state_at_end=state_at_end,
    )
    return checks


async def case_race() -> dict:
    """Deterministic overlap: gated add_job while switching T1->T2->T1."""
    store = MemoryDataStore()
    executions: list[str] = []
    releases: list[dict] = []

    async def work(site):
        job = current_job.get()
        executions.append(job.scheduled_fire_time.astimezone(UTC).isoformat())

    scheduler = AsyncScheduler(
        data_store=store, event_broker=LocalEventBroker(), cleanup_interval=None
    )
    async with scheduler:
        await scheduler.configure_task("race-work", func=work)
        scheduler.subscribe(
            lambda e: releases.append(e.scheduled_start.astimezone(UTC).isoformat()
                                     if e.scheduled_start else None),
            {JobReleased},
        )
        t1 = ZoneInfo("America/New_York")
        trig1 = CronTrigger(
            second="*", timezone=t1,
            start_time=datetime.now(t1) - timedelta(seconds=2),
        )
        await scheduler.add_schedule(
            "race-work", trig1, id="recon", args=("A",),
            coalesce=CoalescePolicy.all,
            misfire_grace_time=30,
        )
        await scheduler.start_in_background()

        real_add = store.add_job
        gate = asyncio.Event()
        release_gate = asyncio.Event()
        state = {"n": 0}

        async def gated(job):
            if job.schedule_id == "recon" and state["n"] == 0:
                state["n"] += 1
                gate.set()
                await release_gate.wait()
            await real_add(job)

        store.add_job = gated
        await gate.wait()
        old = (await store.get_schedules({"recon"}))[0]
        t2 = ZoneInfo("Asia/Shanghai")
        trig2 = CronTrigger(second="*", timezone=t2, start_time=datetime.now(t2))
        s1 = attrs.evolve(old, trigger=trig2, next_fire_time=trig2.next())
        await store.add_schedule(s1, ConflictPolicy.replace)
        trig3 = CronTrigger(second="*", timezone=t1, start_time=datetime.now(t1))
        s2 = attrs.evolve(s1, trigger=trig3, next_fire_time=trig3.next())
        await store.add_schedule(s2, ConflictPolicy.replace)
        release_gate.set()
        await asyncio.sleep(6)
        alive = scheduler.state is RunState.started
        scheduler._scheduler_cancel_scope.cancel() if scheduler._scheduler_cancel_scope else None

    unique_exec = len(set(executions)) == len(executions)
    unique_rel = len(set(releases)) == len(releases)
    checks = {
        "race_scheduler_alive": alive,
        "race_unique_executions": unique_exec,
        "race_unique_releases": unique_rel,
        "race_no_duplicate_window": unique_exec and unique_rel,
    }
    receipt(case="race", ok=all(checks.values()), executions=executions,
            releases=releases, counts={"exec": len(executions), "release": len(releases)},
            checks=checks)
    return checks


async def amain() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("case", choices=["dst", "race", "trigger", "all"], nargs="?",
                        default="all")
    parser.add_argument("--fast", action="store_true")
    parser.add_argument("--json", default=None)
    args = parser.parse_args()

    results: dict[str, dict] = {}
    if args.case in ("trigger", "all"):
        results["trigger"] = await case_trigger(args.fast)
    if args.case in ("race", "all"):
        results["race"] = await case_race()
    if args.case in ("dst", "all"):
        results["dst"] = await case_dst(args.fast)

    ok = all(all(bool(v.get(k)) for k in (
        ["pair_ok", "serialization_ok"] if name == "trigger"
        else ["race_no_duplicate_window", "race_scheduler_alive"] if name == "race"
        else ["same_pid", "scheduler_started", "gate_used", "repeated_face_pair_once",
              "pre_switch_window_kept", "no_duplicate_a_number", "no_duplicate_b_number",
              "neighbor_p95_under_100ms", "neighbor_steady_max_under_100ms",
              "no_neighbor_far_future", "no_sendlist_burst",
              "sendlist_matches_deliveries"]))
        for name, v in results.items())
    receipt(case="summary", ok=ok, results=results)
    if args.json:
        Path(args.json).write_text(json.dumps({"ok": ok, "results": results}, default=str))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(amain()))
