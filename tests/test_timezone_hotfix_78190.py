"""Regression coverage for online timezone changes around a DST repeated hour.

Covers the three root causes exercised by the job 78190 acceptance scenario:

* ``Job.original_scheduled_time`` must keep the true UTC instant of a fold=1
  (second occurrence) local clock face;
* data stores must not let a processing round's stale release overwrite a
  schedule that was replaced online (timezone switch / rollback);
* the scheduler keeps delivering each window once while a timezone replacement
  overlaps the processing of a due schedule.
"""

from __future__ import annotations

import asyncio
from contextlib import AsyncExitStack
from datetime import UTC, datetime, timedelta
from uuid import uuid4
from zoneinfo import ZoneInfo

import attrs
import pytest

from apscheduler import (
    AsyncScheduler,
    CoalescePolicy,
    ConflictPolicy,
    Job,
    JobReleased,
    RunState,
    Schedule,
)
from apscheduler._structures import ScheduleResult
from apscheduler.datastores.memory import MemoryDataStore
from apscheduler.eventbrokers.local import LocalEventBroker
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.date import DateTrigger

pytestmark = pytest.mark.anyio


@pytest.fixture
async def store(raw_datastore, local_broker, logger):
    async with AsyncExitStack() as exit_stack:
        await local_broker.start(exit_stack, logger)
        await raw_datastore.start(exit_stack, local_broker, logger)
        yield raw_datastore


def test_original_scheduled_time_preserves_repeated_fold() -> None:
    new_york = ZoneInfo("America/New_York")
    first_face = datetime(2026, 11, 1, 1, 30, tzinfo=new_york, fold=0)
    second_face = datetime(2026, 11, 1, 1, 30, tzinfo=new_york, fold=1)

    for fire_time in (first_face, second_face):
        job = Job(
            id=uuid4(),
            task_id="task1",
            executor="threadpool",
            scheduled_fire_time=fire_time,
        )
        original = job.original_scheduled_time
        assert original is not None
        assert original.fold == fire_time.fold
        assert original.timestamp() == fire_time.timestamp()

    jittered_fire = (
        second_face.astimezone(UTC) + timedelta(milliseconds=120)
    ).astimezone(new_york)
    job = Job(
        id=uuid4(),
        task_id="task1",
        executor="threadpool",
        scheduled_fire_time=jittered_fire,
        jitter=timedelta(milliseconds=120),
    )
    assert job.original_scheduled_time.timestamp() == second_face.timestamp()


async def test_release_guard_keeps_online_replaced_generation(store) -> None:
    now = datetime.now(UTC)
    trigger = DateTrigger(now - timedelta(seconds=1))
    schedule = Schedule(
        id="tz-guard-replaced",
        task_id="task1",
        job_executor="async",
        trigger=trigger,
    )
    schedule.next_fire_time = trigger.next()
    await store.add_schedule(schedule, ConflictPolicy.exception)

    acquired = await store.acquire_schedules(
        "guard-scheduler", timedelta(seconds=30), 10
    )
    guard = next(item for item in acquired if item.id == schedule.id)
    token = guard.next_fire_time

    # An online timezone replacement lands while the round is in flight.
    replacement_trigger = DateTrigger(now + timedelta(hours=2))
    replacement = attrs.evolve(
        guard,
        trigger=replacement_trigger,
        next_fire_time=replacement_trigger.next(),
    )
    await store.add_schedule(replacement, ConflictPolicy.replace)

    # The stale processing result must not overwrite the new generation.
    await store.release_schedules(
        "guard-scheduler",
        [
            ScheduleResult(
                schedule_id=schedule.id,
                task_id="task1",
                trigger=guard.trigger,
                last_fire_time=token,
                next_fire_time=now + timedelta(seconds=5),
                acquired_next_fire_time=token,
            )
        ],
    )

    current = (await store.get_schedules({schedule.id}))[0]
    assert current.acquired_by is None
    assert current.acquired_until is None
    assert (
        abs((current.next_fire_time - replacement.next_fire_time).total_seconds())
        < 1e-6
    )

    # A matching-token release on a normally acquired due schedule still commits.
    normal_trigger = DateTrigger(now - timedelta(milliseconds=500))
    normal = Schedule(
        id="tz-guard-normal",
        task_id="task1",
        job_executor="async",
        trigger=normal_trigger,
    )
    normal.next_fire_time = normal_trigger.next()
    await store.add_schedule(normal, ConflictPolicy.exception)
    acquired_normal = await store.acquire_schedules(
        "guard-scheduler", timedelta(seconds=30), 10
    )
    normal_acquired = next(item for item in acquired_normal if item.id == normal.id)
    normal_token = normal_acquired.next_fire_time
    advanced_trigger = DateTrigger(now + timedelta(hours=3))
    advanced_next = advanced_trigger.next()
    await store.release_schedules(
        "guard-scheduler",
        [
            ScheduleResult(
                schedule_id=normal.id,
                task_id="task1",
                trigger=advanced_trigger,
                last_fire_time=normal_token,
                next_fire_time=advanced_next,
                acquired_next_fire_time=normal_token,
            )
        ],
    )
    normal_current = (await store.get_schedules({normal.id}))[0]
    assert normal_current.acquired_by is None
    assert abs((normal_current.next_fire_time - advanced_next).total_seconds()) < 1e-6


async def test_scheduler_overlap_with_online_timezone_replace() -> None:
    store = MemoryDataStore()
    released: list[tuple[str, str, datetime | None]] = []
    executed: list[datetime] = []

    async def work(site: str) -> None:
        from apscheduler import current_job

        executed.append(current_job.get().scheduled_fire_time)

    scheduler = AsyncScheduler(
        data_store=store,
        event_broker=LocalEventBroker(),
        cleanup_interval=None,
    )
    async with scheduler:
        await scheduler.configure_task("tz-overlap-work", func=work)
        scheduler.subscribe(
            lambda event: released.append(
                (
                    event.schedule_id,
                    event.outcome.name,
                    event.scheduled_start,
                )
            ),
            {JobReleased},
        )

        trigger1 = CronTrigger(
            second="*",
            timezone=ZoneInfo("UTC"),
            start_time=datetime.now(UTC) - timedelta(seconds=2),
        )
        await scheduler.add_schedule(
            "tz-overlap-work",
            trigger1,
            id="recon",
            args=("A",),
            coalesce=CoalescePolicy.all,
            misfire_grace_time=30,
        )
        await scheduler.start_in_background()

        real_add_job = store.add_job
        gate_entered = asyncio.Event()
        release_gate = asyncio.Event()
        gated = {"used": False}

        async def gated_add_job(job) -> None:
            if job.schedule_id == "recon" and not gated["used"]:
                gated["used"] = True
                gate_entered.set()
                await release_gate.wait()
            await real_add_job(job)

        store.add_job = gated_add_job
        await asyncio.wait_for(gate_entered.wait(), timeout=5)

        old = (await store.get_schedules({"recon"}))[0]
        trigger_switch = CronTrigger(
            second="*",
            timezone=ZoneInfo("Asia/Shanghai"),
            start_time=datetime.now(ZoneInfo("Asia/Shanghai")),
        )
        switched = attrs.evolve(
            old,
            trigger=trigger_switch,
            next_fire_time=trigger_switch.next(),
        )
        await store.add_schedule(switched, ConflictPolicy.replace)

        trigger_rollback = CronTrigger(
            second="*",
            timezone=ZoneInfo("UTC"),
            start_time=datetime.now(UTC),
        )
        rolled_back = attrs.evolve(
            switched,
            trigger=trigger_rollback,
            next_fire_time=trigger_rollback.next(),
        )
        await store.add_schedule(rolled_back, ConflictPolicy.replace)
        release_gate.set()

        await asyncio.sleep(4)
        assert scheduler.state is RunState.started

        recon_releases = [
            item for item in released if item[0] == "recon" and item[2] is not None
        ]
        scheduled_instants = [item[2].timestamp() for item in recon_releases]
        assert len(scheduled_instants) == len(set(scheduled_instants))

        final_schedule = await scheduler.get_schedule("recon")
        assert isinstance(final_schedule.trigger.timezone, ZoneInfo)
        assert final_schedule.trigger.timezone.key == "UTC"
        scheduler._scheduler_cancel_scope.cancel()  # type: ignore[union-attr]
