from __future__ import annotations

import threading
import time
from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest

from apscheduler import JobOutcome, Scheduler
from apscheduler.datastores.memory import MemoryDataStore
from apscheduler.triggers.date import DateTrigger

from report_service import ArtifactRegistry, ReportService, VersionRegistry
from report_service.context import METADATA_REVISION
from report_service.generators import new_generator, slow_generator, stable_generator

STARTED = threading.Event()


def slow_on_new(report_key, settings):
    STARTED.set()
    time.sleep(0.8)
    return new_generator(report_key, settings)


def failing_generator(report_key, settings):
    raise RuntimeError("boom")


PENDING_GATE = threading.Event()
BLOCKER_ENTERED = threading.Event()


def gated_v1(report_key, settings):
    if report_key == "BLOCK":
        BLOCKER_ENTERED.set()
    PENDING_GATE.wait(5)
    return {"summary": f"v1 {report_key}"}


def fast_v2(report_key, settings):
    return {"summary": f"v2 {report_key}"}


@pytest.fixture
def scheduler():
    scheduler = Scheduler(MemoryDataStore())
    scheduler.start_in_background()
    yield scheduler
    scheduler.stop()


def wait_for_artifacts(registry: ArtifactRegistry, count: int, timeout: float = 10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if len(registry) >= count:
            return
        time.sleep(0.02)

    raise AssertionError(f"timed out waiting for {count} artifacts, got {len(registry)}")


def wait_for_completion(registry: ArtifactRegistry, job_id: UUID, timeout: float = 10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for completion in registry.list_completions():
            if completion.job_id == job_id:
                return completion
        time.sleep(0.02)

    raise AssertionError(f"job {job_id} never recorded a completion")


def test_each_job_runs_its_pinned_version_after_rollback(scheduler):
    registry = ArtifactRegistry()
    service = ReportService(scheduler, registry=registry)
    service.register_version(
        "stable", stable_generator, settings={"summary_prefix": "stable"}
    )
    new_version = service.register_version(
        "new",
        slow_on_new,
        settings={"summary_prefix": "new", "detail_level": "deep"},
    )
    service.start()

    # Phase 1: the new version is effective. A slow job accepted here must keep using
    # the new settings even after the operator rolls back while it is still running.
    service.activate_version("new")
    STARTED.clear()
    slow_revision = new_version.revision
    slow_job = service.submit_report(
        "TASK-1", result_expiration_time=3600
    )

    # The pin is materialised on the queued job immediately.
    queued = next(job for job in scheduler.get_jobs() if job.id == slow_job)
    assert queued.metadata[METADATA_REVISION] == slow_revision
    assert STARTED.wait(5)

    # Phase 2: on-call rolls back to the stable version while the slow job is in flight.
    service.activate_version("stable")
    stable_revision = service.versions.effective.revision
    assert stable_revision != slow_revision

    # A job accepted after rollback is pinned to the stable version.
    later_job = service.submit_report(
        "TASK-2", result_expiration_time=3600
    )
    later_queued = next(job for job in scheduler.get_jobs() if job.id == later_job)
    assert later_queued.metadata[METADATA_REVISION] == stable_revision

    wait_for_artifacts(registry, 2)
    slow_record = registry.get_artifact(slow_job)
    later_record = registry.get_artifact(later_job)

    # The slow job is labelled and rendered as the new version it started on.
    assert slow_record.generator_revision == slow_revision
    assert slow_record.generator_label == "new"
    assert "enhanced TASK-1" in slow_record.summary

    # The later job is delivered as the effective stable version.
    assert later_record.generator_revision == stable_revision
    assert later_record.generator_label == "stable"
    assert later_record.summary == "stable report for TASK-2"

    # Every artifact maps to exactly one real job ID.
    job_ids = [record.job_id for record in registry.list_artifacts()]
    assert len(job_ids) == len(set(job_ids))


def test_running_job_keeps_settings_when_shared_settings_change(scheduler):
    registry = ArtifactRegistry()
    service = ReportService(scheduler, registry=registry)
    v1 = service.register_version(
        "v1", slow_generator, settings={"summary_prefix": "v1", "hold_seconds": 0.8}
    )
    service.start()

    job_id = service.submit_report("TASK-3", result_expiration_time=3600)
    time.sleep(0.1)

    # Re-registration changes the effective shared settings while the job is running.
    service.register_version(
        "v2", stable_generator, settings={"summary_prefix": "MUTATED"}
    )
    service.activate_version("v2")

    wait_for_artifacts(registry, 1)
    record = registry.get_artifact(job_id)
    assert record.generator_revision == v1.revision
    assert record.generator_label == "v1"

    result = scheduler.get_job_result(job_id)
    assert result.outcome is JobOutcome.success
    assert result.return_value["label"] == "v1"
    assert result.return_value["summary"] == "slow report for TASK-3"


def test_scheduled_jobs_freeze_effective_version_per_spawn(scheduler):
    registry = ArtifactRegistry()
    versions = VersionRegistry()
    service = ReportService(scheduler, registry=registry, versions=versions)
    service.register_version("stable", stable_generator, settings={"summary_prefix": "s"})
    service.register_version("new", new_generator, settings={"summary_prefix": "n"})
    service.activate_version("stable")
    service.start()

    fire_at = datetime.now(UTC) + timedelta(milliseconds=1000)
    schedule_id = service.add_schedule(
        "TASK-4", DateTrigger(fire_at), schedule_id="daily-4"
    )
    schedule = scheduler.get_schedule(schedule_id)
    assert schedule.metadata[METADATA_REVISION] == versions.effective.revision

    # Switch versions before the schedule fires; already stamped schedules keep
    # spawning jobs on their pinned revision.
    service.activate_version("new")
    wait_for_artifacts(registry, 1)

    record = registry.list_artifacts()[0]
    assert record.generator_label == "stable"
    assert record.report_key == "TASK-4"
    assert record.job_id  # linked to a concrete job record


def test_failed_job_is_recorded_without_artifact(scheduler):
    registry = ArtifactRegistry()
    service = ReportService(scheduler, registry=registry)
    version = service.register_version("stable", failing_generator)
    service.start()

    job_id = service.submit_report("TASK-5", result_expiration_time=3600)
    completion = wait_for_completion(registry, job_id)
    assert completion.outcome is JobOutcome.error
    assert completion.generator_revision == version.revision
    assert registry.get_artifact(job_id) is None
    result = scheduler.get_job_result(job_id)
    assert result.outcome is JobOutcome.error


def test_same_task_number_keeps_distinct_job_backed_records(scheduler):
    registry = ArtifactRegistry()
    service = ReportService(scheduler, registry=registry)
    service.register_version(
        "stable", stable_generator, settings={"summary_prefix": "old"}
    )
    service.register_version("new", new_generator, settings={"summary_prefix": "new"})
    service.start()

    service.activate_version("stable")
    first = service.submit_report("DUP-9", result_expiration_time=3600)
    service.activate_version("new")
    second = service.submit_report("DUP-9", result_expiration_time=3600)

    wait_for_artifacts(registry, 2)
    records = registry.list_artifacts(report_key="DUP-9")
    assert {record.job_id for record in records} == {first, second}
    assert len({record.summary for record in records}) == 2
    assert all(
        record.task_id == "report_service:generate_report" for record in records
    )


def test_pending_job_keeps_pin_when_version_switches_before_it_runs():
    from apscheduler.executors.thread import ThreadPoolJobExecutor

    # A one-worker executor serialises the two reports: the second cannot start until
    # the first releases the worker, so it is genuinely pending across the switch.
    scheduler = Scheduler(
        MemoryDataStore(),
        job_executors={
            "threadpool": ThreadPoolJobExecutor(max_workers=40),
            "single": ThreadPoolJobExecutor(max_workers=1),
        },
    )
    scheduler.start_in_background()
    try:
        registry = ArtifactRegistry()
        service = ReportService(scheduler, registry=registry)
        PENDING_GATE.clear()
        BLOCKER_ENTERED.clear()
        v1 = service.register_version("v1", gated_v1)
        service.register_version("v2", fast_v2, activate=False)
        service.activate_version("v1")
        service.start()

        blocker = service.submit_report(
            "BLOCK", job_executor="single", result_expiration_time=3600
        )
        pending = service.submit_report(
            "PENDING", job_executor="single", result_expiration_time=3600
        )

        # The pin is fixed at acceptance regardless of when the job actually starts.
        pending_job = next(
            job for job in scheduler.get_jobs() if job.id == pending
        )
        assert pending_job.metadata[METADATA_REVISION] == v1.revision

        # Only switch once the blocker is running; the pending job is still queued.
        assert BLOCKER_ENTERED.wait(5)
        service.activate_version("v2")
        PENDING_GATE.set()

        wait_for_artifacts(registry, 2)
        pending_record = registry.get_artifact(pending)
        assert pending_record.generator_revision == v1.revision
        assert pending_record.summary == "v1 PENDING"
        assert registry.get_artifact(blocker).generator_revision == v1.revision
    finally:
        PENDING_GATE.set()
        scheduler.stop()


def test_concurrent_jobs_keep_one_to_one_artifact_correspondence(scheduler):
    registry = ArtifactRegistry()
    service = ReportService(scheduler, registry=registry)
    service.register_version(
        "stable", stable_generator, settings={"summary_prefix": "s"}
    )
    service.register_version("new", new_generator, settings={"summary_prefix": "n"})
    service.start()

    job_ids = []
    for i in range(20):
        service.activate_version("stable" if i % 2 == 0 else "new")
        job_ids.append(
            service.submit_report(f"BULK-{i % 5}", result_expiration_time=3600)
        )

    wait_for_artifacts(registry, 20)
    records = registry.list_artifacts()
    assert len(records) == 20
    assert {record.job_id for record in records} == set(job_ids)
    assert all(
        record.artifact_uri.endswith(f"-{record.generator_label}.txt")
        for record in records
    )
    # Each even-indexed (stable) vs odd (new) job kept its own label despite interleaving.
    by_job = {record.job_id: record for record in records}
    for index, job_id in enumerate(job_ids):
        assert by_job[job_id].generator_label == (
            "stable" if index % 2 == 0 else "new"
        )
