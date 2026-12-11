"""
End-to-end demonstration of the mixed-version report incident and its fix.

Scenario (mirrors the on-call report):

1. The new generator version is effective. A slow report is accepted and starts.
2. While that job is still running, on-call rolls the effective version back to the
   stable one.
3. More reports are accepted afterwards, and a recurring schedule also fires.

Run with the source checkout on ``PYTHONPATH``::

    PYTHONPATH=src python examples/report_service_demo.py
"""

from __future__ import annotations

import threading
import time
from datetime import UTC, datetime, timedelta

from apscheduler import Scheduler
from apscheduler.datastores.memory import MemoryDataStore
from apscheduler.triggers.date import DateTrigger

from report_service import ReportService
from report_service.generators import new_generator, stable_generator

SLOW_STARTED = threading.Event()


def slow_new_generator(report_key: str, settings: dict) -> dict:
    SLOW_STARTED.set()
    time.sleep(1.2)
    return new_generator(report_key, settings)


def main() -> None:
    scheduler = Scheduler(MemoryDataStore())
    scheduler.start_in_background()
    service = ReportService(scheduler)

    service.register_version(
        "stable", stable_generator, settings={"summary_prefix": "stable"}
    )
    service.register_version(
        "new",
        slow_new_generator,
        settings={"summary_prefix": "new", "detail_level": "deep"},
    )
    service.start()

    # Phase 1: new version effective, accept and start the slow report.
    service.activate_version("new")
    SLOW_STARTED.clear()
    slow_job = service.submit_report("INC-100", result_expiration_time=3600)
    SLOW_STARTED.wait(5)
    print(f"slow job {slow_job} started on: {service.versions.effective.label}")

    # Phase 2: on-call rollback while the slow job is still in flight.
    service.activate_version("stable")
    print(f"effective version rolled back to: {service.versions.effective.label}")

    later_job = service.submit_report("INC-101", result_expiration_time=3600)

    # A schedule stamped before the rollback keeps its own pin when it fires.
    fire_at = datetime.now(UTC) + timedelta(milliseconds=800)
    service.add_schedule("INC-102", DateTrigger(fire_at), schedule_id="daily-102")

    # Wait for every delivery.
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and len(service.registry) < 3:
        time.sleep(0.05)

    print("\nDelivered artifacts (one record per real job):")
    for record in service.registry.list_artifacts():
        print(
            f"  job={record.job_id} key={record.report_key} "
            f"version={record.generator_label}(rev {record.generator_revision}) "
            f"summary={record.summary!r}"
        )

    slow = service.registry.get_artifact(slow_job)
    later = service.registry.get_artifact(later_job)
    assert slow.generator_label == "new", "slow job must keep the version it started on"
    assert later.generator_label == "stable", "new jobs follow the rolled-back version"
    print("\nAssertion: the in-flight slow job was NOT relabelled by the rollback.")
    scheduler.stop()


if __name__ == "__main__":
    main()
