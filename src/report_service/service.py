from __future__ import annotations

import threading
from collections.abc import Callable
from datetime import timedelta
from typing import Any
from uuid import UUID

from apscheduler import JobOutcome, Scheduler

from .context import JobVersionPin
from .registry import ArtifactRegistry
from .versions import GeneratorVersion, VersionRegistry

REPORT_TASK_ID = "report_service:generate_report"

#: Process-level lookup of active services, keyed by scheduler identity. A module level
#: registry is required (rather than thread-local state) because APScheduler runs task
#: callables on worker threads that never saw :meth:`ReportService.start`.
_ACTIVE_SERVICES: dict[str, ReportService] = {}
_SERVICES_LOCK = threading.Lock()


class ReportService:
    """
    Coordinates synchronous report generation inside one APScheduler process.

    Design points addressing the mixed-version incident:

    * New work (scheduled or ad-hoc) is pinned to the *effective* generator version at
      acceptance time. The pin (revision, label and a private settings snapshot) is
      stored in the job metadata and never changes afterwards.
    * Already running jobs keep their pin, so rolling the effective version back does
      not relabel a slow job that started on the new version, and it never reads shared
      settings that changed after it was accepted.
    * Every delivery and every completion is written to an :class:`ArtifactRegistry`
      keyed by the real job ID, keeping artifacts and task records in one-to-one
      correspondence.
    """

    def __init__(
        self,
        scheduler: Scheduler,
        *,
        registry: ArtifactRegistry | None = None,
        versions: VersionRegistry | None = None,
        write_artifact: Callable[[UUID, str, str, str], str] | None = None,
    ) -> None:
        self._scheduler = scheduler
        self.registry = (
            registry if registry is not None else ArtifactRegistry()
        )
        self.versions = versions if versions is not None else VersionRegistry()
        self._write_artifact = (
            write_artifact
            if write_artifact is not None
            else _default_write_artifact
        )
        self._started = False
        self._start_lock = threading.Lock()

    # -- version management -------------------------------------------------

    def register_version(
        self,
        label: str,
        generator: Callable[..., dict[str, Any]],
        *,
        settings: dict[str, Any] | None = None,
        activate: bool = True,
    ) -> GeneratorVersion[Any]:
        return self.versions.register(
            label, generator, settings=settings, activate=activate
        )

    def activate_version(self, label_or_revision: str | int) -> GeneratorVersion[Any]:
        return self.versions.activate(label_or_revision)

    # -- lifecycle ----------------------------------------------------------

    def start(self) -> None:
        """Configure the shared task and publish the service for worker threads."""
        with _SERVICES_LOCK:
            identity = self._scheduler.identity
            if identity in _ACTIVE_SERVICES and _ACTIVE_SERVICES[identity] is not self:
                raise RuntimeError(
                    f"another ReportService is already active on scheduler {identity!r}"
                )

            self._scheduler.configure_task(
                REPORT_TASK_ID,
                func=run_report_job,
                max_running_jobs=None,
            )
            _ACTIVE_SERVICES[identity] = self
            self._started = True

    def stop(self) -> None:
        with _SERVICES_LOCK:
            if not self._started:
                return

            _ACTIVE_SERVICES.pop(self._scheduler.identity, None)
            self._started = False

    def __enter__(self) -> ReportService:
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop()

    # -- job acceptance -----------------------------------------------------

    def _pin_metadata(self) -> dict[str, Any]:
        return JobVersionPin.from_version(self.versions.effective).to_metadata()

    def submit_report(
        self,
        report_key: str,
        *,
        job_executor: str | None = None,
        result_expiration_time: float | timedelta = 0,
    ) -> UUID:
        """Accept an ad-hoc report job pinned to the currently effective version."""
        kwargs: dict[str, Any] = {
            "metadata": self._pin_metadata(),
            "result_expiration_time": result_expiration_time,
        }
        if job_executor is not None:
            kwargs["job_executor"] = job_executor

        return self._scheduler.add_job(
            REPORT_TASK_ID,
            args=[report_key],
            **kwargs,
        )

    def add_schedule(
        self,
        report_key: str,
        trigger: Any,
        *,
        schedule_id: str | None = None,
        **kwargs: Any,
    ) -> str:
        """
        Add a recurring report schedule.

        The effective version is stamped into the schedule metadata; APScheduler copies
        it into every job it spawns, so each job carries its own immutable pin.
        """
        metadata = kwargs.pop("metadata", None)
        if metadata is None:
            metadata = {}
        metadata.update(self._pin_metadata())
        return self._scheduler.add_schedule(
            REPORT_TASK_ID,
            trigger,
            id=schedule_id,
            args=[report_key],
            metadata=metadata,
            **kwargs,
        )


def _default_write_artifact(
    job_id: UUID, report_key: str, label: str, summary: str
) -> str:
    return f"artifacts/{report_key}/{job_id}-{label}.txt"


def _service_for_scheduler(identity: str) -> ReportService:
    with _SERVICES_LOCK:
        try:
            return _ACTIVE_SERVICES[identity]
        except KeyError:
            raise RuntimeError(
                "report task ran without an active ReportService; call "
                "ReportService.start() before submitting jobs"
            ) from None


def run_report_job(report_key: str) -> dict[str, Any]:
    """
    APScheduler task entry point.

    The generator and settings are resolved from the running job's pin rather than from
    any process-wide mutable state, so concurrent jobs on different versions each
    behave exactly as the version they were accepted on. Completion bookkeeping happens
    here, on the worker thread, while the pin is still directly available.
    """
    from apscheduler import current_job, current_scheduler

    job = current_job.get()
    scheduler = current_scheduler.get()
    if scheduler is None:
        raise RuntimeError("report task ran outside of a scheduler context")

    service = _service_for_scheduler(scheduler.identity)
    pin = JobVersionPin.from_metadata(dict(job.metadata))
    try:
        version = service.versions.resolve(pin.revision)
        payload = version.generator(report_key, pin.settings)
        summary = str(payload["summary"])
        artifact_uri = service._write_artifact(job.id, report_key, pin.label, summary)
        service.registry.record_artifact(
            job_id=job.id,
            task_id=REPORT_TASK_ID,
            pin=pin,
            report_key=report_key,
            summary=summary,
            artifact_uri=artifact_uri,
        )
    except BaseException:
        service.registry.record_completion(
            job_id=job.id,
            task_id=REPORT_TASK_ID,
            pin=pin,
            outcome=JobOutcome.error,
        )
        raise

    service.registry.record_completion(
        job_id=job.id,
        task_id=REPORT_TASK_ID,
        pin=pin,
        outcome=JobOutcome.success,
    )
    return {
        "job_id": str(job.id),
        "report_key": report_key,
        "revision": pin.revision,
        "label": pin.label,
        "summary": summary,
        "artifact_uri": artifact_uri,
    }
