from __future__ import annotations

import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime
from uuid import UUID

from apscheduler import JobOutcome

from .context import JobVersionPin


@dataclass(frozen=True, eq=False, slots=True)
class ArtifactRecord:
    """
    The authoritative record linking one delivered artifact to one real job.

    :var UUID job_id: ID of the APScheduler job that produced the artifact
    :var str task_id: ID of the report task the job belongs to
    :var str report_key: business key of the report (the "task number" in queries)
    :var str summary: summary rendered into the artifact; identical keys may legitimately
        carry different summaries across versions, but one job always maps to one record
    :var int generator_revision: revision of the generator that actually produced it
    :var str generator_label: label of that generator version
    :var str artifact_uri: where the artifact was written
    :var datetime created_at: record creation time
    """

    job_id: UUID
    task_id: str
    report_key: str
    summary: str
    generator_revision: int
    generator_label: str
    artifact_uri: str
    created_at: datetime = field(
        default_factory=lambda: datetime.now(UTC))


@dataclass(frozen=True, eq=False, slots=True)
class JobCompletion:
    """Outcome bookkeeping for a job, including jobs that never produced an artifact."""

    job_id: UUID
    task_id: str
    outcome: JobOutcome
    generator_revision: int
    generator_label: str
    finished_at: datetime


class ArtifactRegistry:
    """
    Thread safe, append-only record of delivered artifacts and job completions.

    Every write is keyed by the real APScheduler job ID, which makes the
    "artifact <-> actual task record" correspondence explicit and prevents two
    different jobs from sharing one record or one job registering twice.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._artifacts: dict[UUID, ArtifactRecord] = {}
        self._completions: dict[UUID, JobCompletion] = {}

    def record_artifact(
        self,
        *,
        job_id: UUID,
        task_id: str,
        pin: JobVersionPin,
        report_key: str,
        summary: str,
        artifact_uri: str,
    ) -> ArtifactRecord:
        record = ArtifactRecord(
            job_id=job_id,
            task_id=task_id,
            report_key=report_key,
            summary=summary,
            generator_revision=pin.revision,
            generator_label=pin.label,
            artifact_uri=artifact_uri,
        )
        with self._lock:
            if job_id in self._artifacts:
                raise RuntimeError(
                    f"artifact for job {job_id} has already been recorded"
                )

            self._artifacts[job_id] = record

        return record

    def record_completion(
        self,
        *,
        job_id: UUID,
        task_id: str,
        pin: JobVersionPin,
        outcome: JobOutcome,
    ) -> JobCompletion:
        completion = JobCompletion(
            job_id=job_id,
            task_id=task_id,
            outcome=outcome,
            generator_revision=pin.revision,
            generator_label=pin.label,
            finished_at=datetime.now(UTC),
        )
        with self._lock:
            if job_id in self._completions:
                raise RuntimeError(
                    f"completion for job {job_id} has already been recorded"
                )

            self._completions[job_id] = completion

        return completion

    def get_artifact(self, job_id: UUID) -> ArtifactRecord | None:
        with self._lock:
            return self._artifacts.get(job_id)

    def list_artifacts(self, *, report_key: str | None = None) -> list[ArtifactRecord]:
        with self._lock:
            records = list(self._artifacts.values())

        if report_key is not None:
            records = [
                record for record in records if record.report_key == report_key
            ]

        return sorted(records, key=lambda record: record.created_at)

    def list_completions(self) -> list[JobCompletion]:
        with self._lock:
            return sorted(
                self._completions.values(), key=lambda item: item.finished_at
            )

    def __len__(self) -> int:
        with self._lock:
            return len(self._artifacts)
