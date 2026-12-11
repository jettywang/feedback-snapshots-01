from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from apscheduler import current_job

if TYPE_CHECKING:
    from .versions import GeneratorVersion

METADATA_REVISION = "report_generator_revision"
METADATA_LABEL = "report_generator_label"
METADATA_SETTINGS = "report_generator_settings"


@dataclass(frozen=True, slots=True)
class JobVersionPin:
    """
    The generator version and settings frozen onto a job at acceptance time.

    The pin travels inside the APScheduler job metadata, so it survives job queueing,
    worker hand-off and any later switch of the registry's effective version.
    """

    revision: int
    label: str
    settings: dict[str, Any]

    @classmethod
    def from_version(cls, version: GeneratorVersion[Any]) -> JobVersionPin:
        return cls(
            revision=version.revision,
            label=version.label,
            settings=dict(version.settings),
        )

    def to_metadata(self) -> dict[str, Any]:
        return {
            METADATA_REVISION: self.revision,
            METADATA_LABEL: self.label,
            METADATA_SETTINGS: self.settings,
        }

    @classmethod
    def from_metadata(cls, metadata: dict[str, Any]) -> JobVersionPin:
        try:
            return cls(
                revision=metadata[METADATA_REVISION],
                label=metadata[METADATA_LABEL],
                settings=dict(metadata[METADATA_SETTINGS]),
            )
        except KeyError as exc:
            raise RuntimeError(
                "job is missing its generator version pin; report jobs must be "
                "submitted through ReportService"
            ) from exc


def current_pin() -> JobVersionPin:
    """
    Return the version pin of the job currently executing on this thread.

    Generator callables use this instead of reading any process-wide "current
    settings" object: a long running job therefore keeps using the settings it was
    accepted with even when an operator rolls the effective version back meanwhile.
    """
    return JobVersionPin.from_metadata(dict(current_job.get().metadata))


def current_settings() -> dict[str, Any]:
    """Return the immutable settings snapshot pinned to the running job."""
    return current_pin().settings
