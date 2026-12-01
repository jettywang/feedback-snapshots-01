from __future__ import annotations

import csv
import os
import pathlib
import typing as _t
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from pip._internal.models.candidate import InstallationCandidate
from pip._internal.models.link import Link
from pip._internal.utils.urls import url_to_path

from ..exceptions import UnapprovedSourceError

#: Stage at which a candidate is considered for version selection.
STAGE_RESOLUTION = "resolution"
#: Stage at which a candidate is considered for lock file hashes.
STAGE_HASH = "hash"
#: Stage at which a file is opened to read evidence (e.g. to compute a hash).
STAGE_EVIDENCE = "evidence"

#: The candidate was admitted for the stage and used by the resolver.
DISPOSITION_USED = "used"
#: The candidate was admitted for the stage and read to produce a digest.
DISPOSITION_SUMMARIZED = "summarized"
#: The candidate was rejected because its origin is not an allowed source.
DISPOSITION_EXCLUDED = "excluded"


@dataclass(frozen=True)
class AuditRecord:
    """A single row of the candidate source audit table."""

    package: str
    version: str
    link: str
    source: str
    stage: str
    disposition: str
    detail: str


def _link_local_path(link: Link) -> pathlib.Path | None:
    """Return the local filesystem path of a ``file://`` link, else ``None``."""
    if not link.is_file:
        return None
    return pathlib.Path(url_to_path(link.url_without_fragment)).resolve()


class SourcePolicy:
    """
    Policy that admits artifacts only when they originate from an explicitly
    allowed local directory (an approved offline wheelhouse).

    When no allowed sources are configured the policy is disabled and pip-tools
    keeps its default behavior of considering every reachable candidate.
    """

    def __init__(self, allowed_sources: Iterable[str | os.PathLike[str]] = ()):
        self._allowed_paths: tuple[pathlib.Path, ...] = tuple(
            pathlib.Path(source).expanduser().resolve() for source in allowed_sources
        )
        self._records: dict[tuple[str, str, str, str], AuditRecord] = {}

    @property
    def enabled(self) -> bool:
        return bool(self._allowed_paths)

    @property
    def allowed_paths(self) -> tuple[pathlib.Path, ...]:
        return self._allowed_paths

    @staticmethod
    def _remote_origin(link: Link) -> str:
        origin = link.netloc
        return f"{link.scheme}://{origin}" if origin else link.scheme

    def _allowed_root_for(self, path: pathlib.Path) -> pathlib.Path | None:
        for root in self._allowed_paths:
            if path == root or root in path.parents:
                return root
        return None

    def classify(self, link: Link) -> tuple[bool, str]:
        """
        Classify ``link`` against the allowed sources.

        Returns a ``(allowed, detail)`` pair. ``detail`` names the approving
        source when allowed, otherwise it explains why the origin cannot be
        confirmed.
        """
        if not self.enabled:
            return True, "source policy disabled"

        path = _link_local_path(link)
        if path is None:
            return False, f"not a local file artifact: {self._remote_origin(link)}"

        root = self._allowed_root_for(path)
        if root is None:
            return False, "no allowed source contains the artifact"
        return True, str(root)

    def check_link(self, link: Link, stage: str) -> bool:
        """
        Verify that ``link`` may be read at ``stage`` and record the verdict.

        Raises :class:`UnapprovedSourceError` when the origin cannot be
        confirmed against an allowed source.
        """
        allowed, detail = self.classify(link)
        disposition = DISPOSITION_SUMMARIZED if allowed else DISPOSITION_EXCLUDED
        self._record(link=link, stage=stage, disposition=disposition, detail=detail)
        if not allowed:
            raise UnapprovedSourceError(
                f"Artifact {link.show_url} cannot be read at the {stage} stage: "
                f"{detail}. Allowed sources: "
                f"{', '.join(str(path) for path in self._allowed_paths) or '(none)'}"
            )
        return True

    def _record(
        self,
        *,
        link: Link,
        stage: str,
        disposition: str,
        detail: str,
        package: str | None = None,
        version: str | None = None,
    ) -> None:
        path = _link_local_path(link)
        if path is not None:
            resolved_link = path.as_uri()
            source = str(path.parent)
        else:
            resolved_link = link.url_without_fragment
            source = self._remote_origin(link)

        existing = self._records.get((resolved_link, stage))
        if package is None or version is None:
            # Borrow identity from any stage that already recorded this same
            # artifact (typically the resolution stage).
            for (record_link, _stage), record in self._records.items():
                if record_link == resolved_link and record.version:
                    package = package or record.package
                    version = version or record.version
                    break
        if package is None:
            package = existing.package if existing else (
                link.filename or resolved_link
            )
        if version is None:
            version = existing.version if existing else ""

        # Records are keyed by artifact link and stage so repeated checks of the
        # same file (e.g. resolution and hashing) collapse into one row.
        self._records[(resolved_link, stage)] = AuditRecord(
            package=package,
            version=version,
            link=resolved_link,
            source=source,
            stage=stage,
            disposition=disposition,
            detail=detail,
        )

    def audit_records(self) -> list[AuditRecord]:
        """Return the recorded audit rows, ordered for stable output."""
        return sorted(
            self._records.values(),
            key=lambda record: (
                record.package,
                record.version,
                record.stage,
                record.link,
            ),
        )

    def filter_candidates(
        self, candidates: Sequence[InstallationCandidate], stage: str = STAGE_RESOLUTION
    ) -> list[InstallationCandidate]:
        """
        Return the candidates admitted for resolution, recording every
        candidate as used (eligible for selection) or excluded.
        """
        if not self.enabled:
            return list(candidates)

        admitted: list[InstallationCandidate] = []
        for candidate in candidates:
            allowed, detail = self.classify(candidate.link)
            self._record(
                link=candidate.link,
                stage=stage,
                disposition=DISPOSITION_USED if allowed else DISPOSITION_EXCLUDED,
                detail=detail,
                package=candidate.name,
                version=str(candidate.version),
            )
            if allowed:
                admitted.append(candidate)
        return admitted

    def install_on_finder(self, finder: _t.Any) -> None:
        """
        Wrap ``finder.find_all_candidates`` so every consumer -- including
        pip's native resolver -- only sees candidates from allowed sources.
        """
        if not self.enabled:
            return

        original_find_all_candidates = finder.find_all_candidates

        def find_all_candidates(project_name: str) -> list[InstallationCandidate]:
            candidates = original_find_all_candidates(project_name)
            return self.filter_candidates(candidates, stage=STAGE_RESOLUTION)

        finder.find_all_candidates = find_all_candidates  # type: ignore[method-assign]
        finder._piptools_source_policy = self  # type: ignore[attr-defined]
        # The finder memoizes candidates; drop any entries collected before the
        # policy was installed so they cannot bypass the filter.
        finder._all_candidates.clear()
        finder._best_candidates.clear()

    def write_audit_csv(self, file_obj: _t.TextIO) -> None:
        """Write the audit table to ``file_obj`` in CSV format."""
        writer = csv.writer(file_obj)
        writer.writerow(
            (
                "package",
                "version",
                "stage",
                "disposition",
                "source",
                "link",
                "detail",
            )
        )
        for record in self.audit_records():
            writer.writerow(
                (
                    record.package,
                    record.version,
                    record.stage,
                    record.disposition,
                    record.source,
                    record.link,
                    record.detail,
                )
            )
