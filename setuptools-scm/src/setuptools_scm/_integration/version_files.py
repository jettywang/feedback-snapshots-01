"""Build-scoped records for version-file generation and delivery.

A version file can be produced by several entry points of the *same* build,
and each one owns a different destination:

* the inference / ``finalize_distribution_options`` phase writes the file
  into the source tree -- the historical home of the legacy ``write_to``
  option and of ``version_file`` when ``write_to_source`` is enabled;
* the custom ``build_py`` command writes it into the command's build
  library (a staging directory): ordinary wheels package it from there, and
  strict editable builds link it into the persistent ``__editable__``
  auxiliary directory;
* packaging reconciliation confirms that a staged record was actually
  delivered into a wheel or an editable auxiliary tree.

The ledger is attached to the :class:`~setuptools.Distribution` of one build
and therefore keeps the ownership of every write scoped to that build's
target and phase.  Recording is observational only: it never changes the
path, template or timing of a write.

Set ``SETUPTOOLS_SCM_VERSION_FILE_RECORD`` to a JSON path to mirror the
ledger of a (subprocess-driven) build to disk.  The sink is refreshed after
every record, so a build that fails after staging the file still leaves the
``written`` record behind.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import zipfile

from dataclasses import asdict
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING
from typing import Any
from typing import Sequence

if TYPE_CHECKING:
    from setuptools import Distribution

log = logging.getLogger(__name__)

RECORD_SINK_ENV = "SETUPTOOLS_SCM_VERSION_FILE_RECORD"

# Build phases at which a version file is generated.
PHASE_INFERENCE = "inference"
PHASE_BUILD_PY = "build_py"

# Where the bytes of a record live at generation time.
DEST_SOURCE_TREE = "source-tree"
DEST_BUILD_LIB = "build-lib"

# Lifecycle states of a record.
STATUS_WRITTEN = "written"
STATUS_DELIVERED = "delivered"
STATUS_SKIPPED = "skipped"
STATUS_WRITE_FAILED = "write-failed"

# How a staged record reached an artifact.
DELIVERY_WHEEL = "wheel"
DELIVERY_EDITABLE_AUX = "editable-aux"
DELIVERY_EDITABLE_WHEEL = "editable-wheel"

_LEDGER_ATTR = "_setuptools_scm_version_file_ledger"


def sha256_file(path: Path) -> str:
    """Return the SHA-256 hex digest of ``path``."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def posix_relative(path: str) -> str:
    """Normalize a relative path to the forward-slash form used in archives."""
    return Path(path).as_posix()


@dataclass
class VersionFileRecord:
    """One version-file generation event in a single build."""

    sequence: int
    record_id: str
    config_entry: str
    """Configuration key that requested the file: ``write_to`` or ``version_file``."""

    phase: str
    """Build phase that produced the write: ``inference`` or ``build_py``."""

    destination: str
    """Destination ownership of the write: ``source-tree`` or ``build-lib``."""

    build_target: str
    """Packaging target detected for the build (``wheel``, ``editable-strict``, ...)."""

    requested_path: str
    """Path exactly as configured."""

    resolved_path: str
    """Absolute path the write was resolved to."""

    version: str
    """Version rendered into the file."""

    status: str = STATUS_WRITTEN
    relative_path: str | None = None
    """Archive-relative candidate (package path with forward slashes)."""

    content_sha256: str | None = None
    reason: str | None = None
    delivery: str | None = None
    """Delivery kind once the record was observed inside an artifact."""

    artifact_member: str | None = None
    """Member name / auxiliary-relative location of the delivered file."""

    delivered_path: str | None = None
    """Absolute path of the delivered copy (e.g. the editable auxiliary tree)."""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class VersionFileLedger:
    """Ordered :class:`VersionFileRecord` list for one Distribution build."""

    def __init__(self, sink_path: str | Path | None = None) -> None:
        self._records: list[VersionFileRecord] = []
        if sink_path is None:
            sink_path = os.environ.get(RECORD_SINK_ENV)
        self._sink_path: Path | None = Path(sink_path) if sink_path else None

    @property
    def records(self) -> Sequence[VersionFileRecord]:
        """All records in generation order."""
        return self._records

    def record(
        self,
        *,
        config_entry: str,
        phase: str,
        destination: str,
        build_target: str,
        requested_path: str,
        resolved_path: str | Path,
        version: str,
        status: str = STATUS_WRITTEN,
        relative_path: str | None = None,
        content_sha256: str | None = None,
        reason: str | None = None,
    ) -> VersionFileRecord:
        """Append a generation record and refresh the JSON sink."""
        sequence = len(self._records) + 1
        record = VersionFileRecord(
            sequence=sequence,
            record_id=f"vf-{sequence:04d}",
            config_entry=config_entry,
            phase=phase,
            destination=destination,
            build_target=build_target,
            requested_path=requested_path,
            resolved_path=str(resolved_path),
            version=version,
            status=status,
            relative_path=relative_path,
            content_sha256=content_sha256,
            reason=reason,
        )
        self._records.append(record)
        self._flush_sink()
        return record

    def mark_delivered(
        self,
        record: VersionFileRecord,
        *,
        delivery: str,
        artifact_member: str | None = None,
        delivered_path: str | Path | None = None,
    ) -> None:
        """Mark a previously written record as confirmed inside an artifact."""
        record.status = STATUS_DELIVERED
        record.delivery = delivery
        if artifact_member is not None:
            record.artifact_member = artifact_member
        if delivered_path is not None:
            record.delivered_path = str(delivered_path)
        self._flush_sink()

    def as_dict(self) -> dict[str, Any]:
        return {
            "sink": str(self._sink_path) if self._sink_path is not None else None,
            "record_count": len(self._records),
            "records": [record.to_dict() for record in self._records],
        }

    def write_sink(self) -> None:
        """Force a sink refresh (useful for in-process build drivers)."""
        self._flush_sink()

    def _flush_sink(self) -> None:
        if self._sink_path is None:
            return
        try:
            self._sink_path.parent.mkdir(parents=True, exist_ok=True)
            temporary = self._sink_path.with_name(
                f".{self._sink_path.name}.{os.getpid()}.tmp"
            )
            temporary.write_text(
                json.dumps(self.as_dict(), indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            os.replace(temporary, self._sink_path)
        except OSError:
            log.debug(
                "could not write version-file record sink %s",
                self._sink_path,
                exc_info=True,
            )


def get_version_file_ledger(
    dist: Distribution, *, create: bool = False
) -> VersionFileLedger | None:
    """Return the ledger attached to ``dist``, optionally creating it."""
    ledger = getattr(dist, _LEDGER_ATTR, None)
    if isinstance(ledger, VersionFileLedger):
        return ledger
    if create:
        ledger = VersionFileLedger()
        setattr(dist, _LEDGER_ATTR, ledger)
        return ledger
    return None


def detect_build_target(dist: Distribution) -> str:
    """Best-effort identification of the packaging target of this build.

    Command objects are cached on the Distribution once their command has
    been created.  The editable command also instantiates ``bdist_wheel``
    for metadata, so the editable command is checked first.
    """
    editable_command = dist.get_command_obj("editable_wheel", create=False)
    if editable_command is not None:
        mode = getattr(editable_command, "mode", None)
        return f"editable-{mode}" if mode else "editable"
    if dist.get_command_obj("bdist_wheel", create=False) is not None:
        return "wheel"
    return "unknown"


def reconcile_archive_members(
    ledger: VersionFileLedger,
    archive_path: str | Path,
    *,
    delivery_kind: str,
) -> list[VersionFileRecord]:
    """Mark ``build_py`` records whose relative path is an archive member.

    Returns the records that were newly marked delivered.
    """
    archive = Path(archive_path)
    try:
        with zipfile.ZipFile(archive) as wheel:
            members = set(wheel.namelist())
    except (OSError, zipfile.BadZipFile):
        log.debug(
            "cannot read archive for version-file reconciliation: %s",
            archive,
            exc_info=True,
        )
        return []

    updated: list[VersionFileRecord] = []
    for record in ledger.records:
        if record.phase != PHASE_BUILD_PY or record.relative_path is None:
            continue
        member = posix_relative(record.relative_path)
        if member in members and record.status != STATUS_DELIVERED:
            ledger.mark_delivered(
                record,
                delivery=delivery_kind,
                artifact_member=member,
            )
            updated.append(record)
    return updated


def reconcile_wheel_delivery(
    ledger: VersionFileLedger, wheel_path: str | Path
) -> list[VersionFileRecord]:
    """Confirm staged records that reached a built wheel."""
    return reconcile_archive_members(
        ledger, wheel_path, delivery_kind=DELIVERY_WHEEL
    )


def reconcile_editable_delivery(
    ledger: VersionFileLedger,
    *,
    wheel_path: str | Path | None,
    project_dir: str | Path,
    mode: str | None = None,
) -> list[VersionFileRecord]:
    """Confirm delivery into an editable wheel and/or its strict aux tree.

    Strict editable builds copy the staged package tree into
    ``<project>/build/__editable__.<name>-<tag>/`` and the generated ``.pth``
    points at that auxiliary directory; the version file is delivered through
    it rather than as a wheel member.  Compat/lenient modes serve the source
    tree or a meta-path mapping and never populate the strict aux tree, so
    scanning a leftover aux directory from an earlier strict build would
    mis-attribute their records; aux reconciliation is restricted to
    ``mode == "strict"``.
    """
    updated: list[VersionFileRecord] = []
    if wheel_path is not None:
        updated.extend(
            reconcile_archive_members(
                ledger, wheel_path, delivery_kind=DELIVERY_EDITABLE_WHEEL
            )
        )

    if mode != "strict":
        return updated

    project = Path(project_dir)
    for auxiliary_dir in sorted(project.glob("build/__editable__*")):
        if not auxiliary_dir.is_dir():
            continue
        for record in ledger.records:
            if record.phase != PHASE_BUILD_PY or record.relative_path is None:
                continue
            if record.status == STATUS_DELIVERED:
                continue
            delivered_file = auxiliary_dir / record.relative_path
            if not delivered_file.is_file():
                continue
            if (
                record.content_sha256 is not None
                and sha256_file(delivered_file) != record.content_sha256
            ):
                continue
            ledger.mark_delivered(
                record,
                delivery=DELIVERY_EDITABLE_AUX,
                artifact_member=f"{auxiliary_dir.name}/{record.relative_path}",
                delivered_path=delivered_file.resolve(),
            )
            updated.append(record)
    return updated
