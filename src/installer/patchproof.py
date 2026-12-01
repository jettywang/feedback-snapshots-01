"""Patch coverage proof for hotfix deployments.

A hotfix wheel can be installed into several deployment directories.  This
module produces an auditable *coverage proof* that answers two questions for
one fix input and one already-deployed directory, kept as separate inputs:

1. Which objects is the approved fix supposed to place -- copied wheel
   members *and* generated entry-point scripts (plus the generated RECORD) --
   and does the deployed tree already contain the approved bytes for each?
2. Which files in the deployment are leftovers that need cleanup or review?

The plan is produced by driving the real :func:`installer.install` entry with
a capturing destination, so it cannot drift from what an actual installation
writes.  Existing ``RECORD`` files are discovered and (optionally) archived
before a replacement install; they stay usable for investigation and provide
provenance for superseded files.  Files with no record attestation are
reported as ``unclaimed`` with unknown attribution -- they are never silently
assigned to the new package.

The report is available as a JSON document (machine proof), plain text and
Markdown, and a CSV list of cleanup entries.  The module also exposes a small
CLI: ``python -m installer.patchproof --fix WHEEL --prefix PREFIX``.
"""

import argparse
import csv
import hashlib
import io
import json
import os
import stat
import sys
from collections.abc import Collection, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Any, BinaryIO, cast

from installer._core import install
from installer.destinations import SchemeDictionaryDestination, WheelDestination
from installer.records import Hash, InvalidRecordEntry, RecordEntry, parse_record_file
from installer.scripts import Script
from installer.sources import WheelFile, WheelSource
from installer.utils import (
    SCHEME_NAMES,
    Scheme,
    canonicalize_name,
    construct_record_file,
    copyfileobj_with_hashing,
    fix_shebang,
    get_launcher_kind,
)

if TYPE_CHECKING:
    from installer.scripts import LauncherKind

__all__ = [
    "CoverageItem",
    "CoverageReport",
    "CoverageStatus",
    "FixDescriptor",
    "LegacyClassification",
    "LegacyEntry",
    "ObjectKind",
    "PlannedObject",
    "PreservedRecord",
    "RecordInfo",
    "apply_patch_with_proof",
    "archive_records",
    "audit_coverage",
    "discover_records",
    "main",
    "plan_patch_objects",
]

#: Name of the proof document format produced by this module.
SCHEMA_VERSION = "installer.patchproof/1"

_READ_CHUNK = 1024 * 1024


class ObjectKind(str, Enum):
    """The role of an object the fix places into a deployment."""

    COPIED_MEMBER = "copied-member"
    """A regular member copied from the wheel archive."""

    GENERATED_SCRIPT = "generated-script"
    """An entry-point launcher generated locally from ``entry_points.txt``."""

    RECORD = "record"
    """The installation-wide ``RECORD`` manifest written at finalization."""


class CoverageStatus(str, Enum):
    """Per-object comparison between the approved fix and the deployment."""

    COVERED = "covered"
    """The deployed file exists and its bytes match the approved object."""

    STALE = "stale"
    """A file exists at the target path but its bytes are not the approved ones."""

    MISSING = "missing"
    """No regular file exists at the target path."""


class LegacyClassification(str, Enum):
    """Provenance class assigned to a file found in the deployment inventory."""

    SUPERSEDED_RECORD = "superseded-record"
    """Attested by a RECORD of this distribution's previous installation."""

    UNCLAIMED = "unclaimed"
    """No RECORD attests the file and the fix does not deliver it."""

    BYTECODE_CACHE = "bytecode-cache"
    """A locally generated ``__pycache__`` bytecode file."""

    EXTERNAL_RECORD = "external-record"
    """Attested by a RECORD belonging to a different distribution."""


@dataclass(frozen=True)
class FixDescriptor:
    """Describes the fix input (the approved hotfix wheel)."""

    path: str | None
    """Absolute path of the wheel file, when the fix was given as a path."""

    filename: str
    """Wheel file name (or a synthesized ``distribution-version.whl``)."""

    distribution: str
    """Canonical-ish distribution name parsed from the wheel file name."""

    version: str
    """Distribution version parsed from the wheel file name."""

    sha256: str | None
    """SHA-256 of the wheel archive itself, when available."""

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-friendly mapping."""
        return {
            "path": self.path,
            "filename": self.filename,
            "distribution": self.distribution,
            "version": self.version,
            "sha256": self.sha256,
        }


@dataclass(frozen=True)
class PlannedObject:
    """One object the fix installation is expected to place."""

    kind: ObjectKind
    scheme: str
    """Installer scheme the object belongs to (``purelib``, ``scripts``, ...)."""

    path: str
    """Scheme-relative path, as used in RECORD rows."""

    origin: str
    """Machine-readable provenance of the approved bytes."""

    expected_sha256: str
    """SHA-256 (hex) of the exact bytes the installer would write."""

    expected_size: int
    """Size in bytes of the approved object."""

    is_executable: bool
    """Whether the object is written with the executable role."""


@dataclass
class CoverageItem:
    """Coverage result for a single :class:`PlannedObject`."""

    planned: PlannedObject
    deployed_path: Path
    exists: bool
    actual_sha256: str | None
    actual_size: int | None
    mode: str | None
    status: CoverageStatus
    detail: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-friendly mapping."""
        return {
            "kind": self.planned.kind.value,
            "scheme": self.planned.scheme,
            "path": self.planned.path,
            "origin": self.planned.origin,
            "expected_sha256": self.planned.expected_sha256,
            "expected_size": self.planned.expected_size,
            "executable_declared": self.planned.is_executable,
            "deployed_path": str(self.deployed_path),
            "exists": self.exists,
            "actual_sha256": self.actual_sha256,
            "actual_size": self.actual_size,
            "mode": self.mode,
            "status": self.status.value,
            "detail": self.detail,
        }


@dataclass
class RecordInfo:
    """A ``RECORD`` file discovered inside a deployment."""

    path: Path
    scheme: str | None
    """Scheme root key under which the RECORD was discovered, if known."""

    dist_info: str
    """The ``NAME-VERSION.dist-info`` directory name."""

    distribution: str | None
    version: str | None
    entries: list[RecordEntry]
    parse_errors: list[str]
    sha256: str

    @property
    def ref(self) -> str:
        """Short stable reference, e.g. ``hotpatch-1.0.0.dist-info/RECORD``."""
        return f"{self.path.parent.name}/RECORD"

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-friendly mapping."""
        return {
            "path": str(self.path),
            "scheme": self.scheme,
            "dist_info": self.dist_info,
            "distribution": self.distribution,
            "version": self.version,
            "sha256": self.sha256,
            "parse_errors": list(self.parse_errors),
            "entries": [
                {
                    "path": entry.path,
                    "hash": str(entry.hash_) if entry.hash_ is not None else "",
                    "size": entry.size,
                }
                for entry in self.entries
            ],
        }


@dataclass(frozen=True)
class PreservedRecord:
    """A copy of an old RECORD archived before a replacement install."""

    original_path: Path
    archived_path: Path
    distribution: str | None
    version: str | None
    sha256: str
    entry_count: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-friendly mapping."""
        return {
            "original_path": str(self.original_path),
            "archived_path": str(self.archived_path),
            "distribution": self.distribution,
            "version": self.version,
            "sha256": self.sha256,
            "entry_count": self.entry_count,
        }


@dataclass
class LegacyEntry:
    """A deployment file that is not part of the approved fix's current set."""

    path: Path
    rel_path: str
    scheme: str | None
    classification: LegacyClassification
    attribution: str
    """How the file's origin is established (a RECORD reference or ``unknown``)."""

    record_ref: str | None
    sha256: str | None
    size: int | None
    mode: str | None
    cleanup_recommended: bool
    reason: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-friendly mapping."""
        return {
            "path": str(self.path),
            "rel_path": self.rel_path,
            "scheme": self.scheme,
            "classification": self.classification.value,
            "attribution": self.attribution,
            "record_ref": self.record_ref,
            "sha256": self.sha256,
            "size": self.size,
            "mode": self.mode,
            "cleanup_recommended": self.cleanup_recommended,
            "reason": self.reason,
        }


@dataclass
class CoverageReport:
    """The full patch coverage proof for one fix/deployment pair."""

    generated_at: str
    fix: FixDescriptor
    deployment_root: str | None
    scheme_roots: dict[str, str]
    interpreter: str
    script_kind: str
    items: list[CoverageItem]
    legacy: list[LegacyEntry]
    records: list[RecordInfo]
    preserved: list[PreservedRecord]
    summary: dict[str, int | float]
    schema_version: str = SCHEMA_VERSION

    @property
    def is_fully_covered(self) -> bool:
        """Whether every planned object matches the approved bytes on disk."""
        return all(item.status is CoverageStatus.COVERED for item in self.items)

    def to_dict(self) -> dict[str, Any]:
        """Build the JSON-serializable proof document."""
        return {
            "schema": self.schema_version,
            "generated_at": self.generated_at,
            "fix": self.fix.to_dict(),
            "deployment_root": self.deployment_root,
            "scheme_roots": dict(self.scheme_roots),
            "environment": {
                "interpreter": self.interpreter,
                "script_kind": self.script_kind,
            },
            "summary": dict(self.summary),
            "coverage": [item.to_dict() for item in self.items],
            "cleanup": [entry.to_dict() for entry in self.legacy],
            "records": [info.to_dict() for info in self.records],
            "preserved_records": [record.to_dict() for record in self.preserved],
        }

    def to_json(self, *, indent: int | None = 2) -> str:
        """Render the proof as a JSON document."""
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent) + "\n"

    def write_json(self, path: str | os.PathLike[str]) -> Path:
        """Write the JSON proof to ``path`` and return the path."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(self.to_json(), encoding="utf-8")
        return target

    def write_markdown(self, path: str | os.PathLike[str]) -> Path:
        """Write the Markdown proof to ``path`` and return the path."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(self.render_markdown(), encoding="utf-8")
        return target

    def write_cleanup_csv(self, path: str | os.PathLike[str]) -> Path:
        """Write the cleanup inventory as CSV and return the path."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("w", encoding="utf-8", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(
                [
                    "classification",
                    "cleanup_recommended",
                    "attribution",
                    "record_ref",
                    "scheme",
                    "rel_path",
                    "path",
                    "sha256",
                    "size",
                    "mode",
                    "reason",
                ]
            )
            for entry in self.legacy:
                writer.writerow(
                    [
                        entry.classification.value,
                        str(entry.cleanup_recommended).lower(),
                        entry.attribution,
                        entry.record_ref or "",
                        entry.scheme or "",
                        entry.rel_path,
                        str(entry.path),
                        entry.sha256 or "",
                        entry.size if entry.size is not None else "",
                        entry.mode or "",
                        entry.reason,
                    ]
                )
        return target

    def render_text(self) -> str:
        """Render a compact, human-readable plain-text proof."""
        summary = self.summary
        lines: list[str] = []
        append = lines.append

        append("Patch coverage proof")
        append("=" * 22)
        append(
            f"Fix input : {self.fix.filename} ({self.fix.distribution} {self.fix.version})"
        )
        if self.fix.sha256:
            append(f"            wheel-sha256={self.fix.sha256}")
        if self.fix.path:
            append(f"            path={self.fix.path}")
        if self.deployment_root is not None:
            append(f"Deployment: {self.deployment_root}")
        for scheme in sorted(self.scheme_roots):
            append(f"  scheme {scheme:<9} -> {self.scheme_roots[scheme]}")
        append(f"Interpreter: {self.interpreter} (launcher kind: {self.script_kind})")
        append(f"Generated at: {self.generated_at}")
        append("")

        append(f"Coverage of approved objects ({summary['planned']} planned):")
        status_marker = {
            CoverageStatus.COVERED: "[COVERED ]",
            CoverageStatus.STALE: "[STALE   ]",
            CoverageStatus.MISSING: "[MISSING ]",
        }
        kind_label = {
            ObjectKind.COPIED_MEMBER: "member ",
            ObjectKind.GENERATED_SCRIPT: "script ",
            ObjectKind.RECORD: "record  ",
        }
        for item in self.items:
            append(
                f"  {status_marker[item.status]} {kind_label[item.planned.kind]}"
                f" {item.planned.scheme}/{item.planned.path}"
            )
            append(f"             origin: {item.planned.origin}")
            if item.status is CoverageStatus.COVERED:
                append(
                    f"             sha256={item.planned.expected_sha256} "
                    f"size={item.planned.expected_size} mode={item.mode or '-'}"
                )
            else:
                append(
                    f"             expected sha256={item.planned.expected_sha256} "
                    f"size={item.planned.expected_size}"
                )
                if item.actual_sha256 is not None:
                    append(
                        f"             actual   sha256={item.actual_sha256} "
                        f"size={item.actual_size} mode={item.mode or '-'}"
                    )
                if item.detail:
                    append(f"             note: {item.detail}")
        append("")
        ratio = cast("float", summary["coverage_ratio"])
        append(
            "Summary: "
            f"covered={summary['covered']} stale={summary['stale']} "
            f"missing={summary['missing']} coverage={ratio:.1%}"
        )
        append("")

        append(f"Records discovered ({len(self.records)}):")
        if not self.records:
            append("  (no RECORD files found)")
        for info in self.records:
            append(
                f"  - {info.ref} ({info.distribution} {info.version}, "
                f"{len(info.entries)} entries) sha256={info.sha256[:16]}..."
            )
            for error in info.parse_errors:
                append(f"      parse error: {error}")
        if self.preserved:
            append(f"Old records preserved ({len(self.preserved)}):")
            for record in self.preserved:
                append(
                    f"  - {record.original_path} -> {record.archived_path} "
                    f"({record.entry_count} entries, sha256={record.sha256[:16]}...)"
                )
        append("")

        cleanup = [entry for entry in self.legacy if entry.cleanup_recommended]
        append(f"Entries pending cleanup or review ({len(cleanup)}):")
        if not cleanup:
            append("  (none)")
        for entry in cleanup:
            append(f"  [{entry.classification.value}] {entry.path}")
            append(f"      attribution: {entry.attribution}")
            append(f"      reason: {entry.reason}")
        informational = [
            entry for entry in self.legacy if not entry.cleanup_recommended
        ]
        if informational:
            append(
                f"Other inventory entries (not flagged for cleanup): {len(informational)}"
            )
            for entry in informational:
                append(
                    f"  [{entry.classification.value}] {entry.path} ({entry.attribution})"
                )
        append("")
        append("Proof only: this report does not modify or remove any deployment file.")
        return "\n".join(lines) + "\n"

    def render_markdown(self) -> str:
        """Render the proof as Markdown tables."""
        out: list[str] = []
        append = out.append

        def cell(value: Any) -> str:
            text = "" if value is None else str(value)
            return text.replace("|", "\\|").replace("\n", " ")

        append("# Patch coverage proof")
        append("")
        append(f"- Generated at: `{self.generated_at}`")
        fix_hash = f" (`sha256:{self.fix.sha256[:16]}...`)" if self.fix.sha256 else ""
        append(
            f"- Fix input: `{self.fix.filename}` "
            f"(`{self.fix.distribution}` `{self.fix.version}`){fix_hash}"
        )
        append(
            f"- Deployment root: `{self.deployment_root or '(scheme dictionary only)'}`"
        )
        append(
            f"- Interpreter: `{self.interpreter}`; launcher kind: `{self.script_kind}`"
        )
        append("")

        append("## Approved object coverage")
        append("")
        append(
            "| Status | Kind | Scheme | Path | Origin | Expected sha256 | Actual sha256 | Mode |"
        )
        append("| --- | --- | --- | --- | --- | --- | --- | --- |")
        for item in self.items:
            append(
                "| "
                + " | ".join(
                    cell(value)
                    for value in (
                        item.status.value,
                        item.planned.kind.value,
                        item.planned.scheme,
                        item.planned.path,
                        item.planned.origin,
                        item.planned.expected_sha256,
                        item.actual_sha256 or "-",
                        item.mode or "-",
                    )
                )
                + " |"
            )
        append("")
        summary = self.summary
        ratio = cast("float", summary["coverage_ratio"])
        append("## Summary")
        append("")
        append(f"- Planned objects: **{summary['planned']}**")
        append(f"- Covered (approved bytes present): **{summary['covered']}**")
        append(f"- Stale (old/other bytes): **{summary['stale']}**")
        append(f"- Missing: **{summary['missing']}**")
        append(f"- Coverage ratio: **{ratio:.1%}**")
        append(
            f"- Cleanup candidates: **{summary['cleanup_candidates']}** "
            f"({summary['superseded']} superseded by old RECORD, "
            f"{summary['unclaimed']} unclaimed)"
        )
        append(
            f"- RECORD files discovered: **{summary['records_found']}**; preserved: **{summary['records_preserved']}**"
        )
        append("")

        append("## Records")
        append("")
        if not self.records:
            append("No RECORD files discovered.")
        else:
            append("| RECORD | Distribution | Version | Entries | SHA-256 |")
            append("| --- | --- | --- | --- | --- |")
            for info in self.records:
                append(
                    f"| `{cell(info.ref)}` | {cell(info.distribution)} | {cell(info.version)} "
                    f"| {len(info.entries)} | `{info.sha256}` |"
                )
        append("")
        if self.preserved:
            append("### Preserved old records")
            append("")
            for record in self.preserved:
                append(
                    f"- `{record.original_path}` archived to `{record.archived_path}` "
                    f"({record.entry_count} entries, sha256 `{record.sha256}`)"
                )
            append("")

        append("## Entries pending cleanup or review")
        append("")
        cleanup = [entry for entry in self.legacy if entry.cleanup_recommended]
        if not cleanup:
            append("No cleanup candidates.")
        else:
            append("| Classification | Path | Attribution | Size | Reason |")
            append("| --- | --- | --- | --- | --- |")
            for entry in cleanup:
                append(
                    "| "
                    + " | ".join(
                        cell(value)
                        for value in (
                            entry.classification.value,
                            entry.path,
                            entry.attribution,
                            entry.size if entry.size is not None else "-",
                            entry.reason,
                        )
                    )
                    + " |"
                )
        append("")
        informational = [
            entry for entry in self.legacy if not entry.cleanup_recommended
        ]
        if informational:
            append("## Other inventory entries")
            append("")
            append("| Classification | Path | Attribution | Not flagged because |")
            append("| --- | --- | --- | --- |")
            for entry in informational:
                append(
                    "| "
                    + " | ".join(
                        cell(value)
                        for value in (
                            entry.classification.value,
                            entry.path,
                            entry.attribution,
                            entry.reason,
                        )
                    )
                    + " |"
                )
            append("")
        return "\n".join(out)


def _sha256_file(path: Path) -> tuple[str, int] | None:
    """Return ``(sha256 hex, size)`` for a file, or ``None`` if unreadable."""
    try:
        hasher = hashlib.sha256()
        size = 0
        with path.open("rb") as stream:
            while True:
                chunk = stream.read(_READ_CHUNK)
                if not chunk:
                    break
                hasher.update(chunk)
                size += len(chunk)
        return hasher.hexdigest(), size
    except OSError:
        return None


def _file_mode(path: Path) -> str | None:
    """Return the octal permission bits of ``path``, or ``None``."""
    try:
        return f"{stat.S_IMODE(path.stat().st_mode):04o}"
    except OSError:
        return None


def _norm(path: str | os.PathLike[str]) -> Path:
    """Normalize a filesystem path, collapsing ``..`` segments."""
    return Path(os.path.normpath(os.fspath(path)))


def _split_dist_info(dist_info: str) -> tuple[str | None, str | None]:
    """Split ``NAME-VERSION.dist-info`` into ``(name, version)``."""
    stem = dist_info.removesuffix(".dist-info")
    name, separator, version = stem.rpartition("-")
    if not separator:
        return stem or None, None
    return name, version


@contextmanager
def _resolve_fix(
    fix: str | os.PathLike[str] | WheelSource,
) -> Iterator[tuple[WheelSource, FixDescriptor]]:
    """Open a fix input as a :class:`WheelSource` plus its descriptor."""
    if isinstance(fix, WheelSource):
        yield fix, _descriptor_for_source(fix, None)
        return

    wheel_path = Path(fix)
    with WheelFile.open(wheel_path) as source:
        yield source, _descriptor_for_source(source, wheel_path)


def _descriptor_for_source(
    source: WheelSource, wheel_path: Path | None
) -> FixDescriptor:
    if wheel_path is not None:
        digest = _sha256_file(wheel_path)
        return FixDescriptor(
            path=str(wheel_path),
            filename=wheel_path.name,
            distribution=source.distribution,
            version=source.version,
            sha256=digest[0] if digest is not None else None,
        )

    zip_file = getattr(source, "_zipfile", None)
    zip_filename = getattr(zip_file, "filename", None)
    path_text = zip_filename if isinstance(zip_filename, str) else None
    filename = (
        Path(path_text).name
        if path_text
        else f"{source.distribution}-{source.version}.whl"
    )
    return FixDescriptor(
        path=path_text,
        filename=filename,
        distribution=source.distribution,
        version=source.version,
        sha256=None,
    )


class _PlanningDestination(WheelDestination):
    """Captures the exact objects ``install`` would write, without touching FS."""

    def __init__(
        self,
        scheme_dict: Mapping[str, str],
        interpreter: str,
        script_kind: "LauncherKind",
        hash_algorithm: str,
    ) -> None:
        self._scheme_dict = dict(scheme_dict)
        self._interpreter = interpreter
        self._script_kind = script_kind
        self._hash_algorithm = hash_algorithm
        self.planned: list[PlannedObject] = []
        self.record_entries: list[tuple[Scheme, RecordEntry]] = []
        self.record_bytes: bytes = b""

    def write_script(
        self, name: str, module: str, attr: str, section: str
    ) -> RecordEntry:
        script = Script(name=name, module=module, attr=attr, section=section)  # type: ignore[arg-type]
        script_name, data = script.generate(self._interpreter, self._script_kind)
        digest_b64, size = copyfileobj_with_hashing(
            io.BytesIO(data), io.BytesIO(), self._hash_algorithm
        )
        entry = RecordEntry(script_name, Hash(self._hash_algorithm, digest_b64), size)
        self.planned.append(
            PlannedObject(
                kind=ObjectKind.GENERATED_SCRIPT,
                scheme="scripts",
                path=script_name,
                origin=(
                    f"generated-script:entry_points.txt:{section}_scripts:"
                    f"{name}->{module}:{attr}"
                ),
                expected_sha256=hashlib.sha256(data).hexdigest(),
                expected_size=len(data),
                is_executable=True,
            )
        )
        return entry

    def write_file(
        self,
        scheme: Scheme,
        path: str | os.PathLike[str],
        stream: BinaryIO,
        is_executable: bool,
    ) -> RecordEntry:
        data = stream.read()
        if scheme == "scripts":
            with fix_shebang(io.BytesIO(data), self._interpreter) as adjusted:
                data = adjusted.read()
        path_text = os.fspath(path)
        digest_b64, size = copyfileobj_with_hashing(
            io.BytesIO(data), io.BytesIO(), self._hash_algorithm
        )
        entry = RecordEntry(path_text, Hash(self._hash_algorithm, digest_b64), size)
        self.planned.append(
            PlannedObject(
                kind=ObjectKind.COPIED_MEMBER,
                scheme=str(scheme),
                path=path_text,
                origin=f"wheel-member:{scheme}:{path_text}",
                expected_sha256=hashlib.sha256(data).hexdigest(),
                expected_size=len(data),
                is_executable=is_executable,
            )
        )
        return entry

    def finalize_installation(
        self,
        scheme: Scheme,
        record_file_path: str,
        records: Iterable[tuple[Scheme, RecordEntry]],
    ) -> None:
        record_list = list(records)
        self.record_entries = record_list

        def prefix_for_scheme(file_scheme: str) -> str | None:
            if file_scheme == scheme:
                return None
            return (
                os.path.relpath(
                    self._scheme_dict[file_scheme],
                    start=self._scheme_dict[scheme],
                )
                + "/"
            )

        record_stream = construct_record_file(record_list, prefix_for_scheme)
        self.record_bytes = record_stream.read()
        self.planned.append(
            PlannedObject(
                kind=ObjectKind.RECORD,
                scheme=str(scheme),
                path=record_file_path,
                origin="generated-record:RECORD",
                expected_sha256=hashlib.sha256(self.record_bytes).hexdigest(),
                expected_size=len(self.record_bytes),
                is_executable=False,
            )
        )


def plan_patch_objects(
    source: WheelSource,
    scheme_dict: Mapping[str, str],
    *,
    interpreter: str | None = None,
    script_kind: "LauncherKind | None" = None,
    hash_algorithm: str = "sha256",
) -> list[PlannedObject]:
    """Plan every object the fix installs, via the real :func:`install` entry.

    The returned list contains one :class:`PlannedObject` per copied wheel
    member (with the same shebang transformation the destination applies),
    per generated entry-point script (with the exact generated launcher
    bytes), and the final RECORD.  Objects are sorted by ``(scheme, path)``.

    :param source: the approved fix wheel source.
    :param scheme_dict: mapping of scheme name to deployment directory, the
        same mapping accepted by
        :class:`installer.destinations.SchemeDictionaryDestination`.
    :param interpreter: interpreter path embedded in generated script
        shebangs; defaults to the current interpreter.
    :param script_kind: launcher kind; defaults to :func:`get_launcher_kind`.
    :param hash_algorithm: hash algorithm used for the synthetic RECORD
        entries (must match the destination's choice for byte-identical
        RECORD comparison).
    """
    planner = _PlanningDestination(
        scheme_dict=scheme_dict,
        interpreter=interpreter or sys.executable,
        script_kind=script_kind or get_launcher_kind(),
        hash_algorithm=hash_algorithm,
    )
    install(source=source, destination=planner, additional_metadata={})
    return sorted(planner.planned, key=lambda obj: (obj.scheme, obj.path))


def _read_record_info(record_path: Path, scheme: str, root: Path) -> RecordInfo | None:
    try:
        text = record_path.read_text(encoding="utf-8")
    except OSError:
        return None
    entries: list[RecordEntry] = []
    parse_errors: list[str] = []
    row_iterator = parse_record_file(text.splitlines())
    while True:
        try:
            row = next(row_iterator)
        except StopIteration:
            break
        except InvalidRecordEntry as exc:
            parse_errors.append(str(exc))
            continue
        try:
            entries.append(RecordEntry.from_elements(*row))
        except InvalidRecordEntry as exc:
            parse_errors.extend(exc.issues)
    digest = _sha256_file(record_path)
    distribution, version = _split_dist_info(record_path.parent.name)
    return RecordInfo(
        path=record_path,
        scheme=scheme,
        dist_info=record_path.parent.name,
        distribution=distribution,
        version=version,
        entries=entries,
        parse_errors=parse_errors,
        sha256=digest[0] if digest is not None else "",
    )


def discover_records(scheme_dict: Mapping[str, str]) -> list[RecordInfo]:
    """Discover every ``*.dist-info/RECORD`` file under the managed schemes.

    Scheme roots that do not exist are skipped, and paths reached through
    nested scheme roots (for example ``data`` equal to a prefix that also
    contains ``purelib``) are de-duplicated.
    """
    infos: list[RecordInfo] = []
    seen: set[Path] = set()
    for scheme in SCHEME_NAMES:
        root_text = scheme_dict.get(scheme)
        if root_text is None:
            continue
        root = _norm(root_text)
        if not root.is_dir():
            continue
        for record_path in sorted(root.rglob("*.dist-info/RECORD")):
            normalized = _norm(record_path)
            if normalized in seen or not normalized.is_file():
                continue
            seen.add(normalized)
            info = _read_record_info(normalized, scheme, root)
            if info is not None:
                infos.append(info)
    return sorted(infos, key=lambda info: str(info.path))


def _write_archive_manifest(
    archive_dir: Path, preserved: Sequence[PreservedRecord]
) -> None:
    manifest = archive_dir / "archive-manifest.json"
    payload = {
        "schema": "installer.patchproof-records-archive/1",
        "created_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "records": [record.to_dict() for record in preserved],
    }
    manifest.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )


def archive_records(
    scheme_dict: Mapping[str, str],
    *,
    archive_dir: str | os.PathLike[str],
    distribution: str | None = None,
) -> list[PreservedRecord]:
    """Copy existing RECORD files into ``archive_dir`` before replacement.

    When ``distribution`` is given, only RECORDs whose distribution name
    matches (PEP 503 canonicalized) are archived.  Archiving never removes or
    rewrites the original RECORDs; the copies remain available for
    investigation even when a same-version hotfix overwrites the live RECORD.
    """
    archive_root = Path(archive_dir)
    archive_root.mkdir(parents=True, exist_ok=True)
    wanted = canonicalize_name(distribution) if distribution is not None else None
    preserved: list[PreservedRecord] = []

    for info in discover_records(scheme_dict):
        if wanted is not None and (
            info.distribution is None or canonicalize_name(info.distribution) != wanted
        ):
            continue

        data = info.path.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        destination = (
            archive_root
            / f"{info.distribution or 'unknown'}-{info.version or '0'}.RECORD"
        )
        if destination.exists():
            existing = hashlib.sha256(destination.read_bytes()).hexdigest()
            if existing != digest:
                destination = archive_root / f"{destination.stem}.{digest[:8]}.RECORD"
        destination.write_bytes(data)

        preserved.append(
            PreservedRecord(
                original_path=info.path,
                archived_path=destination,
                distribution=info.distribution,
                version=info.version,
                sha256=digest,
                entry_count=len(info.entries),
            )
        )

    if preserved:
        _write_archive_manifest(archive_root, preserved)
    return preserved


def _safe_join(root: Path, relative: str) -> Path:
    target = _norm(root / relative)
    if not target.is_relative_to(root):
        raise ValueError(f"Attempting to resolve {relative!r} outside of {root!s}")
    return target


def _inspect_object(obj: PlannedObject, target: Path) -> CoverageItem:
    if target.is_file():
        digest = _sha256_file(target)
        actual_sha = digest[0] if digest is not None else None
        actual_size = digest[1] if digest is not None else None
        mode = _file_mode(target)
        if actual_sha == obj.expected_sha256:
            return CoverageItem(
                obj, target, True, actual_sha, actual_size, mode, CoverageStatus.COVERED
            )
        return CoverageItem(
            obj,
            target,
            True,
            actual_sha,
            actual_size,
            mode,
            CoverageStatus.STALE,
            "deployed bytes differ from the approved fix bytes",
        )
    if target.exists() or target.is_symlink():
        return CoverageItem(
            obj,
            target,
            False,
            None,
            None,
            _file_mode(target),
            CoverageStatus.MISSING,
            "target exists but is not a regular file",
        )
    return CoverageItem(obj, target, False, None, None, None, CoverageStatus.MISSING)


def _scheme_for_path(path: Path, roots: Mapping[str, Path]) -> str | None:
    best_scheme: str | None = None
    best_depth = -1
    for scheme, root in roots.items():
        try:
            path.relative_to(root)
        except ValueError:
            continue
        depth = len(root.parts)
        if depth > best_depth:
            best_scheme = scheme
            best_depth = depth
    return best_scheme


def _is_bytecode_cache(path: Path) -> bool:
    return path.suffix == ".pyc" and "__pycache__" in path.parts


def _inventory_files(
    deployment_root: Path | None,
    roots: Mapping[str, Path],
    excluded: Collection[Path],
) -> list[Path]:
    """Walk the deployment root (or the managed scheme roots) for files."""
    scan_roots: list[Path] = []
    if deployment_root is not None:
        scan_roots.append(deployment_root)
    else:
        for scheme in SCHEME_NAMES:
            if scheme in roots:
                scan_roots.append(roots[scheme])

    files: list[Path] = []
    seen: set[Path] = set()
    for root in scan_roots:
        if not root.exists():
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            current_dir = _norm(dirpath)
            kept_dirs: list[str] = []
            for dirname in dirnames:
                child = _norm(current_dir / dirname)
                if any(
                    child == excluded_path or child.is_relative_to(excluded_path)
                    for excluded_path in excluded
                ):
                    continue
                kept_dirs.append(dirname)
            dirnames[:] = kept_dirs

            for filename in filenames:
                candidate = _norm(current_dir / filename)
                if candidate in seen:
                    continue
                seen.add(candidate)
                if any(
                    candidate == excluded_path
                    or candidate.is_relative_to(excluded_path)
                    for excluded_path in excluded
                ):
                    continue
                files.append(candidate)
    return files


def _scan_legacy(
    *,
    deployment_root: Path | None,
    roots: Mapping[str, Path],
    current_paths: set[Path],
    attested: Mapping[Path, list[RecordInfo]],
    target_distribution: str,
    excluded: Collection[Path],
) -> list[LegacyEntry]:
    target_canonical = canonicalize_name(target_distribution)
    legacy: list[LegacyEntry] = []

    for path in _inventory_files(deployment_root, roots, excluded):
        if path in current_paths:
            continue

        scheme = _scheme_for_path(path, roots)
        if deployment_root is not None:
            try:
                rel_path = path.relative_to(deployment_root).as_posix()
            except ValueError:
                rel_path = path.name
        elif scheme is not None:
            rel_path = path.relative_to(roots[scheme]).as_posix()
        else:
            rel_path = path.name

        digest = _sha256_file(path)
        sha256 = digest[0] if digest is not None else None
        size = digest[1] if digest is not None else None
        mode = _file_mode(path)
        attesters = attested.get(path, [])

        own_records = [
            info
            for info in attesters
            if info.distribution is not None
            and canonicalize_name(info.distribution) == target_canonical
        ]

        if own_records:
            record = own_records[0]
            entry = LegacyEntry(
                path=path,
                rel_path=rel_path,
                scheme=scheme,
                classification=LegacyClassification.SUPERSEDED_RECORD,
                attribution=f"record:{record.ref}",
                record_ref=record.ref,
                sha256=sha256,
                size=size,
                mode=mode,
                cleanup_recommended=True,
                reason=(
                    f"Attested by {record.ref} of {target_distribution} but not "
                    "delivered by the fix; a superseded file from a previous "
                    "installation."
                ),
            )
        elif attesters:
            record = attesters[0]
            entry = LegacyEntry(
                path=path,
                rel_path=rel_path,
                scheme=scheme,
                classification=LegacyClassification.EXTERNAL_RECORD,
                attribution=f"record:{record.ref}",
                record_ref=record.ref,
                sha256=sha256,
                size=size,
                mode=mode,
                cleanup_recommended=False,
                reason=(
                    f"Attested by {record.ref} of another distribution; outside "
                    "this patch's coverage scope."
                ),
            )
        elif _is_bytecode_cache(path):
            entry = LegacyEntry(
                path=path,
                rel_path=rel_path,
                scheme=scheme,
                classification=LegacyClassification.BYTECODE_CACHE,
                attribution="installer-bytecode",
                record_ref=None,
                sha256=sha256,
                size=size,
                mode=mode,
                cleanup_recommended=False,
                reason=(
                    "Locally generated bytecode cache (__pycache__/*.pyc); not a "
                    "wheel member or a generated entry-point script."
                ),
            )
        else:
            entry = LegacyEntry(
                path=path,
                rel_path=rel_path,
                scheme=scheme,
                classification=LegacyClassification.UNCLAIMED,
                attribution="unknown",
                record_ref=None,
                sha256=sha256,
                size=size,
                mode=mode,
                cleanup_recommended=True,
                reason=(
                    "No RECORD in the deployment attests this file and the fix "
                    "does not deliver it; its origin cannot be established, so "
                    "it is not attributed to the new package and needs "
                    "investigation before cleanup."
                ),
            )
        legacy.append(entry)

    return legacy


def _build_summary(
    items: Sequence[CoverageItem],
    legacy: Sequence[LegacyEntry],
    records: Sequence[RecordInfo],
    preserved: Collection[PreservedRecord],
) -> dict[str, int | float]:
    covered = sum(item.status is CoverageStatus.COVERED for item in items)
    stale = sum(item.status is CoverageStatus.STALE for item in items)
    missing = sum(item.status is CoverageStatus.MISSING for item in items)
    superseded = sum(
        entry.classification is LegacyClassification.SUPERSEDED_RECORD
        for entry in legacy
    )
    unclaimed = sum(
        entry.classification is LegacyClassification.UNCLAIMED for entry in legacy
    )
    bytecode = sum(
        entry.classification is LegacyClassification.BYTECODE_CACHE for entry in legacy
    )
    external = sum(
        entry.classification is LegacyClassification.EXTERNAL_RECORD for entry in legacy
    )
    planned = len(items)
    return {
        "planned": planned,
        "covered": covered,
        "stale": stale,
        "missing": missing,
        "coverage_ratio": round(covered / planned, 4) if planned else 1.0,
        "records_found": len(records),
        "records_preserved": len(preserved),
        "superseded": superseded,
        "unclaimed": unclaimed,
        "bytecode_cache": bytecode,
        "external_record": external,
        "cleanup_candidates": superseded + unclaimed,
    }


def audit_coverage(
    fix: str | os.PathLike[str] | WheelSource,
    scheme_dict: Mapping[str, str],
    *,
    interpreter: str | None = None,
    script_kind: "LauncherKind | None" = None,
    deployment_root: str | os.PathLike[str] | None = None,
    exclude_paths: Collection[str | os.PathLike[str]] = (),
    preserved_records: Collection[PreservedRecord] = (),
    generated_at: datetime | None = None,
) -> CoverageReport:
    """Audit a deployed directory against an approved fix wheel.

    This is the read-only coverage proof entry point: it never writes to the
    deployment.  It plans the fix's objects through the real installer,
    compares each against the files on disk, reconciles the deployment's
    RECORDs and inventories leftover entries.

    :param fix: path to the approved fix wheel, or an open :class:`WheelSource`.
    :param scheme_dict: scheme-to-directory mapping describing the deployment.
    :param interpreter: interpreter used for generated script shebangs; must
        match the interpreter used when the deployment's scripts were made for
        byte-exact script coverage.
    :param script_kind: launcher kind for generated scripts.
    :param deployment_root: optional deployment directory to inventory as a
        whole (the "already deployed directory" input).  When omitted, only
        the managed ``SCHEME_NAMES`` roots are walked.
    :param exclude_paths: directories (or files) omitted from the inventory,
        e.g. a proof output directory inside the deployment tree.
    :param preserved_records: records archived by the caller (reported, not
        re-discovered).
    :param generated_at: timestamp override (mainly for reproducible tests).
    """
    with _resolve_fix(fix) as (source, descriptor):
        planned = plan_patch_objects(
            source,
            scheme_dict,
            interpreter=interpreter,
            script_kind=script_kind,
        )

    roots = {str(scheme): _norm(path) for scheme, path in scheme_dict.items()}
    items: list[CoverageItem] = []
    current_paths: set[Path] = set()
    for obj in planned:
        root = roots.get(obj.scheme)
        if root is None:
            raise ValueError(f"scheme {obj.scheme!r} is missing from scheme_dict")
        target = _safe_join(root, obj.path)
        current_paths.add(target)
        items.append(_inspect_object(obj, target))

    records = discover_records(scheme_dict)
    attested: dict[Path, list[RecordInfo]] = {}
    for info in records:
        record_root = info.path.parent.parent
        for entry in info.entries:
            resolved = _norm(record_root / entry.path)
            attested.setdefault(resolved, []).append(info)

    excluded = {_norm(path) for path in exclude_paths}
    legacy = _scan_legacy(
        deployment_root=_norm(deployment_root) if deployment_root is not None else None,
        roots=roots,
        current_paths=current_paths,
        attested=attested,
        target_distribution=descriptor.distribution,
        excluded=excluded,
    )

    timestamp = (generated_at or datetime.now().astimezone()).isoformat(
        timespec="seconds"
    )
    summary = _build_summary(items, legacy, records, preserved_records)
    proof_roots = {
        str(scheme): str(roots[scheme]) for scheme in SCHEME_NAMES if scheme in roots
    }
    return CoverageReport(
        generated_at=timestamp,
        fix=descriptor,
        deployment_root=str(_norm(deployment_root))
        if deployment_root is not None
        else None,
        scheme_roots=proof_roots,
        interpreter=interpreter or sys.executable,
        script_kind=script_kind or get_launcher_kind(),
        items=sorted(items, key=lambda item: (item.planned.scheme, item.planned.path)),
        legacy=sorted(legacy, key=lambda entry: str(entry.path)),
        records=records,
        preserved=list(preserved_records),
        summary=summary,
    )


def apply_patch_with_proof(
    fix: str | os.PathLike[str] | WheelSource,
    scheme_dict: Mapping[str, str],
    *,
    proof_dir: str | os.PathLike[str],
    interpreter: str | None = None,
    script_kind: "LauncherKind | None" = None,
    hash_algorithm: str = "sha256",
    overwrite_existing: bool = True,
    bytecode_optimization_levels: Collection[int] = (),
    deployment_root: str | os.PathLike[str] | None = None,
    archive_old_records: bool = True,
) -> CoverageReport:
    """Apply a fix with the real installer and emit its coverage proof.

    Before writing anything, RECORDs of the fix's distribution are archived
    under ``proof_dir/records`` so the previous installation's records remain
    available for investigation.  The fix is then installed through
    :func:`installer.install` with :class:`SchemeDictionaryDestination`
    (overwriting existing files by default), and a
    :func:`audit_coverage` report is written as JSON, Markdown and cleanup
    CSV under ``proof_dir``.

    :return: the generated :class:`CoverageReport`.
    """
    proof_root = Path(proof_dir)
    archive_root = proof_root / "records"
    archive_root.mkdir(parents=True, exist_ok=True)

    with _resolve_fix(fix) as (source, descriptor):
        preserved = (
            archive_records(
                scheme_dict,
                archive_dir=archive_root,
                distribution=source.distribution,
            )
            if archive_old_records
            else []
        )

        destination = SchemeDictionaryDestination(
            dict(scheme_dict),
            interpreter=interpreter or sys.executable,
            script_kind=script_kind or get_launcher_kind(),
            hash_algorithm=hash_algorithm,
            bytecode_optimization_levels=bytecode_optimization_levels,
            overwrite_existing=overwrite_existing,
        )
        install(source=source, destination=destination, additional_metadata={})

        report = audit_coverage(
            source,
            scheme_dict,
            interpreter=interpreter,
            script_kind=script_kind,
            deployment_root=deployment_root,
            exclude_paths=[proof_root, archive_root],
            preserved_records=preserved,
        )

    report.write_json(proof_root / "coverage-report.json")
    report.write_markdown(proof_root / "coverage-report.md")
    report.write_cleanup_csv(proof_root / "cleanup-entries.csv")
    return report


def _get_parser() -> argparse.ArgumentParser:
    """Build the command-line parser for ``python -m installer.patchproof``."""
    parser = argparse.ArgumentParser(
        prog="python -m installer.patchproof",
        description=(
            "Prove which objects of an approved fix wheel are actually "
            "covered in a deployed directory, and list cleanup entries."
        ),
    )
    parser.add_argument(
        "--fix", required=True, metavar="WHEEL", help="approved fix wheel (fix input)"
    )
    parser.add_argument(
        "--prefix",
        required=True,
        metavar="PREFIX",
        help="deployment prefix directory (the already deployed directory)",
    )
    parser.add_argument(
        "--proof-dir",
        metavar="DIR",
        help="directory for preserved old RECORDs and report artifacts (required with --apply)",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="install the fix via the real installer entry before auditing",
    )
    parser.add_argument(
        "--interpreter",
        default=None,
        metavar="PYTHON",
        help="interpreter path embedded in generated script shebangs (default: current interpreter)",
    )
    parser.add_argument(
        "--script-kind",
        default=None,
        choices=["posix", "win-ia32", "win-amd64", "win-arm", "win-arm64"],
        help="launcher kind for generated scripts (default: this platform)",
    )
    parser.add_argument(
        "--json-out", default=None, metavar="PATH", help="write the JSON proof to PATH"
    )
    parser.add_argument(
        "--markdown-out",
        default=None,
        metavar="PATH",
        help="write the Markdown proof to PATH",
    )
    parser.add_argument(
        "--no-fail-on-gap",
        action="store_true",
        help="exit with status 0 even when stale or missing objects remain",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the patch coverage CLI.

    Returns ``0`` when every planned object is covered (or
    ``--no-fail-on-gap`` is set), otherwise ``1`` so the proof can gate a
    deployment check.
    """
    args = _get_parser().parse_args(argv)

    # Reuse the exact scheme calculation of ``python -m installer`` so the
    # proof maps paths the same way the installer would.
    from installer.__main__ import _get_scheme_dict

    with WheelFile.open(args.fix) as source:
        scheme_dict = _get_scheme_dict(source.distribution, prefix=args.prefix)

        if args.apply:
            if not args.proof_dir:
                raise SystemExit("--proof-dir is required when --apply is used")
            report = apply_patch_with_proof(
                args.fix,
                scheme_dict,
                proof_dir=args.proof_dir,
                interpreter=args.interpreter,
                script_kind=cast("LauncherKind | None", args.script_kind),
                deployment_root=args.prefix,
            )
        else:
            report = audit_coverage(
                args.fix,
                scheme_dict,
                interpreter=args.interpreter,
                script_kind=cast("LauncherKind | None", args.script_kind),
                deployment_root=args.prefix,
            )

    sys.stdout.write(report.render_text())
    if args.json_out is not None:
        report.write_json(args.json_out)
    if args.markdown_out is not None:
        report.write_markdown(args.markdown_out)

    if args.no_fail_on_gap or report.is_fully_covered:
        return 0
    return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
