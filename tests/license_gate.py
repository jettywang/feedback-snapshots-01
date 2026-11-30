"""Offline release gate for ``License-File`` metadata against archive contents.

The gate reads each distribution's own core metadata through
:func:`packaging.metadata.Metadata.from_email` and compares its ``License-File``
declarations with the member list of that same archive.  Declarations are never
combined across artifacts, so two artifacts that contain a file with the same
basename at different relative paths cannot satisfy each other's declarations.

Statuses reported per artifact:

``pass``
    Every declaration is present at its expected archive location.
``fail``
    At least one declaration is absent from this artifact.
``undeclared``
    The metadata has no ``License-File`` field (legal for Metadata-Version
    before 2.4); there is nothing to match.
``duplicate``
    The metadata repeats a declaration; the gate refuses to choose one.
``invalid``
    The metadata cannot be used (invalid version gating, paths, or archive).

Run as a script::

    python tests/license_gate.py dist/*.whl dist/*.tar.gz

Exit status is 0 only when every artifact passes or is legally undeclared.
"""

from __future__ import annotations

import argparse
import pathlib
import sys
import tarfile
import zipfile
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

from packaging.errors import ExceptionGroup
from packaging.metadata import Metadata, parse_email
from packaging.utils import (
    InvalidSdistFilename,
    InvalidWheelFilename,
    parse_sdist_filename,
    parse_wheel_filename,
)

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping, Sequence

__all__ = [
    "Artifact",
    "ArtifactResult",
    "FileResult",
    "check_artifact",
    "check_artifacts",
    "load_artifact",
    "main",
]


# ``License-File`` was introduced in core metadata 2.4 (PEP 639).
LICENSE_FILE_METADATA_VERSION = (2, 4)

# PEP 639 stores wheel license files under ``<dist-info>/licenses/``.
WHEEL_LICENSE_DIR = "licenses"

Status = Literal["pass", "fail", "undeclared", "duplicate", "invalid"]


@dataclass(frozen=True)
class Artifact:
    """One distribution file and the metadata/members read from it."""

    path: pathlib.Path
    """The distribution file, used for reporting."""

    metadata_version: str
    """The ``Metadata-Version`` value from this artifact's metadata."""

    declarations: tuple[str, ...]
    """The ``License-File`` values in declaration order (may repeat)."""

    members: frozenset[str]
    """Every archive member name, normalized to POSIX separators."""

    dist_info: str | None = None
    """The ``.dist-info`` directory for a wheel, else ``None``."""

    sdist_root: str | None = None
    """The ``<name>-<version>`` root for an sdist, else ``None``."""

    def expected_locations(self, declared: str) -> tuple[str, ...]:
        """Return the locations that may contain *declared*.

        PEP 639 places wheel license files in ``<dist-info>/licenses/``;
        sdists keep them at their declared path under the archive root.  A
        wheel without a ``.dist-info`` directory (or an sdist with a flat
        layout) falls back to the declared path inside this same archive.
        """
        if self.dist_info is not None:
            return (f"{self.dist_info}/{WHEEL_LICENSE_DIR}/{declared}",)
        if self.sdist_root is not None:
            return (f"{self.sdist_root}/{declared}",)
        return (declared,)


@dataclass(frozen=True)
class FileResult:
    """The outcome for one distinct declared license file."""

    declared: str
    """The declared path, unchanged from the metadata."""

    expected: tuple[str, ...]
    """The archive location(s) checked for this declaration."""

    present: tuple[str, ...]
    """The expected locations actually present in this artifact."""

    @property
    def ok(self) -> bool:
        return bool(self.present)


@dataclass(frozen=True)
class ArtifactResult:
    """The outcome for one artifact, independent of every other artifact."""

    path: pathlib.Path
    status: Status
    metadata_version: str | None = None
    declarations: tuple[str, ...] = ()
    files: tuple[FileResult, ...] = ()
    duplicates: tuple[str, ...] = ()
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.status in {"pass", "undeclared"}


def _normalize_member(name: str) -> str:
    name = name.replace("\\", "/")
    while name.startswith("./"):
        name = name[2:]
    return name


def _unique(values: Iterable[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(values))


def _parse_metadata(data: bytes) -> tuple[str, tuple[str, ...]]:
    """Return ``(metadata_version, declarations)`` from raw METADATA/PKG-INFO.

    Uses :meth:`packaging.metadata.Metadata.from_email` so the same Core
    Metadata rules (including the 2.4 introduction of ``License-File`` and the
    path restrictions) decide whether a declaration is usable.
    """
    raw, _unparsed = parse_email(data)
    version = raw.get("metadata_version")
    if not isinstance(version, str):
        raise ValueError("metadata is missing Metadata-Version")

    try:
        validated = Metadata.from_email(data)
    except ExceptionGroup as exc_group:
        fields = sorted(
            {getattr(error, "field", str(error)) for error in exc_group.exceptions}
        )
        raise ValueError(f"invalid metadata: {', '.join(fields)}") from exc_group
    return version, tuple(validated.license_files or ())


def _read_wheel(path: pathlib.Path) -> Artifact:
    try:
        parse_wheel_filename(path.name)
    except InvalidWheelFilename as exc:
        raise ValueError(str(exc)) from exc

    with zipfile.ZipFile(path) as archive:
        members = frozenset(_normalize_member(name) for name in archive.namelist())
        metadata_members = sorted(
            member
            for member in members
            if member.count("/") == 1 and member.endswith(".dist-info/METADATA")
        )
        if len(metadata_members) != 1:
            raise ValueError(
                "expected exactly one .dist-info/METADATA, "
                f"found {len(metadata_members)}"
            )
        metadata_member = metadata_members[0]
        data = archive.read(metadata_member)

    version, declarations = _parse_metadata(data)
    return Artifact(
        path=path,
        metadata_version=version,
        declarations=declarations,
        members=members,
        dist_info=metadata_member.rsplit("/", 1)[0],
    )


def _read_sdist(path: pathlib.Path) -> Artifact:
    try:
        name, version = parse_sdist_filename(path.name)
    except InvalidSdistFilename as exc:
        raise ValueError(str(exc)) from exc

    expected_root = f"{name}-{version}"
    opener = zipfile.ZipFile if path.name.endswith(".zip") else tarfile.open
    with opener(path) as archive:
        if isinstance(archive, zipfile.ZipFile):
            members = frozenset(_normalize_member(n) for n in archive.namelist())
            data = _read_zip_member(archive, members, expected_root)
        else:
            members = frozenset(_normalize_member(n) for n in archive.getnames())
            data = _read_tar_member(archive, members, expected_root)

    metadata_version, declarations = _parse_metadata(data)
    return Artifact(
        path=path,
        metadata_version=metadata_version,
        declarations=declarations,
        members=members,
        sdist_root=_sdist_root(members, expected_root),
    )


def _sdist_root(members: frozenset[str], expected_root: str) -> str | None:
    if f"{expected_root}/PKG-INFO" in members:
        return expected_root
    for member in sorted(members):
        if member.endswith("/PKG-INFO") and member.count("/") == 1:
            return member.rsplit("/", 1)[0]
    return None


def _read_zip_member(
    archive: zipfile.ZipFile, members: frozenset[str], root: str
) -> bytes:
    candidates = sorted(
        member for member in members if member in {f"{root}/PKG-INFO", "PKG-INFO"}
    )
    if len(candidates) != 1:
        raise ValueError(f"expected exactly one PKG-INFO, found {len(candidates)}")
    return archive.read(candidates[0])


def _read_tar_member(
    archive: tarfile.TarFile, members: frozenset[str], root: str
) -> bytes:
    candidates = sorted(
        member for member in members if member in {f"{root}/PKG-INFO", "PKG-INFO"}
    )
    if len(candidates) != 1:
        raise ValueError(f"expected exactly one PKG-INFO, found {len(candidates)}")
    extracted = archive.extractfile(candidates[0])
    if extracted is None:
        raise ValueError(f"cannot read {candidates[0]!r}")
    return extracted.read()


def load_artifact(path: pathlib.Path) -> Artifact:
    """Read one distribution file's metadata and archive member list."""
    if path.name.endswith(".whl"):
        return _read_wheel(path)
    if path.name.endswith((".tar.gz", ".zip")):
        return _read_sdist(path)
    raise ValueError(f"unsupported distribution file: {path.name!r}")


def check_artifact(
    path: pathlib.Path,
    *,
    members: Iterable[str] | None = None,
) -> ArtifactResult:
    """Check one artifact against its own declarations.

    *members* may be supplied by a caller that already has an archive listing.
    It replaces the member list used for matching (for example, to demonstrate
    what happens when all artifacts' files are pooled), but the declarations
    still come from this artifact's own metadata.
    """
    try:
        artifact = load_artifact(path)
    except (
        OSError,
        ValueError,
        zipfile.BadZipFile,
        tarfile.TarError,
    ) as exc:
        return ArtifactResult(path=path, status="invalid", error=str(exc))

    if members is not None:
        artifact = Artifact(
            path=artifact.path,
            metadata_version=artifact.metadata_version,
            declarations=artifact.declarations,
            members=frozenset(_normalize_member(name) for name in members),
            dist_info=artifact.dist_info,
            sdist_root=artifact.sdist_root,
        )

    declarations = artifact.declarations
    if not declarations:
        return ArtifactResult(
            path=path,
            status="undeclared",
            metadata_version=artifact.metadata_version,
        )

    duplicates = tuple(
        sorted(
            {declared for declared in declarations if declarations.count(declared) > 1}
        )
    )

    files = []
    for declared in _unique(declarations):
        expected = artifact.expected_locations(declared)
        present = tuple(
            location for location in expected if location in artifact.members
        )
        files.append(FileResult(declared=declared, expected=expected, present=present))

    if duplicates:
        status: Status = "duplicate"
    elif all(file_result.ok for file_result in files):
        status = "pass"
    else:
        status = "fail"

    return ArtifactResult(
        path=path,
        status=status,
        metadata_version=artifact.metadata_version,
        declarations=declarations,
        files=tuple(files),
        duplicates=duplicates,
    )


def check_artifacts(
    paths: Iterable[pathlib.Path],
    *,
    members_by_path: Mapping[pathlib.Path, Iterable[str]] | None = None,
) -> list[ArtifactResult]:
    """Check each artifact independently; results are never merged."""
    members_by_path = members_by_path or {}
    return [check_artifact(path, members=members_by_path.get(path)) for path in paths]


def _format_file(result: FileResult) -> str:
    if result.ok:
        return f"    ok       {result.declared} -> {result.present[0]}"
    expected = " or ".join(result.expected)
    return f"    missing  {result.declared} (expected {expected})"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="+", type=pathlib.Path)
    args = parser.parse_args(argv)

    results = check_artifacts(args.paths)
    for result in results:
        version = result.metadata_version or "?"
        print(f"{result.path.name}: {result.status} (Metadata-Version {version})")
        for file_result in result.files:
            print(_format_file(file_result))
        if result.duplicates:
            print(f"    repeated {', '.join(result.duplicates)}")
        if result.error:
            print(f"    error    {result.error}")

    return 0 if all(result.ok for result in results) else 1


if __name__ == "__main__":
    sys.exit(main())
