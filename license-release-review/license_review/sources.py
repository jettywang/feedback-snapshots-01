"""Load metadata text from a loose metadata file or from a built artifact.

The drill's primary inputs are the three local metadata snippets in
``fixtures/metadata``. The same loader also reads the ``*.dist-info/METADATA``
member of a wheel/zip and the ``PKG-INFO`` member of an sdist tarball, so the
prototype can review the metadata exactly as it sits inside a release artifact.
No network access and no archive extraction to disk is required.
"""

from __future__ import annotations

import tarfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class SourceError(ValueError):
    pass


@dataclass(frozen=True)
class ArtifactSource:
    label: str
    """Human-readable, traceable source label (absolute file path or archive!member)."""

    text: str
    kind: str
    """``file`` or ``archive``."""

    path: str | None = None
    archive: str | None = None
    member: str | None = None


def _resolve(path_value: str, base_dir: str | Path | None) -> Path:
    path = Path(path_value)
    if not path.is_absolute() and base_dir is not None:
        path = Path(base_dir) / path
    return path.resolve()


def _read_zip_metadata(archive_path: Path, member: str | None) -> tuple[str, str]:
    try:
        with zipfile.ZipFile(archive_path) as archive:
            names = archive.namelist()
            if member is not None:
                if member not in names:
                    raise SourceError(
                        f"metadata member {member!r} not found in {archive_path}"
                    )
                chosen = member
            else:
                dist_info = [n for n in names if n.endswith(".dist-info/METADATA")]
                pkg_info = [n for n in names if n.endswith("PKG-INFO")]
                candidates = dist_info or pkg_info
                if not candidates:
                    raise SourceError(
                        f"no .dist-info/METADATA or PKG-INFO member in {archive_path}"
                    )
                chosen = candidates[0]
            raw = archive.read(chosen)
    except (zipfile.BadZipFile, OSError) as exc:
        raise SourceError(f"cannot read zip/wheel {archive_path}: {exc}") from exc
    return raw.decode("utf-8"), chosen


def _read_tar_metadata(archive_path: Path, member: str | None) -> tuple[str, str]:
    try:
        with tarfile.open(archive_path, "r:*") as archive:
            members = archive.getnames()
            if member is not None:
                if member not in members:
                    raise SourceError(
                        f"metadata member {member!r} not found in {archive_path}"
                    )
                chosen = member
            else:
                pkg_info = [n for n in members if n.endswith("PKG-INFO")]
                dist_info = [n for n in members if n.endswith(".dist-info/METADATA")]
                candidates = pkg_info or dist_info
                if not candidates:
                    raise SourceError(
                        f"no PKG-INFO or .dist-info/METADATA member in {archive_path}"
                    )
                chosen = candidates[0]
            tar_member = archive.getmember(chosen)
            extracted = archive.extractfile(tar_member)
            if extracted is None:
                raise SourceError(f"member {chosen!r} is not a regular file in {archive_path}")
            raw = extracted.read()
    except (tarfile.TarError, OSError) as exc:
        raise SourceError(f"cannot read tar/sdist {archive_path}: {exc}") from exc
    return raw.decode("utf-8"), chosen


def load_artifact_source(
    spec: dict[str, Any], *, base_dir: str | Path | None = None
) -> ArtifactSource:
    """Return the metadata text for an artifact spec.

    A spec may use ``path`` for a loose metadata file, or ``archive_path``
    (optionally with ``metadata_member``) for a wheel/zip or sdist tarball.
    """
    archive_value = spec.get("archive_path")
    if archive_value:
        archive_path = _resolve(str(archive_value), base_dir)
        if not archive_path.exists():
            raise SourceError(f"archive for artifact {spec.get('id')} not found: {archive_path}")
        member = spec.get("metadata_member")
        member_value = str(member) if member else None
        suffix = archive_path.name.lower()
        if suffix.endswith((".whl", ".zip")):
            text, chosen_member = _read_zip_metadata(archive_path, member_value)
        elif suffix.endswith((".tar.gz", ".tgz", ".tar", ".tar.bz2", ".tar.xz")):
            text, chosen_member = _read_tar_metadata(archive_path, member_value)
        else:
            # Try zip first, then tar, for extension-less or unusual archives.
            try:
                text, chosen_member = _read_zip_metadata(archive_path, member_value)
            except SourceError:
                text, chosen_member = _read_tar_metadata(archive_path, member_value)
        return ArtifactSource(
            label=f"{archive_path}!{chosen_member}",
            text=text,
            kind="archive",
            archive=str(archive_path),
            member=chosen_member,
        )

    path_value = spec.get("path")
    if not path_value:
        raise SourceError(f"artifact {spec.get('id')} must define 'path' or 'archive_path'")
    metadata_path = _resolve(str(path_value), base_dir)
    if not metadata_path.exists():
        raise SourceError(
            f"metadata file for artifact {spec.get('id')} not found: {metadata_path}"
        )
    try:
        text = metadata_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise SourceError(f"cannot read metadata {metadata_path}: {exc}") from exc
    return ArtifactSource(label=str(metadata_path), text=text, kind="file", path=metadata_path)  # type: ignore[call-arg]
