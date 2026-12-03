"""Local synthetic wheels and the record-only repair transform.

The wheels are real ZIP archives with the conventional ``*.dist-info``
metadata (``METADATA`` / ``WHEEL`` / ``RECORD``).  Content is fully
deterministic (fixed ZIP timestamps and fixed payloads), so rerunning the
investigation reproduces byte-identical artifacts and digests.

The repair transform mirrors what a tag-rewriting repair tool (e.g.
``auditwheel`` changing ``linux_x86_64`` to ``manylinux_*``) does at the
archive level: rewrite the ``Tag:`` line in ``WHEEL``, add repair
provenance/candidate markers, and regenerate ``RECORD``.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import re
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cibw_forensics.evidence import sha256_bytes

FIXED_ZIP_TIME = (2026, 1, 1, 0, 0, 0)
DIST_NAME = "depfix"
DIST_VERSION = "1.4.2"
PY_TAG = "cp312"
ABI_TAG = "cp312"
RAW_PLATFORM_TAG = "linux_x86_64"
RENAMED_PLATFORM_TAG = "manylinux_2_17_x86_64"

WHEEL_FILENAME_RE = re.compile(
    r"^(?P<dist>[A-Za-z0-9_.]+)-(?P<version>[^-]+)"
    r"(?:-(?P<build>[^-]+))?"
    r"-(?P<py>[^-]+)-(?P<abi>[^-]+)-(?P<plat>[^-]+)\.whl$"
)


@dataclass(frozen=True)
class WheelTags:
    python: str
    abi: str
    platform: str

    @property
    def tag(self) -> str:
        return f"{self.python}-{self.abi}-{self.platform}"

    def filename(self, distribution: str = DIST_NAME, version: str = DIST_VERSION) -> str:
        return wheel_filename(distribution, version, self.python, self.abi, self.platform)


def wheel_filename(
    distribution: str,
    version: str,
    python_tag: str,
    abi_tag: str,
    platform_tag: str,
    build_tag: str | None = None,
) -> str:
    build_part = f"-{build_tag}" if build_tag else ""
    return f"{distribution}-{version}{build_part}-{python_tag}-{abi_tag}-{platform_tag}.whl"


def parse_wheel_filename(name: str) -> dict[str, str] | None:
    match = WHEEL_FILENAME_RE.match(name)
    return match.groupdict() if match else None


def _record_hash(data: bytes) -> str:
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
    return f"sha256={digest}"


def build_record(members: list[tuple[str, bytes]], dist_info: str) -> bytes:
    """Build a wheel RECORD file (the RECORD entry itself is omitted)."""
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, lineterminator="\n")
    for name, data in members:
        if name == f"{dist_info}/RECORD":
            continue
        writer.writerow([name, _record_hash(data), len(data)])
    return buffer.getvalue().encode("utf-8")


def write_deterministic_zip(path: Path, members: list[tuple[str, bytes]]) -> None:
    """Write a ZIP with fixed timestamps/metadata so bytes are reproducible."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, data in members:
            info = zipfile.ZipInfo(name, date_time=FIXED_ZIP_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3  # Unix, so external_attr carries mode bits
            info.external_attr = (0o644 & 0xFFFF) << 16
            archive.writestr(info, data)


def read_members(path: Path) -> list[tuple[str, bytes]]:
    with zipfile.ZipFile(path) as archive:
        bad = archive.testzip()
        if bad is not None:
            raise ValueError(f"corrupt zip member {bad!r} in {path}")
        return [(info.filename, archive.read(info.filename)) for info in archive.infolist()]


def read_wheel_tag(path: Path) -> str:
    members = dict(read_members(path))
    wheel_name = next(name for name in members if name.endswith(".dist-info/WHEEL"))
    for line in members[wheel_name].decode("utf-8").splitlines():
        if line.startswith("Tag:"):
            return line.split(":", 1)[1].strip()
    raise ValueError(f"No Tag line in {wheel_name} of {path}")


def _metadata_bytes() -> bytes:
    return (
        "Metadata-Version: 2.4\n"
        f"Name: {DIST_NAME}\n"
        f"Version: {DIST_VERSION}\n"
        "Summary: Synthetic dependency wheel for the cibuildwheel repair-stage investigation\n"
        "Author-email: Forensics <forensics@example.invalid>\n"
        "Classifier: Private :: Do Not Upload\n"
    ).encode("utf-8")


def _wheel_bytes(tag: str) -> bytes:
    return (
        "Wheel-Version: 1.0\n"
        "Generator: cibw-repair-lineage-investigation (synthetic)\n"
        "Root-Is-Purelib: false\n"
        f"Tag: {tag}\n"
    ).encode("utf-8")


def _init_module_bytes() -> bytes:
    return (
        '"""Synthetic depfix package: a stand-in for a built dependency wheel."""\n'
        f'__version__ = "{DIST_VERSION}"\n'
        'BUILD_FINGERPRINT = "cibw-forensics-synthetic-build-0001"\n'
        'REPAIR_STAGE_MARKER = "pre-repair:linux_x86_64"\n'
    ).encode("utf-8")


def _native_stub_bytes() -> bytes:
    # Deterministic stand-in for a compiled extension that repair would audit.
    return b"SYNTHETIC-NATIVE-EXTENSION-STUB\n" + bytes((i * 37) % 256 for i in range(512))


def synthesize_raw_wheel(destination: Path) -> Path:
    """Create the raw wheel as the build stage would leave it in ``built_wheel/``."""
    destination = Path(destination)
    tag = WheelTags(PY_TAG, ABI_TAG, RAW_PLATFORM_TAG)
    dist_info = f"{DIST_NAME}-{DIST_VERSION}.dist-info"
    members: list[tuple[str, bytes]] = [
        (f"{DIST_NAME}/__init__.py", _init_module_bytes()),
        (f"{DIST_NAME}/_native_stub.bin", _native_stub_bytes()),
        (f"{dist_info}/METADATA", _metadata_bytes()),
        (f"{dist_info}/WHEEL", _wheel_bytes(tag.tag)),
        (f"{dist_info}/top_level.txt", f"{DIST_NAME}\n".encode("utf-8")),
    ]
    members.append((f"{dist_info}/RECORD", build_record(members, dist_info)))
    write_deterministic_zip(destination, members)
    return destination


@dataclass(frozen=True)
class RetagResult:
    destination: Path
    source_sha256: str
    destination_sha256: str
    tag_before: str
    tag_after: str
    added_members: tuple[str, ...]
    rewritten_members: tuple[str, ...]


def retag_wheel(
    source: Path,
    destination: Path,
    *,
    new_platform_tag: str,
    provenance: dict[str, Any] | None = None,
    candidate_marker: dict[str, str] | None = None,
) -> RetagResult:
    """Rewrite a wheel's platform tag (filename + WHEEL metadata) and re-seal RECORD.

    ``provenance`` adds ``depfix/repair_provenance.json`` (normal rename path);
    ``candidate_marker`` adds ``depfix/candidate_marker.txt`` (candidate path).
    All other members are copied byte-for-byte.
    """
    source = Path(source)
    destination = Path(destination)
    source_sha = sha256_bytes(source.read_bytes())
    members = read_members(source)
    dist_info = next(name.split("/", 1)[0] for name, _ in members if name.endswith(".dist-info/WHEEL"))
    tag_before = read_wheel_tag(source)

    new_tag = WheelTags(PY_TAG, ABI_TAG, new_platform_tag).tag
    rewritten: list[str] = []
    added: list[str] = []
    transformed: list[tuple[str, bytes]] = []

    for name, data in members:
        if name == f"{dist_info}/WHEEL":
            text = data.decode("utf-8")
            lines = [
                f"Tag: {new_tag}" if line.startswith("Tag:") else line
                for line in text.splitlines()
            ]
            data = ("\n".join(lines) + "\n").encode("utf-8")
            rewritten.append(name)
        elif name == f"{dist_info}/RECORD":
            continue  # regenerated below
        transformed.append((name, data))

    if provenance is not None:
        marker_name = f"{DIST_NAME}/repair_provenance.json"
        transformed.append(
            (marker_name, (json.dumps(provenance, ensure_ascii=False, indent=2) + "\n").encode())
        )
        added.append(marker_name)

    if candidate_marker is not None:
        marker_name = f"{DIST_NAME}/candidate_marker.txt"
        marker_text = "".join(f"{key}: {value}\n" for key, value in candidate_marker.items())
        transformed.append((marker_name, marker_text.encode("utf-8")))
        added.append(marker_name)

    transformed.append((f"{dist_info}/RECORD", build_record(transformed, dist_info)))
    write_deterministic_zip(destination, transformed)

    destination_sha = sha256_bytes(destination.read_bytes())
    tag_after = read_wheel_tag(destination)
    return RetagResult(
        destination=destination,
        source_sha256=source_sha,
        destination_sha256=destination_sha,
        tag_before=tag_before,
        tag_after=tag_after,
        added_members=tuple(added),
        rewritten_members=tuple(rewritten),
    )


def wheel_summary(path: Path) -> dict[str, Any]:
    """Small content summary used by inventories and reports."""
    path = Path(path)
    summary: dict[str, Any] = {
        "basename": path.name,
        "sha256": sha256_bytes(path.read_bytes()),
        "size": path.stat().st_size,
        "filename_tags": parse_wheel_filename(path.name),
    }
    try:
        summary["wheel_tag"] = read_wheel_tag(path)
        with zipfile.ZipFile(path) as archive:
            summary["zip_members"] = len(archive.namelist())
            summary["zip_integrity"] = "ok" if archive.testzip() is None else "corrupt"
    except (zipfile.BadZipFile, OSError) as exc:
        summary["zip_integrity"] = f"error: {exc}"
    return summary
