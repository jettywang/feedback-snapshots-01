"""Reusable backend: receive a wheel plus caller metadata and install it.

The backend is a thin, policy-bearing wrapper around the public
:func:`installer.install` entry point.  It uses the library's documented
``additional_metadata`` seam (see ``src/installer/_core.py``) so that every
caller-provided file is written into ``.dist-info`` and covered by the
regenerated PEP 376 ``RECORD`` with freshly computed hashes.

Compliance guarantees implemented here:

* the wheel's own RECORD is validated before anything is written (fail closed);
* publisher files are never shadowed by caller metadata (name collision check);
* same-purpose double declarations are resolved with explicit scope/attribution;
* a machine-readable provenance manifest is written and RECORD-covered.
"""

from __future__ import annotations

import hashlib
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import installer
from installer.destinations import SchemeDictionaryDestination
from installer.records import parse_record_file
from installer.sources import WheelFile
from installer.utils import (
    get_launcher_kind,
    parse_entrypoints,
    parse_metadata_file,
)

from .manifest import (
    BACKEND_NAME,
    BACKEND_VERSION,
    DIRECT_URL_METADATA_NAME,
    INSTALLER_METADATA_FILE,
    PROVENANCE_MANIFEST_REL,
    REQUESTED_METADATA_FILE,
    build_manifest,
    dumps_manifest,
    resolve_overlaps,
    script_record_prefix,
)
from .model import (
    ORIGIN_PUBLISHER,
    Claim,
    DeploymentMetadata,
    PublisherSnapshot,
)
from .errors import AttributionError

__all__ = [
    "InstallResult",
    "default_scheme_dict",
    "install_wheel_with_provenance",
    "load_publisher_snapshot",
    "sha256_file",
    "validate_wheel_record",
]


@dataclass(frozen=True)
class InstallResult:
    """Paths and data produced by one provenance-aware installation."""

    wheel_path: Path
    target_prefix: Path
    purelib: Path
    dist_info_dir: Path
    record_path: Path
    manifest_path: Path
    manifest: dict[str, Any]
    additional_metadata: dict[str, bytes]


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def default_scheme_dict(
    target_prefix: str | Path, distribution: str
) -> dict[str, str]:
    """Build a predictable POSIX scheme under ``target_prefix``.

    Layout::

        <prefix>/lib/python<X.Y>/site-packages/   (purelib + platlib)
        <prefix>/bin/                             (scripts)
        <prefix>/include/<distribution>/          (headers)
    """

    root = Path(target_prefix)
    python_tag = f"{sys.version_info.major}.{sys.version_info.minor}"
    purelib = root / "lib" / f"python{python_tag}" / "site-packages"
    return {
        "purelib": str(purelib),
        "platlib": str(purelib),
        "scripts": str(root / "bin"),
        "data": str(root),
        "headers": str(root / "include" / distribution),
    }


def _message_headers(message: Any) -> dict[str, Any]:
    headers: dict[str, Any] = {}
    for key in message.keys():
        values = message.get_all(key) or []
        headers[key] = values[0] if len(values) == 1 else list(values)
    return headers


def _extract_publisher_claims(
    source: WheelFile, dist_info_dir: str
) -> list[Claim]:
    """Read publisher-structured provenance sidecars from the wheel.

    Convention: JSON files under ``<dist-info>/compliance/`` that carry a
    ``purpose`` are publisher declarations.  The demo wheel ships
    ``compliance/release-approval.json``.
    """

    claims: list[Claim] = []
    for filename in source.dist_info_filenames:
        if not filename.startswith("compliance/") or not filename.endswith(".json"):
            continue
        try:
            payload = json.loads(source.read_dist_info(filename))
        except (json.JSONDecodeError, UnicodeDecodeError):
            continue
        if not isinstance(payload, dict) or not payload.get("purpose"):
            continue
        claims.append(
            Claim(
                purpose=str(payload["purpose"]),
                identifier=str(
                    payload.get("approval_id")
                    or payload.get("claim_id")
                    or payload.get("id")
                    or ""
                ),
                reference=(
                    payload.get("approval_reference")
                    or payload.get("reference")
                    or payload.get("url")
                ),
                declared_by=str(
                    payload.get("declared_by")
                    or payload.get("publisher")
                    or "publisher"
                ),
                scope=str(payload.get("scope") or "artifact"),
                scope_target=str(
                    payload.get("scope_target") or source.distribution
                ),
                origin=ORIGIN_PUBLISHER,
                source_file=f"{dist_info_dir}/{filename}",
                statement=payload.get("statement"),
                raw=payload,
            )
        )
    return claims


def load_publisher_snapshot(wheel_path: str | Path) -> PublisherSnapshot:
    """Parse every publisher-owned metadata record from a wheel."""

    wheel_path = Path(wheel_path)
    with WheelFile.open(wheel_path) as source:
        dist_info_dir = source.dist_info_dir
        metadata_message = parse_metadata_file(
            source.read_dist_info("METADATA")
        )
        wheel_message = parse_metadata_file(source.read_dist_info("WHEEL"))
        record_rows = list(
            parse_record_file(source.read_dist_info("RECORD").splitlines())
        )
        entry_points_text: str | None = None
        if "entry_points.txt" in source.dist_info_filenames:
            entry_points_text = source.read_dist_info("entry_points.txt")
        claims = _extract_publisher_claims(source, dist_info_dir)

        metadata_headers = _message_headers(metadata_message)
        wheel_headers = {
            key: str(value) for key, value in _message_headers(wheel_message).items()
        }
        dist_info_files = list(source.dist_info_filenames)
        distribution = source.distribution
        version = source.version

    stat = wheel_path.stat()
    return PublisherSnapshot(
        wheel_path=wheel_path,
        wheel_filename=wheel_path.name,
        wheel_sha256=sha256_file(wheel_path),
        wheel_size=stat.st_size,
        distribution=distribution,
        version=version,
        dist_info_dir=dist_info_dir,
        metadata_headers=metadata_headers,
        wheel_headers=wheel_headers,
        record_rows=record_rows,
        dist_info_files=dist_info_files,
        entry_points_text=entry_points_text,
        claims=claims,
    )


def validate_wheel_record(wheel_path: str | Path) -> None:
    """Validate the wheel against its own RECORD (paths, sizes, hashes).

    Uses the public ``WheelFile.validate_record`` entry point; any issue raises
    ``installer.sources._WheelFileValidationError`` (a ``ValueError``).
    """

    with WheelFile.open(wheel_path) as source:
        source.validate_record(validate_contents=True)


def _direct_url_payload(
    deployment: DeploymentMetadata, wheel_path: Path
) -> dict[str, Any]:
    url = deployment.source_url
    if not url or "://" not in url:
        # A received local wheel is itself the direct source (PEP 610 file URL).
        url = wheel_path.resolve().as_uri()
    return {"url": url, "dir_info": {}}


def _script_attribution_entries(
    snapshot: PublisherSnapshot, scheme_dict: dict[str, str]
) -> list[dict[str, str]]:
    if not snapshot.entry_points_text:
        return []
    prefix = script_record_prefix(scheme_dict)
    entries: list[dict[str, str]] = []
    for name, _module, _attr, section in parse_entrypoints(
        snapshot.entry_points_text
    ):
        entries.append({"path": f"{prefix}{name}", "section": section})
    return entries


def build_additional_metadata(
    *,
    snapshot: PublisherSnapshot,
    deployment: DeploymentMetadata,
    manifest: dict[str, Any],
    wheel_path: Path,
) -> dict[str, bytes]:
    """Build the ``additional_metadata`` mapping handed to ``installer.install``.

    Keys are file names relative to ``<dist-info>``.  A collision with a file
    already present in the wheel is refused: the deployer seam must not be able
    to replace publisher-owned records such as ``METADATA`` or ``WHEEL``.
    """

    additional: dict[str, bytes] = {
        INSTALLER_METADATA_FILE: f"{BACKEND_NAME}\n".encode("utf-8"),
        DIRECT_URL_METADATA_NAME: (
            json.dumps(
                _direct_url_payload(deployment, wheel_path),
                separators=(",", ":"),
            )
            + "\n"
        ).encode("utf-8"),
        PROVENANCE_MANIFEST_REL: dumps_manifest(manifest),
    }
    if deployment.requested:
        additional[REQUESTED_METADATA_FILE] = b""

    collisions = set(additional) & set(snapshot.dist_info_files)
    if collisions:
        raise AttributionError(
            "deployer metadata would shadow publisher-owned wheel files: "
            f"{sorted(collisions)} in {snapshot.dist_info_dir}; "
            "caller metadata must use separate, non-overlapping file names"
        )
    return additional


def install_wheel_with_provenance(
    wheel: str | Path,
    target: str | Path,
    caller_metadata: DeploymentMetadata | dict[str, Any] | str | Path,
    *,
    scheme_dict: dict[str, str] | None = None,
    interpreter: str | None = None,
    overwrite_existing: bool = False,
    validate_wheel: bool = True,
    bytecode_optimization_levels: tuple[int, ...] = (),
) -> InstallResult:
    """Install ``wheel`` into ``target`` with attribution-aware metadata.

    :param wheel: path to the received ``.whl``.
    :param target: prefix directory; a standard POSIX scheme is derived unless
        ``scheme_dict`` is supplied explicitly.
    :param caller_metadata: a :class:`DeploymentMetadata`, a mapping, or a path
        to the caller's local metadata JSON file.
    :param validate_wheel: verify the wheel RECORD hashes before installing.
    :param overwrite_existing: allow replacing existing files in the target.
    """

    wheel_path = Path(wheel)
    target_prefix = Path(target)

    if isinstance(caller_metadata, DeploymentMetadata):
        deployment = caller_metadata
    elif isinstance(caller_metadata, dict):
        deployment = DeploymentMetadata.from_dict(caller_metadata)
    else:
        deployment = DeploymentMetadata.from_json_file(caller_metadata)

    if validate_wheel:
        validate_wheel_record(wheel_path)

    snapshot = load_publisher_snapshot(wheel_path)
    deployer_claim = deployment.to_claim()
    overlaps = resolve_overlaps(snapshot.claims, deployer_claim)

    schemes = scheme_dict or default_scheme_dict(
        target_prefix, snapshot.distribution
    )
    purelib = Path(schemes["purelib"])
    script_entries = _script_attribution_entries(snapshot, schemes)
    manifest = build_manifest(
        snapshot=snapshot,
        deployment=deployment,
        overlaps=overlaps,
        target_prefix=target_prefix,
        purelib=purelib,
        wheel_path=wheel_path,
        script_entries=script_entries,
    )
    additional = build_additional_metadata(
        snapshot=snapshot,
        deployment=deployment,
        manifest=manifest,
        wheel_path=wheel_path,
    )

    destination = SchemeDictionaryDestination(
        scheme_dict=schemes,
        interpreter=interpreter or sys.executable,
        script_kind=get_launcher_kind(),
        bytecode_optimization_levels=tuple(bytecode_optimization_levels),
        overwrite_existing=overwrite_existing,
    )

    with WheelFile.open(wheel_path) as source:
        installer.install(source, destination, additional)

    dist_info_dir = purelib / snapshot.dist_info_dir
    return InstallResult(
        wheel_path=wheel_path,
        target_prefix=target_prefix,
        purelib=purelib,
        dist_info_dir=dist_info_dir,
        record_path=dist_info_dir / "RECORD",
        manifest_path=dist_info_dir / PROVENANCE_MANIFEST_REL,
        manifest=manifest,
        additional_metadata=additional,
    )
