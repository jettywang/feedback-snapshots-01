"""Independent on-disk verification for a provenance-aware installation.

The verifier answers the reviewer's two core questions from the bytes on disk:

1. *写入来源* (write source): every installed file matches the regenerated
   RECORD hashes, and every publisher RECORD row from the original wheel
   matches the installed RECORD row — proving wheel bytes were propagated
   unchanged and deployer files were added through the declared seam.
2. *批准出处* (approval provenance): the manifest's deployer declaration matches
   the caller-supplied metadata item, publisher and deployer approval claims
   are both present with explicit scope/resolution, and the attribution policy
   joins to actual RECORD rows.

It also performs an ordinary installation check through
:mod:`importlib.metadata`, so the enriched ``.dist-info`` remains consumable by
standard Python tooling.
"""

from __future__ import annotations

import json
import os
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from installer.records import RecordEntry, parse_record_file
from installer.sources import WheelFile
from installer.utils import canonicalize_name, parse_metadata_file

from .backend import sha256_file
from .manifest import (
    BACKEND_NAME,
    DIRECT_URL_METADATA_NAME,
    INSTALLER_METADATA_FILE,
    PROVENANCE_MANIFEST_REL,
    REQUESTED_METADATA_FILE,
    SCHEMA_MANIFEST,
)
from .model import DeploymentMetadata

__all__ = ["Check", "VerificationReport", "find_dist_info", "verify_installation"]


@dataclass
class Check:
    name: str
    ok: bool
    detail: str


@dataclass
class VerificationReport:
    ok: bool
    checks: list[Check] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "checks": [asdict(check) for check in self.checks],
        }

    def lines(self) -> list[str]:
        return [
            f"[{'PASS' if check.ok else 'FAIL'}] {check.name}: {check.detail}"
            for check in self.checks
        ]


def find_dist_info(
    target: str | Path, wheel_path: str | Path | None = None
) -> tuple[Path, Path]:
    """Locate ``(purelib, dist_info_dir)`` for an installed target prefix."""

    target_path = Path(target)
    candidates = list(target_path.glob("lib/python*/site-packages/*.dist-info"))
    if not candidates:
        candidates = [
            path
            for path in target_path.rglob("*.dist-info")
            if path.is_dir() and (path / "METADATA").is_file()
        ]
    candidates = [
        path for path in candidates if (path / "METADATA").is_file()
    ]
    if wheel_path is not None:
        wanted = canonicalize_name(Path(wheel_path).name.split("-")[0])
        matched = [
            path
            for path in candidates
            if canonicalize_name(path.name.split("-")[0]) == wanted
        ]
        if matched:
            candidates = matched
    if not candidates:
        raise FileNotFoundError(
            f"no installed .dist-info with METADATA found under {target_path}"
        )
    dist_info = sorted(candidates)[-1]
    return dist_info.parent, dist_info


def _check_record_integrity(purelib: Path, dist_info: Path) -> Check:
    record_path = dist_info / "RECORD"
    try:
        rows = list(
            parse_record_file(record_path.read_text(encoding="utf-8").splitlines())
        )
    except Exception as exc:  # noqa: BLE001 - reported as a failed check
        return Check("record-integrity", False, f"cannot parse RECORD: {exc!r}")

    mismatches: list[str] = []
    checked = 0
    for row_path, hash_value, size_value in rows:
        if row_path.endswith("/RECORD"):
            continue
        file_path = purelib / row_path
        if not file_path.is_file():
            mismatches.append(f"missing {row_path}")
            continue
        try:
            entry = RecordEntry.from_elements(row_path, hash_value, size_value)
        except Exception as exc:  # noqa: BLE001
            mismatches.append(f"invalid RECORD row {row_path}: {exc!r}")
            continue
        with file_path.open("rb") as handle:
            if not entry.validate_stream(handle):
                mismatches.append(f"hash/size mismatch {row_path}")
        checked += 1

    if mismatches:
        return Check(
            "record-integrity",
            False,
            f"{checked} rows checked; problems: {'; '.join(mismatches[:10])}",
        )
    return Check(
        "record-integrity",
        True,
        f"all {checked} RECORD rows match bytes on disk (sha256/size)",
    )


def _check_tree_coverage(
    target_path: Path, purelib: Path, record_map: dict[str, tuple[str, str, str]]
) -> Check:
    """Every regular file under the prefix must be a RECORD row and vice versa.

    RECORD paths are relative to the purelib scheme root and may use ``../``
    escapes for other schemes (e.g. ``../../../bin/<script>``), so disk paths
    are converted with ``os.path.relpath(file, purelib)`` before joining.
    """

    on_disk: set[str] = set()
    for file_path in target_path.rglob("*"):
        if file_path.is_file():
            on_disk.add(os.path.relpath(str(file_path), start=str(purelib)))

    recorded = set(record_map)
    extra = sorted(on_disk - recorded)
    missing = sorted(recorded - on_disk)
    problems = []
    if extra:
        problems.append(f"on disk but absent from RECORD: {extra[:10]}")
    if missing:
        problems.append(f"in RECORD but missing on disk: {missing[:10]}")
    if problems:
        return Check("tree-coverage", False, "; ".join(problems))
    return Check(
        "tree-coverage",
        True,
        f"prefix tree contains exactly the {len(on_disk)} RECORD-tracked files",
    )


def _check_wheel_parity(
    wheel_path: Path, record_map: dict[str, tuple[str, str, str]]
) -> Check:
    try:
        with WheelFile.open(wheel_path) as source:
            wheel_rows = list(
                parse_record_file(
                    source.read_dist_info("RECORD").splitlines()
                )
            )
    except Exception as exc:  # noqa: BLE001
        return Check("wheel-byte-parity", False, f"cannot open wheel: {exc!r}")

    mismatches: list[str] = []
    compared = 0
    for row_path, hash_value, size_value in wheel_rows:
        if row_path.endswith("/RECORD"):
            continue
        installed_row = record_map.get(row_path)
        if installed_row is None:
            mismatches.append(f"wheel file absent from installed RECORD: {row_path}")
            continue
        if installed_row[1] != hash_value or installed_row[2] != size_value:
            mismatches.append(
                f"hash row diverged for {row_path} "
                f"(wheel {hash_value or '-'}/{size_value or '-'}, "
                f"installed {installed_row[1] or '-'}/{installed_row[2] or '-'})"
            )
        compared += 1

    if mismatches:
        return Check(
            "wheel-byte-parity",
            False,
            f"{compared} wheel rows compared; problems: "
            f"{'; '.join(mismatches[:10])}",
        )
    return Check(
        "wheel-byte-parity",
        True,
        f"all {compared} publisher RECORD rows match the installed RECORD "
        "(wheel bytes propagated unchanged)",
    )


def _check_deployer_files(dist_info: Path, deployment: DeploymentMetadata | None) -> list[Check]:
    checks: list[Check] = []

    installer_path = dist_info / INSTALLER_METADATA_FILE
    installer_text = installer_path.read_text(encoding="utf-8").strip() if installer_path.is_file() else ""
    checks.append(
        Check(
            "installer-identity",
            installer_text.startswith(BACKEND_NAME),
            f"{INSTALLER_METADATA_FILE}={installer_text!r} "
            f"(expected prefix {BACKEND_NAME!r})",
        )
    )

    requested_path = dist_info / REQUESTED_METADATA_FILE
    if deployment is None or deployment.requested:
        ok = requested_path.is_file() and requested_path.stat().st_size == 0
        checks.append(
            Check(
                "requested-marker",
                ok,
                f"{REQUESTED_METADATA_FILE} present and empty"
                if ok
                else f"{REQUESTED_METADATA_FILE} missing or non-empty",
            )
        )
    else:
        checks.append(
            Check(
                "requested-marker",
                not requested_path.exists(),
                f"{REQUESTED_METADATA_FILE} correctly absent (caller requested=False)",
            )
        )

    direct_url_path = dist_info / DIRECT_URL_METADATA_NAME
    try:
        direct_url = json.loads(direct_url_path.read_text(encoding="utf-8"))
        ok = isinstance(direct_url, dict) and bool(direct_url.get("url"))
        detail = f"{DIRECT_URL_METADATA_NAME} url={direct_url.get('url')!r}"
    except (OSError, json.JSONDecodeError) as exc:
        ok, detail = False, f"{DIRECT_URL_METADATA_NAME} unreadable: {exc!r}"
    checks.append(Check("direct-url-source", ok, detail))

    return checks


def _check_manifest(
    *,
    dist_info: Path,
    purelib: Path,
    wheel_path: Path | None,
    caller_metadata: DeploymentMetadata | None,
    record_map: dict[str, tuple[str, str, str]],
) -> tuple[Check, Check, Check, dict[str, Any] | None]:
    manifest_path = dist_info / PROVENANCE_MANIFEST_REL
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return (
            Check("provenance-manifest", False, f"cannot read manifest: {exc!r}"),
            Check("approval-provenance", False, "manifest unavailable"),
            Check("attribution-join", False, "manifest unavailable"),
            None,
        )

    schema_ok = manifest.get("schema") == SCHEMA_MANIFEST
    checks_wheel: list[str] = []
    if wheel_path is not None:
        actual_hash = sha256_file(wheel_path)
        manifest_hash = manifest.get("source_wheel", {}).get("sha256")
        if actual_hash != manifest_hash:
            checks_wheel.append(
                f"wheel sha256 {actual_hash} != manifest {manifest_hash}"
            )
    manifest_check = Check(
        "provenance-manifest",
        schema_ok and not checks_wheel,
        f"schema={manifest.get('schema')!r}; "
        + (
            "source wheel sha256 matches"
            if wheel_path is not None and not checks_wheel
            else "; ".join(checks_wheel) or "schema ok"
        ),
    )

    approval_details: list[str] = []
    approval_ok = True

    overlaps = manifest.get("overlaps", [])
    approval_overlaps = [o for o in overlaps if o.get("purpose") == "approval"]
    if not approval_overlaps:
        approval_ok = False
        approval_details.append("no same-purpose approval overlap recorded")
    for overlap in approval_overlaps:
        origins = {d.get("origin") for d in overlap.get("declarations", [])}
        if not {"publisher-wheel", "deployment-caller"} <= origins:
            approval_ok = False
            approval_details.append(
                f"approval overlap {overlap.get('purpose')} missing owner "
                f"attribution: {origins}"
            )
        if not overlap.get("resolution") or not overlap.get("rule"):
            approval_ok = False
            approval_details.append("approval overlap lacks resolution rule")

    deployer_decl = manifest.get("deployer", {}).get("declaration", {})
    for field_name in ("approval_id", "approver", "approval_reference"):
        if not str(deployer_decl.get(field_name) or "").strip():
            approval_ok = False
            approval_details.append(
                f"deployer declaration missing {field_name}"
            )

    if caller_metadata is not None:
        mismatches: list[str] = []
        for field_name in ("approval_id", "approver", "approval_reference"):
            expected = getattr(caller_metadata, field_name)
            actual = deployer_decl.get(field_name)
            if actual != expected:
                approval_ok = False
                mismatches.append(
                    f"manifest deployer {field_name}={actual!r} does not match "
                    f"caller metadata {expected!r}"
                )
        approval_details.extend(mismatches)
        if not mismatches:
            approval_details.append(
                "manifest deployer approval exactly matches caller metadata item "
                f"{caller_metadata.metadata_file!r}"
            )

    publisher_claims = manifest.get("publisher", {}).get("claims", [])
    for claim in publisher_claims:
        source_file = claim.get("source_file")
        if source_file and not (purelib / source_file).is_file():
            approval_ok = False
            approval_details.append(
                f"publisher claim source file missing on disk: {source_file}"
            )

    approval_check = Check(
        "approval-provenance",
        approval_ok,
        "; ".join(detail for detail in approval_details if detail)
        or "publisher + deployer approval claims, scopes and references verified",
    )

    missing_paths = [
        entry.get("path", "?")
        for entry in manifest.get("attribution", [])
        if entry.get("path") not in record_map
    ]
    attribution_check = Check(
        "attribution-join",
        not missing_paths,
        f"{len(manifest.get('attribution', []))} attribution entries all join "
        "to RECORD rows"
        if not missing_paths
        else f"attribution paths absent from RECORD: {missing_paths[:10]}",
    )

    return manifest_check, approval_check, attribution_check, manifest


def _check_standard_metadata(
    purelib: Path, dist_info: Path, expected_name: str | None
) -> Check:
    try:
        message = parse_metadata_file((dist_info / "METADATA").read_text("utf-8"))
    except OSError as exc:
        return Check("standard-metadata", False, f"METADATA unreadable: {exc!r}")
    name = message.get("Name")
    version = message.get("Version")
    ok = bool(name and version)
    if expected_name and canonicalize_name(name or "") != canonicalize_name(expected_name):
        ok = False
    detail = f"METADATA Name={name!r} Version={version!r} parsed by email parser"

    sys.path.insert(0, str(purelib))
    try:
        import importlib.metadata as importlib_metadata

        distribution = importlib_metadata.distribution(name or expected_name or "")
        dist_name = distribution.metadata.get("Name")
        installer_value = distribution.read_text(INSTALLER_METADATA_FILE)
        provenance_text = distribution.read_text(PROVENANCE_MANIFEST_REL)
        if not provenance_text:
            ok = False
            detail += "; importlib.metadata could not read provenance manifest"
        else:
            detail += (
                f"; importlib.metadata sees {dist_name!r}, "
                f"INSTALLER={installer_value.strip()!r}, provenance manifest readable"
            )
    except Exception as exc:  # noqa: BLE001
        ok = False
        detail += f"; importlib.metadata check failed: {exc!r}"
    finally:
        try:
            sys.path.remove(str(purelib))
        except ValueError:
            pass
    return Check("standard-metadata", ok, detail)


def verify_installation(
    *,
    target: str | Path,
    wheel: str | Path | None = None,
    caller_metadata: str | Path | DeploymentMetadata | None = None,
) -> VerificationReport:
    """Run all reviewer checks against an installed target prefix."""

    target_path = Path(target)
    wheel_path = Path(wheel) if wheel is not None else None
    deployment: DeploymentMetadata | None = None
    if isinstance(caller_metadata, DeploymentMetadata):
        deployment = caller_metadata
    elif caller_metadata is not None:
        deployment = DeploymentMetadata.from_json_file(caller_metadata)

    purelib, dist_info = find_dist_info(target_path, wheel_path)
    checks: list[Check] = []

    record_path = dist_info / "RECORD"
    try:
        rows = list(
            parse_record_file(record_path.read_text(encoding="utf-8").splitlines())
        )
        record_map = {row[0]: row for row in rows}
        record_parse_ok = True
        record_parse_detail = f"parsed {len(rows)} RECORD rows"
    except Exception as exc:  # noqa: BLE001
        record_map = {}
        record_parse_ok = False
        record_parse_detail = f"RECORD parse failed: {exc!r}"
    checks.append(Check("record-parse", record_parse_ok, record_parse_detail))

    if record_parse_ok:
        checks.append(_check_record_integrity(purelib, dist_info))
        checks.append(_check_tree_coverage(target_path, purelib, record_map))

    if wheel_path is not None and record_map:
        checks.append(_check_wheel_parity(wheel_path, record_map))

    checks.extend(_check_deployer_files(dist_info, deployment))

    manifest_check, approval_check, attribution_check, manifest = _check_manifest(
        dist_info=dist_info,
        purelib=purelib,
        wheel_path=wheel_path,
        caller_metadata=deployment,
        record_map=record_map,
    )
    checks.extend([manifest_check, approval_check, attribution_check])

    expected_name = manifest.get("publisher", {}).get("distribution") if manifest else None
    checks.append(_check_standard_metadata(purelib, dist_info, expected_name))

    return VerificationReport(ok=all(check.ok for check in checks), checks=checks)
