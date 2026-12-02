"""Tests for the wheel provenance backend and verifier.

Run from the repository root with the project venv::

    .venv/bin/python -m pytest compliance-provenance/tests -q
"""

from __future__ import annotations

import json
import shutil
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "demo"))

from build_demo_wheel import (  # noqa: E402
    DIST_INFO,
    WHEEL_FILENAME,
    build_record,
    build_wheel,
    wheel_files,
)
from wheel_provenance.backend import (  # noqa: E402
    install_wheel_with_provenance,
)
from wheel_provenance.errors import AttributionConflict, AttributionError
from wheel_provenance.manifest import resolve_overlaps
from wheel_provenance.model import Claim, DeploymentMetadata
from wheel_provenance.verify import verify_installation  # noqa: E402

CALLER_JSON = ROOT / "demo" / "deployment-approval.json"


@pytest.fixture
def wheel_path(tmp_path: Path) -> Path:
    return build_wheel(tmp_path / "dist")


@pytest.fixture
def caller_metadata(tmp_path: Path) -> Path:
    target = tmp_path / "deployment-approval.json"
    shutil.copy(CALLER_JSON, target)
    return target


def test_end_to_end_attribution_and_verification(
    wheel_path: Path, caller_metadata: Path, tmp_path: Path
) -> None:
    target = tmp_path / "installed"

    result = install_wheel_with_provenance(
        wheel=wheel_path,
        target=target,
        caller_metadata=caller_metadata,
    )

    report = verify_installation(
        target=target,
        wheel=wheel_path,
        caller_metadata=caller_metadata,
    )
    failed = [check for check in report.checks if not check.ok]
    assert report.ok, "\n".join(check.detail for check in failed)

    manifest = result.manifest
    assert manifest["schema"] == "wheel-deployment-provenance/1"
    assert manifest["source_wheel"]["sha256"] == __import__(
        "wheel_provenance.backend", fromlist=["sha256_file"]
    ).sha256_file(wheel_path)

    overlap = next(o for o in manifest["overlaps"] if o["purpose"] == "approval")
    assert overlap["rule"] == "distinct-scope-coexistence"
    assert overlap["artifact_authority"] == "REL-2026-0042"
    assert overlap["deployment_authority"] == "DEP-2026-0777"
    origins = {d["origin"] for d in overlap["declarations"]}
    assert origins == {"publisher-wheel", "deployment-caller"}

    # Publisher METADATA must reach disk byte-for-byte unchanged.
    with zipfile.ZipFile(wheel_path) as archive:
        wheel_metadata = archive.read(f"{DIST_INFO}/METADATA")
    installed_metadata = (
        result.dist_info_dir / "METADATA"
    ).read_bytes()
    assert installed_metadata == wheel_metadata

    # Every deployer-owned file is present and RECORD-covered (verifier proved
    # hashes); the manifest itself is readable as JSON on disk.
    assert (result.dist_info_dir / "INSTALLER").read_text().startswith(
        "wheel-provenance-backend"
    )
    assert (result.dist_info_dir / "REQUESTED").stat().st_size == 0
    direct_url = json.loads(
        (result.dist_info_dir / "direct_url.json").read_text()
    )
    assert direct_url["url"].startswith("file://")
    assert json.loads(result.manifest_path.read_text())["deployer"][
        "declaration"
    ]["approval_id"] == "DEP-2026-0777"


def test_wheel_record_tampering_is_rejected(
    wheel_path: Path, caller_metadata: Path, tmp_path: Path
) -> None:
    # Rewrite the wheel with a changed package module but a stale RECORD.
    tampered_dir = tmp_path / "tampered-wheel"
    tampered_dir.mkdir()
    tampered = tampered_dir / WHEEL_FILENAME
    files = wheel_files()
    files["compliance_demo/__init__.py"] = (
        files["compliance_demo/__init__.py"] + b"\n# tampered\n"
    )
    with zipfile.ZipFile(wheel_path) as src, zipfile.ZipFile(
        tampered, "w", zipfile.ZIP_DEFLATED
    ) as dst:
        for item in src.infolist():
            data = src.read(item.filename)
            if item.filename == "compliance_demo/__init__.py":
                data = files["compliance_demo/__init__.py"]
            dst.writestr(item, data)

    with pytest.raises(ValueError, match="didn't match RECORD|hash"):
        install_wheel_with_provenance(
            wheel=tampered,
            target=tmp_path / "target",
            caller_metadata=caller_metadata,
        )


def test_caller_cannot_shadow_publisher_dist_info_file(
    tmp_path: Path, caller_metadata: Path
) -> None:
    # Build a RECORD-consistent wheel that already carries an INSTALLER file
    # (a publisher-owned name the deployer seam wants to write as well).
    files = wheel_files()
    files[f"{DIST_INFO}/INSTALLER"] = b"publisher-owned installer identity\n"
    record = build_record(files)
    collision_dir = tmp_path / "collision-wheel"
    collision_dir.mkdir()
    injected = collision_dir / WHEEL_FILENAME
    with zipfile.ZipFile(injected, "w", zipfile.ZIP_DEFLATED) as archive:
        for arcname in sorted([*files, f"{DIST_INFO}/RECORD"]):
            data = record if arcname.endswith("/RECORD") else files[arcname]
            archive.writestr(arcname, data)

    with pytest.raises(AttributionError, match="collide|shadow"):
        install_wheel_with_provenance(
            wheel=injected,
            target=tmp_path / "target",
            caller_metadata=caller_metadata,
        )


def test_same_scope_conflicting_claims_raise() -> None:
    publisher = Claim(
        purpose="approval",
        identifier="REL-1",
        reference="https://x/1",
        declared_by="publisher",
        scope="deployment",
        scope_target="env",
        origin="publisher-wheel",
        source_file="METADATA",
    )
    deployer = DeploymentMetadata(
        approval_id="DEP-2",
        approver="a@example.com",
        approval_reference="https://y/2",
    ).to_claim(target_label="env")

    with pytest.raises(AttributionConflict):
        resolve_overlaps([publisher], deployer)

    matching = DeploymentMetadata(
        approval_id="REL-1",
        approver="a@example.com",
        approval_reference="https://x/1",
    ).to_claim(target_label="env")
    overlaps = resolve_overlaps([publisher], matching)
    assert overlaps[0].rule == "same-scope-corroborated"


def test_caller_metadata_requires_approval_provenance(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text(
        json.dumps({"approval_id": "DEP-1", "approver": "", "approval_reference": ""})
    )
    with pytest.raises(Exception, match="required provenance"):
        DeploymentMetadata.from_json_file(bad)


def test_cli_verify_json_report(wheel_path: Path, caller_metadata: Path, tmp_path: Path) -> None:
    from wheel_provenance.cli import main

    target = tmp_path / "cli-target"
    install_rc = main(
        [
            "install",
            "--wheel",
            str(wheel_path),
            "--target",
            str(target),
            "--caller-metadata",
            str(caller_metadata),
        ]
    )
    assert install_rc == 0

    verify_rc = main(
        [
            "verify",
            "--target",
            str(target),
            "--wheel",
            str(wheel_path),
            "--caller-metadata",
            str(caller_metadata),
        ]
    )
    assert verify_rc == 0
