#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# Copyright (c) the purl authors
# SPDX-License-Identifier: MIT
#
# End-to-end offline walkthrough of the source-record interface.
#
# It replays the acceptance scenario from the task against the committed
# fixtures in tests/data/provenance:
#   1. all observations are grouped under one converted coordinate;
#   2. digest-matching downloads are attested; page, missing-file and
#      digest-conflict records keep their original sources and states;
#   3. swapping input order yields the same coordinate view;
#   4. withdrawing one artifact in a temp copy changes only its evidence;
#   5. altering an artifact's bytes flips its record to digest conflict.
#
# Run from the repository root:
#   .venv/bin/python etc/scripts/provenance_demo.py

from __future__ import annotations

import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
if SRC.is_dir() and str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from packageurl.contrib.source_records import EvidenceStatus  # noqa: E402
from packageurl.contrib.source_records import SourceRecordRegistry  # noqa: E402
from packageurl.contrib.source_records import load_manifest_records  # noqa: E402

FIXTURE_DIR = ROOT / "tests" / "data" / "provenance"
MANIFEST = FIXTURE_DIR / "manifest.json"
COORDINATE = "pkg:pypi/mirror-demo@1.2.3"

WHEEL_ARTIFACT = "mirror_demo-1.2.3-py3-none-any.whl"
SDIST_ARTIFACT = "mirror-demo-1.2.3.tar.gz"

EXPECTED = {
    "dl-sdist-001": EvidenceStatus.ATTESTED.value,
    "dl-wheel-002": EvidenceStatus.ATTESTED.value,
    "page-pypi-003": EvidenceStatus.PAGE_OBSERVATION.value,
    "dl-missing-004": EvidenceStatus.MISSING_ARTIFACT.value,
    "dl-conflict-005": EvidenceStatus.DIGEST_CONFLICT.value,
}


def status_map(report):
    record = report.coordinate(COORDINATE)
    if record is None:
        raise AssertionError(f"coordinate {COORDINATE} not found")
    return {evidence.record_id: evidence.status.value for evidence in record.evidence}


def print_report(title, report):
    print(f"\n--- {title} ---")
    print(f"coordinate: {COORDINATE}  (attested={report.coordinate(COORDINATE).attested})")
    for evidence in report.coordinate(COORDINATE).evidence:
        digest = ""
        if evidence.expected_digest and evidence.actual_digest:
            expected_short = evidence.expected_digest.value[:12]
            actual_short = evidence.actual_digest.value[:12]
            digest = f" expected={expected_short} actual={actual_short}"
        print(
            f"  {evidence.record_id:16s} {evidence.status.value:18s} "
            f"file={evidence.artifact_exists!s:5s}{digest}"
        )
        print(f"      {evidence.detail}")


def main() -> int:
    records = load_manifest_records(MANIFEST)

    # 1. Organize the committed manifest.
    report = SourceRecordRegistry.from_manifest(MANIFEST).organize()
    print_report("Step 1: organized preservation manifest", report)
    assert status_map(report) == EXPECTED, status_map(report)
    assert len(report.observations_for(COORDINATE)) == 5

    # 2. Swap input order (reverse) and re-organize from raw mappings.
    reversed_registry = SourceRecordRegistry(artifact_root=FIXTURE_DIR)
    reversed_registry.add_records(list(reversed(records)))
    reversed_report = reversed_registry.organize()
    print_report("Step 2: reversed input order", reversed_report)
    assert status_map(reversed_report) == EXPECTED
    assert sorted(reversed_report.coordinate(COORDINATE).record_ids) == sorted(EXPECTED)

    # 3. Withdraw one artifact in a temporary copy and re-organize.
    with tempfile.TemporaryDirectory(prefix="provenance-demo-") as tmp:
        tmp_root = Path(tmp)
        copied = tmp_root / "provenance"
        shutil.copytree(FIXTURE_DIR, copied)

        wheel = copied / "artifacts" / WHEEL_ARTIFACT
        wheel.unlink()
        withdrawn_report = SourceRecordRegistry.from_manifest(copied / "manifest.json").organize()
        print_report("Step 3: wheel artifact withdrawn (temp copy)", withdrawn_report)
        withdrawn_status = status_map(withdrawn_report)
        assert withdrawn_status["dl-wheel-002"] == EvidenceStatus.MISSING_ARTIFACT.value
        assert withdrawn_status["dl-sdist-001"] == EvidenceStatus.ATTESTED.value
        assert withdrawn_status["page-pypi-003"] == EvidenceStatus.PAGE_OBSERVATION.value
        assert withdrawn_status["dl-conflict-005"] == EvidenceStatus.DIGEST_CONFLICT.value
        assert len(withdrawn_report.observations_for(COORDINATE)) == 5

        # 4. Alter the sdist bytes in another copy: its record becomes conflict.
        tampered = tmp_root / "tampered"
        shutil.copytree(FIXTURE_DIR, tampered)
        sdist = tampered / "artifacts" / SDIST_ARTIFACT
        sdist.write_bytes(sdist.read_bytes() + b"\n# altered after preservation\n")
        tampered_report = SourceRecordRegistry.from_manifest(tampered / "manifest.json").organize()
        print_report("Step 4: sdist bytes altered (temp copy)", tampered_report)
        tampered_status = status_map(tampered_report)
        assert tampered_status["dl-sdist-001"] == EvidenceStatus.DIGEST_CONFLICT.value
        assert tampered_status["dl-wheel-002"] == EvidenceStatus.ATTESTED.value

    print("\nAll acceptance checks passed:")
    print(f"  - every observation is recoverable under {COORDINATE};")
    print("  - only digest-matching downloads are attested;")
    print("  - page / missing / conflict sources are retained;")
    print("  - order independence and per-artifact evidence locality hold.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
