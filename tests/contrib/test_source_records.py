# -*- coding: utf-8 -*-
#
# Copyright (c) the purl authors
# SPDX-License-Identifier: MIT
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

# Visit https://github.com/package-url/packageurl-python for support and
# download.

"""
Acceptance tests for the offline source-record interface.

The fixtures under ``tests/data/provenance`` model the preservation manifest
from the task: two same-version local artifacts (sdist + wheel) whose normal
download URLs and the staff-recorded description page all convert, with the
unmodified ``url2purl`` converter, to one coordinate; plus a missing-file
download and a digest-conflict download.

These tests verify the required behavior:

* one coordinate lets external callers recover every original observation;
* download records support artifact identification only when the accompanying
  digest matches the file on hand;
* description pages, missing files and digest conflicts keep their sources;
* input order does not change grouping or evidence status;
* withdrawing or altering one artifact changes only the evidence paired with
  that artifact and its digest.
"""

import importlib.util
import json
import random
import shutil
from pathlib import Path

import pytest

from packageurl import PackageURL
from packageurl.contrib.source_records import CoordinateRecord
from packageurl.contrib.source_records import Digest
from packageurl.contrib.source_records import DigestError
from packageurl.contrib.source_records import EvidenceStatus
from packageurl.contrib.source_records import SourceObservation
from packageurl.contrib.source_records import SourceRecordRegistry
from packageurl.contrib.source_records import compute_file_digest
from packageurl.contrib.source_records import coordinate_key
from packageurl.contrib.source_records import load_manifest_records
from packageurl.contrib.source_records import organize_manifest
from packageurl.contrib.url2purl import url2purl

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURE_DIR = REPO_ROOT / "tests" / "data" / "provenance"
MANIFEST_PATH = FIXTURE_DIR / "manifest.json"
DEMO_SCRIPT = REPO_ROOT / "etc" / "scripts" / "provenance_demo.py"

COORDINATE = "pkg:pypi/mirror-demo@1.2.3"
RECORD_IDS = [
    "dl-sdist-001",
    "dl-wheel-002",
    "page-pypi-003",
    "dl-missing-004",
    "dl-conflict-005",
]
EXPECTED_STATUS = {
    "dl-sdist-001": EvidenceStatus.ATTESTED.value,
    "dl-wheel-002": EvidenceStatus.ATTESTED.value,
    "page-pypi-003": EvidenceStatus.PAGE_OBSERVATION.value,
    "dl-missing-004": EvidenceStatus.MISSING_ARTIFACT.value,
    "dl-conflict-005": EvidenceStatus.DIGEST_CONFLICT.value,
}

SDIST_ARTIFACT = "mirror-demo-1.2.3.tar.gz"
WHEEL_ARTIFACT = "mirror_demo-1.2.3-py3-none-any.whl"
CONFLICT_ARTIFACT = "mirror-demo-1.2.3-conflict.tar.gz"
MISSING_ARTIFACT_NAME = "mirror-demo-1.2.3-missing.tar.gz"

MANIFEST_FIXTURE_SDIST_URL = (
    "https://files.pythonhosted.org/packages/84/d8/"
    "451842a5496844bb5c7634b231a2e4caf0d867d2e25f09b840d3b07f3d4b/"
    "mirror_demo-1.2.3.tar.gz"
)


@pytest.fixture(scope="module")
def manifest_records():
    return load_manifest_records(MANIFEST_PATH)


@pytest.fixture()
def report():
    return SourceRecordRegistry.from_manifest(MANIFEST_PATH).organize()


def status_map(report):
    record = report.coordinate(COORDINATE)
    assert record is not None
    return {evidence.record_id: evidence.status.value for evidence in record.evidence}


def copy_fixture_tree(tmp_path: Path) -> Path:
    destination = tmp_path / "provenance"
    shutil.copytree(FIXTURE_DIR, destination)
    return destination


# ---------------------------------------------------------------------------
# The existing converter still derives one coordinate from every entry URL
# ---------------------------------------------------------------------------


def test_existing_converter_maps_every_fixture_url_to_same_coordinate(manifest_records):
    """The premise of the scenario holds with the unmodified converter."""
    assert len(manifest_records) == len(RECORD_IDS)
    for record in manifest_records:
        purl = url2purl(record["url"])
        assert purl is not None, record["record_id"]
        assert str(purl) == COORDINATE, f"{record['record_id']} -> {purl}"


def test_coordinate_key_accepts_string_and_packageurl():
    assert coordinate_key(COORDINATE) == COORDINATE
    assert coordinate_key(PackageURL.from_string(COORDINATE)) == COORDINATE
    assert coordinate_key(PackageURL("pypi", name="mirror-demo", version="1.2.3")) == COORDINATE


# ---------------------------------------------------------------------------
# Same coordinate recovers all observations; sources are preserved
# ---------------------------------------------------------------------------


def test_all_observations_are_recovered_under_the_same_coordinate(report, manifest_records):
    assert list(report.coordinates) == [COORDINATE]
    assert report.unresolved == []
    assert report.total_observations == len(RECORD_IDS)

    record = report.coordinate(COORDINATE)
    assert isinstance(record, CoordinateRecord)
    assert sorted(record.record_ids) == sorted(RECORD_IDS)

    observations = report.observations_for(COORDINATE)
    assert {observation.record_id for observation in observations} == set(RECORD_IDS)

    raw_urls = {record["record_id"]: record["url"] for record in manifest_records}
    by_id = {observation.record_id: observation for observation in observations}
    for record_id in RECORD_IDS:
        observation = by_id[record_id]
        # The original observed URL and the complete raw record survive.
        assert observation.url == raw_urls[record_id]
        assert observation.raw is not None
        assert observation.raw["url"] == raw_urls[record_id]


def test_report_is_json_serializable_and_lists_attested_coordinate(report):
    payload = json.loads(report.to_json())
    assert payload["coordinate_count"] == 1
    assert payload["unresolved_count"] == 0
    assert payload["attested_coordinates"] == [COORDINATE]
    assert payload["status_counts"] == {
        EvidenceStatus.ATTESTED.value: 2,
        EvidenceStatus.DIGEST_CONFLICT.value: 1,
        EvidenceStatus.MISSING_ARTIFACT.value: 1,
        EvidenceStatus.PAGE_OBSERVATION.value: 1,
    }
    # The full dataclass dict must also be JSON-safe.
    json.dumps(report.to_dict(), ensure_ascii=False)


# ---------------------------------------------------------------------------
# Evidence states: digest-gated attestation, page / missing / conflict kept
# ---------------------------------------------------------------------------


def test_evidence_states_match_artifact_and_digest_pairing(report):
    assert status_map(report) == EXPECTED_STATUS

    record = report.coordinate(COORDINATE)
    assert record.attested is True
    assert {item.record_id for item in record.attested_evidence} == {
        "dl-sdist-001",
        "dl-wheel-002",
    }

    evidence_by_id = record.evidence_by_id()

    sdist = evidence_by_id["dl-sdist-001"]
    assert sdist.status is EvidenceStatus.ATTESTED
    assert sdist.artifact_exists is True
    assert sdist.expected_digest is not None
    assert sdist.expected_digest == sdist.actual_digest
    assert sdist.actual_digest.algorithm == "sha256"
    assert sdist.artifact_location.endswith(SDIST_ARTIFACT)

    wheel = evidence_by_id["dl-wheel-002"]
    assert wheel.status is EvidenceStatus.ATTESTED
    assert wheel.expected_digest == wheel.actual_digest
    assert wheel.artifact_location.endswith(WHEEL_ARTIFACT)

    page = evidence_by_id["page-pypi-003"]
    assert page.status is EvidenceStatus.PAGE_OBSERVATION
    assert page.artifact_exists is False
    assert page.expected_digest is None
    assert page.actual_digest is None
    assert page.artifact_location is None

    missing = evidence_by_id["dl-missing-004"]
    assert missing.status is EvidenceStatus.MISSING_ARTIFACT
    assert missing.artifact_exists is False
    assert missing.actual_digest is None
    assert MISSING_ARTIFACT_NAME in missing.detail or "missing" in missing.detail.lower()

    conflict = evidence_by_id["dl-conflict-005"]
    assert conflict.status is EvidenceStatus.DIGEST_CONFLICT
    assert conflict.artifact_exists is True
    assert conflict.expected_digest is not None
    assert conflict.actual_digest is not None
    assert conflict.expected_digest != conflict.actual_digest
    assert (
        conflict.actual_digest.value
        == compute_file_digest(FIXTURE_DIR / "artifacts" / CONFLICT_ARTIFACT).value
    )
    assert conflict.artifact_location.endswith(CONFLICT_ARTIFACT)


def test_evidence_status_is_a_function_of_record_digest_and_own_artifact(tmp_path):
    artifact = tmp_path / "unit-package.bin"
    artifact.write_bytes(b"offline provenance pairing")
    good_digest = compute_file_digest(artifact)

    registry = SourceRecordRegistry(artifact_root=tmp_path)
    registry.add_records(
        [
            {
                "record_id": "ok",
                "kind": "download",
                "url": MANIFEST_FIXTURE_SDIST_URL,
                "artifact_path": "unit-package.bin",
                "digest": str(good_digest),
            },
            {
                "record_id": "bad-digest",
                "kind": "download",
                "url": MANIFEST_FIXTURE_SDIST_URL,
                "artifact_path": "unit-package.bin",
                "digest": "sha256:" + "f" * 64,
            },
            {
                "record_id": "no-file",
                "kind": "download",
                "url": MANIFEST_FIXTURE_SDIST_URL,
                "artifact_path": "does-not-exist.bin",
                "digest": str(good_digest),
            },
            {
                "record_id": "no-summary",
                "kind": "download",
                "url": MANIFEST_FIXTURE_SDIST_URL,
                "artifact_path": "unit-package.bin",
            },
            {
                "record_id": "page-only",
                "kind": "description_page",
                "url": "https://pypi.org/project/mirror-demo/1.2.3/",
            },
        ]
    )
    report = registry.organize()
    evidence = {item.record_id: item for item in report.coordinate(COORDINATE).evidence}

    assert evidence["ok"].status is EvidenceStatus.ATTESTED
    assert evidence["bad-digest"].status is EvidenceStatus.DIGEST_CONFLICT
    assert evidence["no-file"].status is EvidenceStatus.MISSING_ARTIFACT
    assert evidence["no-summary"].status is EvidenceStatus.DIGEST_MISSING
    assert evidence["page-only"].status is EvidenceStatus.PAGE_OBSERVATION


# ---------------------------------------------------------------------------
# Order independence
# ---------------------------------------------------------------------------


def test_input_order_does_not_change_coordinates_or_evidence():
    records = load_manifest_records(MANIFEST_PATH)
    shuffled = records[:]
    random.Random(20261202).shuffle(shuffled)

    for ordered in (records, list(reversed(records)), shuffled):
        registry = SourceRecordRegistry(artifact_root=FIXTURE_DIR)
        registry.add_records(ordered)
        report = registry.organize()

        assert sorted(report.coordinates) == [COORDINATE]
        record = report.coordinate(COORDINATE)
        assert sorted(record.record_ids) == sorted(RECORD_IDS)
        assert {item.record_id: item.status.value for item in record.evidence} == EXPECTED_STATUS

        # Each observation keeps its original identity fields in every order.
        by_id = {item.record_id: item.observation for item in record.evidence}
        assert by_id["page-pypi-003"].kind == "description_page"
        assert by_id["dl-conflict-005"].kind == "download"
        assert by_id["dl-sdist-001"].url == MANIFEST_FIXTURE_SDIST_URL


# ---------------------------------------------------------------------------
# Withdraw an artifact and re-organize: only paired evidence changes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "artifact_file,changed_record,unchanged_attested_record",
    [
        (WHEEL_ARTIFACT, "dl-wheel-002", "dl-sdist-001"),
        (SDIST_ARTIFACT, "dl-sdist-001", "dl-wheel-002"),
    ],
)
def test_withdraw_one_artifact_changes_only_its_evidence(
    tmp_path, artifact_file, changed_record, unchanged_attested_record
):
    fixture_dir = copy_fixture_tree(tmp_path)
    (fixture_dir / "artifacts" / artifact_file).unlink()

    report = SourceRecordRegistry.from_manifest(fixture_dir / "manifest.json").organize()
    statuses = status_map(report)

    assert statuses[changed_record] == EvidenceStatus.MISSING_ARTIFACT.value
    assert statuses[unchanged_attested_record] == EvidenceStatus.ATTESTED.value
    # The page, the pre-existing missing download and the conflict record are
    # paired with other sources/artifacts and remain unchanged.
    assert statuses["page-pypi-003"] == EvidenceStatus.PAGE_OBSERVATION.value
    assert statuses["dl-missing-004"] == EvidenceStatus.MISSING_ARTIFACT.value
    assert statuses["dl-conflict-005"] == EvidenceStatus.DIGEST_CONFLICT.value

    # External callers still recover all five observations by the same coordinate.
    assert len(report.observations_for(COORDINATE)) == len(RECORD_IDS)
    changed_evidence = report.coordinate(COORDINATE).evidence_for(changed_record)
    assert changed_evidence.artifact_exists is False


def test_reorganizing_same_registry_after_withdrawal_refreshes_status(tmp_path):
    fixture_dir = copy_fixture_tree(tmp_path)
    registry = SourceRecordRegistry.from_manifest(fixture_dir / "manifest.json")

    before = registry.organize()
    assert status_map(before)["dl-wheel-002"] == EvidenceStatus.ATTESTED.value

    (fixture_dir / "artifacts" / WHEEL_ARTIFACT).unlink()

    after = registry.organize()
    assert status_map(after)["dl-wheel-002"] == EvidenceStatus.MISSING_ARTIFACT.value
    assert status_map(after)["dl-sdist-001"] == EvidenceStatus.ATTESTED.value
    assert len(after.observations_for(COORDINATE)) == len(RECORD_IDS)


def test_reversed_order_and_withdrawal_together_still_recovers_all_observations(tmp_path):
    """The exact combined re-organization from the acceptance scenario."""
    fixture_dir = copy_fixture_tree(tmp_path)
    (fixture_dir / "artifacts" / WHEEL_ARTIFACT).unlink()

    records = load_manifest_records(fixture_dir / "manifest.json")
    registry = SourceRecordRegistry(artifact_root=fixture_dir)
    registry.add_records(list(reversed(records)))

    report = registry.organize()

    assert sorted(report.coordinates) == [COORDINATE]
    record = report.coordinate(COORDINATE)
    assert sorted(record.record_ids) == sorted(RECORD_IDS)
    assert {item.record_id: item.status.value for item in record.evidence} == {
        "dl-sdist-001": EvidenceStatus.ATTESTED.value,
        "dl-wheel-002": EvidenceStatus.MISSING_ARTIFACT.value,
        "page-pypi-003": EvidenceStatus.PAGE_OBSERVATION.value,
        "dl-missing-004": EvidenceStatus.MISSING_ARTIFACT.value,
        "dl-conflict-005": EvidenceStatus.DIGEST_CONFLICT.value,
    }


def test_altering_artifact_bytes_flips_only_that_records_digest_status(tmp_path):
    fixture_dir = copy_fixture_tree(tmp_path)
    sdist = fixture_dir / "artifacts" / SDIST_ARTIFACT
    sdist.write_bytes(sdist.read_bytes() + b"\n# bytes changed after preservation\n")

    report = SourceRecordRegistry.from_manifest(fixture_dir / "manifest.json").organize()
    statuses = status_map(report)

    assert statuses["dl-sdist-001"] == EvidenceStatus.DIGEST_CONFLICT.value
    assert statuses["dl-wheel-002"] == EvidenceStatus.ATTESTED.value
    assert statuses["dl-conflict-005"] == EvidenceStatus.DIGEST_CONFLICT.value
    assert statuses["page-pypi-003"] == EvidenceStatus.PAGE_OBSERVATION.value

    sdist_evidence = report.coordinate(COORDINATE).evidence_for("dl-sdist-001")
    assert sdist_evidence.expected_digest != sdist_evidence.actual_digest


# ---------------------------------------------------------------------------
# Manifest formats, aliases and unresolvable observations
# ---------------------------------------------------------------------------


def test_manifest_loader_supports_envelope_bare_list_and_jsonl(tmp_path, manifest_records):
    assert len(manifest_records) == 5

    jsonl_path = tmp_path / "manifest.jsonl"
    jsonl_path.write_text(
        "\n".join(json.dumps(record, ensure_ascii=False) for record in manifest_records) + "\n",
        encoding="utf-8",
    )
    assert len(load_manifest_records(jsonl_path)) == 5

    bare_path = tmp_path / "bare.json"
    bare_path.write_text(json.dumps(manifest_records, ensure_ascii=False), encoding="utf-8")
    assert len(load_manifest_records(bare_path)) == 5


def test_chinese_field_aliases_and_inline_manifest_mapping(tmp_path):
    alias_manifest = {
        "records": [
            {
                "记录编号": "cn-page",
                "类型": "说明页",
                "下载地址": "https://pypi.org/project/mirror-demo/1.2.3/",
            },
            {
                "记录编号": "cn-download",
                "类型": "下载记录",
                "请求地址": MANIFEST_FIXTURE_SDIST_URL,
                "摘要": "sha256:" + "a" * 64,
                "本地文件": "artifacts/missing.bin",
            },
        ]
    }
    report = organize_manifest(alias_manifest, artifact_root=tmp_path)
    record = report.coordinate(COORDINATE)
    assert record is not None
    by_id = {item.record_id: item for item in record.evidence}
    assert by_id["cn-page"].observation.kind == "description_page"
    assert by_id["cn-page"].status is EvidenceStatus.PAGE_OBSERVATION
    assert by_id["cn-download"].observation.kind == "download"
    assert by_id["cn-download"].status is EvidenceStatus.MISSING_ARTIFACT


def test_unconvertible_observation_is_retained_in_unresolved_bucket():
    registry = SourceRecordRegistry()
    registry.add(SourceObservation(record_id="odd-1", url="not-a-url", kind="source_record"))
    report = registry.organize()

    assert len(report.coordinates) == 0
    assert len(report.unresolved) == 1
    assert report.unresolved[0].record_id == "odd-1"
    assert report.unresolved[0].status is EvidenceStatus.UNRESOLVED
    assert registry.observations[0].record_id == "odd-1"


def test_digest_parsing_accepts_common_spellings_and_rejects_garbage():
    assert Digest.parse("sha256:" + "a" * 64).algorithm == "sha256"
    assert Digest.parse("SHA256=" + "A" * 64).value == "a" * 64
    assert Digest.parse("sha1 " + "b" * 40).algorithm == "sha1"
    assert Digest.parse("c" * 64).algorithm == "sha256"
    assert Digest.parse({"algorithm": "sha512", "value": "d" * 128}).algorithm == "sha512"
    assert Digest.parse(None) is None
    with pytest.raises(DigestError):
        Digest.parse("not-a-digest-at-all")


# ---------------------------------------------------------------------------
# The reviewer-facing end-to-end demo script must pass its own checks
# ---------------------------------------------------------------------------


def test_provenance_demo_script_runs_end_to_end():
    spec = importlib.util.spec_from_file_location("provenance_demo", DEMO_SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.main() == 0
