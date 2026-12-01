# -*- coding: utf-8 -*-
#
# SPDX-License-Identifier: MIT

import zipfile

import pytest

from packageurl.contrib.provenance import ArchiveManifest
from packageurl.contrib.provenance import PathMapping
from packageurl.contrib.provenance import ProvenanceVerdict
from packageurl.contrib.provenance import normalize_member_path
from packageurl.contrib.provenance import verify_member_provenance

COMMIT = "c0ffee123"

SOURCE_LISTING = [
    "services/api/config/app.yaml",
    "services/api/README.md",
    "services/worker/config/app.yaml",
]

# archive A rearranges the source tree of subproject "api"
ARCHIVE_A_MEMBERS = {
    "config/app.yaml": b"api: true\n",
    "README.md": b"api readme\n",
}

# archive B carries legitimate material that normalizes to the same name
ARCHIVE_B_MEMBERS = {
    "config/%61pp.yaml": b"api: false\n",
    "docs/guide.txt": b"worker guide\n",
}

MAPPING_A = PathMapping(
    source_path="services/api/config/app.yaml",
    archive_id="archive-a.zip",
    member_name="config/app.yaml",
    basis="sha256 match before release rearrangement",
)

MAPPING_B = PathMapping(
    source_path="services/worker/config/app.yaml",
    archive_id="archive-b.zip",
    member_name="config/%61pp.yaml",
    basis="manual review ticket-7",
)


def build_archive(zip_path, members):
    with zipfile.ZipFile(str(zip_path), "w") as zf:
        for name, content in members.items():
            zf.writestr(name, content)


def manifest_from_archive(zip_path):
    with zipfile.ZipFile(str(zip_path)) as zf:
        return ArchiveManifest.from_members(
            archive_id=zip_path.name,
            members=zf.namelist(),
            commit=COMMIT,
        )


@pytest.fixture
def archives(tmp_path):
    zip_a = tmp_path / "archive-a.zip"
    zip_b = tmp_path / "archive-b.zip"
    build_archive(zip_a, ARCHIVE_A_MEMBERS)
    build_archive(zip_b, ARCHIVE_B_MEMBERS)
    return manifest_from_archive(zip_a), manifest_from_archive(zip_b)


def test_normalize_member_path_decodes_like_a_purl_subpath():
    assert normalize_member_path("config/%61pp.yaml") == "config/app.yaml"
    assert normalize_member_path("config/./app.yaml") == "config/app.yaml"
    assert normalize_member_path("") is None


def test_confirmed_member_is_traceable(archives):
    report = verify_member_provenance(
        "pkg:generic/acme/ledger@1.0#services/api/config/app.yaml",
        SOURCE_LISTING,
        archives,
        [MAPPING_A, MAPPING_B],
    )
    assert report.verdict == ProvenanceVerdict.ARCHIVE_MEMBER_CONFIRMED
    assert report.purl == "pkg:generic/acme/ledger@1.0#services/api/config/app.yaml"
    assert report.coordinates["name"] == "ledger"
    assert report.coordinates["version"] == "1.0"
    assert report.subpath_raw == "services/api/config/app.yaml"
    assert report.subpath_normalized == "services/api/config/app.yaml"
    assert report.source_matches == ["services/api/config/app.yaml"]
    (evidence,) = report.member_matches
    assert evidence.archive_id == "archive-a.zip"
    assert evidence.member_name == "config/app.yaml"
    assert evidence.mapping_basis == "sha256 match before release rearrangement"


def test_confirmed_member_keeps_original_encoded_name(archives):
    report = verify_member_provenance(
        "pkg:generic/acme/ledger@1.0#services/worker/config/app.yaml",
        SOURCE_LISTING,
        archives,
        [MAPPING_A, MAPPING_B],
    )
    assert report.verdict == ProvenanceVerdict.ARCHIVE_MEMBER_CONFIRMED
    (evidence,) = report.member_matches
    assert evidence.archive_id == "archive-b.zip"
    assert evidence.member_name == "config/%61pp.yaml"
    assert evidence.normalized_path == "config/app.yaml"
    assert evidence.mapping_basis == "manual review ticket-7"


def test_percent_encoded_purl_subpath_resolves_to_same_member(archives):
    report = verify_member_provenance(
        "pkg:generic/acme/ledger@1.0#services/api/config/%61pp.yaml",
        SOURCE_LISTING,
        archives,
        [MAPPING_A, MAPPING_B],
    )
    assert report.verdict == ProvenanceVerdict.ARCHIVE_MEMBER_CONFIRMED
    assert report.subpath_raw == "services/api/config/%61pp.yaml"
    assert report.subpath_normalized == "services/api/config/app.yaml"


def test_source_only_path(archives):
    report = verify_member_provenance(
        "pkg:generic/acme/ledger@1.0#services/api/README.md",
        SOURCE_LISTING,
        archives,
        [MAPPING_A, MAPPING_B],
    )
    assert report.verdict == ProvenanceVerdict.SOURCE_PATH_CONFIRMED
    assert report.source_matches == ["services/api/README.md"]
    assert report.member_matches == []


def test_removing_a_mapping_downgrades_to_source_only(archives):
    report = verify_member_provenance(
        "pkg:generic/acme/ledger@1.0#services/worker/config/app.yaml",
        SOURCE_LISTING,
        archives,
        [MAPPING_A],
    )
    assert report.verdict == ProvenanceVerdict.SOURCE_PATH_CONFIRMED
    assert report.source_matches == ["services/worker/config/app.yaml"]
    assert report.member_matches == []


def test_ambiguous_members_survive_manifest_order_swap(archives):
    manifest_a, manifest_b = archives
    purl = "pkg:generic/acme/ledger@1.0#config/app.yaml"

    forward = verify_member_provenance(purl, SOURCE_LISTING, [manifest_a, manifest_b], [MAPPING_A])
    swapped = verify_member_provenance(purl, SOURCE_LISTING, [manifest_b, manifest_a], [MAPPING_A])

    for report in (forward, swapped):
        assert report.verdict == ProvenanceVerdict.AMBIGUOUS
        assert [
            (evidence.archive_id, evidence.member_name) for evidence in report.member_matches
        ] == [
            ("archive-a.zip", "config/app.yaml"),
            ("archive-b.zip", "config/%61pp.yaml"),
        ]
        assert report.collisions["config/app.yaml"] == [
            "archive:archive-a.zip:config/app.yaml",
            "archive:archive-b.zip:config/%61pp.yaml",
        ]


def test_mapping_to_unknown_archive_identity_is_undetermined(archives):
    manifest_a, _manifest_b = archives
    report = verify_member_provenance(
        "pkg:generic/acme/ledger@1.0#services/worker/config/app.yaml",
        SOURCE_LISTING,
        [manifest_a],
        [MAPPING_B],
    )
    assert report.verdict == ProvenanceVerdict.UNDETERMINED
    assert "archive-b.zip" in report.reason


def test_unmatched_path_is_undetermined(archives):
    report = verify_member_provenance(
        "pkg:generic/acme/ledger@1.0#services/api/missing.txt",
        SOURCE_LISTING,
        archives,
        [MAPPING_A, MAPPING_B],
    )
    assert report.verdict == ProvenanceVerdict.UNDETERMINED
    assert report.member_matches == []
    assert report.source_matches == []


def test_purl_without_subpath_is_undetermined(archives):
    report = verify_member_provenance(
        "pkg:generic/acme/ledger@1.0",
        SOURCE_LISTING,
        archives,
        [MAPPING_A, MAPPING_B],
    )
    assert report.verdict == ProvenanceVerdict.UNDETERMINED
    assert report.subpath_normalized is None


def test_confirmed_member_survives_manifest_order_swap(archives):
    manifest_a, manifest_b = archives
    purl = "pkg:generic/acme/ledger@1.0#services/api/config/app.yaml"
    for manifests in ([manifest_a, manifest_b], [manifest_b, manifest_a]):
        report = verify_member_provenance(purl, SOURCE_LISTING, manifests, [MAPPING_A])
        assert report.verdict == ProvenanceVerdict.ARCHIVE_MEMBER_CONFIRMED
        assert report.member_matches[0].archive_id == "archive-a.zip"
