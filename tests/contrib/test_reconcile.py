"""
Tests for the reusable PURL import reconciliation step.

The fixtures under ``tests/data/reconcile`` contain valid coordinates for two
ecosystems (npm and PyPI) plus one existing raw-name governance index.  They
exercise proven normalization merges, manual-review look-alikes and a
cross-ecosystem same-name collision where access must not move between packages.
"""

from __future__ import annotations

import doctest
import json
from pathlib import Path

import pytest

from packageurl.contrib import reconcile
from packageurl.contrib.reconcile import ConflictKind
from packageurl.contrib.reconcile import ConflictStatus
from packageurl.contrib.reconcile import Disposition
from packageurl.contrib.reconcile import MatchBasis
from packageurl.contrib.reconcile import TraceStatus
from packageurl.contrib.reconcile import build_canonical_purl
from packageurl.contrib.reconcile import build_purl_string
from packageurl.contrib.reconcile import canonicalize_name
from packageurl.contrib.reconcile import load_import_batch
from packageurl.contrib.reconcile import load_legacy_index
from packageurl.contrib.reconcile import reconcile_imports

FIXTURE_DIR = Path(__file__).resolve().parent.parent / "data" / "reconcile"
LEDGER_PATH = FIXTURE_DIR / "legacy_ledger.json"
BATCH_PATH = FIXTURE_DIR / "import_coordinates.json"
FIXED_NOW = "2026-12-02T00:00:00Z"


@pytest.fixture(scope="module")
def report():
    ledger = load_legacy_index(LEDGER_PATH)
    batch = load_import_batch(BATCH_PATH)
    return reconcile_imports(
        batch.coordinates,
        ledger,
        batch_id=batch.batch_id,
        generated_at=FIXED_NOW,
    )


def get_item(report, item_key):
    return next(item for item in report.items if item.item_key == item_key)


def get_conflict(report, conflict_id):
    return next(conflict for conflict in report.conflicts if conflict.conflict_id == conflict_id)


def test_npm_canonicalization_folds_scope_and_name_case():
    canon = canonicalize_name("npm", "@Babel/Core")
    assert canon.rule_id == "npm_case_insensitive"
    assert canon.canonical == "@babel/core"
    assert canon.namespace == "babel"
    assert canon.bare == "core"
    assert canon.identity_key == "npm:@babel/core"

    unscoped = canonicalize_name("NPM", "Lodash")
    assert unscoped.ecosystem == "npm"
    assert unscoped.canonical == "lodash"


@pytest.mark.parametrize(
    ("raw_name", "expected"),
    [
        ("requests", "requests"),
        ("Requests", "requests"),
        ("python_dateutil", "python-dateutil"),
        ("Python-Dateutil", "python-dateutil"),
        ("Python.Dateutil", "python-dateutil"),
        ("foo___bar", "foo-bar"),
    ],
)
def test_pypi_canonicalization_follows_pep503(raw_name, expected):
    canon = canonicalize_name("pypi", raw_name)
    assert canon.rule_id == "pypi_pep503_name_normalization"
    assert canon.canonical == expected
    assert canon.identity_key == f"pypi:{expected}"


def test_canonical_identity_is_namespaced_by_ecosystem():
    npm_key = canonicalize_name("npm", "requests").identity_key
    pypi_key = canonicalize_name("pypi", "requests").identity_key
    assert npm_key == "npm:requests"
    assert pypi_key == "pypi:requests"
    assert npm_key != pypi_key


def test_purl_helpers_use_packageurl_and_proof_canonical_form():
    assert build_purl_string("npm", "@babel/core", "7.24.7") == (
        "pkg:npm/%40babel/core@7.24.7"
    )
    assert build_purl_string("pypi", "Python_Dateutil", "2.9") == (
        "pkg:pypi/python-dateutil@2.9"
    )
    angular = canonicalize_name("npm", "@Angular/Core")
    assert build_canonical_purl(angular, "17.3.0") == (
        "pkg:npm/%40angular/core@17.3.0"
    )


def test_fixture_report_summary(report):
    assert report.summary["import_coordinates"] == 14
    assert report.summary["import_groups"] == 11
    assert report.summary["legacy_records"] == 11
    assert report.summary["items"] == {
        "linked": 7,
        "merged": 1,
        "new": 1,
        "pending_review": 2,
    }
    assert report.summary["proven_merge_records"] == 4
    assert report.summary["conflicts"] == {
        "total": 3,
        "pending_human_review": 2,
        "separated_by_purl_type": 1,
    }
    assert report.summary["legacy_trace"] == {"incorporated": 9, "preserved_unmatched": 2}
    assert report.issues == []


def test_dateutil_legacy_variants_are_merged_only_by_proof(report):
    item = get_item(report, "pypi:python-dateutil")
    assert item.disposition == Disposition.MERGED.value
    assert item.match_basis == MatchBasis.EXACT_RAW.value
    assert item.legacy_ids == ["LEG-PY-0002", "LEG-PY-0003"]
    assert item.import_refs == ["IMP-009", "IMP-010", "IMP-011"]
    assert item.canonical_purl == "pkg:pypi/python-dateutil@2.9.0"
    assert item.access_grants == [
        {"grant": "team-data:read", "legacy_id": "LEG-PY-0002"},
        {"grant": "team-data:write", "legacy_id": "LEG-PY-0003"},
        {"grant": "secops:read", "legacy_id": "LEG-PY-0003"},
    ]

    merge = next(m for m in report.merge_records if m.item_key == "pypi:python-dateutil")
    assert merge.merge_id == "MG-004"
    assert merge.merge_type == "legacy_variant_consolidation"
    assert merge.rule_id == "pypi_pep503_name_normalization"
    member_refs = {(member["side"], member["ref"]) for member in merge.members}
    assert ("legacy", "LEG-PY-0002") in member_refs
    assert ("legacy", "LEG-PY-0003") in member_refs
    assert ("import", "IMP-010") in member_refs
    legacy_members = [m for m in merge.members if m["side"] == "legacy"]
    assert {m["raw_name"] for m in legacy_members} == {"python_dateutil", "python-dateutil"}
    assert all(m["canonical_name"] == "python-dateutil" for m in merge.members)


def test_case_variant_links_record_why_similar_names_merge(report):
    angular = get_item(report, "npm:@angular/core")
    assert angular.disposition == Disposition.LINKED.value
    assert angular.match_basis == MatchBasis.NORMALIZED_EQUIVALENT.value
    assert angular.legacy_ids == ["LEG-NPM-0005"]
    assert angular.canonical_purl == "pkg:npm/%40angular/core@17.3.4"

    angular_merge = next(m for m in report.merge_records if m.item_key == "npm:@angular/core")
    assert angular_merge.rule_id == "npm_case_insensitive"
    legacy_member = next(m for m in angular_merge.members if m["side"] == "legacy")
    assert legacy_member["raw_name"] == "@Angular/Core"
    assert legacy_member["basis"] == MatchBasis.NORMALIZED_EQUIVALENT.value
    assert legacy_member["purl"] == "pkg:npm/%40angular/core@17.3.0"

    lodash = get_item(report, "npm:lodash")
    assert lodash.match_basis == MatchBasis.NORMALIZED_EQUIVALENT.value
    assert lodash.legacy_refs[0]["raw_name"] == "lodash"
    assert lodash.raw_coordinates[0]["raw_name"] == "Lodash"

    pypi_requests = get_item(report, "pypi:requests")
    assert pypi_requests.match_basis == MatchBasis.NORMALIZED_EQUIVALENT.value
    assert pypi_requests.legacy_ids == ["LEG-PY-0001"]


def test_pending_similar_names_keep_access_pinned_to_old_records(report):
    react_dom = get_item(report, "npm:react-dom")
    assert react_dom.disposition == Disposition.PENDING_REVIEW.value
    assert react_dom.legacy_refs == []
    assert react_dom.legacy_ids == []
    assert react_dom.access_grants == []
    assert react_dom.conflict_ids == ["CF-001"]

    conflict = get_conflict(report, "CF-001")
    assert conflict.kind == ConflictKind.SIMILAR_NAME_UNPROVEN.value
    assert conflict.status == ConflictStatus.PENDING_HUMAN_REVIEW.value
    assert conflict.item_key == "npm:react-dom"
    import_side = [c for c in conflict.candidates if c["side"] == "import"]
    legacy_side = [c for c in conflict.candidates if c["side"] == "legacy"]
    assert [c["ref"] for c in import_side] == ["IMP-005"]
    assert [c["legacy_id"] for c in legacy_side] == ["LEG-NPM-0003"]
    assert legacy_side[0]["raw_name"] == "react"
    assert legacy_side[0]["similarity"] == pytest.approx(0.7143, abs=1e-3)
    assert "team-frontend:admin" in legacy_side[0]["access"]
    assert "do not merge" in conflict.recommended_action.lower()

    urllib = get_item(report, "pypi:urllib")
    assert urllib.disposition == Disposition.PENDING_REVIEW.value
    assert urllib.access_grants == []
    urllib_conflict = get_conflict(report, urllib.conflict_ids[0])
    assert urllib_conflict.conflict_id == "CF-002"
    legacy_candidate = [c for c in urllib_conflict.candidates if c["side"] == "legacy"][0]
    assert legacy_candidate["legacy_id"] == "LEG-PY-0005"
    assert legacy_candidate["raw_name"] == "urllib3"
    assert legacy_candidate["similarity"] > 0.9
    assert legacy_candidate["access"] == ["team-platform:read"]


def test_cross_ecosystem_same_name_is_separated_and_access_not_transferred(report):
    npm_requests = get_item(report, "npm:requests")
    pypi_requests = get_item(report, "pypi:requests")

    assert npm_requests.legacy_ids == ["LEG-NPM-0004"]
    assert pypi_requests.legacy_ids == ["LEG-PY-0001"]
    assert npm_requests.access_grants == [
        {"grant": "team-integrations:write", "legacy_id": "LEG-NPM-0004"}
    ]
    assert pypi_requests.access_grants == [
        {"grant": "team-platform:admin", "legacy_id": "LEG-PY-0001"},
        {"grant": "secops:read", "legacy_id": "LEG-PY-0001"},
    ]

    collision = next(
        c for c in report.conflicts if c.kind == ConflictKind.CROSS_ECOSYSTEM_SAME_NAME.value
    )
    assert collision.conflict_id == "CF-003"
    assert collision.status == ConflictStatus.SEPARATED_BY_PURL_TYPE.value
    legacy_ids = {
        c["legacy_id"] for c in collision.candidates if c["side"] == "legacy"
    }
    assert legacy_ids == {"LEG-NPM-0004", "LEG-PY-0001"}
    assert npm_requests.conflict_ids == ["CF-003"]
    assert pypi_requests.conflict_ids == ["CF-003"]

    npm_access = {g["grant"] for g in npm_requests.access_grants}
    pypi_access = {g["grant"] for g in pypi_requests.access_grants}
    assert npm_access.isdisjoint(pypi_access)


def test_unmatched_coordinate_is_new_without_inherited_access(report):
    allauth = get_item(report, "pypi:django-allauth")
    assert allauth.disposition == Disposition.NEW.value
    assert allauth.legacy_refs == []
    assert allauth.access_grants == []
    assert allauth.conflict_ids == []
    assert allauth.canonical_purl == "pkg:pypi/django-allauth@0.63.0"


def test_legacy_trace_keeps_every_old_id_and_raw_coordinate(report):
    ledger = load_legacy_index(LEDGER_PATH)
    assert [trace["legacy_id"] for trace in report.legacy_trace] == [
        record.legacy_id for record in ledger.entries
    ]
    by_id = {trace["legacy_id"]: trace for trace in report.legacy_trace}

    dateutil = by_id["LEG-PY-0002"]
    assert dateutil["status"] == TraceStatus.INCORPORATED.value
    assert dateutil["resolved_item_key"] == "pypi:python-dateutil"
    assert dateutil["raw_coordinate"] == "pypi:python_dateutil"
    assert dateutil["access"] == ["team-data:read"]

    urllib3 = by_id["LEG-PY-0005"]
    assert urllib3["status"] == TraceStatus.PRESERVED_UNMATCHED.value
    assert urllib3["resolved_item_key"] is None
    assert urllib3["related_conflicts"] == ["CF-002"]

    yaml_row = by_id["LEG-PY-0006"]
    assert yaml_row["status"] == TraceStatus.PRESERVED_UNMATCHED.value
    assert yaml_row["related_conflicts"] == []
    assert yaml_row["raw_coordinate"] == "pypi:PyYAML"
    assert yaml_row["purl"] == "pkg:pypi/pyyaml@6.0.1"

    react = by_id["LEG-NPM-0003"]
    assert react["related_conflicts"] == ["CF-001"]
    assert react["status"] == "incorporated"


def test_report_json_and_markdown_are_traceable(report, tmp_path):
    json_text = report.to_json()
    parsed = json.loads(json_text)
    assert parsed["batch_id"] == "import-batch-20261202-01"
    assert parsed["generated_at"] == FIXED_NOW

    for legacy_id in [
        "LEG-NPM-0001",
        "LEG-NPM-0005",
        "LEG-PY-0001",
        "LEG-PY-0002",
        "LEG-PY-0003",
        "LEG-PY-0006",
    ]:
        assert legacy_id in json_text

    markdown = report.render_markdown()
    assert "Legacy trace" in markdown
    assert "LEG-PY-0003" in markdown
    assert "python_dateutil" in markdown
    assert "pypi_pep503_name_normalization" in markdown
    assert "CF-001" in markdown
    assert "pending_human_review" in markdown

    output = tmp_path / "report.json"
    report.write_json(output)
    assert json.loads(output.read_text(encoding="utf-8"))["ledger_id"] == (
        "gov-package-ledger-raw-v1"
    )


def test_reconcile_accepts_plain_dicts_and_does_not_mutate_inputs():
    coordinates = [{"import_ref": "IMP-X", "ecosystem": "npm", "raw_name": "Foo"}]
    legacy = [
        {
            "legacy_id": "LEG-X",
            "ecosystem": "npm",
            "raw_name": "foo",
            "access": ["team-x:read"],
        }
    ]
    report = reconcile_imports(coordinates, legacy, generated_at=FIXED_NOW)
    assert report.summary["items"] == {
        "linked": 1,
        "merged": 0,
        "new": 0,
        "pending_review": 0,
    }
    assert report.items[0].match_basis == MatchBasis.NORMALIZED_EQUIVALENT.value
    assert coordinates[0]["raw_name"] == "Foo"
    assert legacy[0]["access"] == ["team-x:read"]


def test_similarity_threshold_changes_review_queue():
    ledger = load_legacy_index(LEDGER_PATH)
    batch = load_import_batch(BATCH_PATH)
    strict = reconcile_imports(
        batch.coordinates,
        ledger,
        similarity_threshold=0.9,
        generated_at=FIXED_NOW,
    )
    assert strict.summary["conflicts"]["pending_human_review"] == 1
    assert [item.item_key for item in strict.items if item.disposition == "pending_review"] == [
        "pypi:urllib"
    ]


def test_unbuildable_coordinate_is_reported_as_issue():
    report = reconcile_imports(
        [{"import_ref": "IMP-BAD", "ecosystem": "npm", "raw_name": "   "}],
        [],
        generated_at=FIXED_NOW,
    )
    assert report.summary["issues"] == 1
    assert report.issues[0]["ref"] == "IMP-BAD"
    assert "error" in report.issues[0]


def test_cli_writes_reports_and_fail_on_pending(tmp_path):
    json_output = tmp_path / "nested" / "report.json"
    markdown_output = tmp_path / "report.md"
    return_code = reconcile.main(
        [
            "--ledger",
            str(LEDGER_PATH),
            "--coordinates",
            str(BATCH_PATH),
            "--json-output",
            str(json_output),
            "--markdown-output",
            str(markdown_output),
        ]
    )
    assert return_code == 0
    assert json_output.exists()
    assert markdown_output.exists()
    assert json.loads(json_output.read_text(encoding="utf-8"))["summary"]["import_groups"] == 11

    gated_return = reconcile.main(
        [
            "--ledger",
            str(LEDGER_PATH),
            "--coordinates",
            str(BATCH_PATH),
            "--json-output",
            str(tmp_path / "again.json"),
            "--fail-on-pending",
        ]
    )
    assert gated_return == 1


def test_module_docstring_examples():
    results = doctest.testmod(reconcile, verbose=False)
    assert results.failed == 0
    assert results.attempted >= 7


def test_fixture_files_are_valid_json_with_expected_ecosystems():
    ledger_payload = json.loads(LEDGER_PATH.read_text(encoding="utf-8"))
    batch_payload = json.loads(BATCH_PATH.read_text(encoding="utf-8"))
    ledger_ecosystems = {entry["ecosystem"] for entry in ledger_payload["entries"]}
    import_ecosystems = {entry["ecosystem"] for entry in batch_payload["coordinates"]}
    assert ledger_ecosystems == {"npm", "pypi"}
    assert import_ecosystems == {"npm", "pypi"}
    assert len({entry["legacy_id"] for entry in ledger_payload["entries"]}) == 11
    assert len({entry["import_ref"] for entry in batch_payload["coordinates"]}) == 14
