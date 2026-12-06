#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Acceptance tests for the versioned review-lineage entry point.

These tests enact the FB-58580 scenario:

* the two locally registered rule packs decode the same value differently
  (legal interpretation under the current pack, unrecognized type under the
  legacy pack);
* a second material with genuinely changed bytes is distinguished from a rule
  change by the classified comparison;
* historical reports replay under their pinned old rules, while a report
  pinning a missing local configuration is a terminal rules-missing state and
  is never reinterpreted with the current rules;
* visible-field roles separate raw bytes from derived values;
* the legacy high-level ``Registry`` data API keeps working.
"""

import base64
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from Registry import Registry
from Registry import ReviewLineage as RL

ROOT = Path(__file__).resolve().parents[1]
RULES_DIR = ROOT / "review_rules"
CASE_DIR = ROOT / "review_case"
MATERIALS_DIR = CASE_DIR / "materials"
REPORTS_DIR = CASE_DIR / "reports"

TZ_TARGET = ("TimeZoneInformation", "TimeZoneKeyName")
STANDARD_TARGET = ("TimeZoneInformation", "StandardName")

CASE_A = MATERIALS_DIR / RL.CASE_A_NAME
CASE_B = MATERIALS_DIR / RL.CASE_B_NAME
REPORT_A_V1 = REPORTS_DIR / "report-a-v1-legacy.json"
REPORT_A_V2 = REPORTS_DIR / "report-a-v2-current.json"
REPORT_B_V2 = REPORTS_DIR / "report-b-v2-current.json"
REPORT_ARCHIVED_V0 = REPORTS_DIR / "report-archived-v0-missing.json"


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def tz_entry(report):
    return next(entry for entry in report["entries"]
                if entry["value_name"] == "TimeZoneKeyName")


def standard_entry(report):
    return next(entry for entry in report["entries"]
                if entry["value_name"] == "StandardName")


@pytest.fixture(scope="module")
def rule_registry():
    return RL.load_rule_registry(RULES_DIR)


@pytest.fixture(scope="module")
def packs(rule_registry):
    return {
        "v1": rule_registry.get(
            pack_id=RL.SCENARIO_PACK_ID, rule_version=RL.SCENARIO_V1_VERSION),
        "v2": rule_registry.get(
            pack_id=RL.SCENARIO_PACK_ID, rule_version=RL.SCENARIO_V2_VERSION),
    }


# ---------------------------------------------------------------------------
# 1. The two locally registered configurations
# ---------------------------------------------------------------------------

def test_registry_index_registers_exactly_two_configs(rule_registry):
    index = RL.read_json(RULES_DIR / "registry.json")
    assert index["schema"] == RL.SCHEMA_REGISTRY
    assert [entry["rule_version"] for entry in index["packs"]] == [
        RL.SCENARIO_V1_VERSION, RL.SCENARIO_V2_VERSION]
    assert len(rule_registry) == 2
    assert rule_registry.versions() == [RL.SCENARIO_V1_VERSION, RL.SCENARIO_V2_VERSION]
    for pack in rule_registry.packs:
        assert (RULES_DIR / index["packs"][rule_registry.packs.index(pack)]["file"]).is_file()
        assert RL.config_sha256(pack) == RL.config_sha256(
            RL.load_rule_pack(RULES_DIR / next(
                entry["file"] for entry in index["packs"]
                if entry["rule_version"] == pack["rule_version"])))


def test_config_identity_is_content_hashed_and_distinct(packs):
    assert packs["v1"] is not None and packs["v2"] is not None
    assert RL.config_sha256(packs["v1"]) != RL.config_sha256(packs["v2"])
    assert packs["v1"]["schema"] == RL.SCHEMA_PACK
    assert packs["v2"]["schema"] == RL.SCHEMA_PACK
    v2_rule_ids = {rule["rule_id"] for rule in packs["v2"]["rules"]}
    v1_rule_ids = {rule["rule_id"] for rule in packs["v1"]["rules"]}
    assert "v2-timezone-key-name-interpretation" in v2_rule_ids
    assert "v2-timezone-key-name-interpretation" not in v1_rule_ids
    # The pre-existing StandardName interpretation keeps its exact rule id
    # and decoder configuration across the update.
    assert "v1-standard-name-utf16" in v1_rule_ids and "v1-standard-name-utf16" in v2_rule_ids


def test_safe_basename_handles_windows_separators_on_macos():
    assert RL.safe_basename(r"C:\case\evidence-17.hive") == "evidence-17.hive"
    assert RL.safe_basename("/srv/case/lineage-case-a.hive") == "lineage-case-a.hive"
    assert RL.safe_basename("") == ""


# ---------------------------------------------------------------------------
# 2. Same value: legal interpretation under v2, unrecognized under v1
# ---------------------------------------------------------------------------

def test_same_value_legal_under_current_and_unrecognized_under_legacy(packs):
    report_v1 = RL.review_material(
        CASE_A, packs["v1"], [TZ_TARGET], label="case-a",
        source_path="review_case/materials/%s" % RL.CASE_A_NAME,
        generated_at=RL.SCENARIO_CLOCK)
    report_v2 = RL.review_material(
        CASE_A, packs["v2"], [TZ_TARGET], label="case-a",
        source_path="review_case/materials/%s" % RL.CASE_A_NAME,
        generated_at=RL.SCENARIO_CLOCK)

    entry_v1 = tz_entry(report_v1)
    entry_v2 = tz_entry(report_v2)

    # Same raw value observed through the legacy parser in both runs.
    legacy_value = Registry.Registry(str(CASE_A)).root().value("TimeZoneKeyName")
    assert entry_v1["type_code"] == entry_v2["type_code"] == Registry.RegSZ
    assert entry_v1["type_name"] == entry_v2["type_name"] == "RegSZ"
    assert entry_v1["raw_sha256"] == entry_v2["raw_sha256"] == hashlib.sha256(
        legacy_value.raw_data()).hexdigest()

    # Old registered configuration: no approved interpretation -> independent
    # unrecognized state, no guessed derived payload.
    assert entry_v1["status"] == RL.STATUS_UNRECOGNIZED
    assert entry_v1["decoded_value"] is None
    assert entry_v1["rule_id"] is None
    assert entry_v1["decoder"] is None
    assert "no approved interpretation" in entry_v1["reason"]

    # Current registered configuration: concrete legal decode.
    assert entry_v2["status"] == RL.STATUS_DECODED
    assert entry_v2["decoded_value"] == RL.CASE_A_TIMEZONE_TEXT
    assert entry_v2["rule_id"] == "v2-timezone-key-name-interpretation"
    assert entry_v2["decoder"] == {
        "kind": "utf16le_text",
        "options": {
            "encoding": "utf-16-le",
            "byte_order": "little",
            "strip_trailing_nul": True,
            "max_bytes": 1024,
        },
    }
    assert entry_v2["interpretation"]["semantic_type"] == "windows-time-zone-key-name"

    # Both reports bind the same raw material identity and embed the exact
    # configuration used, with a verifiable content hash.
    assert report_v1["material"]["sha256"] == report_v2["material"]["sha256"] == sha256_file(CASE_A)
    assert report_v1["material"]["size"] == CASE_A.stat().st_size == 8192
    assert report_v1["rule_config"]["config_sha256"] == RL.config_sha256(packs["v1"])
    assert report_v2["rule_config"]["config_sha256"] == RL.config_sha256(packs["v2"])
    assert report_v1["rule_config"]["pack"] == packs["v1"]
    assert report_v2["rule_config"]["pack"] == packs["v2"]
    assert report_v1["report_id"].startswith("RPT-")
    assert report_v1["report_id"] == RL.content_report_id(
        report_v1["material"], report_v1["rule_config"], [TZ_TARGET])


def test_control_value_standard_name_decoded_by_both_configs(packs):
    report_v1 = RL.review_material(CASE_A, packs["v1"], [STANDARD_TARGET])
    report_v2 = RL.review_material(CASE_A, packs["v2"], [STANDARD_TARGET])
    entry_v1 = standard_entry(report_v1)
    entry_v2 = standard_entry(report_v2)
    assert entry_v1["status"] == entry_v2["status"] == RL.STATUS_DECODED
    assert entry_v1["decoded_value"] == entry_v2["decoded_value"] == "@tzres.dll,-322"
    assert entry_v1["rule_id"] == entry_v2["rule_id"] == "v1-standard-name-utf16"


def test_registered_type_mismatch_withholds_derived_payload(packs):
    class FakeRegistryValue:
        def __init__(self, type_code, type_name, raw):
            self._type_code = type_code
            self._type_name = type_name
            self._raw = raw

        def value_type(self):
            return self._type_code

        def value_type_str(self):
            return self._type_name

        def raw_data(self):
            return self._raw

        def value(self):
            return self._raw

    # v2 binds the timezone rule to RegSZ (1); a DWord-typed observation must
    # be blocked instead of decoding the bytes as the approved string.
    mismatched = RL.interpret_value(
        FakeRegistryValue(Registry.RegDWord, "RegDWord", b"\x00\x00\x00\x00"),
        packs["v2"], RL.Target(*TZ_TARGET))
    assert mismatched["status"] == RL.STATUS_TYPE_MISMATCH
    assert mismatched["decoded_value"] is None
    assert mismatched["rule_id"] == "v2-timezone-key-name-interpretation"
    assert "expected type code 1" in mismatched["reason"]

    # A genuinely unknown type under the legacy pack stays the independent
    # unrecognized state even though raw bytes are available.
    unknown = RL.interpret_value(
        FakeRegistryValue(0x0234, "Unknown type: 0x234", b"\x01\x02\x03\x04"),
        packs["v1"], RL.Target(*TZ_TARGET))
    assert unknown["status"] == RL.STATUS_UNRECOGNIZED
    assert unknown["decoded_value"] is None
    assert unknown["raw_sha256"] == hashlib.sha256(b"\x01\x02\x03\x04").hexdigest()


# ---------------------------------------------------------------------------
# 3. Second material with a real content change
# ---------------------------------------------------------------------------

def test_second_material_has_genuine_byte_change():
    assert CASE_A.is_file() and CASE_B.is_file()
    assert CASE_A.stat().st_size == CASE_B.stat().st_size == 8192
    assert sha256_file(CASE_A) != sha256_file(CASE_B)

    source = (ROOT / "tests" / "reg_samples" / "issue22.hive").read_bytes()
    assert hashlib.md5(source).hexdigest() == RL.SEED_HIVE_MD5
    assert CASE_A.read_bytes() == source
    old_blob = RL.CASE_A_TIMEZONE_TEXT.encode("utf-16-le") + b"\x00\x00"
    new_blob = RL.CASE_B_TIMEZONE_TEXT.encode("utf-16-le") + b"\x00\x00"
    assert old_blob in CASE_A.read_bytes()
    assert new_blob in CASE_B.read_bytes()
    assert old_blob not in CASE_B.read_bytes()

    api_a = Registry.Registry(str(CASE_A)).root()
    api_b = Registry.Registry(str(CASE_B)).root()
    assert api_a.value("TimeZoneKeyName").value() == RL.CASE_A_TIMEZONE_TEXT
    assert api_b.value("TimeZoneKeyName").value() == RL.CASE_B_TIMEZONE_TEXT
    # The change is confined to the timezone key value bytes.
    assert api_a.value("StandardName").raw_data() == api_b.value("StandardName").raw_data()
    assert api_a.value("Bias").value() == api_b.value("Bias").value() == 4294967236


# ---------------------------------------------------------------------------
# 4. Comparison: rule change vs evidence change
# ---------------------------------------------------------------------------

def test_committed_reports_are_valid_and_self_consistent():
    for path in (REPORT_A_V1, REPORT_A_V2, REPORT_B_V2, REPORT_ARCHIVED_V0):
        report = RL.read_report(path)
        assert report["report_schema"] == RL.SCHEMA_REPORT
        assert report["report_id"].startswith("RPT-")
        rule_config = report["rule_config"]
        pack = rule_config.get("pack")
        if pack is not None:
            assert rule_config["config_sha256"] == RL.config_sha256(pack)
        assert report["material"]["sha256"]
        assert report["scope"]["targets"]


def test_diff_distinguishes_rule_change_from_evidence_change():
    report_a_v1 = RL.read_report(REPORT_A_V1)
    report_a_v2 = RL.read_report(REPORT_A_V2)
    report_b_v2 = RL.read_report(REPORT_B_V2)

    rule_pair = RL.compare_reports(report_a_v1, report_a_v2)
    assert rule_pair["raw_materials"]["same_identity"] is True
    assert rule_pair["rule_configs"]["same_config"] is False
    tz_rule = next(e for e in rule_pair["entries"]
                   if e["value_name"] == "TimeZoneKeyName")
    assert tz_rule["classification"] == "rule_change"
    assert tz_rule["outcome_changed"] is True
    assert tz_rule["viewable_derived_a"]["status"] == "unrecognized_type"
    assert tz_rule["viewable_derived_b"]["status"] == "decoded"
    assert tz_rule["viewable_derived_b"]["decoded_value"] == RL.CASE_A_TIMEZONE_TEXT
    standard = next(e for e in rule_pair["entries"] if e["value_name"] == "StandardName")
    assert standard["classification"] == "unchanged"

    evidence_pair = RL.compare_reports(report_a_v2, report_b_v2)
    assert evidence_pair["raw_materials"]["same_identity"] is False
    assert evidence_pair["rule_configs"]["same_config"] is True
    tz_evidence = next(e for e in evidence_pair["entries"]
                      if e["value_name"] == "TimeZoneKeyName")
    assert tz_evidence["classification"] == "evidence_change"
    assert tz_evidence["viewable_derived_a"]["decoded_value"] == RL.CASE_A_TIMEZONE_TEXT
    assert tz_evidence["viewable_derived_b"]["decoded_value"] == RL.CASE_B_TIMEZONE_TEXT
    assert tz_evidence["raw_material"]["value_bytes_same"] is False
    standard_evidence = next(e for e in evidence_pair["entries"]
                             if e["value_name"] == "StandardName")
    assert standard_evidence["classification"] == "unchanged"
    assert standard_evidence["raw_material"]["value_bytes_same"] is True

    markdown = RL.render_comparison_markdown(rule_pair)
    assert "rule_change" in markdown and "SHA-256" in markdown


def test_combined_rule_and_evidence_pair_classifies_both():
    report_a_v1 = RL.read_report(REPORT_A_V1)
    report_b_v2 = RL.read_report(REPORT_B_V2)
    both = RL.compare_reports(report_a_v1, report_b_v2)
    tz_both = next(e for e in both["entries"] if e["value_name"] == "TimeZoneKeyName")
    assert tz_both["classification"] == "rule_and_evidence_change"


# ---------------------------------------------------------------------------
# 5. Replay: old rules reproduce old reports; missing rules stay terminal
# ---------------------------------------------------------------------------

def test_legacy_v1_report_replays_with_pinned_old_rules():
    report = RL.read_report(REPORT_A_V1)
    result = RL.replay_report(report, rules_dir=RULES_DIR, repo_root=ROOT)
    assert result["replay_status"] == RL.REPLAY_REPLAYED
    assert result["matches_historical"] is True
    assert all(check["matches"] for check in result["entry_checks"])
    recomputed_tz = tz_entry(result["recomputed_report"])
    # Replaying the old report must keep the old interpretation: unrecognized.
    assert recomputed_tz["status"] == RL.STATUS_UNRECOGNIZED
    assert recomputed_tz["decoded_value"] is None


def test_current_v2_report_replays_and_matches():
    report = RL.read_report(REPORT_A_V2)
    result = RL.replay_report(report, rules_dir=RULES_DIR, repo_root=ROOT)
    assert result["replay_status"] == RL.REPLAY_REPLAYED
    assert result["matches_historical"] is True
    assert tz_entry(result["recomputed_report"])["decoded_value"] == RL.CASE_A_TIMEZONE_TEXT


def test_missing_pinned_config_is_rules_missing_and_never_reinterprets():
    archived = RL.read_report(REPORT_ARCHIVED_V0)
    assert archived["rule_config"]["rule_version"] == RL.ARCHIVED_V0_VERSION

    result = RL.replay_report(archived, rules_dir=RULES_DIR, repo_root=ROOT)
    assert result["replay_status"] == RL.REPLAY_RULES_MISSING
    assert result["recomputed"] is False
    assert "recomputed_report" not in result
    assert result["available_rule_versions"] == [RL.SCENARIO_V1_VERSION, RL.SCENARIO_V2_VERSION]
    # The historical record remains readable with its original outcome.
    assert tz_entry(archived)["status"] == RL.STATUS_UNRECOGNIZED
    assert tz_entry(archived)["decoded_value"] is None

    # Even a registry that only contains the current v2 pack must not satisfy
    # the archived v0 pin or fall back to the new interpretation.
    import shutil
    empty_dir = ROOT / ".pytest-tmp-rules-empty"
    only_v2_dir = ROOT / ".pytest-tmp-rules-v2only"
    try:
        empty_dir.mkdir(exist_ok=True)
        only_v2_dir.mkdir(exist_ok=True)
        shutil.copy(RULES_DIR / "rule-pack-v2-current.json",
                    only_v2_dir / "rule-pack-v2-current.json")
        for rules_dir in (empty_dir, only_v2_dir):
            blocked = RL.replay_report(archived, rules_dir=rules_dir)
            assert blocked["replay_status"] == RL.REPLAY_RULES_MISSING
            assert blocked["recomputed"] is False
            assert "recomputed_report" not in blocked
    finally:
        shutil.rmtree(empty_dir, ignore_errors=True)
        shutil.rmtree(only_v2_dir, ignore_errors=True)


# ---------------------------------------------------------------------------
# 6. Visible-field authorization
# ---------------------------------------------------------------------------

def test_compliance_view_hides_raw_bytes_but_shows_derived(packs):
    report = RL.review_material(CASE_A, packs["v2"], [TZ_TARGET],
                               source_path="review_case/materials/%s" % RL.CASE_A_NAME)
    compliance = RL.view_report(report, "compliance")
    compliance_text = json.dumps(compliance, ensure_ascii=False)
    assert "raw_bytes_b64" not in compliance_text
    assert "source_path" not in compliance_text
    view_tz = tz_entry(compliance)
    assert view_tz["decoded_value"] == RL.CASE_A_TIMEZONE_TEXT
    assert view_tz["status"] == "decoded"
    assert "raw_bytes_b64" not in view_tz

    forensic = RL.view_report(report, "forensic")
    forensic_tz = tz_entry(forensic)
    legacy_raw = Registry.Registry(str(CASE_A)).root().value("TimeZoneKeyName").raw_data()
    assert forensic_tz["raw_bytes_b64"] == base64.b64encode(legacy_raw).decode("ascii")
    assert forensic["material"]["source_path"].endswith(RL.CASE_A_NAME)
    # The forensic projection carries the full registered configuration.
    assert forensic["rule_config"]["pack"]["rule_version"] == RL.SCENARIO_V2_VERSION


# ---------------------------------------------------------------------------
# 7. End-to-end scenario runner and CLI
# ---------------------------------------------------------------------------

def test_run_scenario_writes_acceptance_receipt():
    result = RL.run_scenario(ROOT, write=True)
    acceptance = result["acceptance"]
    assert acceptance["two_registered_configs"] is True
    assert acceptance["same_value_case_a"]["v1_status"] == "unrecognized_type"
    assert acceptance["same_value_case_a"]["v2_status"] == "decoded"
    assert acceptance["same_value_case_a"]["v2_decoded_value"] == RL.CASE_A_TIMEZONE_TEXT
    assert acceptance["second_material_case_b"]["materials_distinct"] is True
    assert acceptance["second_material_case_b"]["v2_decoded_value_b"] == RL.CASE_B_TIMEZONE_TEXT
    assert acceptance["diff_classification"]["rule_change_timezone_entry"] == "rule_change"
    assert acceptance["diff_classification"]["evidence_change_timezone_entry"] == "evidence_change"
    assert acceptance["replay_boundaries"]["legacy_v1_replay_status"] == "replayed"
    assert acceptance["replay_boundaries"]["legacy_v1_matches_historical"] is True
    assert acceptance["replay_boundaries"]["archived_v0_replay_status"] == "rules-missing"
    assert acceptance["field_visibility"]["compliance_hides_raw_bytes"] is True
    assert acceptance["field_visibility"]["forensic_raw_matches_old_api"] is True
    receipt = RL.read_json(CASE_DIR / "scenario-result.json")
    assert receipt["acceptance"]["diff_classification"] == acceptance["diff_classification"]
    assert (CASE_DIR / "comparison" / "lineage-diff.md").is_file()
    assert (CASE_DIR / "comparison" / "lineage-diff.json").is_file()


def test_cli_demo_and_sample_entry_point():
    demo = subprocess.run(
        [sys.executable, "-m", "Registry.ReviewLineage", "demo", "--repo-root", str(ROOT)],
        cwd=str(ROOT), capture_output=True, text=True, timeout=180)
    assert demo.returncode == 0, demo.stderr
    assert "rule_change" in demo.stdout
    assert "evidence_change" in demo.stdout

    sample = subprocess.run(
        [sys.executable, str(ROOT / "samples" / "review_lineage.py"), "list-packs"],
        cwd=str(ROOT), capture_output=True, text=True, timeout=60)
    assert sample.returncode == 0, sample.stderr
    assert RL.SCENARIO_V1_VERSION in sample.stdout
    assert RL.SCENARIO_V2_VERSION in sample.stdout


def test_cli_diff_writes_json_and_markdown(tmp_path):
    out_json = tmp_path / "diff.json"
    out_md = tmp_path / "diff.md"
    proc = subprocess.run(
        [sys.executable, "-m", "Registry.ReviewLineage", "diff",
         "--a", str(REPORT_A_V2), "--b", str(REPORT_B_V2),
         "--out", str(out_json), "--md", str(out_md)],
        cwd=str(ROOT), capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
    comparison = RL.read_json(out_json)
    assert comparison["entries"][0]["classification"] in {
        "evidence_change", "unchanged"}
    assert "evidence_change" in out_md.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# 8. Legacy high-level data API compatibility
# ---------------------------------------------------------------------------

def test_legacy_data_api_calls_remain_normal():
    seed = ROOT / "tests" / "reg_samples" / "issue22.hive"
    registry = Registry.Registry(str(seed))
    value = registry.root().value("TimeZoneKeyName")
    assert value.name() == "TimeZoneKeyName"
    assert value.value_type() == Registry.RegSZ
    assert value.value_type_str() == "RegSZ"
    assert value.value() == RL.CASE_A_TIMEZONE_TEXT
    assert isinstance(value.raw_data(), bytes) and value.raw_data()
    # The file-like constructor path used by the lineage reader keeps working.
    import io
    stream_registry = Registry.Registry(io.BytesIO(seed.read_bytes()))
    assert stream_registry.root().value("TimeZoneKeyName").value() == RL.CASE_A_TIMEZONE_TEXT
    # New materials are readable through the unchanged high-level API too.
    assert Registry.Registry(str(CASE_B)).root().value(
        "TimeZoneKeyName").value() == RL.CASE_B_TIMEZONE_TEXT
