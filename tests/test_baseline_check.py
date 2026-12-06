#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Acceptance tests for the offline Windows baseline check entry point.

The scenario is the one described by the task:

* two real, read-only hive sources (built by ``baseline_hive_factory`` and
  opened through the shipped ``Registry`` parser) cover the same symbolic
  paths with different collection scopes -- ``collector-full`` covers
  ``SOFTWARE\\Baseline`` completely, ``collector-partial`` only covers
  ``SOFTWARE\\Baseline\\Settings``;
* the same rule set is evaluated independently against every source, so the
  full source's confirmed-absent conclusion for the shared telemetry item is
  never reused for the partial source, which must answer "collection not
  covered -> manual review";
* a failure double (and a fault-injecting wrapper around a real hive) makes
  an already-located value raise during parsing -> unreadable -> review;
* present DWORD ``0`` and RegSZ ``""`` are read as real values and never
  collapse to the baseline default;
* every conclusion is cross-checked against the calls actually reached:
  ``Registry.open``, the value lookup/read and the recorded trace.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

from Registry import Registry, RegistryParse
from Registry.BaselineCheck import (
    BaselineChecker,
    BaselineRule,
    CheckStatus,
    CoverageScope,
    Disposition,
    RegistryHiveSource,
    Verdict,
    main as baseline_main,
)

import baseline_scenario as scenario

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def scenario_files(tmp_path):
    return scenario.write_scenario(str(tmp_path))


@pytest.fixture
def rules():
    return [BaselineRule.from_dict(item) for item in scenario.RULE_DICTS]


class OpenSpy(object):
    """Wraps a real Registry and records every ``open`` delegation."""

    def __init__(self, registry):
        self._registry = registry
        self.opens = []

    def open(self, path):
        self.opens.append(path)
        return self._registry.open(path)

    def __getattr__(self, name):
        return getattr(self._registry, name)


def _hive_source(hive_path, source_id, coverage):
    return RegistryHiveSource(
        path=hive_path, source_id=source_id, coverage=coverage
    )


def _index(report):
    return {
        (result.source_id, result.rule_id): result
        for result in report.results
    }


# ---------------------------------------------------------------------------
# Core acceptance matrix
# ---------------------------------------------------------------------------

def test_two_real_sources_classify_three_states(rules, scenario_files):
    full = _hive_source(
        scenario_files.full_hive, scenario.SOURCE_FULL, scenario.FULL_COVERAGE
    )
    partial = _hive_source(
        scenario_files.partial_hive, scenario.SOURCE_PARTIAL, scenario.PARTIAL_COVERAGE
    )
    # Failure double layered over the real full source: the real open/location
    # runs, but the designated EmptyMessage read is replaced by a failing double.
    fault_error = RegistryParse.ParseException(
        "simulated current-parser failure on located VK record"
    )
    fault = scenario.FaultInjectingSource(
        full,
        fault_path=scenario.PATH_SETTINGS,
        fault_value="EmptyMessage",
        error=fault_error,
    )

    report = BaselineChecker(rules).check_batch([full, partial, fault])
    by_key = _index(report)

    # -- Full scope: ordinary values + confirmed absences, no reviews ------
    full_zero = by_key[(scenario.SOURCE_FULL, "zero-dword")]
    assert full_zero.status == CheckStatus.VALUE_PRESENT.value
    assert full_zero.found is True
    assert full_zero.actual_value == 0 and isinstance(full_zero.actual_value, int)
    assert full_zero.actual_type == "RegDWord"
    assert full_zero.effective_value == 0
    assert full_zero.disposition == Disposition.USE_READ_VALUE.value
    assert full_zero.needs_review is False
    assert full_zero.verdict == Verdict.COMPLIANT.value
    assert full_zero.compliance_match is True

    full_empty = by_key[(scenario.SOURCE_FULL, "empty-string")]
    assert full_empty.status == CheckStatus.VALUE_PRESENT.value
    assert full_empty.actual_value == ""
    assert isinstance(full_empty.actual_value, str)
    assert full_empty.actual_type == "RegSZ"
    assert full_empty.effective_value == ""
    assert full_empty.default_value != ""  # the non-empty baseline default is NOT used
    assert full_empty.verdict == Verdict.COMPLIANT.value

    full_dword = by_key[(scenario.SOURCE_FULL, "present-dword")]
    assert full_dword.actual_value == 1
    assert full_dword.verdict == Verdict.COMPLIANT.value

    full_missing_value = by_key[(scenario.SOURCE_FULL, "missing-value")]
    assert full_missing_value.status == CheckStatus.CONFIRMED_ABSENT.value
    assert full_missing_value.disposition == Disposition.APPLY_BASELINE_DEFAULT.value
    assert full_missing_value.needs_review is False
    assert full_missing_value.effective_value == 3
    assert full_missing_value.verdict == Verdict.DEFAULT_APPLIED.value
    assert full_missing_value.compliance_match is True
    open_event = [e for e in full_missing_value.trace if e["event"] == "registry_open"][0]
    assert open_event["ok"] is True
    assert open_event["resolved_path"] == (
        r"BASECHECK\SOFTWARE\Baseline\Optional\Telemetry"
    )
    lookup_event = [e for e in full_missing_value.trace if e["event"] == "value_lookup"][0]
    assert lookup_event["ok"] is False
    assert lookup_event["error_type"] == "RegistryValueNotFoundException"
    coverage_event = full_missing_value.trace[0]
    assert coverage_event["event"] == "coverage_check"
    assert coverage_event["covered"] is True
    assert coverage_event["matched_prefix"] == r"SOFTWARE\Baseline"

    full_missing_key = by_key[(scenario.SOURCE_FULL, "missing-key")]
    assert full_missing_key.status == CheckStatus.CONFIRMED_ABSENT.value
    assert full_missing_key.effective_value == 1
    key_open = [e for e in full_missing_key.trace if e["event"] == "registry_open"][0]
    assert key_open["ok"] is False
    assert key_open["error_type"] == "RegistryKeyNotFoundException"
    assert key_open["error"].startswith("Registry key not found:")

    # -- Partial scope: same present values, same raw missing display, but
    #    the two uncovered items go to manual review -----------------------
    for rule_id, expected_value in (
        ("zero-dword", 0),
        ("empty-string", ""),
        ("present-dword", 1),
    ):
        result = by_key[(scenario.SOURCE_PARTIAL, rule_id)]
        assert result.status == CheckStatus.VALUE_PRESENT.value
        assert result.actual_value == expected_value
        assert result.needs_review is False

    partial_missing_value = by_key[(scenario.SOURCE_PARTIAL, "missing-value")]
    assert partial_missing_value.status == CheckStatus.NOT_COVERED.value
    assert partial_missing_value.disposition == Disposition.MANUAL_REVIEW.value
    assert partial_missing_value.needs_review is True
    assert partial_missing_value.review_reason == "collection_not_covered"
    assert partial_missing_value.effective_value is None
    assert partial_missing_value.verdict == Verdict.REVIEW_REQUIRED.value
    coverage_event = partial_missing_value.trace[0]
    assert coverage_event["covered"] is False
    assert coverage_event["matched_prefix"] is None
    open_event = [e for e in partial_missing_value.trace if e["event"] == "registry_open"][0]
    assert open_event["ok"] is False
    assert open_event["error_type"] == "RegistryKeyNotFoundException"
    # The failure happened while resolving the missing Optional segment.
    assert r"BASECHECK\SOFTWARE\Baseline\Optional" in open_event["error"]
    # No value read was attempted for an unresolved key.
    assert not [e for e in partial_missing_value.trace if e["event"] == "value_read"]

    partial_missing_key = by_key[(scenario.SOURCE_PARTIAL, "missing-key")]
    assert partial_missing_key.status == CheckStatus.NOT_COVERED.value
    assert partial_missing_key.needs_review is True
    assert partial_missing_key.review_reason == "collection_not_covered"

    # -- Failure injection: located value errors at parse -> unreadable -----
    fault_empty = by_key[
        (scenario.SOURCE_FULL + "-injected-fault", "empty-string")
    ]
    assert fault_empty.status == CheckStatus.UNREADABLE.value
    assert fault_empty.disposition == Disposition.MANUAL_REVIEW.value
    assert fault_empty.needs_review is True
    assert fault_empty.review_reason == "value_parse_error"
    assert fault_empty.error["type"] == "ParseException"
    assert "simulated current-parser failure" in fault_empty.error["message"]
    assert fault_empty.key_path == r"BASECHECK\SOFTWARE\Baseline\Settings"
    events = {e["event"]: e for e in fault_empty.trace}
    assert events["coverage_check"]["covered"] is True
    assert events["registry_open"]["ok"] is True
    assert events["value_lookup"]["ok"] is True
    assert events["value_read"]["ok"] is False
    assert events["value_read"]["error_type"] == "ParseException"

    # The injected fault is isolated to one item: the rest of the full view
    # still yields values and confirmed defaults.
    assert by_key[(fault.source_id, "zero-dword")].actual_value == 0
    assert by_key[(fault.source_id, "present-dword")].actual_value == 1
    assert by_key[(fault.source_id, "missing-value")].status == (
        CheckStatus.CONFIRMED_ABSENT.value
    )

    # -- Batch summary is batch-usable -------------------------------------
    summary = report.summary()
    assert summary["total"] == 15
    assert summary["by_status"] == {
        "value_present": 8,
        "confirmed_absent": 4,
        "not_covered": 2,
        "unreadable": 1,
    }
    assert summary["needs_review"] == 3
    assert summary["defaults_applied"] == 4
    assert summary["values_read"] == 8
    assert {s["source_id"]: s for s in summary["sources"]}[scenario.SOURCE_PARTIAL][
        "needs_review"
    ] == 2

    # Report is JSON serializable and carries the trace for audit.
    rendered = report.to_json()
    decoded = json.loads(rendered)
    assert decoded["report_format"] == "python-registry-baseline-check/1"
    assert len(decoded["results"]) == 15
    assert all("trace" in item for item in decoded["results"])
    assert len(report.review_results()) == 3
    assert len(report.defaulted_results()) == 4


def test_pure_failure_double_is_handled_by_protocol(rules):
    double = scenario.FailureSourceDouble()
    results = BaselineChecker(rules).check_source(double)
    by_rule = {result.rule_id: result for result in results}

    fault_result = by_rule["empty-string"]
    assert fault_result.status == CheckStatus.UNREADABLE.value
    assert fault_result.needs_review is True
    assert fault_result.review_reason == "value_parse_error"
    assert fault_result.error["type"] == "ParseException"
    # The double's open_key is reached once per rule, in rule order.
    assert double.open_paths == [rule.path for rule in rules]
    read_event = [e for e in fault_result.trace if e["event"] == "value_read"][0]
    assert read_event["ok"] is False
    assert read_event["error_type"] == "ParseException"

    # The double only locates the fault value on the Settings key; the other
    # Settings rules see a value-level not found inside the declared scope.
    zero_result = by_rule["zero-dword"]
    assert zero_result.status == CheckStatus.CONFIRMED_ABSENT.value
    assert zero_result.effective_value == 1


def test_trace_calls_match_actual_registry_open_and_value_reads(
    rules, scenario_files, monkeypatch
):
    spy_full = OpenSpy(Registry.Registry(scenario_files.full_hive))
    spy_partial = OpenSpy(Registry.Registry(scenario_files.partial_hive))
    full = RegistryHiveSource(
        registry=spy_full, source_id=scenario.SOURCE_FULL, coverage=scenario.FULL_COVERAGE
    )
    partial = RegistryHiveSource(
        registry=spy_partial,
        source_id=scenario.SOURCE_PARTIAL,
        coverage=scenario.PARTIAL_COVERAGE,
    )

    read_calls = []
    original_value_read = Registry.RegistryValue.value

    def recording_value_read(self, overrun=0):
        try:
            outcome = original_value_read(self, overrun)
            read_calls.append(
                {"name": self.name(), "type": self.value_type_str(), "ok": True,
                 "value": outcome}
            )
            return outcome
        except Exception as exc:  # record and re-raise so checker classification holds
            read_calls.append(
                {"name": self.name(), "type": None, "ok": False,
                 "error": type(exc).__name__}
            )
            raise

    monkeypatch.setattr(Registry.RegistryValue, "value", recording_value_read)

    report = BaselineChecker(rules).check_batch([full, partial])
    by_key = _index(report)

    # Every rule drives exactly one real Registry.open on each source, in
    # rule order; the trace records the same requested paths.
    expected_paths = [rule.path for rule in rules]
    assert spy_full.opens == expected_paths
    assert spy_partial.opens == expected_paths

    for source_id, spy in (
        (scenario.SOURCE_FULL, spy_full),
        (scenario.SOURCE_PARTIAL, spy_partial),
    ):
        traced_open_paths = [
            event["path"]
            for result in report.for_source(source_id)
            for event in result.trace
            if event["event"] == "registry_open"
        ]
        assert traced_open_paths == spy.opens

    # The only successful high-level value reads are the three Settings values
    # on each source; zero and empty string come through the real parser.
    successful_reads = [call for call in read_calls if call["ok"]]
    assert len(successful_reads) == 6
    read_pairs = sorted(
        (call["name"], repr(call["value"])) for call in successful_reads
    )
    assert read_pairs == sorted(
        [
            ("RequireZero", "0"),
            ("RequireZero", "0"),
            ("EmptyMessage", "''"),
            ("EmptyMessage", "''"),
            ("FeatureEnabled", "1"),
            ("FeatureEnabled", "1"),
        ]
    )
    assert all(call["type"] in ("RegDWord", "RegSZ") for call in successful_reads)
    # No read was attempted for the missing TelemetryLevel value.
    assert not [call for call in read_calls if call["name"] == "TelemetryLevel"]

    # Trace value_read payloads agree with the instrumented parser reads.
    for source_id in (scenario.SOURCE_FULL, scenario.SOURCE_PARTIAL):
        zero = by_key[(source_id, "zero-dword")]
        empty = by_key[(source_id, "empty-string")]
        assert zero.trace[-1]["event"] == "value_read"
        assert zero.trace[-1]["value"] == 0
        assert empty.trace[-1]["value"] == ""


def test_cross_source_missing_conclusion_is_never_reused(rules, scenario_files):
    full = _hive_source(
        scenario_files.full_hive, scenario.SOURCE_FULL, scenario.FULL_COVERAGE
    )
    partial = _hive_source(
        scenario_files.partial_hive, scenario.SOURCE_PARTIAL, scenario.PARTIAL_COVERAGE
    )
    checker = BaselineChecker(rules)

    ordered_ab = checker.check_batch([full, partial])
    ab = _index(ordered_ab)
    # Evaluate the partial source alone on a fresh checker after the full one:
    # no conclusion cache may leak across sources or rule ids.
    partial_alone = BaselineChecker(rules).check_source(partial)
    pa = {result.rule_id: result for result in partial_alone}

    pivotal_ab = ab[(scenario.SOURCE_PARTIAL, "missing-value")]
    pivotal_alone = pa["missing-value"]
    assert pivotal_ab.status == CheckStatus.NOT_COVERED.value
    assert pivotal_alone.status == CheckStatus.NOT_COVERED.value
    assert pivotal_ab.trace is not pivotal_alone.trace

    full_pivotal = ab[(scenario.SOURCE_FULL, "missing-value")]
    assert full_pivotal.status == CheckStatus.CONFIRMED_ABSENT.value
    assert pivotal_ab.status != full_pivotal.status
    assert pivotal_ab.source_id != full_pivotal.source_id
    assert pivotal_ab.trace is not full_pivotal.trace

    # Reversing source order yields the same per-source conclusions.
    ordered_ba = _index(BaselineChecker(rules).check_batch([partial, full]))
    assert ordered_ba[(scenario.SOURCE_PARTIAL, "missing-value")].status == (
        CheckStatus.NOT_COVERED.value
    )
    assert ordered_ba[(scenario.SOURCE_FULL, "missing-value")].status == (
        CheckStatus.CONFIRMED_ABSENT.value
    )
    for rule in rules:
        assert (
            ab[(scenario.SOURCE_PARTIAL, rule.id)].to_dict()["status"]
            == ordered_ba[(scenario.SOURCE_PARTIAL, rule.id)].to_dict()["status"]
        )


def test_zero_and_empty_string_are_values_even_when_falsy(rules, scenario_files):
    source = _hive_source(
        scenario_files.full_hive, scenario.SOURCE_FULL, scenario.FULL_COVERAGE
    )
    results = {r.rule_id: r for r in BaselineChecker(rules).check_source(source)}

    zero = results["zero-dword"]
    empty = results["empty-string"]
    # Document the falsy trap the design avoids:
    assert bool(0) is False and bool("") is False
    assert zero.found and zero.actual_value == 0
    assert empty.found and empty.actual_value == ""
    # The default would have produced 1 / "Default security notice"; the
    # real present values win.
    assert zero.effective_value is not zero.default_value
    assert empty.effective_value is not empty.default_value
    assert zero.disposition == Disposition.USE_READ_VALUE.value
    assert empty.disposition == Disposition.USE_READ_VALUE.value


def test_coverage_matching_is_segment_aware():
    scope = CoverageScope(prefixes=[r"SOFTWARE\Baseline"])
    assert scope.matches(r"SOFTWARE\Baseline\Settings").covered is True
    assert scope.matches(r"software/baseline/settings").covered is True
    assert scope.matches(r"SOFTWARE\Baseline").covered is True
    # Segment boundary: BaselineExtra is not the Baseline prefix.
    assert scope.matches(r"SOFTWARE\BaselineExtra\X").covered is False
    assert scope.matches(r"SOFTWARE\Other").covered is False
    assert CoverageScope(prefixes=[]).matches(r"ANY\Path").covered is False

    rule = BaselineRule(id="default-value", path=r"K", value="(default)", default="d")
    assert rule.value == ""


def test_batch_survives_source_level_failures(rules):
    class ExplodingSource(object):
        source_id = "exploding"
        coverage = CoverageScope(prefixes=[r"ANY"])

        def open_key(self, path):
            raise RuntimeError("source unavailable")

    report = BaselineChecker(rules).check_batch([ExplodingSource()])
    assert len(report.results) == len(rules)
    assert all(result.needs_review for result in report.results)
    assert all(
        result.status == CheckStatus.UNREADABLE.value
        and result.review_reason == "navigation_parse_error"
        for result in report.results
    )
    assert all(result.error["type"] == "RuntimeError" for result in report.results)


# ---------------------------------------------------------------------------
# Declarative JSON job + CLI entry
# ---------------------------------------------------------------------------

def _write_job_spec(path, scenario_files, include_fault=False):
    sources = [
        {
            "id": scenario.SOURCE_FULL,
            "hive": scenario_files.full_hive,
            "coverage": [r"SOFTWARE\Baseline"],
            "coverage_note": "full collection",
        },
        {
            "id": scenario.SOURCE_PARTIAL,
            "hive": scenario_files.partial_hive,
            "coverage": [r"SOFTWARE\Baseline\Settings"],
            "coverage_note": "partial collection",
        },
    ]
    spec = {"rules": scenario.RULE_DICTS, "sources": sources}
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(spec, handle, ensure_ascii=False, indent=2)
    return path


def test_cli_writes_json_report_and_fail_on_review(tmp_path, scenario_files, capsys):
    spec_path = _write_job_spec(tmp_path / "job.json", scenario_files)
    out_path = tmp_path / "report.json"

    rc = baseline_main([str(spec_path), "--output", str(out_path)])
    assert rc == 0
    report = json.loads(out_path.read_text(encoding="utf-8"))
    assert report["summary"]["total"] == 10
    assert report["summary"]["needs_review"] == 2
    by_key = {
        (r["source_id"], r["rule_id"]): r for r in report["results"]
    }
    assert by_key[(scenario.SOURCE_FULL, "missing-value")]["status"] == "confirmed_absent"
    assert by_key[(scenario.SOURCE_PARTIAL, "missing-value")]["status"] == "not_covered"
    assert by_key[(scenario.SOURCE_FULL, "empty-string")]["actual_value"] == ""
    assert by_key[(scenario.SOURCE_FULL, "zero-dword")]["actual_value"] == 0

    rc_review = baseline_main([str(spec_path), "--fail-on-review"])
    assert rc_review == 2
    captured = capsys.readouterr()
    assert "python-registry-baseline-check/1" in captured.out

    assert baseline_main([str(tmp_path / "missing.json")]) == 1


def test_cli_module_subprocess_runs_offline(tmp_path, scenario_files):
    spec_path = _write_job_spec(tmp_path / "job.json", scenario_files)
    env = dict(os.environ)
    env["PYTHONPATH"] = REPO_ROOT + os.pathsep + env.get("PYTHONPATH", "")
    completed = subprocess.run(
        [sys.executable, "-m", "Registry.BaselineCheck", str(spec_path)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )
    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout)
    assert report["summary"]["needs_review"] == 2


def test_demo_script_runs_end_to_end(tmp_path):
    demo = os.path.join(REPO_ROOT, "samples", "baseline_check_demo.py")
    env = dict(os.environ)
    env["TMPDIR"] = str(tmp_path)
    completed = subprocess.run(
        [sys.executable, demo],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
    )
    assert completed.returncode == 0, completed.stderr
    assert "BASELINE CHECK DEMO OK" in completed.stdout
    assert "collector-full" in completed.stdout
    assert "collector-partial" in completed.stdout


FIXTURE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reg_samples", "baseline_check")
FIXTURE_FULL = os.path.join(FIXTURE_DIR, "source-full-scope.hive")
FIXTURE_PARTIAL = os.path.join(FIXTURE_DIR, "source-partial-scope.hive")


def test_committed_fixture_hives_are_real_offline_sources(rules):
    """The two checked-in hives are parseable offline and carry the scenario."""
    assert os.path.isfile(FIXTURE_FULL)
    assert os.path.isfile(FIXTURE_PARTIAL)

    full_registry = Registry.Registry(FIXTURE_FULL)
    partial_registry = Registry.Registry(FIXTURE_PARTIAL)

    full_settings = full_registry.open(scenario.PATH_SETTINGS)
    assert full_settings.value("RequireZero").value() == 0
    assert full_settings.value("EmptyMessage").value() == ""
    assert full_settings.value("FeatureEnabled").value() == 1
    telemetry = full_registry.open(scenario.PATH_TELEMETRY)
    assert telemetry.value("KeepThis").value() == "present-record"
    with pytest.raises(Registry.RegistryValueNotFoundException):
        telemetry.value("TelemetryLevel")
    with pytest.raises(Registry.RegistryKeyNotFoundException):
        full_registry.open(scenario.PATH_ABSENT_KEY)

    partial_settings = partial_registry.open(scenario.PATH_SETTINGS)
    assert partial_settings.value("RequireZero").value() == 0
    assert partial_settings.value("EmptyMessage").value() == ""
    with pytest.raises(Registry.RegistryKeyNotFoundException):
        partial_registry.open(scenario.PATH_TELEMETRY)

    full_source = RegistryHiveSource(
        registry=full_registry, source_id=scenario.SOURCE_FULL, coverage=scenario.FULL_COVERAGE
    )
    partial_source = RegistryHiveSource(
        registry=partial_registry,
        source_id=scenario.SOURCE_PARTIAL,
        coverage=scenario.PARTIAL_COVERAGE,
    )
    report = BaselineChecker(rules).check_batch([full_source, partial_source])
    by_key = _index(report)

    assert by_key[(scenario.SOURCE_FULL, "missing-value")].status == (
        CheckStatus.CONFIRMED_ABSENT.value
    )
    assert by_key[(scenario.SOURCE_PARTIAL, "missing-value")].status == (
        CheckStatus.NOT_COVERED.value
    )
    assert by_key[(scenario.SOURCE_FULL, "empty-string")].actual_value == ""
    assert by_key[(scenario.SOURCE_PARTIAL, "zero-dword")].actual_value == 0
