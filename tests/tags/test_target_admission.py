"""Contract tests for the target-registry admission replay.

These tests pin the core integration rule of
``docs/target-environment-integration.md``: the registered target record is
the only decision source; the two virtual hosts must produce identical
candidate and license sets, and a missing compatibility condition must be
handled explicitly instead of being filled from host values.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

from dep_logic.tags.platform import PlatformError

HARNESS_PATH = Path(__file__).parents[2] / "docs" / "replay" / "admission.py"


@pytest.fixture(scope="module")
def admission():
    spec = importlib.util.spec_from_file_location(
        "target_admission_replay", HARNESS_PATH
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _rows_by_cell(report: dict, target_id: str) -> dict[str, list[dict]]:
    return {
        cell["host"]["host_id"]: cell["rows"]
        for cell in report["matrix"]["cells"]
        if cell["target"]["target_id"] == target_id
    }


def test_engine_report_contract_checks_pass(admission):
    report, failures = admission.build_report()
    assert failures == [], failures
    assert report["contract_checks"]["passed"] is True


def test_full_target_allowlist_is_host_invariant_and_exact(admission):
    report, _ = admission.build_report()
    rows_by_host = _rows_by_cell(report, admission.TARGET_FULL.target_id)
    allow_sets = {
        host_id: admission.admitted_filenames(rows)
        for host_id, rows in rows_by_host.items()
    }
    assert allow_sets["H1"] == allow_sets["H2"] == admission.EXPECTED_FULL_ALLOW
    for rows in rows_by_host.values():
        by_name = {row["filename"]: row for row in rows}
        for filename in admission.EXPECTED_FULL_ALLOW:
            row = by_name[filename]
            assert row["decision"] == admission.DECISION_ALLOW
            assert row["library_rank"] is not None
            assert row["tag_gate_ok"] is True
            assert row["marker_guarded_status"] in ("PASS", "NONE")
        assert (
            by_name["depdemo-2.0.0-py3-none-any.whl"]["decision"]
            == admission.DECISION_REJECT
        )
        assert (
            by_name["depdemo-1.0.0-cp311-cp311-manylinux_2_34_x86_64.whl"]["decision"]
            == admission.DECISION_REJECT
        )


def test_missing_platform_target_license_set_is_host_invariant(admission):
    report, _ = admission.build_report()
    rows_by_host = _rows_by_cell(report, admission.TARGET_MISSING_PLATFORM.target_id)
    admitted = {
        host_id: admission.admitted_filenames(rows, include_degraded=True)
        for host_id, rows in rows_by_host.items()
    }
    assert (
        admitted["H1"] == admitted["H2"] == admission.EXPECTED_MISSING_PLATFORM_ADMITTED
    )
    for rows in rows_by_host.values():
        by_name = {row["filename"]: row for row in rows}
        pure_python = by_name["depdemo-1.0.0-py3-none-any.whl"]
        py311 = by_name["depdemo-1.0.0-py311-none-any.whl"]
        assert pure_python["decision"] == admission.DECISION_DEGRADED
        assert py311["decision"] == admission.DECISION_DEGRADED
        assert pure_python["library_rank"][3] == -1  # library sentinel, not a real rank
        assert (
            by_name["depdemo-1.0.0-cp311-abi3-manylinux_2_28_x86_64.whl"]["decision"]
            == admission.DECISION_REJECT
        )
        assert (
            by_name["depdemo-1.0.0-cp311-cp311-manylinux_2_28_x86_64.whl"]["decision"]
            == admission.DECISION_REJECT
        )
        pending_win_marker = by_name["depdemo-2.0.0-py3-none-any.whl"]
        assert pending_win_marker["decision"] == admission.DECISION_PENDING
        assert "sys_platform" in pending_win_marker["marker_missing_variables"]


def test_unregistered_host_only_marker_variables_are_unknown(admission):
    report, _ = admission.build_report()
    full_rows = _rows_by_cell(report, admission.TARGET_FULL.target_id)
    for rows in full_rows.values():
        by_name = {row["filename"]: row for row in rows}
        for filename in (
            "depdemo-1.1.0-cp311-cp311-manylinux_2_28_x86_64.whl",
            "depdemo-2.1.0-py3-none-any.whl",
        ):
            row = by_name[filename]
            assert row["marker_guarded_status"] == "UNKNOWN"
            assert "platform_release" in row["marker_unregistered_variables"]
            # Complete target: tags pass, only the host-only marker is unresolved.
            assert row["decision"] == admission.DECISION_PENDING

    missing_rows = _rows_by_cell(report, admission.TARGET_MISSING_PLATFORM.target_id)
    for rows in missing_rows.values():
        by_name = {row["filename"]: row for row in rows}
        # Pure-any artifact stays tag-valid -> PENDING on the unresolved marker.
        any_row = by_name["depdemo-2.1.0-py3-none-any.whl"]
        assert any_row["marker_guarded_status"] == "UNKNOWN"
        assert any_row["decision"] == admission.DECISION_PENDING
        # Platform-specific artifact fails the tag gate first -> REJECT even
        # though its marker is also unresolvable.
        platform_row = by_name["depdemo-1.1.0-cp311-cp311-manylinux_2_28_x86_64.whl"]
        assert platform_row["marker_guarded_status"] == "UNKNOWN"
        assert platform_row["decision"] == admission.DECISION_REJECT


def test_guarded_environment_is_target_only_and_deterministic(admission):
    env_full = admission.declared_marker_environment(admission.TARGET_FULL)
    assert env_full == {
        "python_version": "3.11",
        "python_full_version": "3.11.9",
        "os_name": "posix",
        "sys_platform": "linux",
        "platform_machine": "x86_64",
        "platform_system": "Linux",
        "implementation_name": "cpython",
        "platform_python_implementation": "CPython",
    }
    env_missing = admission.declared_marker_environment(
        admission.TARGET_MISSING_PLATFORM
    )
    assert "sys_platform" not in env_missing
    assert "platform_machine" not in env_missing
    assert "platform_release" not in env_missing


def test_host_fill_counterexample_diverges(admission):
    counter = admission.host_fill_counterexample(admission.load_catalog())
    assert counter["diverges"] is True
    h1 = set(counter["H1"]["tag_compatible_filenames"])
    h2 = set(counter["H2"]["tag_compatible_filenames"])
    assert "depdemo-1.0.0-cp311-cp311-win_amd64.whl" in h2
    assert "depdemo-1.0.0-cp311-cp311-win_amd64.whl" not in h1
    assert "depdemo-1.0.0-cp311-cp311-manylinux_2_28_x86_64.whl" in h1
    assert "depdemo-1.0.0-cp311-cp311-manylinux_2_28_x86_64.whl" not in h2


def test_raw_host_markers_diverge_but_guarded_do_not_decide_by_host(admission):
    report, _ = admission.build_report()
    evidence = report["host_raw_marker_divergence_evidence"]
    assert any(verdicts["H1"] != verdicts["H2"] for verdicts in evidence.values())
    # The guarded decisions themselves are already proven invariant above.


def test_platform_registry_string_contract(admission):
    from dep_logic.tags import Platform

    canonical = Platform.parse("manylinux_2_28_x86_64")
    assert canonical.sys_platform == "linux"
    assert canonical.platform_machine == "x86_64"
    with pytest.raises(PlatformError):
        Platform.parse("macosx_13_0_arm64")
    # Wheel-style win tag is silently mis-parsed by the generic fallback and
    # must not be accepted as a registry spelling.
    misparsed = Platform.parse("win_amd64")
    assert type(misparsed.os).__name__ == "Generic"
    assert misparsed.sys_platform == "linux"


def test_live_process_self_check_is_diagnostic_shape(admission):
    check = admission.process_self_check()
    assert check["source"] == "live-process-sampling"
    assert check["env_spec"]["requires_python"].startswith("==")
    assert check["env_spec"]["implementation"] in {"cpython", "pypy", "pyston"}
    assert "python_executable" in check


def test_license_manifest_covers_every_cell_and_register(admission):
    report, _ = admission.build_report()
    manifest = report["license_manifest"]
    assert len(manifest["cells"]) == 4
    assert len(manifest["catalog_license_register"]) == 18
    for cell in manifest["cells"]:
        admitted = cell["admission_allowlist"] + cell["degraded_allowlist"]
        assert len(cell["license_manifest"]) == len(admitted)
        for entry in cell["license_manifest"]:
            assert entry["spdx"] in {"Apache-2.0", "MIT", "BSD-3-Clause"}
            assert entry["license_file"].startswith("LICENSES/")
    full_h1 = next(
        cell
        for cell in manifest["cells"]
        if cell["cell_id"] == "T-FULL-linux-x64-py311@H1"
    )
    assert full_h1["license_summary_by_spdx"] == {"Apache-2.0": 6}
    missing_h2 = next(
        cell
        for cell in manifest["cells"]
        if cell["cell_id"] == "T-MISSING-PLATFORM-linux-x64-py311@H2"
    )
    assert missing_h2["license_summary_by_spdx"] == {"Apache-2.0": 2}


def test_main_writes_reports_and_returns_zero(admission, tmp_path, monkeypatch):
    # Run the CLI entrypoint; it writes next to the module and returns 0.
    assert admission.main() == 0
    assert (admission.OUT_DIR / "replay-report.json").exists()
    assert (admission.OUT_DIR / "license-manifest.json").exists()
    assert (admission.OUT_DIR / "replay-report.md").exists()
