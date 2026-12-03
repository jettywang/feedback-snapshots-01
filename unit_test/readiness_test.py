"""Offline acceptance rehearsal for the cibuildwheel readiness check.

These tests run the same fault-injected drill described in
``readiness/README.md`` with recording doubles:

* target A records environment creation, dependency install and the real
  entry into the approved test command and ends qualified;
* target B aborts during its second-target ``test-requires`` install and is
  classified at the recovery step;
* the committed legacy test directory is detected as a stale control and is
  never referenced by any stage;
* resuming from the unchanged dependency input recovers B with an identical
  recorded plan, while a changed dependency input forces a full restart;
* the evidence chain and run basis are independently verifiable and tamper
  evidence is detected.

No network access or real package installation is performed.
"""

from __future__ import annotations

import hashlib
import json
import platform
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from cibuildwheel.readiness import (
    CLASSIFICATION_APPROVED,
    CLASSIFICATION_LEGACY_STALE,
    INVOCATION_TEST_REQUIRES,
    STAGE_ENV_CREATE,
    STAGE_INSTALL,
    STAGE_RESUME,
    STAGE_TEST_ENTRY,
    STATUS_INSTALL_FAILED,
    STATUS_QUALIFIED,
    STATUS_RESTART_REQUIRED,
    DependencySource,
    build_cibuildwheel_options,
    resume_run,
    run_rehearsal,
    verify_evidence,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
TEMPLATE_DIR = REPO_ROOT / "readiness" / "fixtures" / "release-machine"

TARGET_A = "security-trial-a"
TARGET_B = "security-trial-b"


def _ledger_records(workdir: Path) -> list[dict[str, Any]]:
    ledger_path = workdir / ".readiness" / "ledger.jsonl"
    return [
        json.loads(line)
        for line in ledger_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _records_for(records: list[dict[str, Any]], target_id: str) -> list[dict[str, Any]]:
    return [record for record in records if record["target_id"] == target_id]


def test_fixture_template_is_complete() -> None:
    assert (TEMPLATE_DIR / "cibuildwheel.toml").is_file()
    assert (TEMPLATE_DIR / "approvals.json").is_file()
    assert (TEMPLATE_DIR / "requirements" / "security-tests.txt").is_file()
    assert (TEMPLATE_DIR / "tests" / "current" / "test_security_trial.py").is_file()
    assert (TEMPLATE_DIR / "legacy-tests" / "readiness-receipt.json").is_file()
    assert (TEMPLATE_DIR / "legacy-tests" / "old_security_check.py").is_file()


def test_rehearsal_distinguishes_qualified_target_from_failed_install(tmp_path: Path) -> None:
    workdir = tmp_path / "release"
    outcome = run_rehearsal(workdir, template_dir=TEMPLATE_DIR)

    assert outcome.scenario_matched is True
    assert outcome.verification.ok is True, [
        f"{check.name}: {check.detail}" for check in outcome.verification.checks if not check.ok
    ]

    target_a = outcome.targets[TARGET_A]
    target_b = outcome.targets[TARGET_B]
    assert target_a.status == STATUS_QUALIFIED
    assert target_b.status == STATUS_INSTALL_FAILED
    assert target_b.failure_stage == STAGE_INSTALL
    assert target_b.failure_invocation == INVOCATION_TEST_REQUIRES
    assert target_b.recovery is not None
    assert target_b.recovery["rule"] == "resume-from-same-dependency-input"

    records = _ledger_records(workdir)
    a_steps = [
        (str(record["stage"]), record.get("invocation"))
        for record in _records_for(records, TARGET_A)
    ]
    b_steps = [
        (str(record["stage"]), record.get("invocation"))
        for record in _records_for(records, TARGET_B)
    ]

    # The doubles record the three boundaries in order for the successful target.
    assert a_steps[0][0] == STAGE_ENV_CREATE
    install_index = next(
        index for index, (stage, _) in enumerate(a_steps) if stage == STAGE_INSTALL
    )
    test_index = next(
        index for index, (stage, _) in enumerate(a_steps) if stage == STAGE_TEST_ENTRY
    )
    assert 0 < install_index < test_index
    assert a_steps[-1] == (STAGE_TEST_ENTRY, None)

    # The second target stops at the aborted dependency install; no test entry.
    assert b_steps[-1] == (STAGE_INSTALL, INVOCATION_TEST_REQUIRES)
    assert all(stage != STAGE_TEST_ENTRY for stage, _ in b_steps)

    aborted = next(
        record
        for record in _records_for(records, TARGET_B)
        if record["stage"] == STAGE_INSTALL
        and record.get("invocation") == INVOCATION_TEST_REQUIRES
        and record["outcome"] == "aborted"
    )
    aborted_argv = aborted["inputs"]["argv"]
    assert "-r" in aborted_argv
    assert "requirements/security-tests.txt" in aborted_argv
    assert aborted["inputs"]["dependency_source"]["input_fingerprint"]

    # The stale legacy directory is the control: classified, mismatched, excluded.
    findings = {finding.path: finding for finding in outcome.controls}
    legacy = findings["legacy-tests"]
    assert legacy.classification == CLASSIFICATION_LEGACY_STALE
    assert len(legacy.mismatches) >= 3
    assert findings["tests/current"].classification == CLASSIFICATION_APPROVED
    assert not any("legacy-tests" in json.dumps(record, ensure_ascii=False) for record in records)

    # The successful target's run basis and real test receipt are independently
    # checkable and bind the same interpreter version observed by the double.
    basis_path = workdir / ".readiness" / "run-basis" / f"{TARGET_A}.json"
    basis = json.loads(basis_path.read_text(encoding="utf-8"))
    assert basis["approval_id"] == "REL-SEC-20261204-A"
    assert basis["observed_interpreter"]["version"] == platform.python_version()
    receipt_path = workdir / basis["test_result_receipt"]
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert receipt["status"] == "passed"
    assert all(bool(check["ok"]) for check in receipt["checks"])
    assert receipt["observed_interpreter"]["version"] == platform.python_version()

    recheck = verify_evidence(workdir / ".readiness")
    assert recheck.ok is True, [
        f"{check.name}: {check.detail}" for check in recheck.checks if not check.ok
    ]

    rehearsal_report = (workdir / ".readiness" / "report-rehearsal.txt").read_text(encoding="utf-8")
    assert TARGET_A in rehearsal_report
    assert TARGET_B in rehearsal_report
    assert "ready-for-security-test" in rehearsal_report
    assert "install-failed" in rehearsal_report
    assert "resume-from-same-dependency-input" in rehearsal_report


def test_resume_from_same_dependency_input_recovers_second_target(tmp_path: Path) -> None:
    workdir = tmp_path / "release"
    run_rehearsal(workdir, template_dir=TEMPLATE_DIR)

    result = resume_run(workdir)
    assert result.verification.ok is True, [
        f"{check.name}: {check.detail}" for check in result.verification.checks if not check.ok
    ]
    assert result.restart_required == {}
    assert TARGET_B in result.resumed
    assert all(outcome.status == STATUS_QUALIFIED for outcome in result.targets.values())

    records = _ledger_records(workdir)
    b_records = _records_for(records, TARGET_B)
    assert any(record["stage"] == STAGE_RESUME for record in b_records)

    aborted = next(
        record
        for record in b_records
        if record["stage"] == STAGE_INSTALL
        and record.get("invocation") == INVOCATION_TEST_REQUIRES
        and record["outcome"] == "aborted"
    )
    resumed_installs = [
        record
        for record in b_records
        if record["phase"] == "resume"
        and record["stage"] == STAGE_INSTALL
        and record.get("invocation") == INVOCATION_TEST_REQUIRES
    ]
    assert len(resumed_installs) == 1
    resumed = resumed_installs[0]
    assert resumed["outcome"] == "succeeded"
    # Reopening from the same dependency input replays the identical plan.
    assert resumed["inputs"]["argv"] == aborted["inputs"]["argv"]
    assert (
        resumed["inputs"]["dependency_source"]["input_fingerprint"]
        == aborted["inputs"]["dependency_source"]["input_fingerprint"]
    )

    resume_receipt = workdir / ".readiness" / "test-results" / f"{TARGET_B}-resume-2.json"
    assert resume_receipt.is_file()
    assert json.loads(resume_receipt.read_text(encoding="utf-8"))["status"] == "passed"

    final_verify = verify_evidence(workdir / ".readiness")
    assert final_verify.ok is True


def test_changed_dependency_input_forces_full_restart(tmp_path: Path) -> None:
    workdir = tmp_path / "release"
    run_rehearsal(workdir, template_dir=TEMPLATE_DIR)

    requirements = workdir / "requirements" / "security-tests.txt"
    requirements.write_text(
        requirements.read_text(encoding="utf-8") + "\n# changed input\n", encoding="utf-8"
    )

    result = resume_run(workdir)
    assert TARGET_B in result.restart_required
    assert result.targets[TARGET_B].status == STATUS_RESTART_REQUIRED
    assert any("fingerprint changed" in reason for reason in result.restart_required[TARGET_B])

    records = _ledger_records(workdir)
    b_resume_installs = [
        record
        for record in _records_for(records, TARGET_B)
        if record["phase"] == "resume" and record["stage"] == STAGE_INSTALL
    ]
    assert b_resume_installs == []

    # The already-qualified first target keeps its independent run basis.
    assert result.targets[TARGET_A].status == STATUS_QUALIFIED
    assert (workdir / ".readiness" / "run-basis" / f"{TARGET_A}.json").is_file()


def test_without_fault_injection_both_targets_qualify(tmp_path: Path) -> None:
    outcome = run_rehearsal(tmp_path / "release", template_dir=TEMPLATE_DIR, inject_failure=False)
    assert outcome.scenario_matched is True
    assert outcome.verification.ok is True
    assert all(target.status == STATUS_QUALIFIED for target in outcome.targets.values())


def test_plan_is_derived_from_real_cibuildwheel_options(tmp_path: Path) -> None:
    root = tmp_path / "machine"
    shutil.copytree(TEMPLATE_DIR, root, dirs_exist_ok=True)

    options = build_cibuildwheel_options(root)
    options_a = options.build_options("cp312-macosx_arm64")
    assert options_a.test_requires == ["-r", "requirements/security-tests.txt"]
    assert options_a.test_sources == ["tests/current"]
    assert options_a.test_command == "python tests/current/test_security_trial.py"
    assert options.globals.test_selector("cp312-macosx_arm64") is True
    assert options.globals.test_selector("cp312-macosx_x86_64") is True

    options_b = options.build_options("cp312-macosx_x86_64")
    assert options_b.test_requires == options_a.test_requires
    assert options_b.test_command == options_a.test_command

    dependency = DependencySource.from_test_options(
        options_a.test_requires,
        options_a.test_extras,
        root,
    )
    assert dependency.requirement_files == ("requirements/security-tests.txt",)
    expected_hash = hashlib.sha256(
        (root / "requirements" / "security-tests.txt").read_bytes()
    ).hexdigest()
    assert dependency.content_sha256["requirements/security-tests.txt"] == expected_hash


def test_verify_detects_tampered_run_basis(tmp_path: Path) -> None:
    workdir = tmp_path / "release"
    run_rehearsal(workdir, template_dir=TEMPLATE_DIR)

    basis_path = workdir / ".readiness" / "run-basis" / f"{TARGET_A}.json"
    basis = json.loads(basis_path.read_text(encoding="utf-8"))
    basis["binding_fingerprint"] = "tampered-fingerprint"
    basis_path.write_text(json.dumps(basis), encoding="utf-8")

    report = verify_evidence(workdir / ".readiness")
    assert report.ok is False
    assert any(check.name == f"run-basis:{TARGET_A}" and not check.ok for check in report.checks)


def test_verify_detects_ledger_hash_tampering(tmp_path: Path) -> None:
    workdir = tmp_path / "release"
    run_rehearsal(workdir, template_dir=TEMPLATE_DIR)

    ledger_path = workdir / ".readiness" / "ledger.jsonl"
    original = ledger_path.read_text(encoding="utf-8")
    tampered = original.replace('"outcome": "aborted"', '"outcome": "succeeded"', 1)
    assert tampered != original
    ledger_path.write_text(tampered, encoding="utf-8")

    report = verify_evidence(workdir / ".readiness")
    assert report.ok is False
    assert any(check.name == "hash-chain" and not check.ok for check in report.checks)


def test_cli_all_command_runs_full_acceptance_flow(tmp_path: Path) -> None:
    workdir = tmp_path / "cli-run"
    completed = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "bin" / "readiness_drill.py"),
            "all",
            "--workdir",
            str(workdir),
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
    )
    assert completed.returncode == 0, completed.stderr + completed.stdout
    assert "场景验收: MATCH" in completed.stdout
    assert "verify: OK" in completed.stdout
    assert (workdir / ".readiness" / "report.txt").is_file()
    assert (workdir / ".readiness" / "run-basis" / f"{TARGET_A}.json").is_file()
    assert (workdir / ".readiness" / "run-basis" / f"{TARGET_B}.json").is_file()


@pytest.mark.parametrize("command", ["rehearse", "verify"])
def test_cli_commands_exit_codes(tmp_path: Path, command: str) -> None:
    workdir = tmp_path / "cli-partial"
    if command == "rehearse":
        completed = subprocess.run(
            [
                sys.executable,
                str(REPO_ROOT / "bin" / "readiness_drill.py"),
                command,
                "--workdir",
                str(workdir),
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=300,
        )
        assert completed.returncode == 0, completed.stderr + completed.stdout
    else:
        # verify on a missing evidence dir fails cleanly with exit 1.
        completed = subprocess.run(
            [
                sys.executable,
                str(REPO_ROOT / "bin" / "readiness_drill.py"),
                command,
                "--workdir",
                str(workdir),
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        assert completed.returncode == 1
