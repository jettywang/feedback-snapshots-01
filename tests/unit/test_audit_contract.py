"""Offline contract tests for the ``pipenv audit`` command entry point.

Release CI keeps ``pip-audit`` in a dedicated tool environment, while the
audit itself must be run against an explicit target interpreter (the project
virtualenv or a system interpreter).  These tests never execute a real
scanner: a recording process double stands in for ``subprocess.run`` and
captures every invocation, so the contract can be checked fully offline.

The contract pins down three facts an integrator can rely on:

1. Which interpreter launches the scanner (``argv[0]`` of the audit call).
2. Which interpreter's distribution set is audited (a same-named canary
   distribution exists in both environments at different versions).
3. Which set of facts in the returned report is sufficient to approve a
   release, and when the evidence is insufficient to approve anything.

A rerun that only swaps the tool interpreter must be distinguishable from a
rerun that changes the audit target, and from a target that cannot be
verified at all.
"""

from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass
from unittest import mock

import pytest

from pipenv.routines import audit

VENV_PYTHON = "/opt/app/.venv/bin/python"
SYSTEM_PYTHON = "/usr/bin/python3"
UNKNOWN_PYTHON = "/opt/unknown/bin/python"

CANARY = "contract-canary"
TOOL_VERSION = "pip-audit 2.7.3"
UPGRADED_TOOL_VERSION = "pip-audit 2.8.0"

# Both target environments ship the same canary distribution at different
# versions, so a report identifies which environment was actually audited.
INVENTORIES = {
    VENV_PYTHON: {CANARY: "1.0.0", "pip": "24.2"},
    SYSTEM_PYTHON: {CANARY: "2.0.0", "pip": "24.2"},
}

# Result labels shared with the release gate and rerun classifier.
APPROVED = "approved"
INSUFFICIENT_EVIDENCE = "insufficient_evidence"
TARGET_CHANGED = "target_changed"
TOOL_ONLY_UPGRADE = "tool_only_upgrade"
UNCHANGED = "unchanged"


@dataclass(frozen=True)
class RecordedCall:
    """One recorded process invocation: argv plus any file-backed input."""

    argv: tuple[str, ...]
    inputs: tuple[str, ...]


class RecordingProcessDouble:
    """Stand-in for ``subprocess.run`` that records every scanner launch.

    Version probes (``python -m pip_audit --version``) answer with a
    configurable tool version.  Audit runs write a pip-audit style JSON
    report for interpreters present in the known inventory and refuse
    interpreters the integrator cannot verify.
    """

    def __init__(self, inventories, tool_versions=None):
        self.inventories = dict(inventories)
        self.tool_versions = tool_versions or {}
        self.calls: list[RecordedCall] = []

    def __call__(self, cmd, *args, **kwargs):
        argv = tuple(cmd)
        if argv[1:4] == ("-m", "pip_audit", "--version"):
            version = self.tool_versions.get(argv[0], TOOL_VERSION)
            return subprocess.CompletedProcess(cmd, 0, version + "\n", "")

        inputs = self._snapshot_inputs(argv)
        self.calls.append(RecordedCall(argv=argv, inputs=inputs))

        target = argv[0]
        if target not in self.inventories:
            return subprocess.CompletedProcess(
                cmd, 2, "", "error: environment cannot be verified\n"
            )

        report_path = self._option_value(argv, "-o")
        if report_path is not None:
            self._write_report(target, report_path)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    @staticmethod
    def _option_value(argv, option):
        for index, value in enumerate(argv):
            if value == option and index + 1 < len(argv):
                return argv[index + 1]
        return None

    def _snapshot_inputs(self, argv):
        requirements = self._option_value(argv, "-r")
        if requirements is None:
            return ()
        with open(requirements, encoding="utf-8") as handle:
            return tuple(line.strip() for line in handle if line.strip())

    def _write_report(self, target, report_path):
        dependencies = [
            {"name": name, "version": version, "vulns": []}
            for name, version in sorted(self.inventories[target].items())
        ]
        with open(report_path, "w", encoding="utf-8") as handle:
            json.dump({"dependencies": dependencies, "fixes": []}, handle)

    @property
    def audit_calls(self):
        return [call for call in self.calls if call.argv[1:3] == ("-m", "pip_audit")]


@dataclass(frozen=True)
class ScanReceipt:
    """Facts the integrator can confirm about one audit run."""

    target_python: str
    tool_version: str
    canary_version: str | None
    returncode: int
    report_path: str | None


def build_receipt(recorder, target_python):
    """Turn the recorded invocation and report into a confirmable receipt."""
    call = recorder.audit_calls[-1]
    report_path = RecordingProcessDouble._option_value(call.argv, "-o")
    canary_version = None
    if report_path is not None and os.path.exists(report_path):
        with open(report_path, encoding="utf-8") as handle:
            report = json.load(handle)
        for dependency in report["dependencies"]:
            if dependency["name"] == CANARY:
                canary_version = dependency["version"]
    return ScanReceipt(
        target_python=target_python,
        tool_version=recorder.tool_versions.get(target_python, TOOL_VERSION),
        canary_version=canary_version,
        returncode=0 if canary_version is not None else 2,
        report_path=report_path,
    )


def release_decision(receipt, expected_python, expected_canary):
    """Approve a release only when the report facts pin the target down."""
    if receipt.returncode != 0 or receipt.canary_version is None:
        return INSUFFICIENT_EVIDENCE
    facts_match = (
        receipt.target_python == expected_python
        and receipt.canary_version == expected_canary
    )
    return APPROVED if facts_match else TARGET_CHANGED


def classify_rerun(first, second):
    """Classify a rerun using target facts, not the command path."""
    if first.canary_version is None or second.canary_version is None:
        return INSUFFICIENT_EVIDENCE
    if (
        first.target_python != second.target_python
        or first.canary_version != second.canary_version
    ):
        return TARGET_CHANGED
    if first.tool_version != second.tool_version:
        return TOOL_ONLY_UPGRADE
    return UNCHANGED


def run_audit(monkeypatch, recorder, target_map, **audit_kwargs):
    """Invoke ``do_audit`` with the recording double wired in."""
    monkeypatch.setattr(audit, "ensure_project", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        audit, "project_python", lambda project, system=False: target_map[system]
    )
    monkeypatch.setattr(audit.subprocess, "run", recorder)

    project = mock.MagicMock()
    project.s.is_quiet.return_value = True
    with pytest.raises(SystemExit) as exc:
        audit.do_audit(project, quiet=True, **audit_kwargs)
    return project, exc.value.code


@pytest.mark.parametrize(
    ("target_python", "system", "expected_canary", "expected_decision"),
    [
        (VENV_PYTHON, False, "1.0.0", APPROVED),
        (SYSTEM_PYTHON, True, "2.0.0", APPROVED),
        (UNKNOWN_PYTHON, True, None, INSUFFICIENT_EVIDENCE),
    ],
)
def test_audit_scanner_launch_and_target_contract(
    monkeypatch, tmp_path, target_python, system, expected_canary, expected_decision
):
    report_path = tmp_path / "audit.json"
    recorder = RecordingProcessDouble(INVENTORIES)
    target_map = {False: VENV_PYTHON, True: target_python}

    _, returncode = run_audit(
        monkeypatch,
        recorder,
        target_map,
        system=system,
        output="json",
        output_file=str(report_path),
    )

    # One version probe and one audit run, both launched by the resolved
    # target interpreter — the scanner starts inside the audited env.
    assert len(recorder.audit_calls) == 1
    audit_argv = recorder.audit_calls[0].argv
    assert audit_argv[:3] == (target_python, "-m", "pip_audit")
    assert ("-f", "json") in tuple(
        zip(audit_argv, audit_argv[1:], strict=False)
    )

    if expected_canary is None:
        assert returncode == 2
        assert not report_path.exists()
        receipt = build_receipt(recorder, target_python)
        assert receipt.canary_version is None
    else:
        assert returncode == 0
        receipt = build_receipt(recorder, target_python)
        assert receipt.target_python == target_python
        assert receipt.canary_version == expected_canary

    decision = release_decision(
        receipt, target_python, expected_canary
    )
    assert decision == expected_decision


def test_rerun_with_only_tool_interpreter_upgrade_keeps_target(
    monkeypatch, tmp_path
):
    target_map = {False: VENV_PYTHON, True: SYSTEM_PYTHON}
    report_path = tmp_path / "audit.json"

    first_recorder = RecordingProcessDouble(INVENTORIES)
    run_audit(
        monkeypatch,
        first_recorder,
        target_map,
        system=True,
        output="json",
        output_file=str(report_path),
    )
    first = build_receipt(first_recorder, SYSTEM_PYTHON)

    # Same command path, same target inventory; only the tool version moves.
    upgraded = RecordingProcessDouble(
        INVENTORIES, {SYSTEM_PYTHON: UPGRADED_TOOL_VERSION}
    )
    run_audit(
        monkeypatch,
        upgraded,
        target_map,
        system=True,
        output="json",
        output_file=str(report_path),
    )
    second = build_receipt(upgraded, SYSTEM_PYTHON)

    assert first.target_python == second.target_python == SYSTEM_PYTHON
    assert first.canary_version == second.canary_version == "2.0.0"
    assert first.tool_version != second.tool_version
    assert classify_rerun(first, second) == TOOL_ONLY_UPGRADE

    # The option list after the interpreter is byte-for-byte identical, yet
    # that shared command path cannot by itself confirm the target: the
    # classifier still demands the canary fact.
    first_suffix = first_recorder.audit_calls[0].argv[1:]
    second_suffix = upgraded.audit_calls[0].argv[1:]
    assert first_suffix == second_suffix
    assert release_decision(second, SYSTEM_PYTHON, "2.0.0") == APPROVED


def test_target_change_is_distinguishable_from_same_command_path(
    monkeypatch, tmp_path
):
    report_path = tmp_path / "audit.json"
    project_recorder = RecordingProcessDouble(INVENTORIES)
    run_audit(
        monkeypatch,
        project_recorder,
        {False: VENV_PYTHON, True: SYSTEM_PYTHON},
        system=False,
        output="json",
        output_file=str(report_path),
    )
    venv_receipt = build_receipt(project_recorder, VENV_PYTHON)

    system_recorder = RecordingProcessDouble(INVENTORIES)
    run_audit(
        monkeypatch,
        system_recorder,
        {False: VENV_PYTHON, True: SYSTEM_PYTHON},
        system=True,
        output="json",
        output_file=str(report_path),
    )
    system_receipt = build_receipt(system_recorder, SYSTEM_PYTHON)

    # Everything past argv[0] is identical, so a path-only check would call
    # these the same scan; the canary version proves the target moved.
    assert project_recorder.audit_calls[0].argv[1:] == (
        system_recorder.audit_calls[0].argv[1:]
    )
    assert venv_receipt.canary_version == "1.0.0"
    assert system_receipt.canary_version == "2.0.0"
    assert classify_rerun(venv_receipt, system_receipt) == TARGET_CHANGED
    assert (
        release_decision(system_receipt, VENV_PYTHON, "1.0.0") == TARGET_CHANGED
    )


def test_unverifiable_target_is_not_approved_even_after_tool_upgrade(
    monkeypatch, tmp_path
):
    target_map = {False: VENV_PYTHON, True: UNKNOWN_PYTHON}

    first_recorder = RecordingProcessDouble(INVENTORIES)
    _, first_code = run_audit(
        monkeypatch,
        first_recorder,
        target_map,
        system=True,
        output="json",
        output_file=str(tmp_path / "first.json"),
    )
    first = build_receipt(first_recorder, UNKNOWN_PYTHON)

    upgraded = RecordingProcessDouble(
        INVENTORIES, {UNKNOWN_PYTHON: UPGRADED_TOOL_VERSION}
    )
    _, second_code = run_audit(
        monkeypatch,
        upgraded,
        target_map,
        system=True,
        output="json",
        output_file=str(tmp_path / "second.json"),
    )
    second = build_receipt(upgraded, UNKNOWN_PYTHON)

    assert first_code == second_code == 2
    assert first.canary_version is None and second.canary_version is None
    assert classify_rerun(first, second) == INSUFFICIENT_EVIDENCE
    assert (
        release_decision(second, UNKNOWN_PYTHON, None) == INSUFFICIENT_EVIDENCE
    )


def test_lockfile_audit_passes_requirements_input_and_cleans_up(
    monkeypatch, tmp_path
):
    from pipenv.utils import dependencies

    recorder = RecordingProcessDouble(INVENTORIES)
    monkeypatch.setattr(
        dependencies,
        "requirements_from_lockfile",
        lambda deps, include_hashes, include_markers: [
            f"{CANARY}==2.0.0",
            "pip==24.2",
        ],
    )

    project, returncode = run_audit(
        monkeypatch,
        recorder,
        {False: VENV_PYTHON, True: SYSTEM_PYTHON},
        system=True,
        output="json",
        output_file=str(tmp_path / "audit.json"),
        use_lockfile=True,
    )

    # The lockfile is read and the generated requirements list is handed to
    # the scanner via -r, while the scanner still runs on the system target.
    project.lockfile.load.assert_called_once_with(expand_env_vars=False)
    audit_argv = recorder.audit_calls[0].argv
    requirements_path = recorder._option_value(audit_argv, "-r")
    assert audit_argv[0] == SYSTEM_PYTHON
    assert recorder.audit_calls[0].inputs == (
        f"{CANARY}==2.0.0",
        "pip==24.2",
    )
    assert returncode == 0

    # The temporary requirements file is removed after the run.
    assert not os.path.exists(requirements_path)
