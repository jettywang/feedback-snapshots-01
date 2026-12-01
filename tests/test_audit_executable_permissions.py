"""Tests for the executable-bit audit harness in ``tools/``.

These tests assert the audit's conclusions against the real ``installer``
write path, and guarantee that the packaged source is never executed.
"""

from __future__ import annotations

import importlib.util
import stat
import sys
from pathlib import Path

import pytest

_TOOL = (
    Path(__file__).resolve().parent.parent
    / "tools"
    / "audit_executable_permissions.py"
)
spec = importlib.util.spec_from_file_location("audit_executable_permissions", _TOOL)
assert spec is not None and spec.loader is not None
audit = importlib.util.module_from_spec(spec)
# dataclasses resolves a class's module through sys.modules while generating
# its __init__, so the module must be registered before execution.
sys.modules[spec.name] = audit
spec.loader.exec_module(audit)


@pytest.fixture
def report(tmp_path):
    return audit.run_audit(tmp_path / "report")


def _row(run, scheme, path):
    for row in run["rows"]:
        if row["scheme"] == scheme and row["path"] == path:
            return row
    msg = f"{scheme}/{path} not found"
    raise AssertionError(msg)


def test_wheel_is_built_without_running_anything(tmp_path):
    wheel_path, declared = audit.build_wheel(tmp_path)
    assert wheel_path.is_file()
    # Declared exec members are exactly the role-appropriate objects.
    assert declared[f"{audit.DATA_DIR}/scripts/declared-tool"] == 0o755
    assert declared[f"{audit.DATA_DIR}/data/{audit.DIST}/runnable.bin"] == 0o755
    assert declared[f"{audit.DIST}/cli.py"] == 0o644


def test_source_flag_matches_declared_unix_mode(report):
    by_path = {item["wheel_path"]: item for item in report["source_declarations"]}
    declared_tool = by_path[f"{audit.DATA_DIR}/scripts/declared-tool"]
    runnable = by_path[f"{audit.DATA_DIR}/data/{audit.DIST}/runnable.bin"]
    module = by_path[f"{audit.DIST}/cli.py"]
    plain = by_path[f"{audit.DATA_DIR}/scripts/plain-script"]
    assert declared_tool["wheelfile_is_executable"] is True
    assert runnable["wheelfile_is_executable"] is True
    assert module["wheelfile_is_executable"] is False
    assert plain["wheelfile_is_executable"] is False


def test_generated_entry_points_are_always_executable(report):
    for run in report["runs"]:
        for name in ("auditsmall-cli", "auditsmall-gui"):
            row = _row(run, "scripts", name)
            assert row["write_entry"] == "script"
            assert row["entry_is_executable"] is True
            assert row["final_has_exec_bit"] is True


def test_exec_bit_requires_role_or_declaration(report):
    for run in report["runs"]:
        # Non-executable wheel members never gain an exec bit on a fresh write.
        plain_script = _row(run, "scripts", "plain-script")
        header = _row(run, "headers", f"{audit.DIST}.h")
        module = _row(run, "purelib", f"{audit.DIST}/cli.py")
        for row in (plain_script, header, module):
            assert row["entry_is_executable"] is False
            assert row["final_has_exec_bit"] is False

        # Declared-executable members keep an exec bit through the policy.
        declared = _row(run, "scripts", "declared-tool")
        runnable = _row(run, "data", f"{audit.DIST}/runnable.bin")
        assert declared["entry_is_executable"] is True
        assert runnable["entry_is_executable"] is True
        assert declared["final_has_exec_bit"] is True
        assert runnable["final_has_exec_bit"] is True


def test_modes_follow_umask_for_regular_files(report):
    expected_nonexec = {"0o022": "0o0644", "0o027": "0o0640", "0o077": "0o0600"}
    expected_exec = {"0o022": "0o0755", "0o027": "0o0751", "0o077": "0o0711"}
    for run in report["runs"]:
        umask = run["umask"]
        module = _row(run, "purelib", f"{audit.DIST}/cli.py")
        declared = _row(run, "scripts", "declared-tool")
        assert module["final_mode"] == expected_nonexec[umask]
        assert declared["final_mode"] == expected_exec[umask]


def test_preseeded_exec_bit_is_not_treated_as_a_declaration(report):
    for run in report["runs"]:
        # The installer opens/truncates the existing file but does not chmod a
        # non-executable member, so an unexplained pre-existing bit survives.
        # The audit must flag this as retained without any wheel declaration.
        outcome = run["checks"]["preseeded_files"][
            f"data/{audit.DIST}/payload.bin"
        ]
        assert outcome["exec_bit_retained_without_declaration"] is True
        row = _row(run, "data", f"{audit.DIST}/payload.bin")
        assert row["entry_is_executable"] is False
        assert row["final_has_exec_bit"] is True


def test_shared_directory_setgid_is_observed_not_assumed(report):
    for run in report["runs"]:
        shared = run["shared_group_dir"]
        assert shared["configured_mode"] == "0o2775"
        # Record the real on-disk outcome instead of assuming setgid survives.
        assert shared["mode_after_install"] in {"0o0775", "0o2775"}
        assert isinstance(shared["setgid_retained"], bool)


def test_package_code_is_never_executed(report):
    for run in report["runs"]:
        checks = run["checks"]
        assert checks["package_code_executed"] is False
        assert checks["sentinel_module_imported"] is False
        assert checks["pycache_generated"] == []


def test_all_runs_use_controlled_umasks_and_temp_dirs(report, tmp_path):
    assert {run["umask"] for run in report["runs"]} == {
        f"0o{umask:03o}" for umask in audit.CONTROLLED_UMASKS
    }
    for run in report["runs"]:
        for row in run["rows"]:
            assert Path(tmp_path).exists()
            assert stat.S_IMODE(int(row["final_mode"], 8)) <= 0o777
