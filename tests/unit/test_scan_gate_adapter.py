"""Unit tests for the upper-layer scan-gate adapter shipped under examples/.

The adapter is the CI-side classifier that wraps the unchanged
``pipenv check --scan`` entry; these tests pin the two-axis verdict
(findings x coverage) and the false-green branches the integration guide
documents.  No subprocesses or network are involved.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[2]
_ADAPTER_PATH = _REPO_ROOT / "examples" / "scan_gate" / "scan_gate.py"

_spec = importlib.util.spec_from_file_location("scan_gate_adapter", _ADAPTER_PATH)
scan_gate = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
_spec.loader.exec_module(scan_gate)


KNOWN_PACKAGES = [
    ("requests", "2.31.0"),
    ("flask", "3.0.3"),
    ("django", "4.2.16"),
    ("urllib3", "2.2.2"),
    ("certifi", "2024.7.4"),
]


def _write_project(tmp_path: Path, *, pipfile: bool = True, lock: bool = True) -> Path:
    project = tmp_path / "proj"
    project.mkdir()
    if pipfile:
        project.joinpath("Pipfile").write_text(
            "[[source]]\nname='pypi'\nurl='https://pypi.org/simple'\n"
            "verify_ssl=true\n\n[packages]\n"
            + "\n".join(f'{name} = "=={version}"' for name, version in KNOWN_PACKAGES)
            + '\n\n[requires]\npython_version = "3.12"\n',
            encoding="utf-8",
        )
    if lock:
        lock_data = {
            "_meta": {
                "requires": {"python_version": "3.12"},
                "sources": [{"name": "pypi", "url": "https://pypi.org/simple", "verify_ssl": True}],
            },
            "default": {
                name: {"version": f"=={version}", "index": "pypi"}
                for name, version in KNOWN_PACKAGES
            },
            "develop": {},
        }
        project.joinpath("Pipfile.lock").write_text(json.dumps(lock_data), encoding="utf-8")
    return project


def _scan_report(*, inventory: list[str] | None, findings: list[dict] | None, meta: dict | None = None) -> str:
    report: dict = {"report_meta": meta or {"vulnerabilities_found": len(findings or [])}}
    if inventory is not None:
        report["scan_results"] = {
            "dependencies": [{"name": name, "version": "1.0"} for name in inventory],
            "vulnerabilities": findings or [],
        }
    else:
        report["vulnerabilities"] = findings or []
    return "Checking PEP 508 requirements...\nPassed!\n" + json.dumps(report)


def test_canonical_name_normalisation():
    assert scan_gate.canonical_name("Foo_Bar.Baz") == "foo-bar-baz"


def test_extract_json_ignores_pipenv_prefix_lines():
    stdout = "Checking PEP 508 requirements...\nPassed!\n" + json.dumps({"report_meta": {}})
    report, error = scan_gate.extract_json_blob(stdout)
    assert error is None
    assert report == {"report_meta": {}}


def test_extract_json_rejects_truncated_outer_report_with_complete_nested_meta():
    truncated = (
        'prefix\n{"report_meta": {"vulnerabilities_found": 1}, '
        '"vulnerabilities": [{"package_name": "django", "advisory": "cut'
    )
    report, error = scan_gate.extract_json_blob(truncated)
    assert report is None
    assert error is not None


def test_complete_clean_passes(tmp_path):
    project = _write_project(tmp_path)
    stdout = _scan_report(
        inventory=[name for name, _ in KNOWN_PACKAGES],
        findings=[],
        meta={"vulnerabilities_found": 0, "scan_status": "complete"},
    )
    verdict = scan_gate.classify(
        project_dir=project, argv=["pipenv"], returncode=0, stdout=stdout, stderr=""
    )
    assert verdict["gate"]["decision"] == "pass"
    assert verdict["findings"]["status"] == "absent"
    assert verdict["coverage"]["status"] == "complete"
    assert scan_gate.R_SCOPE_COMPLETE_CLEAN in verdict["gate"]["reason_codes"]


def test_partial_inventory_with_findings_emits_both_facts(tmp_path):
    project = _write_project(tmp_path)
    finding = [
        {
            "vulnerability_id": "PYSEC-X",
            "package_name": "django",
            "analyzed_version": "4.2.16",
            "vulnerable_spec": "<4.2.17",
        }
    ]
    stdout = _scan_report(inventory=["requests", "flask"], findings=finding,
                         meta={"vulnerabilities_found": 1, "scan_status": "partial"})
    verdict = scan_gate.classify(
        project_dir=project, argv=["pipenv"], returncode=0, stdout=stdout, stderr=""
    )
    codes = verdict["gate"]["reason_codes"]
    assert verdict["gate"]["decision"] == "block"
    assert "FINDINGS_PRESENT" in codes
    assert "COVERAGE_PARTIAL" in codes
    assert verdict["findings"]["has_findings"] is True
    assert verdict["coverage"]["status"] == "partial"
    assert set(verdict["coverage"]["missing_names"]) == {"django", "urllib3", "certifi"}
    # Tool's own exit status is preserved on the verdict.
    assert verdict["tool"]["entry_exit_code"] == 0
    assert verdict["tool"]["tool_exit_code"] == 0


def test_legacy_shape_without_inventory_is_unprovable_even_when_clean(tmp_path):
    project = _write_project(tmp_path)
    stdout = _scan_report(inventory=None, findings=[], meta={"vulnerabilities_found": 0})
    verdict = scan_gate.classify(
        project_dir=project, argv=["pipenv"], returncode=0, stdout=stdout, stderr=""
    )
    assert verdict["coverage"]["status"] == "unprovable"
    assert "COVERAGE_UNPROVABLE" in verdict["gate"]["reason_codes"]
    assert verdict["gate"]["decision"] == "block"


def test_missing_lockfile_is_false_green_caught(tmp_path):
    project = _write_project(tmp_path, lock=False)
    verdict = scan_gate.classify(
        project_dir=project,
        argv=["pipenv"],
        returncode=0,
        stdout="Checking PEP 508 requirements...\nPassed!\n",
        stderr="",
    )
    codes = verdict["gate"]["reason_codes"]
    assert "MANIFEST_LOCKFILE_MISSING" in codes
    assert "SCAN_NOT_INVOKED" in codes
    assert verdict["coverage"]["status"] == "not_run"
    assert verdict["gate"]["decision"] == "block"
    # With no report the adapter must not mislabel the entry rc as tool rc.
    assert verdict["tool"]["tool_exit_code"] is None


def test_missing_pipfile_crash_preserved(tmp_path):
    project = tmp_path / "empty"
    project.mkdir()
    stderr = (
        "Traceback (most recent call last):\n"
        '  File "pipenv/routines/check.py", line 77, in check_pep508_requirements\n'
        "    with open(project.pipfile.location, ...)\n"
        "FileNotFoundError: [Errno 2] No such file or directory: 'Pipfile'\n"
    )
    verdict = scan_gate.classify(
        project_dir=project, argv=["pipenv"], returncode=1, stdout="", stderr=stderr
    )
    codes = verdict["gate"]["reason_codes"]
    assert "MANIFEST_PIPFILE_MISSING" in codes
    assert "ENTRY_CRASHED" in codes
    assert verdict["gate"]["decision"] == "block"
    assert "FileNotFoundError" in verdict["tool"]["stderr_tail"]


def test_truncated_json_rc0_is_unparseable(tmp_path):
    project = _write_project(tmp_path)
    stdout = "Checking PEP 508 requirements...\n" + '{"report_meta": {"vulnerabilities_found": 1}, "vulnerabilities": [{"package_name": "django", "advisory": "cut'
    verdict = scan_gate.classify(
        project_dir=project, argv=["pipenv"], returncode=0, stdout=stdout, stderr=""
    )
    assert "REPORT_UNPARSEABLE" in verdict["gate"]["reason_codes"]
    assert verdict["findings"]["status"] == "unknown"
    assert verdict["gate"]["decision"] == "block"


def test_declined_safety_install_is_not_run(tmp_path):
    project = _write_project(tmp_path)
    stdout = (
        "Would you like to install safety? [Y/n]: n\n"
        "[yellow]Vulnerability scanning skipped. Install safety with 'pip install pipenv[safety]'[/yellow]\n"
        "[yellow]Vulnerability scanning aborted.[/yellow]\n"
    )
    verdict = scan_gate.classify(
        project_dir=project, argv=["pipenv"], returncode=0, stdout=stdout, stderr=""
    )
    codes = verdict["gate"]["reason_codes"]
    assert "SAFETY_INSTALL_DECLINED" in codes
    assert "SCAN_NOT_INVOKED" in codes
    assert verdict["coverage"]["status"] == "not_run"
    assert verdict["gate"]["decision"] == "block"


def test_meta_count_gap_flags_record_truncation(tmp_path):
    project = _write_project(tmp_path)
    finding = [
        {"vulnerability_id": "PYSEC-X", "package_name": "requests", "analyzed_version": "2.31.0"}
    ]
    stdout = _scan_report(
        inventory=[name for name, _ in KNOWN_PACKAGES],
        findings=finding,
        meta={"vulnerabilities_found": 3, "scan_status": "complete"},
    )
    verdict = scan_gate.classify(
        project_dir=project, argv=["pipenv"], returncode=0, stdout=stdout, stderr=""
    )
    codes = verdict["gate"]["reason_codes"]
    assert "FINDINGS_PRESENT" in codes
    assert "REPORT_RECORDS_PARTIAL" in codes
    assert verdict["findings"]["counts_consistent"] is False


@pytest.mark.parametrize(
    "reason",
    [
        scan_gate.R_FINDINGS_PRESENT,
        scan_gate.R_COVERAGE_PARTIAL,
        scan_gate.R_COVERAGE_UNPROVABLE,
        scan_gate.R_MANIFEST_LOCKFILE_MISSING,
    ],
)
def test_decision_table_reason_codes_are_block_reasons(reason):
    assert reason in scan_gate.BLOCK_REASONS
