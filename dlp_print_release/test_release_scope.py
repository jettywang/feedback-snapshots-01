"""Repeatable checks for the DLP print-scope release workflow.

Run with the repository virtualenv from the workspace root:

    .venv/bin/python -m pytest -q -o addopts= dlp_print_release/test_release_scope.py
"""

from pathlib import Path

import pytest

from dlp_print_release.builder import (
    ARTIFACT_DIR,
    EXTERNAL_FILENAME,
    INTERNAL_FILENAME,
    build_all,
    render_report,
)
from dlp_print_release.package_reader import (
    print_title_rows,
    read_package,
)
from dlp_print_release.scenario import (
    EXTERNAL_APPROVAL_POLICY,
    EXTERNAL_STRICT_POLICY,
    INTERNAL_AUDIT_POLICY,
    INTERNAL_MARKERS,
    SHEET_NAME,
)
from dlp_print_release.verify import verify_artifacts

PACKAGE_DIR = Path(__file__).resolve().parent


def test_standard_pair_passes_full_verification(tmp_path):
    paths = build_all(tmp_path)
    report = verify_artifacts(paths["internal"], paths["external"])
    failures = [check for check in report["checks"] if not check["passed"]]
    assert report["ok"], failures
    assert report["passed_checks"] == report["total_checks"]


def test_external_print_title_resolves_to_approved_row(tmp_path):
    paths = build_all(tmp_path)
    external = read_package(paths["external"])
    title_name = external.defined("_xlnm.Print_Titles")
    assert title_name is not None
    assert title_name.value == f"{SHEET_NAME}!$1:$1"
    assert print_title_rows(title_name.value) == [1]

    sheet = external.sheets[SHEET_NAME]
    title_values = [
        value
        for value in sheet.row_values(1).values()
        if isinstance(value, str)
    ]
    assert "2026年11月渠道统计打印表" in title_values
    assert sheet.dimension == "A1:G5"


def test_external_package_has_no_synthetic_values(tmp_path):
    paths = build_all(tmp_path)
    external = read_package(paths["external"])
    for marker in (*INTERNAL_MARKERS, "SYN", "合成", "INTERNAL"):
        assert external.marker_locations(marker) == [], marker


def test_internal_audit_keeps_existing_full_config(tmp_path):
    internal_path = tmp_path / INTERNAL_FILENAME
    render_report(internal_path, INTERNAL_AUDIT_POLICY, edition="internal-audit")
    internal = read_package(internal_path)

    assert internal.defined("_xlnm.Print_Titles").value == f"{SHEET_NAME}!$1:$2"
    assert internal.defined("_xlnm.Print_Area").value == f"{SHEET_NAME}!$A$1:$G$8"
    assert internal.sheets[SHEET_NAME].dimension == "A1:G8"

    joined_shared = "\n".join(internal.shared_strings)
    for marker in ("SYN-TITLE-MARKER-8F3A", "SYN-BODY-03-7C21", "SYN-BODY-05-9D44"):
        assert marker in joined_shared
    assert "SYN-HEADER-3C91" in internal.sheets[SHEET_NAME].odd_header
    assert "SYN-FOOTER-77B2" in internal.sheets[SHEET_NAME].odd_footer


def test_scope_adjustment_only_changes_external_product(tmp_path):
    internal_path = tmp_path / "internal.xlsx"
    normal_external = tmp_path / "external-normal.xlsx"
    strict_external = tmp_path / "external-strict.xlsx"

    render_report(internal_path, INTERNAL_AUDIT_POLICY, edition="internal-audit")
    render_report(normal_external, EXTERNAL_APPROVAL_POLICY, edition="external")
    render_report(strict_external, EXTERNAL_STRICT_POLICY, edition="external")

    strict = read_package(strict_external)
    assert strict.defined("_xlnm.Print_Titles").value == f"{SHEET_NAME}!$1:$1"
    assert strict.defined("_xlnm.Print_Area").value == f"{SHEET_NAME}!$A$1:$G$3"
    assert strict.sheets[SHEET_NAME].dimension == "A1:G3"

    body_codes = [
        strict.sheets[SHEET_NAME].row_values(row)[1]
        for row in (3,)
    ]
    assert body_codes == ["CH-EAST-01"]
    assert strict.sheets[SHEET_NAME].odd_header == "&L2026年11月渠道统计打印表"
    assert strict.sheets[SHEET_NAME].odd_footer == "&C外发审批版 · 数据范围已经批准"

    for marker in INTERNAL_MARKERS:
        assert strict.marker_locations(marker) == [], marker

    internal = read_package(internal_path)
    assert internal.sheets[SHEET_NAME].dimension == "A1:G8"
    assert len(internal.shared_strings) >= 25


def test_delivered_artifacts_in_repo_pass_verification():
    internal_path = ARTIFACT_DIR / INTERNAL_FILENAME
    external_path = ARTIFACT_DIR / EXTERNAL_FILENAME
    if not internal_path.exists() or not external_path.exists():
        pytest.skip("Artifacts not built yet; run `python -m dlp_print_release`")
    report = verify_artifacts(internal_path, external_path)
    failures = [check for check in report["checks"] if not check["passed"]]
    assert report["ok"], failures
