"""Cross-check the short internal workbook against the narrowed external one.

The verifier re-reads the actual ``.xlsx`` packages from disk with
:mod:`dlp_print_release.package_reader` and checks, for both products:

1. the real defined names (``_xlnm.Print_Titles`` / ``_xlnm.Print_Area`` and
   the scope names) and that their references resolve to existing sheets/rows;
2. the real odd header/footer XML text;
3. the real cell grid (table data) with shared strings resolved;
4. the real shared strings table;
5. a raw sweep of every ZIP part for synthetic internal values.

The external product must satisfy every approval boundary; the internal audit
product must still carry the existing full configuration including the planted
internal values (so the comparison is not vacuous).
"""

from __future__ import annotations

import argparse
import json
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from .builder import (
    ARTIFACT_DIR,
    EXTERNAL_FILENAME,
    INTERNAL_FILENAME,
    build_all,
)
from .package_reader import (
    Package,
    print_title_rows,
    read_package,
    split_sheet_reference,
)
from .scenario import (
    BODY_ROWS,
    COLUMNS,
    EXTERNAL_APPROVAL_POLICY,
    INTERNAL_AUDIT_POLICY,
    INTERNAL_MARKERS,
    EXTERNAL_FORBIDDEN_TOKENS,
    REJECTED_TEXT_FRAGMENTS,
    REPORT_TITLE,
    SHEET_NAME,
    TITLE_LINES,
    expected_layout,
)

QUESTION_ID = "FB-20261208-WORK-58653"

# Markers that live as shared strings in the body/title bands of the internal
# workbook (header/footer markers are inline in the worksheet XML).
INTERNAL_SHARED_MARKERS = (
    "SYN-TITLE-MARKER-8F3A",
    "SYN-BODY-03-7C21",
    "SYN-BODY-05-9D44",
    "合成内部值 8848",
    "内部成本合成值 999999",
)


def _check(checks: List[Dict[str, Any]], check_id: str, title: str,
           passed: bool, evidence: Any = "") -> bool:
    checks.append(
        {
            "id": check_id,
            "title": title,
            "passed": bool(passed),
            "evidence": evidence,
        }
    )
    return bool(passed)


def _zip_integrity(path: Path) -> Optional[str]:
    if not zipfile.is_zipfile(path):
        return "not a zip/xlsx package"
    with zipfile.ZipFile(path) as archive:
        bad = archive.testzip()
        if bad is not None:
            return f"corrupt entry: {bad}"
    return None


def _defined_name_evidence(package: Package) -> List[Dict[str, Any]]:
    return [
        {
            "name": name.name,
            "value": name.value,
            "local_sheet_id": name.local_sheet_id,
            "hidden": name.hidden,
        }
        for name in package.defined_names
    ]


def _expected_grid(policy) -> Dict[int, Dict[int, object]]:
    """Build the expected resolved cell grid for a rendered policy workbook."""
    layout = expected_layout(policy)
    grid: Dict[int, Dict[int, object]] = {}

    for offset, title_line in enumerate(policy.approved_title_lines()):
        grid[offset + 1] = {0: title_line.text}

    header_row = layout["column_header_excel_row"]
    grid[header_row] = {column: name for column, name in enumerate(COLUMNS)}

    for index, body_row in enumerate(policy.approved_body_rows(), start=1):
        excel_row = layout["first_body_excel_row"] + index - 1
        grid[excel_row] = dict(enumerate(body_row.cells(index)))

    return grid


def _non_null_row_values(package: Package, sheet_name: str,
                         excel_row: int) -> Dict[int, object]:
    sheet = package.sheets[sheet_name]
    return {
        column: value
        for column, value in sheet.row_values(excel_row).items()
        if value is not None
    }


def _build_report(internal_path, external_path, checks,
                  internal_pkg: Optional[Package], external_pkg: Optional[Package],
                  extra: Dict[str, Any]) -> Dict[str, Any]:
    passed_count = sum(1 for check in checks if check["passed"])
    report: Dict[str, Any] = {
        "question_id": QUESTION_ID,
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "ok": passed_count == len(checks) and len(checks) > 0,
        "passed_checks": passed_count,
        "total_checks": len(checks),
        "artifacts": {
            "internal_audit_short_workbook": str(internal_path),
            "external_narrowed_workbook": str(external_path),
        },
        "checks": checks,
    }
    report.update(extra)
    return report


def verify_artifacts(
    internal_path: str | Path,
    external_path: str | Path,
) -> Dict[str, Any]:
    internal_path = Path(internal_path)
    external_path = Path(external_path)
    checks: List[Dict[str, Any]] = []

    # --- Package integrity --------------------------------------------------
    for label, path in (("internal", internal_path), ("external", external_path)):
        error = _zip_integrity(path)
        _check(
            checks,
            f"zip-{label}-integrity",
            (
                f"{'内审短工作簿' if label == 'internal' else '外发产物'}"
                "是完整的 XLSX(ZIP) 包"
            ),
            error is None and path.exists(),
            {"path": str(path), "error": error},
        )

    try:
        internal_pkg = read_package(internal_path)
        external_pkg = read_package(external_path)
        _check(checks, "read-back", "已用标准库重新读取两个包的 OOXML 部件", True,
               {"internal_parts": len(internal_pkg.part_names),
                "external_parts": len(external_pkg.part_names)})
    except Exception as exc:  # noqa: BLE001 - report any read failure
        _check(checks, "read-back", "已用标准库重新读取两个包的 OOXML 部件", False,
               repr(exc))
        return _build_report(internal_path, external_path, checks, None, None, {})

    int_layout = expected_layout(INTERNAL_AUDIT_POLICY)
    ext_layout = expected_layout(EXTERNAL_APPROVAL_POLICY)

    # --- Actual defined names ----------------------------------------------
    for label, package, layout, user_name in (
        ("internal", internal_pkg, int_layout, "InternalAuditScope"),
        ("external", external_pkg, ext_layout, "ExternalReleaseScope"),
    ):
        cn = "内审版" if label == "internal" else "外发版"
        evidence = _defined_name_evidence(package)
        _check(checks, f"{label}-defined-names-listed",
               f"{cn}实际定义名已从 workbook.xml 重新读取",
               len(package.defined_names) >= 3, evidence)

        print_titles = package.defined("_xlnm.Print_Titles")
        title_ok = False
        title_evidence: Dict[str, Any] = {"observed": None}
        if print_titles is not None:
            sheet_ref, range_part = split_sheet_reference(print_titles.value)
            rows = print_title_rows(print_titles.value)
            title_ok = (
                sheet_ref == SHEET_NAME
                and rows == layout["title_excel_rows"]
                and SHEET_NAME in package.sheets
            )
            title_evidence = {
                "observed_value": print_titles.value,
                "sheet": sheet_ref,
                "range_part": range_part,
                "resolved_rows": rows,
                "expected_rows": layout["title_excel_rows"],
                "sheet_part": package.sheets[SHEET_NAME].part
                if SHEET_NAME in package.sheets else None,
            }
        _check(checks, f"{label}-print-titles-name",
               f"{cn} _xlnm.Print_Titles 定义名指向获准的重复标题行",
               title_ok, title_evidence)

        print_area = package.defined("_xlnm.Print_Area")
        area_ok = (
            print_area is not None
            and print_area.value == layout["print_area_ref"]
        )
        _check(checks, f"{label}-print-area-name",
               f"{cn} _xlnm.Print_Area 定义名与实际渲染范围一致",
               area_ok,
               {"observed": print_area.value if print_area else None,
                "expected": layout["print_area_ref"]})

        scope_name = package.defined(user_name)
        scope_ok = (
            scope_name is not None
            and scope_name.value == layout["print_area_ref"]
        )
        _check(checks, f"{label}-user-scope-name",
               f"{cn} 用户定义名 {user_name} 覆盖实际表格范围",
               scope_ok,
               {"observed": scope_name.value if scope_name else None,
                "expected": layout["print_area_ref"]})

    # --- Approved repeating title is usable (resolves to real content) ------
    ext_sheet = external_pkg.sheets[SHEET_NAME]
    ext_pt = external_pkg.defined("_xlnm.Print_Titles")
    ext_title_rows = print_title_rows(ext_pt.value)
    ext_title_texts: List[str] = []
    for excel_row in ext_title_rows:
        row_values = _non_null_row_values(external_pkg, SHEET_NAME, excel_row)
        ext_title_texts.extend(
            value for value in row_values.values() if isinstance(value, str)
        )
    title_usable = (
        ext_title_rows == [1]
        and REPORT_TITLE in ext_title_texts
        and not any(
            marker in text
            for text in ext_title_texts
            for marker in INTERNAL_MARKERS
        )
        and ext_sheet.dimension == "A1:G5"
    )
    _check(checks, "external-approved-title-usable",
           "外发版获准的分页标题仍可用：Print_Titles 解析到第1行且含获准标题文本",
           title_usable,
           {"print_title_rows": ext_title_rows,
            "title_row_texts": ext_title_texts,
            "dimension": ext_sheet.dimension,
            "title_defined_name": ext_pt.value})

    int_sheet = internal_pkg.sheets[SHEET_NAME]
    int_pt = internal_pkg.defined("_xlnm.Print_Titles")
    int_title_rows = print_title_rows(int_pt.value)
    int_title_texts: List[str] = []
    for excel_row in int_title_rows:
        row_values = _non_null_row_values(internal_pkg, SHEET_NAME, excel_row)
        int_title_texts.extend(
            value for value in row_values.values() if isinstance(value, str)
        )
    internal_title_intact = (
        int_title_rows == [1, 2]
        and all(line.text in int_title_texts for line in TITLE_LINES)
    )
    _check(checks, "internal-title-band-intact",
           "内审版沿用现有配置：重复标题带仍含主标题与内部合成标题行",
           internal_title_intact,
           {"print_title_rows": int_title_rows, "title_row_texts": int_title_texts})

    # --- Header / footer re-read -------------------------------------------
    for label, package, layout in (
        ("internal", internal_pkg, int_layout),
        ("external", external_pkg, ext_layout),
    ):
        sheet = package.sheets[SHEET_NAME]
        cn = "内审版" if label == "internal" else "外发版"
        _check(checks, f"{label}-header-text",
               f"{cn}页眉实际 XML 文本与获准页眉片段合成结果一致",
               sheet.odd_header == layout["header_text"],
               {"observed": sheet.odd_header, "expected": layout["header_text"],
                "header_footer_attrs": sheet.header_footer_attrs})
        _check(checks, f"{label}-footer-text",
               f"{cn}页脚实际 XML 文本与获准页脚片段合成结果一致",
               sheet.odd_footer == layout["footer_text"],
               {"observed": sheet.odd_footer, "expected": layout["footer_text"]})

    ext_chrome = f"{ext_sheet.odd_header or ''}\n{ext_sheet.odd_footer or ''}"
    chrome_leaks = [
        token for token in (*INTERNAL_MARKERS, *REJECTED_TEXT_FRAGMENTS)
        if token in ext_chrome
    ]
    _check(checks, "external-chrome-no-internal",
           "外发版页眉页脚不含任何未批准的内部片段或合成标记",
           not chrome_leaks,
           {"leaked_tokens": chrome_leaks, "chrome_text": ext_chrome})

    # --- Table grid re-read -------------------------------------------------
    for label, package, policy in (
        ("internal", internal_pkg, INTERNAL_AUDIT_POLICY),
        ("external", external_pkg, EXTERNAL_APPROVAL_POLICY),
    ):
        expected_grid = _expected_grid(policy)
        mismatches: List[Dict[str, Any]] = []
        for excel_row, expected_values in expected_grid.items():
            actual = _non_null_row_values(package, SHEET_NAME, excel_row)
            if actual != expected_values:
                mismatches.append(
                    {"row": excel_row, "expected": expected_values, "observed": actual}
                )
        extra_rows = [
            row for row in package.sheets[SHEET_NAME].cells
            if row not in expected_grid
        ]
        _check(checks, f"{label}-table-grid",
               (
                   f"{'内审版' if label == 'internal' else '外发版'}"
                   "表格数据逐格与批准范围一致"
               ),
               not mismatches and not extra_rows,
               {"mismatches": mismatches, "extra_rows": extra_rows,
                "rows_checked": sorted(expected_grid)})

    approved_codes = [row.code for row in EXTERNAL_APPROVAL_POLICY.approved_body_rows()]
    observed_ext_codes = [
        _non_null_row_values(external_pkg, SHEET_NAME, row)[1]
        for row in ext_layout["body_excel_rows"]
    ]
    _check(checks, "external-body-row-scope",
           "外发版正文恰好包含批准的 3 行（按渠道编码核对，序号已连续重排）",
           observed_ext_codes == approved_codes
           == ["CH-EAST-01", "CH-SOUTH-02", "CH-NORTH-04"],
           {"observed_codes": observed_ext_codes, "approved_codes": approved_codes})

    rejected_texts: List[str] = []
    for body_row in BODY_ROWS:
        if not body_row.approved_external:
            rejected_texts.extend(
                [body_row.code, body_row.name, body_row.region,
                 body_row.status, body_row.note, *body_row.markers]
            )
    ext_cell_texts = ext_sheet.all_text_values()
    remaining_rejected = [text for text in rejected_texts if text in ext_cell_texts]
    _check(checks, "external-body-no-rejected-values",
           "外发版单元格数据中不存在被拒行的任何业务值或合成值",
           not remaining_rejected,
           {"remaining_rejected_texts": remaining_rejected,
            "external_cell_text_count": len(ext_cell_texts)})

    int_codes = [
        _non_null_row_values(internal_pkg, SHEET_NAME, row)[1]
        for row in int_layout["body_excel_rows"]
    ]
    _check(checks, "internal-body-all-rows",
           "内审版正文保留后台全部 5 行（含两条合成校验行）",
           int_codes == [row.code for row in BODY_ROWS],
           {"observed_codes": int_codes})

    # --- Shared strings re-read ---------------------------------------------
    ext_shared_joined = "\n".join(external_pkg.shared_strings)
    ext_shared_leaks = [
        marker for marker in INTERNAL_MARKERS
        if any(marker in entry for entry in external_pkg.shared_strings)
    ]
    _check(checks, "external-shared-strings-clean",
           "外发版 sharedStrings.xml 不含合成内部值",
           not ext_shared_leaks,
           {"leaked_markers": ext_shared_leaks,
            "shared_string_count": len(external_pkg.shared_strings),
            "shared_strings": external_pkg.shared_strings})

    required_ext_shared = [REPORT_TITLE, *COLUMNS, *approved_codes]
    missing_ext_shared = [
        text for text in required_ext_shared if text not in ext_shared_joined
    ]
    _check(checks, "external-shared-strings-complete",
           "外发版共享文本表包含获准标题、表头与批准渠道编码",
           not missing_ext_shared,
           {"missing": missing_ext_shared, "count": len(external_pkg.shared_strings)})

    int_shared_joined = "\n".join(internal_pkg.shared_strings)
    missing_int_markers = [
        marker for marker in INTERNAL_SHARED_MARKERS if marker not in int_shared_joined
    ]
    _check(checks, "internal-shared-strings-carry-synthetic",
           "对照有效：内审短工作簿共享文本确实携带合成标题/正文内部值",
           not missing_int_markers,
           {"missing_markers": missing_int_markers,
            "shared_string_count": len(internal_pkg.shared_strings)})

    # --- Whole-package leak sweep (every ZIP part) --------------------------
    sweep_tokens = tuple(
        dict.fromkeys([*INTERNAL_MARKERS, *EXTERNAL_FORBIDDEN_TOKENS,
                       *REJECTED_TEXT_FRAGMENTS])
    )
    leak_sweep: Dict[str, Dict[str, List[str]]] = {"external": {}, "internal": {}}
    external_leaks: List[Dict[str, Any]] = []
    for token in sweep_tokens:
        ext_locations = external_pkg.marker_locations(token)
        int_locations = internal_pkg.marker_locations(token)
        leak_sweep["external"][token] = ext_locations
        leak_sweep["internal"][token] = int_locations
        if ext_locations:
            external_leaks.append({"token": token, "parts": ext_locations})

    _check(checks, "external-whole-package-sweep",
           "外发包逐部件扫描：定义名/页眉页脚/工作表/共享文本/属性均无内部合成值",
           not external_leaks,
           {"leaks": external_leaks, "tokens_scanned": len(sweep_tokens)})

    internal_coverage = {
        token: leak_sweep["internal"][token]
        for token in INTERNAL_MARKERS
        if leak_sweep["internal"][token]
    }
    _check(checks, "internal-package-carries-markers",
           "内审包扫描到全部合成标记及其实际所在部件（证明对照基准真实）",
           len(internal_coverage) == len(INTERNAL_MARKERS),
           internal_coverage)

    comparison = {
        "internal": {
            "path": str(internal_path),
            "size_bytes": internal_path.stat().st_size,
            "zip_part_count": len(internal_pkg.part_names),
            "shared_string_count": len(internal_pkg.shared_strings),
            "dimension": int_sheet.dimension,
            "defined_names": _defined_name_evidence(internal_pkg),
            "odd_header": int_sheet.odd_header,
            "odd_footer": int_sheet.odd_footer,
            "body_codes": int_codes,
            "title_rows_text": int_title_texts,
        },
        "external": {
            "path": str(external_path),
            "size_bytes": external_path.stat().st_size,
            "zip_part_count": len(external_pkg.part_names),
            "shared_string_count": len(external_pkg.shared_strings),
            "dimension": ext_sheet.dimension,
            "defined_names": _defined_name_evidence(external_pkg),
            "odd_header": ext_sheet.odd_header,
            "odd_footer": ext_sheet.odd_footer,
            "body_codes": observed_ext_codes,
            "title_rows_text": ext_title_texts,
        },
    }

    return _build_report(
        internal_path, external_path, checks,
        internal_pkg, external_pkg,
        {"comparison": comparison, "leak_sweep": leak_sweep,
         "sweep_tokens": list(sweep_tokens)},
    )


def render_text(report: Dict[str, Any]) -> str:
    lines: List[str] = []
    lines.append("=" * 78)
    lines.append(f"打印标题与实际外发范围一致 — 整包核对 ({report['question_id']})")
    lines.append("=" * 78)
    internal_artifact = report["artifacts"]["internal_audit_short_workbook"]
    external_artifact = report["artifacts"]["external_narrowed_workbook"]
    lines.append(f"内审短工作簿: {internal_artifact}")
    lines.append(f"外发缩小产物: {external_artifact}")
    lines.append(
        f"核对结果: {report['passed_checks']}/{report['total_checks']} 项通过 "
        f"=> {'ALL PASS' if report['ok'] else 'FAILURES PRESENT'}"
    )
    lines.append("-" * 78)
    for check in report["checks"]:
        mark = "PASS" if check["passed"] else "FAIL"
        lines.append(f"[{mark}] {check['id']}: {check['title']}")
        if not check["passed"]:
            lines.append(
                f"        evidence: {json.dumps(check['evidence'], ensure_ascii=False)}"
            )

    comparison = report.get("comparison")
    if comparison:
        lines.append("-" * 78)
        edition_labels = (
            ("internal", "内审版(现有配置)"),
            ("external", "外发版(缩小范围)"),
        )
        for label, cn in edition_labels:
            item = comparison[label]
            lines.append(f"[{cn}] {Path(item['path']).name}")
            lines.append(
                f"  size={item['size_bytes']}B "
                f"parts={item['zip_part_count']} "
                f"sharedStrings={item['shared_string_count']} "
                f"dimension={item['dimension']}"
            )
            for name in item["defined_names"]:
                lines.append(f"  definedName {name['name']} -> {name['value']}")
            lines.append(f"  oddHeader: {item['odd_header']}")
            lines.append(f"  oddFooter: {item['odd_footer']}")
            lines.append(f"  title rows text: {item['title_rows_text']}")
            lines.append(f"  body codes: {item['body_codes']}")

        lines.append("-" * 78)
        lines.append("整包泄漏扫描（外发包每个 ZIP 部件）:")
        sweep = report.get("leak_sweep", {}).get("external", {})
        for token, locations in sweep.items():
            status = "CLEAN" if not locations else f"LEAK in {locations}"
            lines.append(f"  {token!r}: {status}")

    lines.append("=" * 78)
    if report["ok"]:
        lines.append("结论: 获准分页标题可解析到实际标题行且内容可用；外发包定义名、")
        lines.append("页眉页脚、表格数据、共享文本及全部 XML 部件均无合成内部值。")
    else:
        lines.append("结论: 存在未通过项，外发包范围核对未完成，请勿交付。")
    lines.append("=" * 78)
    return "\n".join(lines)


def write_report_files(
    report: Dict[str, Any], output_dir: str | Path
) -> Dict[str, Path]:
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "verification_report.json"
    text_path = output_dir / "verification_report.txt"
    json_path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    text_path.write_text(render_text(report), encoding="utf-8")
    return {"json": json_path, "text": text_path}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Verify external print-scope workbook")
    parser.add_argument("--internal", default=str(ARTIFACT_DIR / INTERNAL_FILENAME))
    parser.add_argument("--external", default=str(ARTIFACT_DIR / EXTERNAL_FILENAME))
    parser.add_argument("--output-dir", default=str(ARTIFACT_DIR))
    parser.add_argument("--rebuild", action="store_true",
                        help="Rebuild the standard pair before verifying")
    args = parser.parse_args(argv)

    internal_path = Path(args.internal)
    external_path = Path(args.external)
    if args.rebuild or not internal_path.exists() or not external_path.exists():
        built = build_all(Path(args.output_dir))
        internal_path = built["internal"]
        external_path = built["external"]

    report = verify_artifacts(internal_path, external_path)
    paths = write_report_files(report, args.output_dir)
    print(render_text(report))
    print(f"\n报告已写入: {paths['json']}")
    print(f"报告已写入: {paths['text']}")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
