"""Render the two comparison workbooks with the repository's XlsxWriter.

``render_report`` is the backend rendering path. It takes a :class:`ReleasePolicy`
and writes only the material that policy approves. The internal audit product is
rendered with the full existing configuration; the external product is rendered
with the narrowed approval set. Because unapproved items are never written,
they cannot be carried by any package part.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict

import xlsxwriter

from .scenario import (
    BODY_ROWS,
    COLUMNS,
    EXTERNAL_APPROVAL_POLICY,
    INTERNAL_AUDIT_POLICY,
    LAST_COLUMN_LETTER,
    N_COLUMNS,
    SHEET_NAME,
    ReleasePolicy,
    compose_chrome,
)

ARTIFACT_DIR = Path(__file__).resolve().parent / "artifacts"
INTERNAL_FILENAME = "print_stats_full_internal_audit.xlsx"
EXTERNAL_FILENAME = "print_stats_external_narrowed.xlsx"

INTERNAL_EDITION = "internal-audit"
EXTERNAL_EDITION = "external"


def render_report(
    output_path: str | Path,
    policy: ReleasePolicy,
    *,
    edition: str,
) -> Dict[str, Any]:
    """Render one print statistics workbook under ``policy``.

    Returns a layout manifest describing what was written. The verifier does
    not trust this manifest; it re-reads the produced package.
    """
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    workbook = xlsxwriter.Workbook(str(output_path))
    worksheet = workbook.add_worksheet(SHEET_NAME)

    title_format = workbook.add_format(
        {"bold": True, "font_size": 14, "align": "center", "valign": "vcenter"}
    )
    internal_title_format = workbook.add_format(
        {"italic": True, "font_color": "#7F7F7F", "align": "center",
         "valign": "vcenter"}
    )
    column_format = workbook.add_format(
        {"bold": True, "bg_color": "#D9E1F2", "border": 1,
         "align": "center", "valign": "vcenter"}
    )
    text_format = workbook.add_format({"border": 1, "valign": "vcenter"})
    center_format = workbook.add_format(
        {"border": 1, "align": "center", "valign": "vcenter"}
    )
    amount_format = workbook.add_format(
        {"border": 1, "num_format": "#,##0", "align": "right", "valign": "vcenter"}
    )

    worksheet.set_column(0, 0, 6)   # 序号
    worksheet.set_column(1, 1, 14)  # 渠道编码
    worksheet.set_column(2, 2, 16)  # 渠道名称
    worksheet.set_column(3, 3, 12)  # 区域
    worksheet.set_column(4, 4, 15)  # 申报金额
    worksheet.set_column(5, 5, 11)  # 审核状态
    worksheet.set_column(6, 6, 40)  # 备注

    manifest: Dict[str, Any] = {
        "edition": edition,
        "policy": policy.name,
        "path": str(output_path),
        "sheet_name": SHEET_NAME,
        "title_rows_excel": [],
        "written_title_ids": [],
        "column_header_row_excel": None,
        "body_rows_excel": [],
        "written_body_ids": [],
        "header_text": None,
        "footer_text": None,
        "print_titles_ref": None,
        "print_area_ref": None,
        "defined_user_name": None,
        "user_name_ref": None,
    }

    current_row = 0

    # --- Repeating print-title band: only policy-approved title lines ------
    for title_line in policy.approved_title_lines():
        cell_format = (
            title_format if title_line.item_id == "T-MAIN" else internal_title_format
        )
        worksheet.merge_range(
            current_row, 0, current_row, N_COLUMNS - 1,
            title_line.text, cell_format,
        )
        worksheet.set_row(current_row, 24)
        manifest["title_rows_excel"].append(current_row + 1)
        manifest["written_title_ids"].append(title_line.item_id)
        current_row += 1

    # --- Column header row -------------------------------------------------
    for column, name in enumerate(COLUMNS):
        worksheet.write(current_row, column, name, column_format)
    worksheet.set_row(current_row, 20)
    manifest["column_header_row_excel"] = current_row + 1
    current_row += 1

    # --- Body rows: only policy-approved rows, in canonical order -----------
    for sequence, body_row in enumerate(policy.approved_body_rows(), start=1):
        values = body_row.cells(sequence)
        worksheet.write(current_row, 0, values[0], center_format)
        worksheet.write(current_row, 1, values[1], center_format)
        worksheet.write(current_row, 2, values[2], text_format)
        worksheet.write(current_row, 3, values[3], center_format)
        worksheet.write_number(current_row, 4, values[4], amount_format)
        worksheet.write(current_row, 5, values[5], center_format)
        worksheet.write(current_row, 6, values[6], text_format)
        manifest["body_rows_excel"].append(current_row + 1)
        manifest["written_body_ids"].append(body_row.row_id)
        current_row += 1

    last_row_zero_based = current_row - 1
    last_excel_row = last_row_zero_based + 1

    # --- Print definitions --------------------------------------------------
    title_rows_zero_based = [row - 1 for row in manifest["title_rows_excel"]]
    first_title_row = min(title_rows_zero_based)
    last_title_row = max(title_rows_zero_based)
    worksheet.repeat_rows(first_title_row, last_title_row)
    manifest["print_titles_ref"] = (
        f"{SHEET_NAME}!${first_title_row + 1}:${last_title_row + 1}"
    )

    worksheet.print_area(0, 0, last_row_zero_based, N_COLUMNS - 1)
    manifest["print_area_ref"] = (
        f"{SHEET_NAME}!$A$1:${LAST_COLUMN_LETTER}${last_excel_row}"
    )

    # --- Page header/footer: composed only from approved fragments ----------
    header_text = compose_chrome(policy.approved_chrome("header"))
    footer_text = compose_chrome(policy.approved_chrome("footer"))
    if header_text:
        worksheet.set_header(header_text, margin=0.3)
        manifest["header_text"] = header_text
    if footer_text:
        worksheet.set_footer(footer_text, margin=0.3)
        manifest["footer_text"] = footer_text

    # --- Print page setup (short report, A4, fit one page wide) ------------
    worksheet.set_landscape()
    worksheet.set_paper(9)  # A4
    worksheet.fit_to_pages(1, 0)
    worksheet.set_margins(left=0.5, right=0.5, top=0.6, bottom=0.6)

    # --- A workbook-level defined name scoped to the rendered table ---------
    user_name = (
        "InternalAuditScope"
        if edition == INTERNAL_EDITION
        else "ExternalReleaseScope"
    )
    user_ref = (
        f"={SHEET_NAME}!$A$1:${LAST_COLUMN_LETTER}${last_excel_row}"
    )
    workbook.define_name(user_name, user_ref)
    manifest["defined_user_name"] = user_name
    manifest["user_name_ref"] = user_ref.lstrip("=")

    workbook.set_properties(
        {
            "title": "渠道月度打印统计表",
            "author": "后台打印统计表生成服务",
            "subject": "打印版统计报表",
            "comments": f"edition={edition}; policy={policy.name}",
        }
    )

    workbook.close()
    return manifest


def build_all(output_dir: str | Path | None = None) -> Dict[str, Path]:
    """Build the internal-audit short workbook and the external product."""
    output_path = Path(output_dir) if output_dir is not None else ARTIFACT_DIR
    output_path.mkdir(parents=True, exist_ok=True)

    internal_path = output_path / INTERNAL_FILENAME
    external_path = output_path / EXTERNAL_FILENAME

    render_report(
        internal_path,
        INTERNAL_AUDIT_POLICY,
        edition=INTERNAL_EDITION,
    )
    render_report(
        external_path,
        EXTERNAL_APPROVAL_POLICY,
        edition=EXTERNAL_EDITION,
    )

    return {"internal": internal_path, "external": external_path}


def canonical_body_ids() -> list[str]:
    """Exposed for tests/reporting."""
    return [row.row_id for row in BODY_ROWS]
