"""Build the two required normal XLS fixtures.

File A (customer_ids_a.xls):
  * format key 164 (0x00A4) is defined in THIS workbook as ``00000`` (5-digit
    zero padding); key 165 is ``"CUST-"00000`` (constant prefix + padding).
  * It contains genuine text customer numbers (e.g. ``00123`` stored as a
    LABELSST string) AND numeric cells rendered by the padding / prefix
    formats, including display collisions with the text cells.

File B (customer_ids_b.xls):
  * the SAME format key 164 is defined here as ``000000`` (6-digit zero
    padding) -- identical index, different per-workbook definition.
  * key 165 is ``"B-"000000``.
  * It likewise pairs text numbers with formatted numeric cells.

The mutated single-cell variant is produced by mutate_one_format.py.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from biff8_cfb import Biff8Workbook, write_compound_file, sha256_file  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures"
SHEET_NAME = "客户编号台账"

FMT_PAD5 = 164
FMT_PREFIX_CUST = 165
FMT_PAD6 = 164
FMT_PREFIX_B = 165
FMT_TEXT_AT = 49
FMT_GENERAL = 0

A_FORMATS = [
    (FMT_PAD5, "00000"),
    (FMT_PREFIX_CUST, '"CUST-"00000'),
]

B_FORMATS = [
    (FMT_PAD6, "000000"),
    (FMT_PREFIX_B, '"B-"000000'),
]

# Row coordinates are 0-based (BIFF); Excel row number = row + 1.
# Each tuple: (excel_row, kind, value, xf_role, role_note)
A_ROWS = [
    (1, "text", "客户编号", "header", "表头：客户编号列"),
    (1, "text", "证据角色", "header", "表头：来源角色列"),
    (2, "text", "00123", "text_id", "文字编号：xlrd 读到的原值就是带前导零的字符串 00123"),
    (2, "text", "文字编号，存储值=00123", "role", "A2：CTYPE_TEXT，无格式参与"),
    (3, "number", 123.0, "pad5", "A3：数值 123 套用本簿格式索引164=00000"),
    (3, "text", "数值123+本簿[164]00000 → 可重算显示 00123（与A2同显示、不同来源）", "role", "A3 角色说明；也是单格格式突变目标"),
    (4, "number", 456.0, "pad5", "A4：数值 456 套用 [164]=00000 → 00456"),
    (4, "text", "数值456+[164]00000 → 00456", "role", "A4 角色说明"),
    (5, "number", 123.0, "prefix_cust", "A5：数值 123 套用 [165] \"CUST-\"00000 → CUST-00123"),
    (5, "text", "数值123+常量前缀格式[165] → CUST-00123", "role", "A5 角色说明"),
    (6, "text", "CUST-00123", "text_id", "文字编号：存储值即带常量前缀的字符串 CUST-00123"),
    (6, "text", "文字编号，存储值=CUST-00123（与A5同显示、不同来源）", "role", "A6 角色说明"),
    (7, "text", "00042", "text_id", "文字编号：存储值 00042"),
    (7, "text", "文字编号，存储值=00042", "role", "A7 角色说明"),
    (8, "number", 42.0, "pad5", "A8：数值 42 套用 [164]=00000 → 00042"),
    (8, "text", "数值42+[164]00000 → 00042（与A7同显示、不同来源）", "role", "A8 角色说明"),
]

B_ROWS = [
    (1, "text", "客户编号", "header", "表头：客户编号列"),
    (1, "text", "证据角色", "header", "表头：来源角色列"),
    (2, "text", "000123", "text_id", "文字编号：存储值为六位前导零字符串 000123"),
    (2, "text", "文字编号，存储值=000123", "role", "B2：CTYPE_TEXT"),
    (3, "number", 123.0, "pad6", "B3：数值 123 套用本簿格式索引164=000000（与A的164定义不同）"),
    (3, "text", "数值123+本簿[164]000000 → 000123（与B2同显示、不同来源）", "role", "B3 角色说明"),
    (4, "text", "00123", "text_id", "文字编号：存储值 00123；跨文件与A文件的 00123 显示相同但来源簿不同"),
    (4, "text", "文字编号，存储值=00123（跨文件同显示）", "role", "B4 角色说明"),
    (5, "number", 42.0, "pad6", "B5：数值 42 套用 [164]=000000 → 000042"),
    (5, "text", "数值42+[164]000000 → 000042", "role", "B5 角色说明"),
    (6, "text", "000042", "text_id", "文字编号：存储值 000042"),
    (6, "text", "文字编号，存储值=000042（与B5同显示、不同来源）", "role", "B6 角色说明"),
    (7, "number", 789.0, "prefix_b", "B7：数值 789 套用 [165] \"B-\"000000 → B-000789"),
    (7, "text", "数值789+常量前缀格式[165] → B-000789", "role", "B7 角色说明"),
    (8, "text", "B-000789", "text_id", "文字编号：存储值 B-000789"),
    (8, "text", "文字编号，存储值=B-000789（与B7同显示、不同来源）", "role", "B8 角色说明"),
]


def build_workbook(rows, formats, path: Path) -> dict:
    wb = Biff8Workbook(SHEET_NAME)
    wb.add_column_width(0, 0, 22.0)
    wb.add_column_width(1, 1, 52.0)
    for key, fmt in formats:
        wb.add_format(key, fmt)

    xf_normal = wb.add_xf(FMT_GENERAL, is_style=True, parent_style_index=0x0FFF)
    xf_general_cell = wb.add_xf(FMT_GENERAL, is_style=False, parent_style_index=xf_normal)
    xf_text_id = wb.add_xf(FMT_TEXT_AT, is_style=False, parent_style_index=xf_normal)
    xf_padding = wb.add_xf(formats[0][0], is_style=False, parent_style_index=xf_normal)
    xf_prefix = wb.add_xf(formats[1][0], is_style=False, parent_style_index=xf_normal)

    xf_by_role = {
        "header": xf_general_cell,
        "role": xf_general_cell,
        "text_id": xf_text_id,
        "pad5": xf_padding,
        "pad6": xf_padding,
        "prefix_cust": xf_prefix,
        "prefix_b": xf_prefix,
    }

    for excel_row, kind, value, role, _note in rows:
        rowx = excel_row - 1
        if role == "header" and value == "客户编号":
            col = 0
        elif role == "header" and value == "证据角色":
            col = 1
        elif kind == "text" and role == "role":
            col = 1
        else:
            col = 0
        xf = xf_by_role[role]
        if kind == "text":
            wb.add_text(rowx, col, str(value), xf)
        else:
            wb.add_number(rowx, col, float(value), xf)

    stream = wb.build_workbook_stream()
    write_compound_file(str(path), stream)
    return {
        "path": str(path.relative_to(ROOT)),
        "sha256": sha256_file(str(path)),
        "size_bytes": path.stat().st_size,
        "sheet_name": SHEET_NAME,
        "format_table": [{"format_key": k, "format_str": s} for k, s in formats],
        "xf_indices": {
            "style_normal": xf_normal,
            "general_cell": xf_general_cell,
            "text_id_at49": xf_text_id,
            "padding_key_%d" % formats[0][0]: xf_padding,
            "prefix_key_%d" % formats[1][0]: xf_prefix,
        },
    }


def main() -> int:
    FIXTURES.mkdir(parents=True, exist_ok=True)
    spec = {
        "task": "customer-id-leading-zero provenance fixtures",
        "reader": "xlrd 2.0.2 (workspace checkout)",
        "sheet_name": SHEET_NAME,
        "files": {},
    }
    spec["files"]["customer_ids_a.xls"] = build_workbook(
        A_ROWS, A_FORMATS, FIXTURES / "customer_ids_a.xls"
    )
    spec["files"]["customer_ids_b.xls"] = build_workbook(
        B_ROWS, B_FORMATS, FIXTURES / "customer_ids_b.xls"
    )
    (ROOT / "evidence" / "scenario_spec.json").write_text(
        json.dumps(spec, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(json.dumps(spec, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
