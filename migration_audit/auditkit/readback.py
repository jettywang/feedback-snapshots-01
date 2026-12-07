"""从保存的 .xlsx 产物中读回真实单元格序列与工作簿纪元。

只使用标准库 zipfile + xml.etree，不导入 openpyxl / xlsxwriter，保证读回路径
独立于写入路径。返回的每个单元格保留 XML 中的原始 ``<v>`` 文本。
"""

from __future__ import annotations

import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional
import xml.etree.ElementTree as ET

NS_MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
NS_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
NS_PKG_REL = "http://schemas.openxmlformats.org/package/2006/relationships"

N = {"m": NS_MAIN, "r": NS_REL, "pr": NS_PKG_REL}

# Excel 内置日期/时间数字格式 id（仅用于辅助判断；自定义格式看 format_code）。
BUILTIN_DATE_FMT_IDS = {
    14, 15, 16, 17, 18, 19, 20, 21, 22, 27, 28, 29, 30, 31, 32, 33, 34, 35,
    36, 45, 46, 47, 50, 51, 52, 53, 54, 55, 56, 57, 58,
}


@dataclass
class Cell:
    ref: str
    col_letters: str
    row_index: int  # 1-based
    raw_text: Optional[str]
    value_float: Optional[float]
    is_shared_string: bool
    style_index: Optional[int]
    num_fmt_id: Optional[int]
    format_code: Optional[str]
    text: Optional[str] = None


@dataclass
class SheetRead:
    name: str
    path: str
    cells: dict[str, Cell] = field(default_factory=dict)
    rows: dict[int, dict[str, Cell]] = field(default_factory=dict)


@dataclass
class WorkbookRead:
    path: Path
    date_1904: bool
    date1904_attribute_present: bool
    custom_formats: dict[int, str]
    sheets: list[SheetRead]

    def sheet(self, name: str) -> SheetRead:
        for sheet in self.sheets:
            if sheet.name == name:
                return sheet
        raise KeyError(
            f"工作簿 {self.path} 中找不到工作表 {name!r}；实际有 "
            f"{[s.name for s in self.sheets]}"
        )

    def first_sheet(self) -> SheetRead:
        return self.sheets[0]


def col_letters_to_index(letters: str) -> int:
    """A->0, B->1, ..., Z->25, AA->26。"""
    index = 0
    for char in letters:
        index = index * 26 + (ord(char.upper()) - ord("A") + 1)
    return index - 1


def split_cell_ref(ref: str) -> tuple[str, int]:
    letters = ""
    digits = ""
    for char in ref:
        if char.isalpha():
            letters += char
        else:
            digits += char
    return letters, int(digits)


def _parse_shared_strings(zf: zipfile.ZipFile) -> list[str]:
    try:
        root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
    except KeyError:
        return []
    strings: list[str] = []
    for si in root.findall("m:si", N):
        # 普通字符串是单个 <t>；富文本是多个 <r><t>，拼接全部文本节点。
        parts = [node.text or "" for node in si.iter(f"{{{NS_MAIN}}}t")]
        strings.append("".join(parts))
    return strings


def _parse_styles(zf: zipfile.ZipFile) -> tuple[dict[int, str], list[Optional[int]]]:
    """返回 (自定义 numFmtId->formatCode, 每个 cellXf 样式下标对应的 numFmtId)。"""
    custom: dict[int, str] = {}
    xf_num_fmt: list[Optional[int]] = []
    try:
        root = ET.fromstring(zf.read("xl/styles.xml"))
    except KeyError:
        return custom, xf_num_fmt
    num_fmts = root.find("m:numFmts", N)
    if num_fmts is not None:
        for num_fmt in num_fmts.findall("m:numFmt", N):
            fmt_id = num_fmt.get("numFmtId")
            code = num_fmt.get("formatCode")
            if fmt_id is not None and code is not None:
                custom[int(fmt_id)] = code
    cell_xfs = root.find("m:cellXfs", N)
    if cell_xfs is not None:
        for xf in cell_xfs.findall("m:xf", N):
            fmt_id = xf.get("numFmtId")
            xf_num_fmt.append(int(fmt_id) if fmt_id is not None else None)
    return custom, xf_num_fmt


def is_date_format(num_fmt_id: Optional[int], format_code: Optional[str]) -> bool:
    if num_fmt_id in BUILTIN_DATE_FMT_IDS:
        return True
    if not format_code:
        return False
    code = format_code.lower()
    # 日期格式至少出现年/月/日或时/分标记；排除纯数字格式 0.000000。
    has_date_tokens = ("yy" in code) or ("dd" in code) or ("d" in code and "m" in code)
    has_time_tokens = ("hh" in code) or ("h" in code and "mm" in code) or ("ss" in code)
    return has_date_tokens or has_time_tokens


def _resolve_sheet_path(target: str) -> str:
    target = target.lstrip("/")
    if target.startswith("xl/"):
        return target
    return f"xl/{target}"


def read_workbook(path: str | Path) -> WorkbookRead:
    path = Path(path)
    with zipfile.ZipFile(path) as zf:
        workbook_root = ET.fromstring(zf.read("xl/workbook.xml"))
        workbook_pr = workbook_root.find("m:workbookPr", N)
        date_attr = workbook_pr.get("date1904") if workbook_pr is not None else None
        date_1904 = date_attr in ("1", "true", "True")
        attr_present = date_attr is not None

        custom_formats, xf_num_fmt = _parse_styles(zf)
        shared_strings = _parse_shared_strings(zf)

        rels_root = ET.fromstring(zf.read("xl/_rels/workbook.xml.rels"))
        rel_targets: dict[str, str] = {}
        for rel in rels_root.findall("pr:Relationship", N):
            rel_id = rel.get("Id")
            target = rel.get("Target")
            if rel_id and target:
                rel_targets[rel_id] = target

        sheets: list[SheetRead] = []
        sheets_el = workbook_root.find("m:sheets", N)
        for sheet_el in sheets_el.findall("m:sheet", N) if sheets_el is not None else []:
            name = sheet_el.get("name", "")
            rid = sheet_el.get(f"{{{NS_REL}}}id")
            target = rel_targets.get(rid or "", "")
            sheet_path = _resolve_sheet_path(target)
            sheet_root = ET.fromstring(zf.read(sheet_path))
            sheet = SheetRead(name=name, path=sheet_path)

            sheet_data = sheet_root.find("m:sheetData", N)
            if sheet_data is not None:
                for row_el in sheet_data.findall("m:row", N):
                    row_index = int(row_el.get("r", "0"))
                    row_cells: dict[str, Cell] = {}
                    for cell_el in row_el.findall("m:c", N):
                        ref = cell_el.get("r", "")
                        col_letters, row_from_ref = split_cell_ref(ref)
                        row_index = row_from_ref or row_index
                        style_index_raw = cell_el.get("s")
                        style_index = int(style_index_raw) if style_index_raw else None
                        num_fmt_id = (
                            xf_num_fmt[style_index]
                            if style_index is not None and style_index < len(xf_num_fmt)
                            else None
                        )
                        format_code = custom_formats.get(num_fmt_id) if num_fmt_id else None
                        cell_type = cell_el.get("t")
                        value_el = cell_el.find("m:v", N)
                        raw_text = value_el.text if value_el is not None else None

                        is_shared = cell_type == "s"
                        text: Optional[str] = None
                        value_float: Optional[float] = None
                        if raw_text is not None:
                            if is_shared:
                                idx = int(raw_text)
                                text = shared_strings[idx] if idx < len(shared_strings) else None
                            elif cell_type == "inlineStr":
                                inline = cell_el.find("m:is", N)
                                text = "".join(
                                    node.text or "" for node in inline.iter(f"{{{NS_MAIN}}}t")
                                ) if inline is not None else None
                            else:
                                try:
                                    value_float = float(raw_text)
                                except ValueError:
                                    text = raw_text
                        cell = Cell(
                            ref=ref,
                            col_letters=col_letters,
                            row_index=row_index,
                            raw_text=raw_text,
                            value_float=value_float,
                            is_shared_string=is_shared,
                            style_index=style_index,
                            num_fmt_id=num_fmt_id,
                            format_code=format_code,
                            text=text,
                        )
                        sheet.cells[ref] = cell
                        row_cells[col_letters] = cell
                    sheet.rows[row_index] = row_cells
            sheets.append(sheet)

    return WorkbookRead(
        path=path,
        date_1904=date_1904,
        date1904_attribute_present=attr_present,
        custom_formats=custom_formats,
        sheets=sheets,
    )


def header_map(sheet: SheetRead, header_row: int = 1) -> dict[str, int]:
    """返回 {表头文本: 0-based 列索引}。表头位于第 header_row 行（1-based）。"""
    row = sheet.rows.get(header_row, {})
    mapping: dict[str, int] = {}
    for col_letters, cell in row.items():
        title = cell.text if cell.text is not None else (
            cell.raw_text if cell.raw_text is not None else ""
        )
        mapping[title.strip()] = col_letters_to_index(col_letters)
    return mapping


def cell_by_header(
    sheet: SheetRead,
    row_index: int,
    headers: dict[str, int],
    header_title: str,
) -> Optional[Cell]:
    col_index = headers[header_title]
    letters = index_to_col_letters(col_index)
    return sheet.rows.get(row_index, {}).get(letters)


def index_to_col_letters(index: int) -> str:
    """0->A, 25->Z, 26->AA。"""
    letters = ""
    value = index + 1
    while value:
        value, remainder = divmod(value - 1, 26)
        letters = chr(ord("A") + remainder) + letters
    return letters


def iter_data_rows(sheet: SheetRead, header_row: int = 1):
    """按行号升序产出 (row_index, 该行单元格 dict)，跳过表头行。"""
    for row_index in sorted(sheet.rows):
        if row_index <= header_row:
            continue
        yield row_index, sheet.rows[row_index]
