"""只解包检查：把 .xlsx 当作 ZIP+XML 读取，抽取工作表、单元格值与数据验证。

不使用 openpyxl / LibreOffice / Excel。输出的 dict 是后续逐格模型与报告的
唯一事实来源；同时把整个 ZIP 解压到 out/unpacked/ 供人工核对原始 XML。
"""

from __future__ import annotations

import posixpath
import re
import shutil
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional
import xml.etree.ElementTree as ET

NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
R_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
PKG_REL_NS = "http://schemas.openxmlformats.org/package/2006/relationships"


def q(tag: str) -> str:
    return f"{{{NS}}}{tag}"


# 内置日期数字格式 ID（ECMA-376）。
BUILTIN_DATE_FORMATS = {14, 15, 16, 17, 22, 27, 30, 36, 50, 57}
_DATE_CODE_RE = re.compile(r"[ymd]|\[h\]|h{1,2}:m", re.IGNORECASE)


def serial_to_iso(serial: float) -> str:
    """Excel 1900 日期系统（含 1900 闰年兼容）序列号 -> ISO 日期字符串。"""
    base = datetime(1899, 12, 30)
    return (base + timedelta(days=float(serial))).date().isoformat()


@dataclass
class Cell:
    coord: str
    value: Any = None
    raw: Optional[str] = None
    cell_type: Optional[str] = None
    style: Optional[int] = None
    is_date: bool = False
    iso: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "coord": self.coord,
            "value": self.value,
            "raw": self.raw,
            "type": self.cell_type,
            "style": self.style,
            "is_date": self.is_date,
            "iso": self.iso,
        }


@dataclass
class Rule:
    index: int
    attributes: Dict[str, str]
    sqref: str
    formula1: Optional[str] = None
    formula2: Optional[str] = None
    raw_xml: str = ""
    rule_id: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "index": self.index,
            "rule_id": self.rule_id,
            "attributes": self.attributes,
            "sqref": self.sqref,
            "sqref_areas": [t for t in self.sqref.split() if t],
            "type": self.attributes.get("type"),
            "operator": self.attributes.get("operator"),
            "errorStyle": self.attributes.get("errorStyle", "stop(默认未写出)"),
            "errorTitle": self.attributes.get("errorTitle"),
            "error": self.attributes.get("error"),
            "promptTitle": self.attributes.get("promptTitle"),
            "prompt": self.attributes.get("prompt"),
            "showErrorMessage": self.attributes.get("showErrorMessage"),
            "showInputMessage": self.attributes.get("showInputMessage"),
            "allowBlank": self.attributes.get("allowBlank"),
            "showDropDown": self.attributes.get("showDropDown"),
            "formula1": self.formula1,
            "formula2": self.formula2,
            "raw_xml": self.raw_xml,
        }


@dataclass
class Sheet:
    name: str
    sheet_id: Optional[str]
    rid: Optional[str]
    xml_path: str
    cells: Dict[str, Cell] = field(default_factory=dict)
    rules: List[Rule] = field(default_factory=list)
    raw_dv_block: str = ""

    def values(self) -> Dict[str, Any]:
        return {coord: c.value for coord, c in self.cells.items()}

    def date_values(self) -> Dict[str, str]:
        return {coord: c.iso for coord, c in self.cells.items() if c.is_date and c.iso}


def _resolve_target(base_dir: str, target: str) -> str:
    """把 workbook rels 里的 Target 解析成 zip 内路径。"""
    if target.startswith("/"):
        return target.lstrip("/")
    return posixpath.normpath(posixpath.join(base_dir, target))


def _load_shared_strings(zf: zipfile.ZipFile) -> List[str]:
    try:
        root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
    except KeyError:
        return []
    strings: List[str] = []
    for si in root.findall(q("si")):
        parts = [t.text or "" for t in si.iter(q("t"))]
        strings.append("".join(parts))
    return strings


def _load_date_styles(zf: zipfile.ZipFile) -> Dict[int, bool]:
    """返回 cellXfs 样式索引 -> 是否日期格式。"""
    date_style: Dict[int, bool] = {}
    try:
        styles_root = ET.fromstring(zf.read("xl/styles.xml"))
    except KeyError:
        return date_style

    custom_formats: Dict[int, str] = {}
    num_fmts = styles_root.find(q("numFmts"))
    if num_fmts is not None:
        for nf in num_fmts.findall(q("numFmt")):
            try:
                num_id = int(nf.get("numFmtId", "0"))
            except ValueError:
                continue
            custom_formats[num_id] = nf.get("formatCode", "") or ""

    cell_xfs = styles_root.find(q("cellXfs"))
    if cell_xfs is None:
        return date_style
    for idx, xf in enumerate(cell_xfs.findall(q("xf"))):
        try:
            num_id = int(xf.get("numFmtId", "0"))
        except ValueError:
            num_id = 0
        is_date = num_id in BUILTIN_DATE_FORMATS
        code = custom_formats.get(num_id, "")
        if code and _DATE_CODE_RE.search(code):
            # 排除纯时间/数字误判：只要含年月日占位即视为日期样式。
            if re.search(r"[ymd]", code, re.IGNORECASE):
                is_date = True
        date_style[idx] = is_date
    return date_style


def _parse_sheet(
    zf: zipfile.ZipFile,
    xml_path: str,
    name: str,
    sheet_id: Optional[str],
    rid: Optional[str],
    shared: List[str],
    date_styles: Dict[int, bool],
    evidence_dir: Optional[Path] = None,
) -> Sheet:
    raw_bytes = zf.read(xml_path)
    raw_text = raw_bytes.decode("utf-8")
    root = ET.fromstring(raw_bytes)
    sheet = Sheet(name=name, sheet_id=sheet_id, rid=rid, xml_path=xml_path)

    sheet_data = root.find(q("sheetData"))
    if sheet_data is not None:
        for row in sheet_data.findall(q("row")):
            for c in row.findall(q("c")):
                coord = c.get("r") or ""
                style_attr = c.get("s")
                style_idx = int(style_attr) if style_attr is not None else None
                ctype = c.get("t")
                cell = Cell(coord=coord, cell_type=ctype, style=style_idx)

                if ctype == "inlineStr":
                    is_node = c.find(q("is"))
                    if is_node is not None:
                        cell.value = "".join(t.text or "" for t in is_node.iter(q("t")))
                else:
                    v = c.find(q("v"))
                    if v is not None and v.text is not None:
                        cell.raw = v.text
                        if ctype == "s":
                            try:
                                cell.value = shared[int(v.text)]
                            except (IndexError, ValueError):
                                cell.value = v.text
                        elif ctype == "b":
                            cell.value = v.text == "1"
                        elif ctype == "e":
                            cell.value = v.text
                        else:
                            try:
                                num = float(v.text)
                                cell.value = int(num) if num.is_integer() else num
                            except ValueError:
                                cell.value = v.text

                if style_idx is not None and date_styles.get(style_idx) and isinstance(cell.value, (int, float)):
                    cell.is_date = True
                    cell.iso = serial_to_iso(float(cell.value))
                sheet.cells[coord] = cell

    # 抽取 <dataValidations> 原始块（保留 XlsxWriter 的原始序列化）。
    m = re.search(r"<dataValidations\b[\s\S]*?</dataValidations>", raw_text)
    if m:
        sheet.raw_dv_block = m.group(0)
        if evidence_dir is not None:
            evidence_dir.mkdir(parents=True, exist_ok=True)
            safe = re.sub(r"[^0-9A-Za-z一-鿿_.-]+", "_", name).strip("_")
            (evidence_dir / f"{safe}.dataValidations.xml").write_text(
                '<?xml version="1.0" encoding="UTF-8"?>\n' + sheet.raw_dv_block,
                encoding="utf-8",
            )

    for idx, dv in enumerate(root.iter(q("dataValidation"))):
        attrs = dict(dv.attrib)
        sqref = attrs.get("sqref", "")
        f1_node = dv.find(q("formula1"))
        f2_node = dv.find(q("formula2"))
        raw_dv = ET.tostring(dv, encoding="unicode")
        rule = Rule(
            index=idx,
            attributes=attrs,
            sqref=sqref,
            formula1=(f1_node.text if f1_node is not None else None),
            formula2=(f2_node.text if f2_node is not None else None),
            raw_xml=raw_dv,
            rule_id=attrs.get("errorTitle") or attrs.get("promptTitle"),
        )
        sheet.rules.append(rule)

    return sheet


def unpack_workbook(
    xlsx_path: str | Path,
    extract_dir: str | Path | None = None,
    evidence_dir: str | Path | None = None,
) -> Dict[str, Any]:
    """解包工作簿，返回 ``{"path", "sheets": [Sheet...], ...}``。"""
    xlsx_path = Path(xlsx_path)
    if extract_dir is not None:
        extract_dir = Path(extract_dir)
        if extract_dir.exists():
            shutil.rmtree(extract_dir)
        extract_dir.mkdir(parents=True, exist_ok=True)

    evidence = Path(evidence_dir) if evidence_dir else None
    sheets: List[Sheet] = []

    with zipfile.ZipFile(xlsx_path) as zf:
        names = set(zf.namelist())
        if extract_dir is not None:
            zf.extractall(extract_dir)

        shared = _load_shared_strings(zf)
        date_styles = _load_date_styles(zf)

        wb_root = ET.fromstring(zf.read("xl/workbook.xml"))
        rels_root = ET.fromstring(zf.read("xl/_rels/workbook.xml.rels"))
        rels: Dict[str, str] = {}
        for rel in rels_root:
            rid = rel.get("Id")
            target = rel.get("Target", "")
            if rid:
                rels[rid] = _resolve_target("xl", target)

        for sheet_el in wb_root.find(q("sheets")):
            name = sheet_el.get("name", "")
            sheet_id = sheet_el.get("sheetId")
            rid = sheet_el.get(f"{{{R_NS}}}id")
            xml_path = rels.get(rid or "", f"xl/worksheets/sheet{len(sheets) + 1}.xml")
            if xml_path not in names and not xml_path.startswith("xl/"):
                xml_path = f"xl/{xml_path}"
            sheets.append(
                _parse_sheet(
                    zf,
                    xml_path,
                    name,
                    sheet_id,
                    rid,
                    shared,
                    date_styles,
                    evidence,
                )
            )

    return {"path": str(xlsx_path), "sheets": sheets}


def workbook_to_dict(wb: Dict[str, Any]) -> Dict[str, Any]:
    """把解包结果转成可 JSON 序列化的结构（规则与单元格）。"""
    return {
        "path": wb["path"],
        "sheets": [
            {
                "name": s.name,
                "sheet_id": s.sheet_id,
                "rid": s.rid,
                "xml_path": s.xml_path,
                "cells": {coord: c.to_dict() for coord, c in s.cells.items()},
                "rules": [r.to_dict() for r in s.rules],
                "raw_dv_block": s.raw_dv_block,
            }
            for s in wb["sheets"]
        ],
    }
