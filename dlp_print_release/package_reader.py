"""Read back the actual OOXML package that would be delivered.

This module deliberately uses only the Python standard library (``zipfile`` +
``xml.etree.ElementTree``). The verifier reads the generated ``.xlsx`` from
disk rather than trusting the in-memory workbook objects, so the evidence is
the real package:

* ``xl/workbook.xml`` + relationships -> actual defined names
  (``_xlnm.Print_Titles`` / ``_xlnm.Print_Area`` / user names) and sheet parts;
* ``xl/worksheets/sheetN.xml`` -> ``headerFooter`` (odd header/footer) and the
  real cell grid;
* ``xl/sharedStrings.xml`` -> the shared text table;
* every ZIP part is kept as decoded text for a whole-package leak sweep.
"""

from __future__ import annotations

import re
import zipfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

MAIN_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
REL_NS = "http://schemas.openxmlformats.org/package/2006/relationships"
OFFICE_REL_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"

REF_CELL_RE = re.compile(r"^\$?([A-Z]{1,3})\$?(\d+)$")
REF_ROW_RANGE_RE = re.compile(r"^\$?(\d+):\$?(\d+)$")
REF_CELL_RANGE_RE = re.compile(
    r"^\$?([A-Z]{1,3})\$?(\d+):\$?([A-Z]{1,3})\$?(\d+)$"
)
SHEET_REF_RE = re.compile(r"^\s*(?:'((?:[^']|'')+)'|([^'!]+))!\s*(.+?)\s*$")


def main_tag(name: str) -> str:
    return f"{{{MAIN_NS}}}{name}"


def column_index(letters: str) -> int:
    """Convert A1 column letters to a zero-based column index."""
    index = 0
    for char in letters.upper():
        index = index * 26 + (ord(char) - ord("A") + 1)
    return index - 1


@dataclass
class DefinedName:
    name: str
    value: str
    local_sheet_id: Optional[int]
    hidden: bool


@dataclass
class Cell:
    ref: str
    row: int
    column: int
    value: object
    cell_type: str


@dataclass
class SheetParts:
    name: str
    part: str
    dimension: Optional[str]
    cells: Dict[int, List[Cell]] = field(default_factory=dict)
    odd_header: Optional[str] = None
    odd_footer: Optional[str] = None
    header_footer_attrs: Dict[str, str] = field(default_factory=dict)

    def row_values(self, excel_row: int) -> Dict[int, object]:
        return {cell.column: cell.value for cell in self.cells.get(excel_row, [])}

    def all_text_values(self) -> List[str]:
        values: List[str] = []
        for row_cells in self.cells.values():
            for cell in row_cells:
                if isinstance(cell.value, str):
                    values.append(cell.value)
        return values


@dataclass
class Package:
    path: Path
    part_names: List[str]
    defined_names: List[DefinedName]
    shared_strings: List[str]
    sheets: Dict[str, SheetParts]
    raw_parts: Dict[str, str]

    def defined(self, name: str) -> Optional[DefinedName]:
        for defined_name in self.defined_names:
            if defined_name.name == name:
                return defined_name
        return None

    def marker_locations(self, marker: str) -> List[str]:
        """Return the ZIP part names whose decoded text contains ``marker``."""
        return [
            part_name
            for part_name, text in self.raw_parts.items()
            if marker in text
        ]


def _read_relationships(raw_parts: Dict[str, str], rels_part: str) -> Dict[str, str]:
    relationships: Dict[str, str] = {}
    if rels_part not in raw_parts:
        return relationships
    root = ET.fromstring(raw_parts[rels_part])
    for rel in root.findall(f"{{{REL_NS}}}Relationship"):
        target = rel.attrib.get("Target", "")
        if rel.attrib.get("TargetMode") == "External":
            continue
        if target.startswith("/"):
            resolved = target.lstrip("/")
        else:
            resolved = str(Path(rels_part).parent.parent / target)
            # rels live in xl/_rels; parent.parent is xl/.
            resolved = resolved.replace("\\", "/")
        relationships[rel.attrib["Id"]] = resolved
    return relationships


def _parse_shared_strings(raw_parts: Dict[str, str]) -> List[str]:
    part = "xl/sharedStrings.xml"
    if part not in raw_parts:
        return []
    root = ET.fromstring(raw_parts[part])
    strings: List[str] = []
    for si in root.findall(main_tag("si")):
        text = "".join(node.text or "" for node in si.iter(main_tag("t")))
        strings.append(text)
    return strings


def _parse_sheet(
    raw_parts: Dict[str, str],
    part: str,
    sheet_name: str,
    shared_strings: List[str],
) -> SheetParts:
    root = ET.fromstring(raw_parts[part])
    dimension_el = root.find(main_tag("dimension"))
    dimension = dimension_el.attrib.get("ref") if dimension_el is not None else None

    sheet = SheetParts(name=sheet_name, part=part, dimension=dimension)

    sheet_data = root.find(main_tag("sheetData"))
    if sheet_data is not None:
        for row_el in sheet_data.findall(main_tag("row")):
            excel_row = int(row_el.attrib["r"])
            row_cells: List[Cell] = []
            for cell_el in row_el.findall(main_tag("c")):
                ref = cell_el.attrib["r"]
                match = REF_CELL_RE.match(ref)
                column = column_index(match.group(1)) if match else 0
                cell_type = cell_el.attrib.get("t", "n")

                value: object = None
                value_el = cell_el.find(main_tag("v"))
                inline_el = cell_el.find(main_tag("is"))

                if cell_type == "s" and value_el is not None:
                    shared_index = int(value_el.text or "0")
                    value = (
                        shared_strings[shared_index]
                        if 0 <= shared_index < len(shared_strings)
                        else None
                    )
                elif cell_type == "inlineStr" and inline_el is not None:
                    value = "".join(
                        node.text or "" for node in inline_el.iter(main_tag("t"))
                    )
                elif cell_type == "b" and value_el is not None:
                    value = (value_el.text or "0") == "1"
                elif value_el is not None and value_el.text is not None:
                    text = value_el.text
                    try:
                        number = float(text)
                        value = int(number) if number.is_integer() else number
                    except ValueError:
                        value = text

                row_cells.append(
                    Cell(
                        ref=ref,
                        row=excel_row,
                        column=column,
                        value=value,
                        cell_type=cell_type,
                    )
                )
            sheet.cells[excel_row] = row_cells

    header_footer = root.find(main_tag("headerFooter"))
    if header_footer is not None:
        sheet.header_footer_attrs = dict(header_footer.attrib)
        for tag, attr in (
            ("oddHeader", "odd_header"),
            ("oddFooter", "odd_footer"),
            ("evenHeader", None),
            ("evenFooter", None),
            ("firstHeader", None),
            ("firstFooter", None),
        ):
            element = header_footer.find(main_tag(tag))
            if element is not None and attr is not None:
                setattr(sheet, attr, "".join(element.itertext()))

    return sheet


def read_package(path: str | Path) -> Package:
    """Open an ``.xlsx`` file and re-read its observable OOXML contents."""
    path = Path(path)
    with zipfile.ZipFile(path) as archive:
        part_names = archive.namelist()
        raw_parts: Dict[str, str] = {}
        for part_name in part_names:
            data = archive.read(part_name)
            try:
                raw_parts[part_name] = data.decode("utf-8")
            except UnicodeDecodeError:
                raw_parts[part_name] = data.decode("utf-8", errors="replace")

    shared_strings = _parse_shared_strings(raw_parts)

    workbook_root = ET.fromstring(raw_parts["xl/workbook.xml"])
    relationships = _read_relationships(
        raw_parts, "xl/_rels/workbook.xml.rels"
    )

    defined_names: List[DefinedName] = []
    defined_names_el = workbook_root.find(main_tag("definedNames"))
    if defined_names_el is not None:
        for element in defined_names_el.findall(main_tag("definedName")):
            local_sheet_id = element.attrib.get("localSheetId")
            defined_names.append(
                DefinedName(
                    name=element.attrib["name"],
                    value="".join(element.itertext()),
                    local_sheet_id=(
                        int(local_sheet_id) if local_sheet_id is not None else None
                    ),
                    hidden=element.attrib.get("hidden") == "1",
                )
            )

    sheets: Dict[str, SheetParts] = {}
    sheets_el = workbook_root.find(main_tag("sheets"))
    if sheets_el is not None:
        for sheet_el in sheets_el.findall(main_tag("sheet")):
            sheet_name = sheet_el.attrib["name"]
            relationship_id = sheet_el.attrib[f"{{{OFFICE_REL_NS}}}id"]
            fallback_part = f"xl/worksheets/sheet{len(sheets) + 1}.xml"
            part = relationships.get(relationship_id, fallback_part)
            sheets[sheet_name] = _parse_sheet(
                raw_parts, part, sheet_name, shared_strings
            )

    return Package(
        path=path,
        part_names=part_names,
        defined_names=defined_names,
        shared_strings=shared_strings,
        sheets=sheets,
        raw_parts=raw_parts,
    )


def split_sheet_reference(reference: str) -> Tuple[Optional[str], str]:
    """Split ``'Sheet Name'!$A$1`` / ``Sheet!$1:$2`` into (sheet, range)."""
    match = SHEET_REF_RE.match(reference)
    if not match:
        return None, reference.strip()
    sheet = match.group(1) or match.group(2)
    if sheet is not None:
        sheet = sheet.replace("''", "'")
    return sheet, match.group(3)


def referenced_excel_rows(range_part: str) -> List[int]:
    """Return the 1-based rows referenced by a row/cell range fragment."""
    range_part = range_part.strip()
    match = REF_ROW_RANGE_RE.match(range_part)
    if match:
        return list(range(int(match.group(1)), int(match.group(2)) + 1))
    match = REF_CELL_RANGE_RE.match(range_part)
    if match:
        return [int(match.group(2)), int(match.group(4))]
    match = REF_CELL_RE.match(range_part)
    if match:
        return [int(match.group(2))]
    return []


def print_title_rows(defined_value: str) -> List[int]:
    """Resolve a ``_xlnm.Print_Titles`` value to the repeated row numbers."""
    _, range_part = split_sheet_reference(defined_value)
    rows: List[int] = []
    for fragment in range_part.split(","):
        fragment = fragment.strip()
        # Column-only repeats look like ``$A:$B`` and carry no row numbers.
        if re.match(r"^\$?[A-Z]{1,3}:\$?[A-Z]{1,3}$", fragment):
            continue
        rows.extend(referenced_excel_rows(fragment))
    return sorted(set(rows))
