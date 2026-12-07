"""Build reproducible samples for the defined-name scope contract.

The samples are deliberately small. They exist to make the XML-level
identity of a defined name auditable, not to exercise cell formatting.
"""
from __future__ import annotations

import re
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import xlsxwriter

# Pinning document properties makes the ZIP payload byte-reproducible.
# Without it, XlsxWriter stamps docProps/core.xml with datetime.now().
FIXED_TIME = datetime(2026, 12, 1, 0, 0, 0, tzinfo=timezone.utc)

SHEETS = ("Operations", "Experiments", "Reference")
DEFAULT_ORDER = SHEETS
REORDERED = ("Reference", "Operations", "Experiments")

RANGES = {
    "Operations": "Operations!$A$2:$C$24",
    "Experiments": "Experiments!$A$2:$C$40",
    "Reference": "Reference!$A$2:$C$12",
}


def build(path: Path, order=DEFAULT_ORDER, extra_sheets=()) -> None:
    """Write one workbook with a local name on two sheets and a global name.

    The local names are registered with the *public* API after every sheet
    has been added, which is the only safe ordering in XlsxWriter:
    define_name("Sheet!name", ...) resolves the sheet index when called.

    ``extra_sheets`` are added after the named sheets. They deliberately have
    no dedicated local name, so the global definition is their only binding.
    """
    workbook = xlsxwriter.Workbook(str(path))
    workbook.set_properties(
        {"created": FIXED_TIME, "modified": FIXED_TIME, "title": "scope-contract"}
    )

    worksheets = {}
    for name in tuple(order) + tuple(extra_sheets):
        worksheets[name] = workbook.add_worksheet(name)

    # Global fallback: no sheet prefix, valid for any worksheet.
    workbook.define_name("DataClass", "=" + RANGES["Reference"])

    # Same local name on the two ordinary worksheets.
    for name in ("Operations", "Experiments"):
        workbook.define_name(name + "!DataClass", "=" + RANGES[name])

    workbook.close()


def build_mutated(path: Path) -> None:
    """Negative control: reorder sheets *after* registering local names.

    xlsxwriter has no public reorder API. This intentionally touches
    internals to demonstrate that localSheetId is a snapshot of registration
    time, not a live lookup. A production integration must not do this.
    """
    workbook = xlsxwriter.Workbook(str(path))
    workbook.set_properties(
        {"created": FIXED_TIME, "modified": FIXED_TIME, "title": "scope-mutated"}
    )
    worksheets = {name: workbook.add_worksheet(name) for name in SHEETS}
    for name in SHEETS:
        target = "Reference" if name == "Reference" else name
        workbook.define_name(name + "!DataClass", "=" + RANGES[target])
    workbook.worksheets_objs[:] = [
        worksheets["Experiments"],
        worksheets["Reference"],
        worksheets["Operations"],
    ]
    workbook.close()


def reorder_sheet_list(source: Path, target: Path, order) -> None:
    """Rewrite <sheets> order without touching <definedNames>.

    This models a post-processing tool that moves worksheets in an existing
    package. Every other part is copied byte for byte, so any changed name
    scope comes only from the reordered sheet list.

    Attributes stay glued to their <sheet> element; only positional
    localSheetId values go stale.
    """
    with zipfile.ZipFile(source) as zin:
        entries = [(info, zin.read(info.filename)) for info in zin.infolist()]

    sheet_re = re.compile(r'<sheet\b[^>]*/>')
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as zout:
        for info, data in entries:
            if info.filename == "xl/workbook.xml":
                text = data.decode("utf-8")
                block = re.search(r"<sheets>.*?</sheets>", text, re.S)
                if not block:
                    raise ValueError("no <sheets> block in workbook.xml")
                tags = sheet_re.findall(block.group(0))
                by_name = {}
                for tag in tags:
                    name = re.search(r'name="([^"]*)"', tag).group(1)
                    by_name[name] = tag
                rebuilt = (
                    "<sheets>" + "".join(by_name[name] for name in order) + "</sheets>"
                )
                data = text.replace(block.group(0), rebuilt).encode("utf-8")
            new_info = zipfile.ZipInfo(info.filename, info.date_time)
            new_info.compress_type = zipfile.ZIP_DEFLATED
            zout.writestr(new_info, data)


def main(argv=None) -> int:
    out_dir = Path((argv or sys.argv)[1]) if (argv or sys.argv)[1:] else Path(".")
    out_dir.mkdir(parents=True, exist_ok=True)
    build(out_dir / "scope_default.xlsx")
    build(out_dir / "scope_reordered.xlsx", REORDERED)
    build(out_dir / "scope_added_sheet.xlsx", DEFAULT_ORDER, extra_sheets=("Archive",))
    build_mutated(out_dir / "scope_mutated.xlsx")
    reorder_sheet_list(
        out_dir / "scope_default.xlsx",
        out_dir / "scope_sheetlist_reordered.xlsx",
        REORDERED,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
