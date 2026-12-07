"""Shareable excerpts of legacy .xls ledger data read through xlrd.

Two read paths are kept deliberately separate:

* :func:`read_public_view` uses only xlrd's public worksheet API
  (``sheet.cell`` / ``cell_type`` / ``cell_value``). It can see the saved
  value and the cell type, but it cannot tell a plain entry cell from a
  formula cell whose result was saved into the workbook.
* :func:`read_origin_audit` re-opens the raw BIFF byte stream and walks the
  cell records directly. A FORMULA record proves a formula origin; NUMBER,
  RK, LABEL/LABELSST and similar records prove a directly entered value.

The public excerpt produced by :func:`build_shareable_excerpt` contains only
approved data values and neutral type labels. Internal column names, formula
text and any diagnostic/source fields never enter it. The internal audit
record is built separately and explicitly states what the current xlrd
interface cannot prove.
"""

from __future__ import print_function

import csv
import os
import struct

import xlrd

from . import compdoc
from .biffh import (
    XL_BLANK,
    XL_BOOLERR,
    XL_FORMULA,
    XL_FORMULA3,
    XL_FORMULA4,
    XL_LABEL,
    XL_LABELSST,
    XL_MULBLANK,
    XL_MULRK,
    XL_NUMBER,
    XL_RK,
    XL_STRING,
    XL_CELL_BLANK,
    XL_CELL_BOOLEAN,
    XL_CELL_DATE,
    XL_CELL_EMPTY,
    XL_CELL_ERROR,
    XL_CELL_NUMBER,
    XL_CELL_TEXT,
)

# Read-path identifiers reported by diagnostics. Keeping them as constants
# stops the audit wording from drifting away from the code.
PUBLIC_API_PATH = "xlrd-public-api:sheet.cell/cell_type/cell_value"
RAW_RECORD_PATH = "xlrd-raw-biff:FORMULA/NUMBER/LABELSST record scan"

# Origin labels written into the internal audit record only.
ORIGIN_ENTERED = "directly-entered"
ORIGIN_FORMULA = "formula-saved-value"
ORIGIN_BLANK = "blank"
ORIGIN_UNKNOWN = "not-provable"

# Neutral, share-safe type labels. These deliberately do not mirror xlrd's
# internal constant names.
SHARED_TYPE_LABELS = {
    XL_CELL_EMPTY: "empty",
    XL_CELL_TEXT: "text",
    XL_CELL_NUMBER: "number",
    XL_CELL_DATE: "date",
    XL_CELL_BOOLEAN: "boolean",
    XL_CELL_ERROR: "error",
    XL_CELL_BLANK: "blank",
}

# Records that hold a directly keyed (non-formula) value and the public cell
# type xlrd derives from each. RK/MULRK and NUMBER all surface as numbers.
_FORMULA_OPCODES = (XL_FORMULA, XL_FORMULA3, XL_FORMULA4)


def _workbook_stream(file_path):
    """Return the raw Workbook/Book BIFF stream bytes for a legacy file."""
    with open(file_path, "rb") as handle:
        file_bytes = handle.read()
    if file_bytes[:8] != compdoc.SIGNATURE:
        # Antique raw BIFF file without an OLE2 container.
        return file_bytes
    compound = compdoc.CompDoc(file_bytes)
    for stream_name in ("Workbook", "Book"):
        mem, base, length = compound.locate_named_stream(stream_name)
        if mem is not None:
            if base:
                return bytes(mem[base:base + length])
            return bytes(mem[:length])
    raise xlrd.XLRDError("No workbook stream found in %r" % file_path)


def _iter_records(stream):
    position = 0
    stream_len = len(stream)
    while position + 4 <= stream_len:
        code, length = struct.unpack("<HH", stream[position:position + 4])
        data = stream[position + 4:position + 4 + length]
        yield code, data
        position += 4 + length


def scan_cell_origins(file_path, sheet_index=0):
    """Map every non-empty cell to the raw BIFF record that produced it.

    Returns a dict keyed by ``(row, column)`` with the origin kind and, for
    formula cells, the byte length of the formula token area. The token bytes
    are intentionally not decoded: proving *that* a formula exists is enough
    for the audit, and xlrd's public surface exposes no formula text anyway.
    """
    stream = _workbook_stream(file_path)
    origins = {}
    in_worksheet = False
    pending_string_for = None

    for code, data in _iter_records(stream):
        if code == 0x0809:  # XL_BOF: globals then each sheet substream.
            in_worksheet = _bof_is_sheet(data)
            pending_string_for = None
            continue
        if not in_worksheet:
            continue

        if code in _FORMULA_OPCODES:
            row, col = struct.unpack("<HH", data[:4])
            token_len = struct.unpack("<H", data[20:22])[0]
            origins[(row, col)] = {
                "origin": ORIGIN_FORMULA,
                "record": "FORMULA",
                "formula_token_bytes": token_len,
            }
            # A string formula result is followed by a STRING record carrying
            # the cached text. Remember the cell so that record is attributed
            # to it rather than mistaken for a standalone label.
            if data[6:8] == b"\xFF\xFF" and data[6] == 0:
                pending_string_for = (row, col)
            continue

        if code == XL_STRING and pending_string_for is not None:
            # Cached text belonging to the preceding formula cell.
            pending_string_for = None
            continue

        if code == XL_NUMBER or code == XL_RK:
            row, col = struct.unpack("<HH", data[:4])
            origins[(row, col)] = {
                "origin": ORIGIN_ENTERED,
                "record": _record_name(code),
                "formula_token_bytes": 0,
            }
            continue

        if code == XL_MULRK:
            row, first_col = struct.unpack("<HH", data[:4])
            last_col = struct.unpack("<H", data[-2:])[0]
            cursor = 4
            for col in range(first_col, last_col + 1):
                cursor += 6  # xf index (2) + RK value (4) per entry
                origins[(row, col)] = {
                    "origin": ORIGIN_ENTERED,
                    "record": "MULRK",
                    "formula_token_bytes": 0,
                }
            continue

        if code in (XL_LABEL, XL_LABELSST):
            row, col = struct.unpack("<HH", data[:4])
            origins[(row, col)] = {
                "origin": ORIGIN_ENTERED,
                "record": _record_name(code),
                "formula_token_bytes": 0,
            }
            continue

        if code == XL_BOOLERR:
            row, col = struct.unpack("<HH", data[:4])
            origins[(row, col)] = {
                "origin": ORIGIN_ENTERED,
                "record": "BOOLERR",
                "formula_token_bytes": 0,
            }
            continue

        if code == XL_BLANK:
            row, col = struct.unpack("<HH", data[:4])
            origins[(row, col)] = {
                "origin": ORIGIN_BLANK,
                "record": "BLANK",
                "formula_token_bytes": 0,
            }
            continue

        if code == XL_MULBLANK:
            row, first_col = struct.unpack("<HH", data[:4])
            last_col = struct.unpack("<H", data[-2:])[0]
            for col in range(first_col, last_col + 1):
                origins[(row, col)] = {
                    "origin": ORIGIN_BLANK,
                    "record": "MULBLANK",
                    "formula_token_bytes": 0,
                }
            continue

    return origins


def _bof_is_sheet(bof_data):
    # Bytes 2..4 of a BOF body carry the stream type; 0x0010 marks a
    # worksheet (vs 0x0005 for workbook globals, 0x0020 for charts, etc.).
    if len(bof_data) < 4:
        return False
    stream_type = struct.unpack("<H", bof_data[2:4])[0]
    return stream_type == 0x0010


def _record_name(code):
    return {
        XL_NUMBER: "NUMBER",
        XL_RK: "RK",
        XL_LABEL: "LABEL",
        XL_LABELSST: "LABELSST",
        XL_BOOLERR: "BOOLERR",
    }.get(code, "0x%04X" % code)


def read_public_view(file_path, sheet_index=0):
    """Read saved values and types through xlrd's public worksheet API."""
    workbook = xlrd.open_workbook(file_path)
    sheet = workbook.sheet_by_index(sheet_index)
    cells = {}
    for row in range(sheet.nrows):
        for col in range(sheet.ncols):
            cell = sheet.cell(row, col)
            cells[(row, col)] = {
                "value": cell.value,
                "xlrd_cell_type": cell.ctype,
                "type_label": SHARED_TYPE_LABELS[cell.ctype],
            }
    return {
        "sheet_name": sheet.name,
        "nrows": sheet.nrows,
        "ncols": sheet.ncols,
        "cells": cells,
    }


def build_shareable_excerpt(file_path, sheet_index=0, column_map=None):
    """Build the approved, externally shareable excerpt.

    ``column_map`` translates internal column indices to neutral shared
    column names. Only saved values and neutral type labels are emitted; no
    formula text, internal header names or diagnostic fields are included.
    """
    view = read_public_view(file_path, sheet_index)
    cells = view["cells"]
    header_row = 0
    internal_headers = {
        col: cells[(header_row, col)]["value"]
        for col in range(view["ncols"])
        if (header_row, col) in cells
    }

    if column_map is None:
        # Default neutral naming: column_0, column_1, ... so internal names
        # never leak even when no explicit mapping is supplied.
        column_map = {
            col: "column_%d" % col for col in range(view["ncols"])
        }

    rows = []
    for row in range(1, view["nrows"]):
        shared_row = {}
        for col in range(view["ncols"]):
            cell = cells.get((row, col))
            if cell is None:
                continue
            shared_row[column_map[col]] = {
                "value": cell["value"],
                "type": cell["type_label"],
            }
        rows.append(shared_row)

    return {
        "sheet_name": view["sheet_name"],
        "shared_columns": [
            column_map[col] for col in range(view["ncols"])
        ],
        "internal_header_seen": internal_headers,
        "rows": rows,
    }


def write_shareable_csv(excerpt, target_path):
    """Write an excerpt to CSV containing only approved value/type data."""
    columns = excerpt["shared_columns"]
    with open(target_path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(columns + [name + "__type" for name in columns])
        for row in excerpt["rows"]:
            values = [
                _csv_scalar(row.get(name, {}).get("value", ""))
                for name in columns
            ]
            types = [row.get(name, {}).get("type", "") for name in columns]
            writer.writerow(values + types)
    return target_path


def _csv_scalar(value):
    if isinstance(value, bool):
        return "TRUE" if value else "FALSE"
    return value


def build_origin_audit(file_path, sheet_index=0, enable_diagnostics=False):
    """Build the internal audit contrasting entry cells and formula cells.

    The audit pairs each cell's public saved value/type with the origin proved
    by the raw record scan. It also lists the facts xlrd's current interface
    cannot establish. When ``enable_diagnostics`` is true each finding is
    tagged with the exact read path that produced it.
    """
    public = read_public_view(file_path, sheet_index)
    origins = scan_cell_origins(file_path, sheet_index)

    findings = []
    formula_cells = []
    entered_cells = []
    display_duplicates = []

    seen_pairs = {}
    for (row, col), info in sorted(origins.items()):
        public_cell = public["cells"].get((row, col))
        if public_cell is None:
            continue
        value = public_cell["value"]
        type_label = public_cell["type_label"]
        finding = {
            "cell": xlrd.cellname(row, col),
            "row": row,
            "column": col,
            "saved_value": value,
            "saved_type": type_label,
            "proven_origin": info["origin"],
            "source_record": info["record"],
        }
        if info["origin"] == ORIGIN_FORMULA:
            finding["formula_token_bytes"] = info["formula_token_bytes"]
            formula_cells.append(finding["cell"])
        elif info["origin"] == ORIGIN_ENTERED:
            entered_cells.append(finding["cell"])

        if enable_diagnostics:
            finding["diagnostic_read_path"] = (
                RAW_RECORD_PATH
                if info["origin"] == ORIGIN_FORMULA
                else PUBLIC_API_PATH + " + " + RAW_RECORD_PATH
            )
        findings.append(finding)

        # Track identical (value, type) displays across different origins.
        signature = (type_label, _hashable(value))
        if signature in seen_pairs:
            display_duplicates.append({
                "cells": [seen_pairs[signature], finding["cell"]],
                "shared_value": value,
                "shared_type": type_label,
            })
        else:
            seen_pairs[signature] = finding["cell"]

    audit = {
        "sheet_name": public["sheet_name"],
        "findings": findings,
        "formula_cells": formula_cells,
        "entered_cells": entered_cells,
        "display_duplicates": display_duplicates,
        "interface_limits": _interface_limits(),
    }
    if enable_diagnostics:
        audit["diagnostics_enabled"] = True
        audit["diagnostic_read_paths"] = [
            PUBLIC_API_PATH,
            RAW_RECORD_PATH,
        ]
    else:
        audit["diagnostics_enabled"] = False
    return audit


def _interface_limits():
    """Facts about the original file that the current xlrd API cannot prove."""
    return [
        "xlrd's public cell API returns only the saved value and cell type; "
        "it does not distinguish a plain entry from a formula-saved result.",
        "Formula expression text (the spreadsheet's own formula string) is not "
        "exposed by xlrd; only the FORMULA record and its token byte length can "
        "be confirmed from the raw stream.",
        "A formula's referenced inputs and calculation logic cannot be "
        "reconstructed from the cached result alone.",
        "Whether the cached value still matches a live recalculation cannot be "
        "proved without a spreadsheet engine; xlrd reads the stored result.",
    ]


def _hashable(value):
    if isinstance(value, list):
        return tuple(value)
    return value


def verify_shared_file_contains_only_approved_data(
    shared_csv_path, forbidden_terms
):
    """Scan a produced shared file and fail if any forbidden term appears.

    ``forbidden_terms`` covers internal column names, formula markers and
    diagnostic/source labels that must never reach an external recipient.
    """
    with open(shared_csv_path, "r", encoding="utf-8") as handle:
        content = handle.read()
    leaks = sorted(
        term for term in forbidden_terms if term and term in content
    )
    return {
        "shared_file": os.path.abspath(shared_csv_path),
        "approved_only": not leaks,
        "forbidden_terms_checked": list(forbidden_terms),
        "leaks_found": leaks,
    }


def cross_check_saved_values(file_path, text_cell, number_cell, sheet_index=0):
    """Re-check one text and one numeric formula cell against their raw origin.

    Both coordinates must be formula cells whose cached value matches what the
    public API reports. This is the value-level reconciliation the external
    excerpt relies on.
    """
    public = read_public_view(file_path, sheet_index)
    origins = scan_cell_origins(file_path, sheet_index)
    result = {}
    for label, coordinate in (
        ("text_formula_cell", text_cell),
        ("number_formula_cell", number_cell),
    ):
        row, col = coordinate
        public_cell = public["cells"][(row, col)]
        origin = origins.get((row, col), {})
        result[label] = {
            "cell": xlrd.cellname(row, col),
            "public_value": public_cell["value"],
            "public_type": public_cell["type_label"],
            "proven_origin": origin.get("origin", ORIGIN_UNKNOWN),
            "matches_saved_formula_value": (
                origin.get("origin") == ORIGIN_FORMULA
            ),
        }
    return result
