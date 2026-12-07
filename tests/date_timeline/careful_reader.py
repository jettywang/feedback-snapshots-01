"""Careful date reader built on the real xlrd read path.

Every fact here comes from an opened workbook: the cell's raw value, its xlrd
cell type, the XF index, the number-format category that xlrd inferred from
the format string, and the workbook's own ``datemode``. Conversion only
happens for cells whose format category is a date, and it always uses the
owning workbook's epoch. The independent :mod:`time_model` has the final say
on whether a converted serial is a real calendar date, so library quirks
(such as silently mapping the fictional 1900 leap day) are recorded as
blocked evidence instead of entering the business timeline.
"""

import xlrd
from xlrd import xldate
from xlrd.formatting import FDT, FGE, FNU, FTX, FUN

from .time_model import datetime_from_serial, is_time_only

FORMAT_CATEGORY = {
    FUN: "unknown",
    FDT: "date",
    FNU: "number",
    FGE: "general",
    FTX: "text",
}

# Confidence levels recorded on each piece of evidence.
CONFIRMED = "confirmed"            # date format + model-valid calendar date
TIME_ONLY = "time_only"            # date format, serial in [0, 1): clock only
BLOCKED = "blocked"                # date format but no valid calendar date
EXCLUDED_METRIC = "excluded_metric"  # plain numeric cell, never a date


def cell_ref(column, row_index):
    return "%s%d" % (column, row_index + 1)


def read_workbook(path, file_name):
    """Open ``path`` with xlrd and return one evidence record per cell."""
    book = xlrd.open_workbook(path, formatting_info=True)
    sheet = book.sheet_by_index(0)
    records = []
    for row_index in range(sheet.nrows):
        for col_index in range(sheet.ncols):
            column = chr(ord("A") + col_index)
            ref = cell_ref(column, row_index)
            xf_index = sheet.cell_xf_index(row_index, col_index)
            xf = book.xf_list[xf_index]
            fmt = book.format_map[xf.format_key]
            ctype = sheet.cell_type(row_index, col_index)
            value = sheet.cell_value(row_index, col_index)
            record = {
                "workbook": file_name,
                "cell": ref,
                "row_index": row_index,
                "column": column,
                "raw_value": value,
                "xlrd_ctype": ctype,
                "xf_index": xf_index,
                "format_key": fmt.format_key,
                "format_str": fmt.format_str,
                "format_category": FORMAT_CATEGORY.get(fmt.type, "unknown"),
                "datemode": book.datemode,
            }
            record.update(_classify(record))
            records.append(record)
    return book.datemode, records


def _classify(record):
    """Attach confidence, conversion outputs and any blocking error."""
    result = {
        "confidence": None,
        "xlrd_datetime": None,
        "xlrd_error": None,
        "model_datetime": None,
        "model_error": None,
    }
    if record["format_category"] != FORMAT_CATEGORY[FDT]:
        result["confidence"] = EXCLUDED_METRIC
        return result

    serial = record["raw_value"]
    time_only = is_time_only(serial)
    if time_only:
        result["confidence"] = TIME_ONLY

    try:
        result["xlrd_datetime"] = xldate.xldate_as_datetime(
            serial, record["datemode"]
        )
    except xldate.XLDateError as exc:  # pragma: no cover - libs vary here
        result["xlrd_error"] = type(exc).__name__

    try:
        result["model_datetime"] = datetime_from_serial(
            serial, record["datemode"]
        )
    except ValueError as exc:
        result["model_error"] = str(exc)

    if result["model_datetime"] is None:
        result["confidence"] = BLOCKED
    elif result["confidence"] is None:
        result["confidence"] = CONFIRMED
    return result


def sortable_dates(records):
    """Only fully confirmed calendar dates enter the business timeline."""
    dated = [r for r in records if r["confidence"] == CONFIRMED]
    return sorted(dated, key=lambda r: r["model_datetime"])
