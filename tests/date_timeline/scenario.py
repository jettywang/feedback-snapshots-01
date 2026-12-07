"""Specification of the dual-epoch financial review fixtures.

Two workbooks are generated from this single specification:

* ``ledger_1900.xls`` uses the Excel 1900 epoch (``datemode == 0``).
* ``ledger_1904.xls`` uses the Excel 1904 epoch (``datemode == 1``).

For every scenario row the two workbooks hold the *same raw serial*. The
difference in meaning comes from each workbook's own datemode. The metric
and date columns swap position at the same cell index between workbooks, so
a reader that hard-codes "column B is always the date" cannot pass a
cross-workbook regression. The third column holds a FORMULA record whose
cached result is the row serial, exercising the formula-cache read path.
"""

from datetime import datetime

from .time_model import serial_from_datetime

# file name, datemode, metric column, date column, formula-cache column
WORKBOOKS = (
    ("ledger_1900.xls", 0, "B", "A", "C"),
    ("ledger_1904.xls", 1, "A", "B", "C"),
)

SHEET_NAME = "ledger"
METRIC_STYLE = "metric"
DATE_STYLE = "date"
FORMULA_STYLE = "formula_date"

# Column letters actually written, in read order.
COLUMNS = ("A", "B", "C")

# (row id, human label, raw serial shared by both workbooks, canonical moment
#  under the 1904 epoch, kind of boundary being exercised)
SCENARIO_ROWS = (
    (
        "time_only",
        "time-of-day only, no calendar day (serial between 0 and 1)",
        0.5,
        datetime(1904, 1, 1, 12, 0, 0),
        "time_only",
    ),
    (
        "epoch_trap",
        "same raw serial names different calendar days across epochs",
        35064.5,
        datetime(2000, 1, 1, 12, 0, 0),
        "full_datetime",
    ),
    (
        "leap_border",
        "serial 60 is the fictional 1900-02-29, valid 1904-03-01",
        60.0,
        datetime(1904, 3, 1, 0, 0, 0),
        "ambiguous_1900",
    ),
    (
        "pre_epoch",
        "negative serial, interpretable only before the 1904 epoch",
        -1.0,
        datetime(1903, 12, 31, 0, 0, 0),
        "negative_1904",
    ),
    (
        "mid_1980",
        "fractional datetime in the middle of the shared timeline",
        serial_from_datetime(datetime(1980, 6, 15, 9, 30, 0), 1),
        datetime(1980, 6, 15, 9, 30, 0),
        "full_datetime",
    ),
    (
        "modern",
        "fractional datetime near the present day",
        serial_from_datetime(datetime(2021, 11, 30, 23, 59, 59), 1),
        datetime(2021, 11, 30, 23, 59, 59),
        "full_datetime",
    ),
)


def role_for_cell(file_name, column):
    """Return the semantic role of a workbook/column pair."""
    for name, _datemode, metric_col, date_col, formula_col in WORKBOOKS:
        if name == file_name:
            if column == metric_col:
                return METRIC_STYLE
            if column == date_col:
                return DATE_STYLE
            if column == formula_col:
                return FORMULA_STYLE
    raise KeyError((file_name, column))


def workbook_for(file_name):
    for entry in WORKBOOKS:
        if entry[0] == file_name:
            return entry
    raise KeyError(file_name)
