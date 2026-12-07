"""Evidence table facts and their reconciliation with the independent model."""

import datetime

import pytest
import xlrd
from xlrd.formatting import FDT, FGE

from .careful_reader import (
    BLOCKED,
    CONFIRMED,
    EXCLUDED_METRIC,
    TIME_ONLY,
)
from .scenario import SCENARIO_ROWS, WORKBOOKS
from .time_model import (
    DATEMODE_1900,
    DATEMODE_1904,
    datetime_from_serial,
    serial_from_datetime,
)


def test_evidence_points_to_workbook_value_format_and_confidence(evidence):
    _datemodes, records = evidence
    for key, record in records.items():
        assert record["workbook"] == key[0]
        assert record["cell"] == key[1]
        assert isinstance(record["raw_value"], float)
        assert record["format_category"] in ("date", "general")
        assert record["confidence"] in (
            CONFIRMED, TIME_ONLY, BLOCKED, EXCLUDED_METRIC
        )
        assert isinstance(record["xf_index"], int)
        assert isinstance(record["format_key"], int)
        assert record["format_str"]


def test_plain_measurements_are_never_dates(evidence):
    _datemodes, records = evidence
    for file_name, _datemode, metric_col, _d, _f in WORKBOOKS:
        for row_index in range(len(SCENARIO_ROWS)):
            record = records[(file_name, "%s%d" % (metric_col, row_index + 1))]
            assert record["confidence"] == EXCLUDED_METRIC
            assert record["xlrd_datetime"] is None
            assert record["format_category"] == "general"


@pytest.mark.parametrize("file_name,datemode", [
    ("ledger_1900.xls", DATEMODE_1900),
    ("ledger_1904.xls", DATEMODE_1904),
])
def test_confirmed_cells_agree_with_independent_model(evidence, file_name, datemode):
    _datemodes, records = evidence
    for row_index, (_row_id, _label, serial, _moment, _kind) in enumerate(
        SCENARIO_ROWS
    ):
        for column in ("A", "B", "C"):
            record = records[(file_name, "%s%d" % (column, row_index + 1))]
            if record["confidence"] != CONFIRMED:
                continue
            expected = datetime_from_serial(serial, datemode)
            assert record["model_datetime"] == expected
            assert record["xlrd_datetime"] == expected


def test_time_only_cells_have_no_calendar_day(evidence):
    _datemodes, records = evidence
    for file_name, datemode, _m, date_col, formula_col in WORKBOOKS:
        for column in (date_col, formula_col):
            record = records[(file_name, "%s1" % column)]
            assert record["confidence"] == TIME_ONLY
            assert record["raw_value"] == 0.5
            # The model attaches the serial to the epoch's day zero at noon;
            # the confidence level keeps it out of the calendar timeline.
            epoch = (
                datetime.datetime(1904, 1, 1, 12)
                if datemode == DATEMODE_1904
                else datetime.datetime(1899, 12, 31, 12)
            )
            assert record["model_datetime"] == epoch
            assert record["xlrd_datetime"] is not None  # clock time still read


def test_fictional_1900_leap_day_is_blocked_in_1900_workbook(evidence):
    _datemodes, records = evidence
    for column in ("A", "C"):
        record = records[("ledger_1900.xls", "%s3" % column)]
        assert record["confidence"] == BLOCKED
        assert "fictional" in record["model_error"]
        # Document the xlrd quirk: it maps serial 60 onto 1900-02-28 instead
        # of refusing, which is exactly why the model gate is required.
        assert record["xlrd_datetime"] == datetime.datetime(1900, 2, 28)


def test_same_serial_60_is_a_real_date_in_1904_workbook(evidence):
    _datemodes, records = evidence
    for column in ("B", "C"):
        record = records[("ledger_1904.xls", "%s3" % column)]
        assert record["confidence"] == CONFIRMED
        assert record["model_datetime"] == datetime.datetime(1904, 3, 1)


def test_negative_serial_is_blocked_in_1900_but_means_1903_in_1904(evidence):
    _datemodes, records = evidence
    for column in ("A", "C"):
        blocked = records[("ledger_1900.xls", "%s4" % column)]
        assert blocked["confidence"] == BLOCKED
        assert blocked["model_datetime"] is None
    for column in ("B", "C"):
        valid = records[("ledger_1904.xls", "%s4" % column)]
        assert valid["confidence"] == CONFIRMED
        assert valid["model_datetime"] == datetime.datetime(1903, 12, 31)


def test_epoch_trap_same_raw_value_different_calendar_days(evidence):
    _datemodes, records = evidence
    date_1900 = records[("ledger_1900.xls", "A2")]
    date_1904 = records[("ledger_1904.xls", "B2")]
    assert date_1900["raw_value"] == date_1904["raw_value"] == 35064.5
    assert date_1900["model_datetime"] == datetime.datetime(1995, 12, 31, 12)
    assert date_1904["model_datetime"] == datetime.datetime(2000, 1, 1, 12)
    assert date_1900["model_datetime"] != date_1904["model_datetime"]


def test_model_round_trips_every_scenario_moment():
    for _row_id, _label, serial, canonical, _kind in SCENARIO_ROWS:
        if serial < 0 or serial == 60.0:
            continue
        assert serial_from_datetime(canonical, DATEMODE_1904) == pytest.approx(serial)
        assert datetime_from_serial(serial, DATEMODE_1904) == canonical


def test_format_categories_come_from_xlrd_inference(workbook_paths):
    for file_name, path in workbook_paths.items():
        book = xlrd.open_workbook(path, formatting_info=True)
        sheet = book.sheet_by_index(0)
        for row_index in range(sheet.nrows):
            for col_index in range(sheet.ncols):
                xf = book.xf_list[sheet.cell_xf_index(row_index, col_index)]
                fmt = book.format_map[xf.format_key]
                assert fmt.type in (FDT, FGE)
