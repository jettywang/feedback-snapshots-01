"""Build the dated evidence table and the independent sort expectation.

The evidence table is produced from the real xlrd read path; the expected
calendar moment for each date cell is produced independently by
:mod:`tests.date_timeline.time_model`. The outputs are committed under
``evidence/`` and cross-checked again by the pytest regression.
"""

import csv
import io
import json
import os

from .careful_reader import CONFIRMED, read_workbook
from .scenario import SCENARIO_ROWS, WORKBOOKS
from .time_model import DATEMODE_1900, datetime_from_serial, is_time_only

HERE = os.path.dirname(os.path.abspath(__file__))
EVIDENCE_DIR = os.path.join(HERE, "evidence")
FIXTURE_DIR = os.path.join(HERE, "fixtures")

ROW_BY_INDEX = {index: row for index, row in enumerate(SCENARIO_ROWS)}


def fixture_path(file_name):
    return os.path.join(FIXTURE_DIR, file_name)


def independent_expectation(raw_value, datemode):
    """What the datetime model says, independent of any xlrd conversion."""
    expectation = {
        "model_datetime": None,
        "model_status": None,
        "model_error": None,
    }
    if is_time_only(raw_value):
        expectation["model_status"] = "time_only"
    if datemode == DATEMODE_1900 and int(raw_value) == 60:
        expectation["model_status"] = "fictional_leap_day"
    elif raw_value < 0 and datemode != DATEMODE_1900:
        expectation["model_status"] = "pre_1904"
    try:
        moment = datetime_from_serial(raw_value, datemode)
    except ValueError as exc:
        expectation["model_error"] = str(exc)
        if expectation["model_status"] is None:
            expectation["model_status"] = "uninterpretable"
        return expectation
    expectation["model_datetime"] = moment
    if expectation["model_status"] is None:
        expectation["model_status"] = "calendar_date"
    return expectation


def collect_evidence():
    table = []
    for file_name, datemode, _metric_col, _date_col, _formula_col in WORKBOOKS:
        _book_datemode, records = read_workbook(
            fixture_path(file_name), file_name
        )
        for record in records:
            row_id, label, serial, canonical_1904, kind = ROW_BY_INDEX[
                record["row_index"]
            ]
            expectation = independent_expectation(serial, datemode)
            table.append({
                "workbook": file_name,
                "datemode": datemode,
                "cell": record["cell"],
                "row_id": row_id,
                "row_label": label,
                "raw_value": serial,
                "xlrd_ctype": record["xlrd_ctype"],
                "xf_index": record["xf_index"],
                "format_key": record["format_key"],
                "format_str": record["format_str"],
                "format_category": record["format_category"],
                "confidence": record["confidence"],
                "xlrd_datetime": record["xlrd_datetime"],
                "xlrd_error": record["xlrd_error"],
                "model_status": expectation["model_status"],
                "model_datetime": expectation["model_datetime"],
                "model_error": expectation["model_error"],
                "canonical_1904_datetime": canonical_1904,
                "boundary_kind": kind,
            })
    return table


def build_sort_expectation(table):
    """Expected timeline: confirmed calendar dates only, in model order."""
    expected = []
    for row in table:
        if row["confidence"] != CONFIRMED:
            continue
        expected.append({
            "workbook": row["workbook"],
            "cell": row["cell"],
            "row_id": row["row_id"],
            "raw_value": row["raw_value"],
            "datetime": row["model_datetime"],
        })
    expected.sort(key=lambda item: item["datetime"])
    return expected


def _stringify(value):
    return value.isoformat(" ") if hasattr(value, "isoformat") else value


def write_outputs(table, expected):
    if not os.path.isdir(EVIDENCE_DIR):
        os.makedirs(EVIDENCE_DIR)
    json_path = os.path.join(EVIDENCE_DIR, "date_evidence.json")
    csv_path = os.path.join(EVIDENCE_DIR, "date_evidence.csv")
    sort_path = os.path.join(EVIDENCE_DIR, "expected_timeline.json")

    with open(json_path, "w") as handle:
        json.dump(
            [{k: _stringify(v) for k, v in row.items()} for row in table],
            handle, indent=2, sort_keys=True
        )
        handle.write("\n")

    fieldnames = [
        "workbook", "datemode", "cell", "row_id", "raw_value",
        "xlrd_ctype", "xf_index", "format_key", "format_category",
        "format_str", "confidence", "xlrd_datetime", "xlrd_error",
        "model_status", "model_datetime", "model_error",
        "canonical_1904_datetime", "boundary_kind", "row_label",
    ]
    with io.open(csv_path, "w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for row in table:
            writer.writerow(
                {key: _stringify(row.get(key)) for key in fieldnames}
            )

    with open(sort_path, "w") as handle:
        json.dump(
            [{k: _stringify(v) for k, v in row.items()} for row in expected],
            handle, indent=2, sort_keys=True
        )
        handle.write("\n")
    return json_path, csv_path, sort_path


def generate():
    table = collect_evidence()
    expected = build_sort_expectation(table)
    return write_outputs(table, expected)


if __name__ == "__main__":
    for path in generate():
        print("wrote", path)
