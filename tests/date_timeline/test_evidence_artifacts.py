"""Committed evidence artifacts must match a fresh xlrd read."""

import csv
import json
import os

from .generate_evidence import (
    EVIDENCE_DIR,
    build_sort_expectation,
    collect_evidence,
)

HERE = os.path.dirname(os.path.abspath(__file__))


def test_committed_json_matches_fresh_evidence():
    fresh = collect_evidence()
    with open(os.path.join(EVIDENCE_DIR, "date_evidence.json")) as handle:
        committed = json.load(handle)

    def normalise(rows):
        return sorted(
            (
                row["workbook"], row["cell"], row["confidence"],
                str(row["raw_value"]), row["format_category"],
                str(row["xlrd_datetime"]), str(row["model_datetime"]),
            )
            for row in rows
        )

    def stringify_rows(rows):
        out = []
        for row in rows:
            out.append((
                row["workbook"], row["cell"], row["confidence"],
                str(row["raw_value"]), row["format_category"],
                str(row["xlrd_datetime"]), str(row["model_datetime"]),
            ))
        return sorted(out)

    assert stringify_rows(fresh) == normalise(committed)


def test_committed_timeline_matches_fresh_sort():
    fresh = build_sort_expectation(collect_evidence())
    with open(os.path.join(EVIDENCE_DIR, "expected_timeline.json")) as handle:
        committed = json.load(handle)
    fresh_json = [
        {key: (value.isoformat(" ") if hasattr(value, "isoformat") else value)
         for key, value in row.items()}
        for row in fresh
    ]
    assert fresh_json == committed


def test_csv_and_json_cover_the_same_cells():
    with open(os.path.join(EVIDENCE_DIR, "date_evidence.json")) as handle:
        json_rows = json.load(handle)
    with open(os.path.join(EVIDENCE_DIR, "date_evidence.csv")) as handle:
        csv_rows = list(csv.DictReader(handle))
    json_keys = {(r["workbook"], r["cell"]) for r in json_rows}
    csv_keys = {(r["workbook"], r["cell"]) for r in csv_rows}
    assert json_keys == csv_keys
    assert len(json_keys) == 36
