#!/usr/bin/env python
"""Tests for the source-scoped shared export contract (FB-20261202-WORK-58263).

The synthetic PDFs are built in ``tmp_path`` by the same dependency-free
fixture builder used by the end-to-end acceptance script under
``examples/export_contract``.
"""

import contextlib
import csv
import io
import json
import logging
import sys
from pathlib import Path
from typing import Any, Dict, List

import pytest

import pdfplumber
from pdfplumber.cli import main as cli_main
from pdfplumber.export import (
    INTERNAL_CSV_COLUMNS,
    PUBLIC_CSV_COLUMNS,
    column_plan,
    load_processing_report,
    write_contract_export,
)

logging.disable(logging.ERROR)

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
EXAMPLE_DIR = ROOT / "examples" / "export_contract"
sys.path.insert(0, str(EXAMPLE_DIR))

import synthetic_pdf as fixtures  # noqa: E402

SPEC_A = next(spec for spec in fixtures.FIXTURE_SPECS if spec.key == "a")
SPEC_B = next(spec for spec in fixtures.FIXTURE_SPECS if spec.key == "b")
SPEC_CLEAN = next(spec for spec in fixtures.FIXTURE_SPECS if spec.key == "clean")

PUBLIC_SECRETS = list(dict.fromkeys(SPEC_A.secret_strings + SPEC_B.secret_strings))
EXPECTED_INTERNAL_DIFFS = {
    "metadata.Author",
    "pages[0].annotations[0].title",
    "pages[0].annotations[0].contents",
    "pages[1].annotations[0].title",
    "pages[1].annotations[0].contents",
}


def diff_paths(x: Any, y: Any, path: str = "") -> List[str]:
    differences: List[str] = []
    if isinstance(x, dict) and isinstance(y, dict):
        for key in sorted(set(x) | set(y)):
            child = f"{path}.{key}" if path else str(key)
            if key not in x or key not in y:
                differences.append(child)
            else:
                differences.extend(diff_paths(x[key], y[key], child))
    elif isinstance(x, list) and isinstance(y, list):
        for index, (item_x, item_y) in enumerate(zip(x, y)):
            differences.extend(diff_paths(item_x, item_y, f"{path}[{index}]"))
    elif x != y:
        differences.append(path)
    return differences


@pytest.fixture(scope="module")
def fixture_paths(tmp_path_factory: pytest.TempPathFactory) -> Dict[str, Path]:
    directory = tmp_path_factory.mktemp("export-contract")
    paths: Dict[str, Path] = {}
    for spec in fixtures.FIXTURE_SPECS:
        target = directory / spec.filename
        target.write_bytes(fixtures.build_pdf(spec))
        paths[spec.key] = target
    return paths


def test_column_plans_are_format_and_profile_specific() -> None:
    assert column_plan("public", "csv") == [
        "page_number",
        "width",
        "height",
        "rotation",
        "text",
    ]
    assert column_plan("public", "json") == PUBLIC_CSV_COLUMNS
    assert column_plan("internal", "csv") == INTERNAL_CSV_COLUMNS
    assert column_plan("internal", "json") == PUBLIC_CSV_COLUMNS + ["annotations"]
    with pytest.raises(ValueError):
        column_plan("secret", "csv")
    with pytest.raises(ValueError):
        column_plan("public", "xml")


def test_public_csv_restricts_columns_and_keeps_page_numbers(
    fixture_paths: Dict[str, Path],
) -> None:
    with pdfplumber.open(fixture_paths["a"]) as pdf:
        bundle = pdf.shared_export(profile="public", fmt="csv")

    assert bundle.columns == PUBLIC_CSV_COLUMNS
    lines = bundle.csv_text.splitlines()
    assert lines[0] == "page_number,width,height,rotation,text"
    assert "Author" not in lines[0]
    rows = list(csv.DictReader(io.StringIO(bundle.csv_text)))
    assert [row["page_number"] for row in rows] == ["1", "2"]
    assert all(float(row["width"]) == 595.0 for row in rows)
    assert all(float(row["height"]) == 842.0 for row in rows)
    for secret in SPEC_A.secret_strings:
        assert secret not in bundle.csv_text


def test_public_json_identical_across_same_text_documents(
    fixture_paths: Dict[str, Path],
) -> None:
    with pdfplumber.open(fixture_paths["a"]) as pdf_a, pdfplumber.open(
        fixture_paths["b"]
    ) as pdf_b:
        json_a = pdf_a.shared_export(profile="public", fmt="json").render()
        json_b = pdf_b.shared_export(profile="public", fmt="json").render()

    assert json_a == json_b
    doc_a = json.loads(json_a)
    assert set(doc_a) == {
        "contract",
        "profile",
        "format",
        "columns",
        "pages",
        "diagnostics",
    }
    assert "metadata" not in doc_a
    assert all("annotations" not in page for page in doc_a["pages"])
    assert [page["page_number"] for page in doc_a["pages"]] == [1, 2]
    for secret in PUBLIC_SECRETS:
        assert secret not in json_a
        assert secret not in json_b


def test_clean_document_public_surface_matches_annotated_documents(
    fixture_paths: Dict[str, Path],
) -> None:
    with pdfplumber.open(fixture_paths["a"]) as pdf_a, pdfplumber.open(
        fixture_paths["clean"]
    ) as pdf_clean:
        csv_a = pdf_a.shared_export(profile="public", fmt="csv").csv_text
        csv_clean = pdf_clean.shared_export(profile="public", fmt="csv").csv_text
        json_a = json.loads(pdf_a.shared_export(profile="public", fmt="json").render())
        json_clean = json.loads(
            pdf_clean.shared_export(profile="public", fmt="json").render()
        )

    # The tabular public surface has no diagnostics envelope, so it is exact.
    assert csv_a == csv_clean
    # The announcement text + page structure payload is identical; the
    # diagnostics summary may legitimately differ in annotation counts.
    assert json_a["pages"] == json_clean["pages"]
    assert json_clean["diagnostics"]["sources"]["annotations"]["count"] == 0
    assert (
        json_clean["diagnostics"]["sources"]["annotations"]["result"]
        == "no_annotation_material"
    )


def test_internal_json_diff_matches_planted_selection(
    fixture_paths: Dict[str, Path],
) -> None:
    with pdfplumber.open(fixture_paths["a"]) as pdf_a, pdfplumber.open(
        fixture_paths["b"]
    ) as pdf_b:
        doc_a = json.loads(pdf_a.shared_export(profile="internal", fmt="json").render())
        doc_b = json.loads(pdf_b.shared_export(profile="internal", fmt="json").render())

    assert doc_a["metadata"]["Author"] == SPEC_A.author
    assert doc_b["metadata"]["Author"] == SPEC_B.author
    assert [page["text"] for page in doc_a["pages"]] == [
        page["text"] for page in doc_b["pages"]
    ]

    diffs = diff_paths(
        {"metadata": doc_a["metadata"], "pages": doc_a["pages"]},
        {"metadata": doc_b["metadata"], "pages": doc_b["pages"]},
    )
    assert set(diffs) == EXPECTED_INTERNAL_DIFFS

    raw_a = json.dumps(doc_a, ensure_ascii=False)
    raw_b = json.dumps(doc_b, ensure_ascii=False)
    assert "PRIVATE-NOTE-A-77" in raw_a and "PRIVATE-NOTE-B-77" not in raw_a
    assert "PRIVATE-NOTE-B-77" in raw_b and "PRIVATE-NOTE-A-77" not in raw_b
    assert doc_a["diagnostics"]["profile"] == "internal"
    assert doc_a["diagnostics"]["sources"]["annotations"]["count"] == 2


def test_internal_csv_flat_plan_covers_all_sources(
    fixture_paths: Dict[str, Path],
) -> None:
    with pdfplumber.open(fixture_paths["a"]) as pdf:
        bundle = pdf.shared_export(profile="internal", fmt="csv")

    assert bundle.columns == INTERNAL_CSV_COLUMNS
    rows = list(csv.DictReader(io.StringIO(bundle.csv_text)))
    counts: Dict[str, int] = {}
    for row in rows:
        counts[row["record_type"]] = counts.get(row["record_type"], 0) + 1
    assert counts == {"page": 2, "annot": 2, "metadata": 7}

    annotation_rows = [row for row in rows if row["record_type"] == "annot"]
    assert [row["page_number"] for row in annotation_rows] == ["1", "2"]
    assert any(
        "PRIVATE-NOTE-A-77" in (row["annot_contents"] or "") for row in annotation_rows
    )
    author_rows = [
        row
        for row in rows
        if row["record_type"] == "metadata" and row["metadata_key"] == "Author"
    ]
    assert len(author_rows) == 1
    assert author_rows[0]["metadata_value"] == SPEC_A.author


def test_processing_report_records_absent_and_withheld_sources(
    fixture_paths: Dict[str, Path], tmp_path: Path
) -> None:
    clean_report = tmp_path / "clean.public.json.report.json"
    with pdfplumber.open(fixture_paths["clean"]) as pdf:
        bundle = write_contract_export(
            pdf,
            tmp_path / "clean.public.json",
            profile="public",
            fmt="json",
            report_path=clean_report,
        )
    report = load_processing_report(clean_report)
    annotations = report["sources"]["annotations"]
    assert annotations["present"] is False
    assert annotations["count"] == 0
    assert annotations["result"] == "no_annotation_material"
    assert report["empty_sources"] == ["annotations"]
    assert bundle.report["status"] == "completed"
    assert bundle.report == report

    a_report = tmp_path / "a.public.csv.report.json"
    with pdfplumber.open(fixture_paths["a"]) as pdf:
        write_contract_export(
            pdf,
            tmp_path / "a.public.csv",
            profile="public",
            fmt="csv",
            report_path=a_report,
        )
    ledger = load_processing_report(a_report)
    assert ledger["profile"] == "public"
    assert ledger["sources"]["metadata"]["decision"] == "withheld"
    assert ledger["sources"]["annotations"]["decision"] == "withheld"
    assert ledger["sources"]["annotations"]["count"] == 2
    page_locators = ledger["sources"]["annotations"]["pages"]
    assert [(page["page_number"], page["count"]) for page in page_locators] == [
        (1, 1),
        (2, 1),
    ]
    first_item = page_locators[0]["items"][0]
    assert first_item["subtype"] == "Text"
    assert first_item["annot_index"] == 0
    # The ledger keeps locators/decisions but never copies private values.
    ledger_text = json.dumps(ledger, ensure_ascii=False)
    for secret in SPEC_A.secret_strings:
        assert secret not in ledger_text


def test_legacy_extraction_and_serializers_remain_complete(
    fixture_paths: Dict[str, Path],
) -> None:
    with pdfplumber.open(fixture_paths["a"]) as pdf:
        assert pdf.metadata["Author"] == SPEC_A.author
        assert len(pdf.annots) == 2
        legacy_json = json.loads(pdf.to_json())
        assert legacy_json["metadata"]["Author"] == SPEC_A.author
        legacy_csv = pdf.to_csv()

    assert legacy_csv.startswith("object_type,")
    assert "PRIVATE-NOTE-A-77" in legacy_csv
    assert "占位作者·甲" in legacy_csv


def test_cli_profile_route_and_report(
    fixture_paths: Dict[str, Path], tmp_path: Path
) -> None:
    report_path = tmp_path / "cli.report.json"
    stdout = io.StringIO()
    with contextlib.redirect_stdout(stdout):
        cli_main(
            [
                str(fixture_paths["b"]),
                "--profile",
                "public",
                "--format",
                "json",
                "--report",
                str(report_path),
            ]
        )
    document = json.loads(stdout.getvalue())
    assert document["profile"] == "public"
    assert "metadata" not in document
    assert all("annotations" not in page for page in document["pages"])

    report = load_processing_report(report_path)
    assert report["status"] == "completed"
    assert report["source_document"]["name"] == SPEC_B.filename
    assert report["source_document"]["sha256"]


def test_cli_rejects_report_without_profile(
    fixture_paths: Dict[str, Path], tmp_path: Path
) -> None:
    with pytest.raises(SystemExit):
        cli_main(
            [
                str(fixture_paths["a"]),
                "--report",
                str(tmp_path / "x.json"),
            ]
        )
