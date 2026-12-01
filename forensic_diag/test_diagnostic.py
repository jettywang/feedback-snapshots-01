"""Invariant tests for the minimal forensic table-extraction diagnostic.

Run from the repository root:

    .venv/bin/python -m pytest forensic_diag/test_diagnostic.py -o addopts='' -q

The tests regenerate the fixture into a tmp directory and run the full
diagnostic pipeline there, so they are hermetic and do not touch the
committed ``fixture/`` / ``out/`` artifacts.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import diagnose  # noqa: E402
import make_fixture  # noqa: E402


@pytest.fixture(scope="module")
def pipeline(tmp_path_factory):
    work = tmp_path_factory.mktemp("forensic_diag")
    fixture_dir = work / "fixture"
    out_dir = work / "out"
    manifest = make_fixture.build_all(fixture_dir)
    report = diagnose.run_diagnostic(fixture_dir, out_dir)
    return manifest, report, fixture_dir, out_dir


def test_fixture_files_and_rotation(pipeline):
    manifest, report, fixture_dir, _ = pipeline
    assert (fixture_dir / "rotated_repeated_headers.pdf").exists()
    assert (fixture_dir / "rotated_repeated_headers_crop.pdf").exists()
    assert manifest["rotation_degrees"] == 90
    assert len(manifest["drawn_lines"]) == 14
    for key in ["full::lines", "crop_mem::lines", "crop_file::lines"]:
        run = report["runs"][key]
        assert run["rotation"] == 90
        assert run["object_counts"]["lines"] == 14


def test_lines_method_recovers_exact_grid_in_all_views(pipeline):
    manifest, report, _, _ = pipeline
    expected = manifest["cells"]
    for key in ["full::lines", "crop_mem::lines", "crop_file::lines"]:
        run = report["runs"][key]
        assert run["cell_count"] == 35
        assert len(run["raw_matrix"]) == 7
        assert all(len(row) == 5 for row in run["raw_matrix"])
        assert run["raw_matrix"] == expected


def test_text_method_keeps_all_content_strings_but_adds_blank_rows(pipeline):
    manifest, report, _, _ = pipeline
    expected = manifest["cells"]
    for key in ["full::text", "crop_mem::text", "crop_file::text"]:
        run = report["runs"][key]
        # The raw text-strategy matrix is 13x5 (content rows interleaved with
        # empty bands), but its non-empty rows are exactly the authoritative
        # 7x5 content -- the "same text, different boundaries" phenomenon.
        assert len(run["raw_matrix"]) == 13
        assert diagnose.matrix_content_rows(run["raw_matrix"]) == expected
        for trace in run["selected_traces"]:
            assert trace["string_matches_manifest"]
            assert trace["char_attribution_consistent"]


def test_selected_line_cell_edges_are_object_proven(pipeline):
    _, report, _, _ = pipeline
    for key in ["full::lines", "crop_mem::lines", "crop_file::lines"]:
        for trace in report["runs"][key]["selected_traces"]:
            assert trace["proven_edge_count"] == 4
            assert trace["unproven_edge_count"] == 0
            for side, rec in trace["edges"].items():
                assert rec["status"] == "object_proven", (key, trace["selection"], side)
                assert rec["match"] is not None
                assert rec["match"]["gap_pt"] <= diagnose.EDGE_MATCH_TOL


def test_selected_text_cell_edges_are_flagged_unproven(pipeline):
    _, report, _, _ = pipeline
    for key in ["full::text", "crop_mem::text", "crop_file::text"]:
        run = report["runs"][key]
        assert all(not edge["proven_by_page_object"] for edge in run["edge_audit"])
        for trace in run["selected_traces"]:
            assert trace["unproven_edge_count"] == 4
            for side, rec in trace["edges"].items():
                assert rec["status"] == "text_inferred"
                assert rec["match"] is None


def test_coordinate_mapping_and_second_parser(pipeline):
    _, report, _, _ = pipeline
    coord = report["coordinate_verification"]
    assert coord["matched_pairs"] == 14
    assert coord["crop_line_count"] == 14
    assert coord["all_within_tol"]
    assert report["pdfium_checks"]["full"]["all_matched"]
    assert report["pdfium_checks"]["crop_file"]["all_matched"]
    for cell in report["pdfium_cell_text"]:
        assert cell["matches_expected_full"]
        assert cell["matches_expected_crop"]


def test_report_artifacts_written(pipeline):
    _, report, _, out_dir = pipeline
    for name in ["report.json", "诊断报告.md", "selected_cell_trace.csv",
                 "edge_provenance.csv", "coordinate_map.png",
                 "overlay_full_lines.png", "overlay_full_text.png",
                 "overlay_cropmem_view.png", "overlay_cropfile_lines.png",
                 "overlay_cropfile_text.png"]:
        assert (out_dir / name).exists(), name
    loaded = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
    assert set(loaded["runs"]) == {
        "full::lines", "full::text", "crop_mem::lines", "crop_mem::text",
        "crop_file::lines", "crop_file::text",
    }


def test_reported_coordinates_map_crop_file_back_to_original(pipeline):
    _, report, _, _ = pipeline
    # A crop_file LINE trace's full-frame cell must equal the authoritative
    # grid cell (offset +(48,102) applied).
    run = report["runs"]["crop_file::lines"]
    for trace in run["selected_traces"]:
        assert trace["method_cell_full"] == trace["authoritative_cell_full"]
    # And the recorded local coordinates are the crop-file native coords.
    trace = next(t for t in run["selected_traces"] if t["selection"]["label"] == "header-row-title")
    assert trace["method_cell_native"] == [12.0, 8.0, 152.0, 48.0]
