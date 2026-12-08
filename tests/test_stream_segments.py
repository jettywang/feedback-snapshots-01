"""Deterministic stream-segment invariance checks.

These tests back the offline command
``./.venv/bin/python scripts/check_stream_segments.py`` and lock the minimal
legal repros for the segment-boundary classes found while building the
check.  Everything is local and deterministic; no network or fixtures.
"""

from __future__ import annotations

import codecs
import json
import subprocess
import sys
from pathlib import Path

import pytest

from . import stream_segment_check as ssc

REPO_ROOT = Path(__file__).resolve().parent.parent


def _cell(tag, text):
    return {"tag": tag, "text": text, "colspan": None, "rowspan": None}


def _paragraph_texts(root):
    return ssc.review_view(root)["paragraphs"]


def test_schedules_are_fixed_complete_and_deterministic():
    for payload in ("<p>\r\n中文</p>", b"<table>\r\n<td>x</td></table>"):
        for schedule in ssc.SCHEDULES:
            cuts_first = schedule.func(payload)
            cuts_second = schedule.func(payload)
            assert cuts_first == cuts_second
            assert cuts_first[-1] == len(payload)
            assert all(0 < cut <= len(payload) for cut in cuts_first)
            assert cuts_first == sorted(cuts_first)
    assert ssc.SCHEDULE_BY_ID["unit"].func("<p>x</p>") == list(range(1, 9))


def test_review_view_extracts_paragraph_caption_and_table_values():
    text = ssc.SAMPLE_COMBINED.replace(ssc._CHARSET, "utf-8")
    root = ssc.HTMLParser().parse(text)
    view = ssc.review_view(root)
    assert any(
        "段落、图题、表格均不得变化" in paragraph for paragraph in view["paragraphs"]
    )
    assert "图 1：综合示意图的标题" in view["figure_captions"]
    assert view["figures"][0]["direct_children"] == ["figcaption", "img"]
    table = view["tables"][0]
    assert table["caption"] == "表 1：综合数据表"
    assert table["rows"] == [
        [_cell("th", "项目"), _cell("th", "值")],
        [_cell("td", "中文项"), _cell("td", "7")],
    ]


def test_crlf_pair_split_with_lone_cr_segment_is_invariant():
    """Minimal legal repro: ``<p>\\r\\n</p>`` with one code point per segment.

    A CR delivered as a one-character segment must still be joined with the
    following LF before CRLF normalization; otherwise the paragraph gains a
    second newline value.
    """
    document = "<p>\r\n</p>"
    schedule = ssc.SCHEDULE_BY_ID["unit"]
    cuts = schedule.func(document)
    assert cuts == [1, 2, 3, 4, 5, 6, 7, 8, 9]

    reference = ssc.HTMLParser().parse(document)
    segmented = ssc.HTMLParser().parse(ssc.SegmentedText(document, cuts))

    assert ssc.canonical_tree(segmented) == ssc.canonical_tree(reference)
    assert _paragraph_texts(reference) == ["\n"]
    assert _paragraph_texts(segmented) == ["\n"]


def test_utf8_bom_tiny_byte_segments_keep_bom_handling_and_tree():
    """Minimal legal repro: UTF-8 BOM + ``<p></p>`` with one byte per segment."""
    payload = codecs.BOM_UTF8 + b"<p></p>"
    cuts = ssc.SCHEDULE_BY_ID["unit"].func(payload)
    assert cuts == list(range(1, len(payload) + 1))

    reference_parser = ssc.HTMLParser()
    reference = reference_parser.parse(payload)
    streamed_parser = ssc.HTMLParser()
    streamed = streamed_parser.parse(ssc.SegmentedBytes(payload, cuts))

    assert reference_parser.encoding == "utf-8"
    assert streamed_parser.encoding == "utf-8"
    assert ssc.canonical_tree(streamed) == ssc.canonical_tree(reference)
    assert ssc.review_view(streamed)["paragraphs"] == [""]


def test_utf16_bom_tiny_byte_segments_keep_encoding_and_values():
    """Minimal legal repro: UTF-16LE BOM + a Chinese paragraph, byte-unit cuts."""
    payload = codecs.BOM_UTF16_LE + "<p>中文</p>".encode("utf-16-le")
    cuts = ssc.SCHEDULE_BY_ID["unit"].func(payload)

    reference_parser = ssc.HTMLParser()
    reference = reference_parser.parse(payload)
    streamed_parser = ssc.HTMLParser()
    streamed = streamed_parser.parse(ssc.SegmentedBytes(payload, cuts))

    assert reference_parser.encoding == "utf-16le"
    assert streamed_parser.encoding == "utf-16le"
    assert ssc.canonical_tree(streamed) == ssc.canonical_tree(reference)
    assert ssc.review_view(streamed)["paragraphs"] == ["中文"]


def test_full_matrix_segment_positions_are_invariant():
    results = ssc.run_matrix()
    failures = [result for result in results if result.status != "pass"]
    if failures:
        lines = [f"{len(failures)}/{len(results)} combinations differ:"]
        for result in failures[:20]:
            detail = result.tree_difference or {"error": result.error}
            detail_text = json.dumps(detail, ensure_ascii=False)[:300]
            lines.append(
                f"- {result.cell.case_id} / {result.schedule.schedule_id} "
                f"status={result.status} detail={detail_text}"
            )
        pytest.fail("\n".join(lines))


def test_legal_repro_registry_matches_curated_cases():
    repros = ssc.verify_legal_repros()
    assert {repro["repro_id"] for repro in repros} == {
        "crlf-lone-cr-segment",
        "utf8-bom-tiny-byte-segments",
        "utf16-bom-tiny-byte-segments",
    }
    assert all(repro["tree_equal"] for repro in repros)


def test_delivered_offline_command_writes_green_record(tmp_path):
    report_dir = tmp_path / "coverage"
    command = [
        sys.executable,
        str(REPO_ROOT / "scripts" / "check_stream_segments.py"),
        "--report-dir", str(report_dir),
        "--no-minimize",
        "--json",
    ]
    completed = subprocess.run(
        command, cwd=REPO_ROOT, capture_output=True, text=True, timeout=300
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    coverage = json.loads((report_dir / "coverage.json").read_text(encoding="utf-8"))
    assert coverage["totals"]["diff"] == 0
    assert coverage["totals"]["error"] == 0
    assert (report_dir / "coverage.md").exists()
    assert (report_dir / "review-baseline.json").exists()
