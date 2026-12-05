# -*- coding: utf-8 -*-
"""合并单元格分级归属的可执行验收。

运行（仓库根目录）：
    PYTHONPATH=. .venv/bin/python -m pytest acceptance/merged-table-grading -v
"""
import os
import sys

import mammoth

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import build_acceptance as ba  # noqa: E402


def _convert():
    docx_path = os.path.join(HERE, "audit-review.docx")
    if not os.path.exists(docx_path):
        ba.main()
    with open(docx_path, "rb") as fh:
        return mammoth.convert_to_html(fh)


def test_conversion_has_no_warnings():
    result = _convert()
    assert result.messages == []


def test_cross_row_grade_becomes_rowspan_anchor():
    html = _convert().value
    assert '<td rowspan="3"><p>A级</p></td>' in html
    assert '<td rowspan="2"><p>B级</p></td>' in html


def test_continuation_cell_text_is_dropped():
    html = _convert().value
    assert "续行占位-应被丢弃" not in html
    # 续行单元 R2C0/R3C0/R5C0 不产生独立 td
    assert html.count("<p>A级</p>") == 1
    assert html.count("<p>B级</p>") == 1


def test_horizontal_merge_is_layout_only_colspan():
    html = _convert().value
    assert '<td colspan="2"><p>复核组（跨两列排版）</p></td>' in html
    assert '<td colspan="3"><p>B级合并说明（跨三列排版，不携带分级）</p></td>' in html


def test_repeated_header_titles_are_kept_separately():
    html = _convert().value
    assert html.count("<th><p>项目</p></th>") == 2
    assert "<thead>" in html and "<tbody>" in html


def test_logical_index_attributes_continuation_to_grade_anchor():
    _cols, placements, grid = ba.build_logical_index()
    # 跨行下游数据：r=2,c=0 实际由 R2C0 落入，但归属锚点是 R1C0（A级）
    downstream = next(p for p in placements if p["cell"]["src_id"] == "R2C0")
    assert (downstream["row"], downstream["col"]) == (2, 0)
    assert downstream["anchor_src"] == "R1C0"
    assert downstream["kept"] is False
    assert grid[2][0]["src_id"] == "R1C0"
    assert grid[2][0]["text"] == "A级"
    assert grid[2][0]["rowspan"] == 3


def test_same_column_normal_cell_keeps_own_identity():
    _cols, placements, grid = ba.build_logical_index()
    # 旁边普通格：r=3,c=1 与 r=1,c=1 同列，但身份独立、不继承分级
    normal = next(p for p in placements if p["cell"]["src_id"] == "R3C1")
    assert (normal["row"], normal["col"]) == (3, 1)
    assert normal["anchor_src"] == "R3C1"
    assert normal["kept"] is True
    assert grid[3][1]["text"] == "整改回函"
    assert grid[3][1]["rowspan"] == 1 and grid[3][1]["colspan"] == 1
    assert grid[3][1]["src_id"] != grid[1][1]["src_id"]


def test_coordinate_checks_cover_two_required_points():
    _cols, _placements, grid = ba.build_logical_index()
    checks = ba.coordinate_checks(grid)
    assert [c["src_id_at_pos"] for c in checks] == ["R2C0", "R3C1"]
    assert checks[0]["anchor_src"] == "R1C0"
    assert "A级" in checks[0]["grade_attribution"]
    assert checks[1]["anchor_src"] == "R3C1"
    assert "不因其与 R1C1 同列而继承 A级" in checks[1]["grade_attribution"]


def test_approval_identity_is_traceable_to_source_xml():
    document_xml = ba.build_document_xml()
    # 每个 src_id 都能在原稿 XML 中定位到对应 tc
    for row in ba.ROWS:
        for cell in row["cells"]:
            assert ("src tc: %s" % cell["src_id"]) in document_xml
    # 锚点与续行的 vMerge 身份可回原稿核对
    assert '<w:vMerge w:val="restart"/>' in document_xml
    assert '<w:vMerge w:val="continue"/>' in document_xml
