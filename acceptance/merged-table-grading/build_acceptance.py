# -*- coding: utf-8 -*-
"""
审核表合并单元格分级归属验收构建脚本。

产物（全部在本目录，可离线查看）：
  audit-review.docx        原始审核表（跨行分级标签 + 排版用横向合并 + 可重复标题）
  word_document.xml        原稿 document.xml，审批身份可直接回原稿核对
  converted.html           mammoth 转换出的实际标准 HTML 表
  logical-index.html       逻辑网格索引（按实际落点展开后的坐标表）
  acceptance-report.html   短表 + 实际 HTML + 索引 + 独立坐标核对表（单文件）
  coordinate_check.csv     两个独立坐标核对点（机器可读）
"""
import csv
import html
import os
import zipfile

import mammoth

HERE = os.path.dirname(os.path.abspath(__file__))

W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"

# ---------------------------------------------------------------------------
# 1) 原稿审核表模型
#    kind:  restart  跨行合并起点（分级归属的锚点）
#           continue 跨行合并续行（原稿仍占一个 tc，转换后被锚点吸收）
#           span     仅横向合并（排版用途，gridSpan>1，不携带分级）
#           normal   普通格
#    src_id: 原稿 tc 的稳定坐标身份（回原稿用），不依赖文本是否重复
# ---------------------------------------------------------------------------
ROWS = [
    # 行0：可重复标题（w:tblHeader），两个“项目”文本相同但列位置不同
    {"header": True, "cells": [
        {"src_id": "R0C0", "kind": "normal", "text": "项目"},
        {"src_id": "R0C1", "kind": "normal", "text": "项目"},
        {"src_id": "R0C2", "kind": "normal", "text": "审批人"},
        {"src_id": "R0C3", "kind": "normal", "text": "意见"},
    ]},
    # 行1：A级 跨行标签起点（占 行1..3 的第0列）
    {"header": False, "cells": [
        {"src_id": "R1C0", "kind": "restart", "text": "A级"},
        {"src_id": "R1C1", "kind": "normal", "text": "准入材料"},
        {"src_id": "R1C2", "kind": "normal", "text": "王敏"},
        {"src_id": "R1C3", "kind": "normal", "text": "通过"},
    ]},
    # 行2：第0列是 A级 续行（续行里放的文字在转换后必须消失）
    {"header": False, "cells": [
        {"src_id": "R2C0", "kind": "continue", "text": "续行占位-应被丢弃"},
        {"src_id": "R2C1", "kind": "normal", "text": "现场核验"},
        {"src_id": "R2C2", "kind": "span", "span": 2, "text": "复核组（跨两列排版）"},
    ]},
    # 行3：第0列仍是 A级 续行；注意 R3C1 与 R1C1 列位置相同，但分属不同原稿单元
    {"header": False, "cells": [
        {"src_id": "R3C0", "kind": "continue", "text": ""},
        {"src_id": "R3C1", "kind": "normal", "text": "整改回函"},
        {"src_id": "R3C2", "kind": "normal", "text": "李昂"},
        {"src_id": "R3C3", "kind": "normal", "text": "有条件通过"},
    ]},
    # 行4：B级 跨行标签起点（占 行4..5 的第0列）；后三格横向合并，仅排版
    {"header": False, "cells": [
        {"src_id": "R4C0", "kind": "restart", "text": "B级"},
        {"src_id": "R4C1", "kind": "span", "span": 3, "text": "B级合并说明（跨三列排版，不携带分级）"},
    ]},
    # 行5：第0列是 B级 续行
    {"header": False, "cells": [
        {"src_id": "R5C0", "kind": "continue", "text": ""},
        {"src_id": "R5C1", "kind": "normal", "text": "备案抽查"},
        {"src_id": "R5C2", "kind": "normal", "text": "陈璐"},
        {"src_id": "R5C3", "kind": "normal", "text": "备查"},
    ]},
]

GRID_COLS = 4


# ---------------------------------------------------------------------------
# 2) 打包最小 docx
# ---------------------------------------------------------------------------
def esc(text):
    return html.escape(text, quote=True)


def tc_xml(cell):
    props = []
    if cell["kind"] in ("restart", "continue"):
        val = "restart" if cell["kind"] == "restart" else "continue"
        props.append('<w:vMerge w:val="%s"/>' % val)
    if cell["kind"] == "span":
        props.append('<w:gridSpan w:val="%d"/>' % cell["span"])
    tcpr = "<w:tcPr>%s</w:tcPr>" % "".join(props) if props else ""
    para = '<w:p><w:r><w:t xml:space="preserve">%s</w:t></w:r></w:p>' % esc(cell["text"])
    return '<!-- src tc: %s --><w:tc>%s%s</w:tc>' % (cell["src_id"], tcpr, para)


def row_xml(row):
    trpr = '<w:trPr><w:tblHeader/></w:trPr>' if row["header"] else ""
    return "<w:tr>%s%s</w:tr>" % (trpr, "".join(tc_xml(c) for c in row["cells"]))


def build_document_xml():
    grid = "".join('<w:gridCol w:w="2400"/>' for _ in range(GRID_COLS))
    table = (
        "<w:tbl><w:tblPr><w:tblW w:w=\"0\" w:type=\"auto\"/></w:tblPr>"
        "<w:tblGrid>%s</w:tblGrid>%s</w:tbl>"
        % (grid, "".join(row_xml(r) for r in ROWS))
    )
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="%s"><w:body>%s</w:body></w:document>'
        % (W_NS, table)
    )


CONTENT_TYPES = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
    '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
    '<Default Extension="xml" ContentType="application/xml"/>'
    '<Override PartName="/word/document.xml" '
    'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
    '</Types>'
)

RELS = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    '<Relationship Id="rId1" '
    'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
    'Target="word/document.xml"/></Relationships>'
)


def write_docx(path, document_xml):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", CONTENT_TYPES)
        zf.writestr("_rels/.rels", RELS)
        zf.writestr("word/document.xml", document_xml)


# ---------------------------------------------------------------------------
# 3) 复刻 mammoth 的逻辑网格索引算法（body_xml.calculate_row_spans）
#    cell_index 按 colspan 累加；vMerge 在同一逻辑列号上挂到锚点。
#    这里额外保留每个逻辑落点的 src_id，用于坐标核对。
# ---------------------------------------------------------------------------
def build_logical_index():
    """返回每个逻辑格的落点信息：row, col, rowspan, colspan, anchor, text, src_ids。"""
    columns = {}          # 逻辑列号 -> 当前锚点格信息
    anchors = []          # 全部锚点（同列新锚点不覆盖旧锚点）
    placements = []       # 每个原稿 tc 的落点
    for r_idx, row in enumerate(ROWS):
        cell_index = 0
        for cell in row["cells"]:
            colspan = cell.get("span", 1)
            if cell["kind"] == "continue" and cell_index in columns:
                anchor = columns[cell_index]
                anchor["rowspan"] += 1
                anchor["src_ids"].append(cell["src_id"])
                anchor["continued_texts"].append(cell["text"])
                placements.append({
                    "row": r_idx, "col": cell_index, "cell": cell,
                    "anchor_src": anchor["src_id"], "kept": False,
                })
            else:
                anchor = {
                    "src_id": cell["src_id"], "row": r_idx, "col": cell_index,
                    "rowspan": 1, "colspan": colspan, "text": cell["text"],
                    "src_ids": [cell["src_id"]], "continued_texts": [],
                    "header": row["header"],
                    "kind": cell["kind"],
                }
                columns[cell_index] = anchor
                anchors.append(anchor)
                placements.append({
                    "row": r_idx, "col": cell_index, "cell": cell,
                    "anchor_src": cell["src_id"], "kept": True,
                })
            cell_index += colspan

    grid = [[None] * GRID_COLS for _ in ROWS]
    for anchor in anchors:
        for rr in range(anchor["row"], anchor["row"] + anchor["rowspan"]):
            for cc in range(anchor["col"], anchor["col"] + anchor["colspan"]):
                grid[rr][cc] = anchor
    return columns, placements, grid


# ---------------------------------------------------------------------------
# 4) HTML 渲染
# ---------------------------------------------------------------------------
STYLE = """
body{font-family:-apple-system,'PingFang SC','Microsoft YaHei',sans-serif;margin:24px;color:#1f2933}
h1{font-size:20px}h2{font-size:16px;margin-top:28px;border-left:4px solid #2b6cb0;padding-left:8px}
table{border-collapse:collapse;margin:12px 0;font-size:13px}
th,td{border:1px solid #7b8794;padding:6px 10px;vertical-align:top;text-align:left}
th{background:#e6f0fb}.grade{background:#fff3cd;font-weight:700}
.continue-cell{background:#f1f1f1;color:#999}
.span-cell{background:#e8f5e9}.coord{font-family:Menlo,Consolas,monospace;background:#f5f7fa}
.ok{color:#1a7f37;font-weight:700}.drop{color:#b00020;font-weight:700}
pre{background:#f6f8fa;padding:12px;border-radius:6px;overflow:auto;font-size:12px;line-height:1.5}
.small{color:#666;font-size:12px}
"""


def render_short_table():
    out = ["<table><thead><tr>"]
    for cell in ROWS[0]["cells"]:
        out.append("<th>%s<div class='small'>%s</div></th>" % (esc(cell["text"]), cell["src_id"]))
    out.append("</tr></thead><tbody>")
    for row in ROWS[1:]:
        out.append("<tr>")
        for cell in row["cells"]:
            cls = ""
            tag = "td"
            if cell["kind"] == "restart":
                cls = "grade"
            elif cell["kind"] == "continue":
                cls = "continue-cell"
            elif cell["kind"] == "span":
                cls = "span-cell"
            note = {
                "restart": "跨行锚点", "continue": "续行（被吸收）",
                "span": "横向合并×%d" % cell.get("span", 1), "normal": "普通格",
            }[cell["kind"]]
            out.append(
                "<%s class='%s'>%s<div class='small'>%s｜%s</div></%s>"
                % (tag, cls, esc(cell["text"]) or "&nbsp;", cell["src_id"], note, tag)
            )
        out.append("</tr>")
    out.append("</tbody></table>")
    return "".join(out)


def render_logical_grid(grid):
    out = ["<table><thead><tr><th>逻辑行 r</th>"]
    out += ["<th>列 c=%d</th>" % c for c in range(GRID_COLS)]
    out.append("</tr></thead><tbody>")
    seen = set()
    for r, row_cells in enumerate(grid):
        out.append("<tr><td class='coord'>r=%d</td>" % r)
        for c, anchor in enumerate(row_cells):
            key = (anchor["row"], anchor["col"])
            if key in seen:
                out.append("<td class='small coord'>（被 %s 覆盖）</td>" % anchor["src_id"])
                continue
            seen.add(key)
            attrs = ""
            if anchor["rowspan"] > 1:
                attrs += " rowspan=%d" % anchor["rowspan"]
            if anchor["colspan"] > 1:
                attrs += " colspan=%d" % anchor["colspan"]
            cls = "grade" if anchor["kind"] == "restart" else (
                "span-cell" if anchor["kind"] == "span" else "")
            out.append(
                "<td class='%s coord'%s>逻辑(%d,%d)<br>锚点 %s<br>文本：%s%s</td>"
                % (cls, attrs, r, c, anchor["src_id"], esc(anchor["text"]) or "（空）",
                   ("<br><span class='drop'>吸收续行文字：%s</span>"
                    % esc(" / ".join(t for t in anchor["continued_texts"] if t)))
                   if anchor["continued_texts"] else "")
            )
        out.append("</tr>")
    out.append("</tbody></table>")
    return "".join(out)


def pretty_html(raw):
    # 轻量缩进，仅用于阅读，不改变标签语义
    import re
    raw = re.sub(r">(?!<)>\s*", "", raw)
    pretty = []
    depth = 0
    for token in re.findall(r"<[^>]+>|[^<]+", raw):
        if token.startswith("</"):
            depth -= 1
            pretty.append("  " * depth + token)
        elif token.startswith("<") and not token.endswith("/>") and not token.startswith("<br"):
            pretty.append("  " * depth + token)
            if not token.startswith("</"):
                depth += 1
        else:
            pretty.append("  " * depth + token)
    return "\n".join(pretty)


# ---------------------------------------------------------------------------
# 5) 独立坐标核对点
# ---------------------------------------------------------------------------
def coordinate_checks(grid):
    grade_a = grid[2][0]      # A级 跨行下游数据（行2，列0）
    normal_cell = grid[3][1]  # 旁边普通格（行3，列1）
    checks = [
        {
            "name": "合并下游数据（续行落点）",
            "logical_pos": "(r=2,c=0)",
            "src_id_at_pos": "R2C0",
            "anchor_src": grade_a["src_id"],
            "grade_attribution": "A级（由锚点 %s 的 vMerge 决定，与列位置本身无关）" % grade_a["src_id"],
            "allowed_content": "仅保留锚点文本「%s」；续行 R2C0 的「续行占位-应被丢弃」不得出现在 HTML"
                               % grade_a["text"],
            "expected_html": '<td rowspan="3">A级</td> 覆盖 r=1..3,c=0',
        },
        {
            "name": "旁边普通格（同列不同身份）",
            "logical_pos": "(r=3,c=1)",
            "src_id_at_pos": "R3C1",
            "anchor_src": normal_cell["src_id"],
            "grade_attribution": "无独立分级；不因其与 R1C1 同列而继承 A级，分级只能由第0列锚点回溯",
            "allowed_content": "保留自身原文「%s」，colspan=rowspan=1，HTML 为普通 <td>" % normal_cell["text"],
            "expected_html": "<td>整改回函</td>",
        },
    ]
    return checks


def render_checks_table(checks):
    rows = ["<table><thead><tr>"]
    heads = ["核对项", "逻辑坐标", "该位置原稿 tc", "归属锚点", "分级归属判定", "允许保留的内容", "HTML 预期"]
    rows += ["<th>%s</th>" % h for h in heads]
    rows.append("</tr></thead><tbody>")
    for chk in checks:
        rows.append("<tr>")
        rows.append("<td>%s</td>" % esc(chk["name"]))
        rows.append("<td class='coord'>%s</td>" % chk["logical_pos"])
        rows.append("<td class='coord'>%s</td>" % chk["src_id_at_pos"])
        rows.append("<td class='coord'>%s</td>" % chk["anchor_src"])
        rows.append("<td>%s</td>" % esc(chk["grade_attribution"]))
        rows.append("<td>%s</td>" % esc(chk["allowed_content"]))
        rows.append("<td class='coord'>%s</td>" % esc(chk["expected_html"]))
        rows.append("</tr>")
    rows.append("</tbody></table>")
    return "".join(rows)


def main():
    document_xml = build_document_xml()
    docx_path = os.path.join(HERE, "audit-review.docx")
    write_docx(docx_path, document_xml)
    with open(os.path.join(HERE, "word_document.xml"), "w", encoding="utf-8") as fh:
        fh.write(document_xml)

    with open(docx_path, "rb") as fh:
        result = mammoth.convert_to_html(fh)
    converted = result.value
    with open(os.path.join(HERE, "converted.html"), "w", encoding="utf-8") as fh:
        fh.write(converted)

    _columns, _placements, grid = build_logical_index()
    checks = coordinate_checks(grid)
    with open(os.path.join(HERE, "coordinate_check.csv"), "w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(checks[0].keys()))
        writer.writeheader()
        writer.writerows(checks)

    logical_html = (
        "<!doctype html><html lang='zh'><head><meta charset='utf-8'>"
        "<title>逻辑网格索引</title><style>%s</style></head><body>"
        "<h1>逻辑网格索引（按实际落点展开）</h1>"
        "<p class='small'>每个单元标注逻辑坐标 (r,c)、归属锚点 src_id 与保留文本；"
        "被 rowspan/colspan 覆盖的落点显示覆盖来源。</p>%s</body></html>"
        % (STYLE, render_logical_grid(grid))
    )
    with open(os.path.join(HERE, "logical-index.html"), "w", encoding="utf-8") as fh:
        fh.write(logical_html)

    report = (
        "<!doctype html><html lang='zh'><head><meta charset='utf-8'>"
        "<title>合并单元格分级归属验收</title><style>%s</style></head><body>"
        "<h1>审核表合并单元格 · 分级归属验收</h1>"
        "<p class='small'>本文件为单文件离线报告；原始 docx、转换 HTML、索引、原稿 XML 同目录可复查。</p>"
        "<h2>1. 可在本地读的短表（原稿视角，含 src_id）</h2>%s"
        "<h2>2. mammoth 转换出的实际标准 HTML 表</h2><pre>%s</pre>"
        "<h2>3. 逻辑网格索引（跨行数据在索引里如何计算）</h2>%s"
        "<h2>4. 独立坐标核对表</h2>%s"
        "<p class='small'>规则：索引按单元实际落在的逻辑位置 (r,c) 核对；"
        "分级归属沿 vMerge 回到锚点 src_id，审批身份以 src_id 回 word_document.xml 核对；"
        "标题文本允许重复（两个「项目」），列位置相同不等于同一分类；"
        "横向 gridSpan 仅排版，不产生分级。</p>"
        "</body></html>"
        % (STYLE, render_short_table(), esc(pretty_html(converted)),
           render_logical_grid(grid), render_checks_table(checks))
    )
    with open(os.path.join(HERE, "acceptance-report.html"), "w", encoding="utf-8") as fh:
        fh.write(report)

    print("generated:")
    for name in ("audit-review.docx", "word_document.xml", "converted.html",
                 "logical-index.html", "acceptance-report.html", "coordinate_check.csv"):
        print(" -", name)
    print("\nmammoth messages:", [m.message for m in result.messages] or "(none)")


if __name__ == "__main__":
    main()
