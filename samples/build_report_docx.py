# coding=utf-8
"""Build the synthetic two-page DOCX used by the link-visibility samples.

The document is a normal OOXML package (stdlib only) and deliberately
contains every link origin the feature is judged on:

* an explicit relationship link  (w:hyperlink + r:id -> document.xml.rels)
* a HYPERLINK field link         (complex field with w:instrText)
* a clickable image with alt text (wp:docPr@descr + a:hlinkClick + a:blip)
* a real cached TOC backed by _Toc_ bookmarks (in-document navigation)
* a same-document cross reference

The public figure item (image click, caption and link text) shares one
off-site destination and is marked as separately licensed (CC0 1.0) in
the visible caption and in docProps/custom.xml.  The destination is the
value that the external/partner export collapses while the image bytes,
alt text, caption and link text survive.

Run:  .venv/bin/python samples/build_report_docx.py
"""

from __future__ import annotations

import os
import struct
import zipfile
import zlib


SAMPLES_DIR = os.path.dirname(os.path.abspath(__file__))
DOCX_PATH = os.path.join(SAMPLES_DIR, "link-visibility-report.docx")

# The off-site destination shared by the public image click and the
# public link text.  This is the "某个站外目的" that is collapsed for
# partner exports.
PUBLIC_DESTINATION = "https://public.example.org/approved/cc0-figure"

# The destination shared by the explicit relationship navigation and the
# HYPERLINK field navigation ("two OOXML expressions, same link").
PORTAL_DESTINATION = "https://portal.intranet.example/knowledge/link-visibility"

ALT_TEXT = (
    "公开许可示意图：蓝色方块代表显式关系链接，绿色三角代表字段链接"
    "（图片本身按 CC0 1.0 授权）"
)
CAPTION_TEXT = (
    "图 1　公开许可示意图：图片、图注与链接文字已分别按 CC0 1.0 另行授权，"
    "允许随合作方外发稿保留；被收起的只是站外目的地。"
)
PUBLIC_LINK_TEXT = "查看获准公开的原图与许可说明（CC0）"
NAV_LABEL = "链接可见性知识库导航"

TOC_ENTRIES = [
    ("_Toc_Chapter1", "一、关系链接：显式关系（w:hyperlink + r:id）", "1"),
    ("_Toc_Chapter2", "二、字段链接：HYPERLINK 域指令", "2"),
    ("_Toc_Chapter3", "三、可点图片：替代文字与图片点击关系", "2"),
    ("_Toc_Appendix", "附录、公开许可与外发策略说明", "3"),
]

CHAPTER_HEADINGS = [
    ("_Toc_Chapter1", "一、关系链接：显式关系（w:hyperlink + r:id）"),
    ("_Toc_Chapter2", "二、字段链接：HYPERLINK 域指令"),
    ("_Toc_Chapter3", "三、可点图片：替代文字与图片点击关系"),
    ("_Toc_Appendix", "附录、公开许可与外发策略说明"),
]


def build_figure_png():
    """Return deterministic 160x100 RGB PNG bytes for the public figure."""
    width, height = 160, 100
    rows = []
    for y in range(height):
        row = bytearray([0])  # PNG filter: None
        for x in range(width):
            red, green, blue = 255, 255, 255
            # Blue relationship block.
            if 12 <= x < 72 and 18 <= y < 82:
                red, green, blue = 37, 99, 235
            # Green field triangle (apex at (118, 18), base at y=82).
            elif 18 <= y <= 82:
                half_width = (y - 18) / (82 - 18) * 30.0
                if abs(x - 118) <= half_width:
                    red, green, blue = 22, 163, 74
            row.extend((red, green, blue))
        rows.append(bytes(row))

    def chunk(chunk_type, data):
        payload = chunk_type + data
        return (
            struct.pack(">I", len(data))
            + payload
            + struct.pack(">I", zlib.crc32(payload) & 0xFFFFFFFF)
        )

    header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", header)
        + chunk(b"IDAT", zlib.compress(b"".join(rows), 9))
        + chunk(b"IEND", b"")
    )


def _xml_escape(value):
    return (
        value.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def _run(text, *, bold=False, italic=False, hyperlink_style=False):
    properties = []
    if bold:
        properties.append("<w:b/>")
    if italic:
        properties.append("<w:i/>")
    if hyperlink_style:
        properties.append('<w:rStyle w:val="Hyperlink"/>')
    rpr = "<w:rPr>{0}</w:rPr>".format("".join(properties)) if properties else ""
    return '<w:r>{rpr}<w:t xml:space="preserve">{text}</w:t></w:r>'.format(
        rpr=rpr, text=_xml_escape(text)
    )


def _paragraph(children_xml, *, style=None, bold=False):
    ppr = ""
    if style is not None or bold:
        inner = []
        if style is not None:
            inner.append('<w:pStyle w:val="{0}"/>'.format(_xml_escape(style)))
        if bold:
            inner.append("<w:rPr><w:b/></w:rPr>")
        ppr = "<w:pPr>{0}</w:pPr>".format("".join(inner))
    return "<w:p>{ppr}{children}</w:p>".format(ppr=ppr, children=children_xml)


def _heading(bookmark_name, text, bookmark_id):
    return _paragraph(
        '<w:bookmarkStart w:id="{bid}" w:name="{name}"/>'
        "{run}"
        '<w:bookmarkEnd w:id="{bid}"/>'.format(
            bid=bookmark_id,
            name=_xml_escape(bookmark_name),
            run=_run(text),
        ),
        style="Heading1",
    )


def _toc_entry(bookmark_name, label, page, entry_id):
    return _paragraph(
        '<w:hyperlink w:anchor="{anchor}" w:history="1">'
        '{label_run}<w:r><w:tab/></w:r>{page_run}'
        "</w:hyperlink>".format(
            anchor=_xml_escape(bookmark_name),
            label_run=_run(label, hyperlink_style=True),
            page_run=_run(page),
        )
    )


def _drawing_xml():
    # 160x100 pixels at 96 dpi => EMU extents.
    cx = 160 * 9525
    cy = 100 * 9525
    return (
        "<w:r><w:drawing>"
        '<wp:inline distT="0" distB="0" distL="0" distR="0">'
        '<wp:extent cx="{cx}" cy="{cy}"/>'
        '<wp:effectExtent l="0" t="0" r="0" b="0"/>'
        '<wp:docPr id="1" name="PublicFigure" descr="{alt}">'
        '<a:hlinkClick r:id="rIdImgClick"/>'
        "</wp:docPr>"
        '<wp:cNvGraphicFramePr><a:graphicFrameLocks noChangeAspect="1"/></wp:cNvGraphicFramePr>'
        '<a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">'
        "<pic:pic>"
        "<pic:nvPicPr>"
        '<pic:cNvPr id="1" name="figure.png"/>'
        "<pic:cNvPicPr/>"
        "</pic:nvPicPr>"
        "<pic:blipFill>"
        '<a:blip r:embed="rIdImg1"/>'
        "<a:stretch><a:fillRect/></a:stretch>"
        "</pic:blipFill>"
        "<pic:spPr>"
        "<a:xfrm><a:off x=\"0\" y=\"0\"/>"
        '<a:ext cx="{cx}" cy="{cy}"/></a:xfrm>'
        '<a:prstGeom prst="rect"><a:avLst/></a:prstGeom>'
        "</pic:spPr>"
        "</pic:pic>"
        "</a:graphicData></a:graphic>"
        "</wp:inline></w:drawing></w:r>"
    ).format(cx=cx, cy=cy, alt=_xml_escape(ALT_TEXT))


def _document_xml():
    parts = []

    parts.append(_paragraph(_run("跨输出链接可见性 · 样例报告", bold=True)))
    parts.append(_paragraph(_run(
        "同一份 DOCX 同时服务内网知识库（内部导出，保留全部目的地）"
        "与合作方（外发导出，仅保留文件内目录导航）。"
    )))

    # ---- Table of contents (real TOC field with cached entries) ----
    parts.append(_paragraph(_run("目录（文件内导航，外发后仍可点击）", bold=True)))
    parts.append(_paragraph(
        '<w:r><w:fldChar w:fldCharType="begin" w:dirty="true"/></w:r>'
        '<w:r><w:instrText xml:space="preserve"> TOC \\o "1-2" \\h \\z \\u </w:instrText></w:r>'
        '<w:r><w:fldChar w:fldCharType="separate"/></w:r>'
    ))
    for index, (bookmark, label, page) in enumerate(TOC_ENTRIES, start=1):
        parts.append(_toc_entry(bookmark, label, page, index))
    parts.append(_paragraph('<w:r><w:fldChar w:fldCharType="end"/></w:r>'))

    # ---- Chapter 1: explicit relationship link ----
    parts.append(_heading(CHAPTER_HEADINGS[0][0], CHAPTER_HEADINGS[0][1], bookmark_id=10))
    parts.append(_paragraph(_run(
        "本章演示 DOCX 中通过文档关系（relationships）表达的链接："
        "w:hyperlink 使用 r:id 指向 word/_rels/document.xml.rels 中的关系目标。"
    )))
    parts.append(_paragraph(_run("下面的导航由显式关系链接提供：")))
    parts.append(_paragraph(
        '<w:hyperlink r:id="rIdRelNav" w:history="1">'
        + _run(NAV_LABEL, hyperlink_style=True)
        + "</w:hyperlink>"
    ))
    parts.append(_paragraph(
        _run("文档内跳转示例：")
        + '<w:hyperlink w:anchor="_Toc_Chapter3" w:history="1">'
        + _run("跳到第三章的公开图片", hyperlink_style=True)
        + "</w:hyperlink>"
        + _run("；该锚点导航在内部与外发导出中都保持可点。")
    ))

    # ---- Chapter 2: HYPERLINK field link (same destination) ----
    parts.append(_heading(CHAPTER_HEADINGS[1][0], CHAPTER_HEADINGS[1][1], bookmark_id=11))
    parts.append(_paragraph(_run(
        "本章演示字段链接：HYPERLINK 指令写在 w:instrText 中，"
        "由复杂域的 begin / separate / end 包裹，不经过关系部件。"
    )))
    parts.append(_paragraph(_run("下面的导航由 HYPERLINK 字段提供，目的地与上一节的关系链接相同：")))
    parts.append(_paragraph(
        '<w:r><w:fldChar w:fldCharType="begin"/></w:r>'
        '<w:r><w:instrText xml:space="preserve"> HYPERLINK "{url}" </w:instrText></w:r>'
        '<w:r><w:fldChar w:fldCharType="separate"/></w:r>'
        '{label_run}'
        '<w:r><w:fldChar w:fldCharType="end"/></w:r>'
    ).format(url=PORTAL_DESTINATION, label_run=_run(NAV_LABEL, hyperlink_style=True)))
    parts.append(_paragraph(_run(
        "两种 OOXML 表达得到同一链接；外发策略按各自实际来源"
        "（关系 / 字段）判断，一致地收起站外目的地，但保留导航文字。"
    )))

    # ---- Page break: page 2 begins with the public figure item ----
    parts.append(_paragraph('<w:r><w:br w:type="page"/></w:r>'))

    # ---- Chapter 3: clickable image with alt text + licensed item ----
    parts.append(_heading(CHAPTER_HEADINGS[2][0], CHAPTER_HEADINGS[2][1], bookmark_id=12))
    parts.append(_paragraph(_run(
        "下图是带替代文字的可点图片：wp:docPr 的 descr 生成图片替代文本，"
        "a:hlinkClick 通过 r:id 指向图片点击关系；a:blip 的 r:embed 指向包内图片资产。"
    )))
    parts.append(_paragraph(_drawing_xml()))
    parts.append(_paragraph(_run(CAPTION_TEXT, italic=True)))
    parts.append(_paragraph(
        '<w:hyperlink r:id="rIdPubText" w:history="1">'
        + _run(PUBLIC_LINK_TEXT, hyperlink_style=True)
        + "</w:hyperlink>"
    ))
    parts.append(_paragraph(_run(
        "许可边界：图片资产 word/media/figure.png、图注与链接文字属于同一个公开条目，"
        "已分别授权对外发布；外发时被收起的只是指向站外目的地的链接，"
        "获准公开的文字、替代文本与图片字节仍来自原 DOCX 项。"
    )))

    # ---- Appendix ----
    parts.append(_heading(CHAPTER_HEADINGS[3][0], CHAPTER_HEADINGS[3][1], bookmark_id=13))
    parts.append(_paragraph(_run(
        "内部导出使用 link_policy=all：关系链接、字段链接、图片点击与全部书签跳转均保留。"
    )))
    parts.append(_paragraph(_run(
        "外发导出使用 link_policy=document_anchors：仅保留文件内 _Toc 书签导航；"
        "站外关系、字段与图片点击目的地按实际来源收起，文字、替代文本与图片原样保留。"
    )))
    parts.append(_paragraph(
        _run("源文件可重复使用：本 DOCX 可被 Mammoth 重复转换，"
             "包内图片字节可与导出结果中的 data URI 逐一核对。返回 ")
        + '<w:hyperlink w:anchor="_Toc_Chapter1" w:history="1">'
        + _run("第一章", hyperlink_style=True)
        + "</w:hyperlink>"
        + _run("。")
    ))

    body = "".join(parts)
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<w:document '
        'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" '
        'xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" '
        'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" '
        'xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture">'
        '<w:body>{body}'
        '<w:sectPr><w:pgSz w:w="11906" w:h="16838"/>'
        '<w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440" '
        'w:header="720" w:footer="720" w:gutter="0"/>'
        '</w:sectPr>'
        "</w:body></w:document>"
    ).format(body=body)


CONTENT_TYPES_XML = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
    '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
    '<Default Extension="xml" ContentType="application/xml"/>'
    '<Default Extension="png" ContentType="image/png"/>'
    '<Override PartName="/word/document.xml" '
    'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
    '<Override PartName="/word/styles.xml" '
    'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>'
    '<Override PartName="/docProps/core.xml" '
    'ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>'
    '<Override PartName="/docProps/app.xml" '
    'ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/>'
    '<Override PartName="/docProps/custom.xml" '
    'ContentType="application/vnd.openxmlformats-officedocument.custom-properties+xml"/>'
    "</Types>"
)

ROOT_RELS_XML = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    '<Relationship Id="rId1" '
    'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
    'Target="word/document.xml"/>'
    '<Relationship Id="rId2" '
    'Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" '
    'Target="docProps/core.xml"/>'
    '<Relationship Id="rId3" '
    'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" '
    'Target="docProps/app.xml"/>'
    '<Relationship Id="rId4" '
    'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/custom-properties" '
    'Target="docProps/custom.xml"/>'
    "</Relationships>"
)

DOCUMENT_RELS_XML = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    '<Relationship Id="rIdStyles" '
    'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" '
    'Target="styles.xml"/>'
    '<Relationship Id="rIdImg1" '
    'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" '
    'Target="media/figure.png"/>'
    '<Relationship Id="rIdRelNav" '
    'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" '
    'Target="{portal}" TargetMode="External"/>'
    '<Relationship Id="rIdImgClick" '
    'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" '
    'Target="{public}" TargetMode="External"/>'
    '<Relationship Id="rIdPubText" '
    'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" '
    'Target="{public}" TargetMode="External"/>'
    "</Relationships>"
).format(portal=PORTAL_DESTINATION, public=PUBLIC_DESTINATION)

STYLES_XML = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    '<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
    '<w:style w:type="paragraph" w:default="1" w:styleId="Normal">'
    "<w:name w:val=\"Normal\"/>"
    '<w:rPr><w:sz w:val="22"/></w:rPr>'
    "</w:style>"
    '<w:style w:type="paragraph" w:styleId="Heading1">'
    "<w:name w:val=\"heading 1\"/>"
    "<w:basedOn w:val=\"Normal\"/>"
    '<w:pPr><w:outlineLvl w:val="0"/></w:pPr>'
    '<w:rPr><w:b/><w:sz w:val="32"/></w:rPr>'
    "</w:style>"
    '<w:style w:type="character" w:styleId="Hyperlink">'
    "<w:name w:val=\"Hyperlink\"/>"
    '<w:rPr><w:color w:val="0563C1"/><w:u w:val="single"/></w:rPr>'
    "</w:style>"
    "</w:styles>"
)

CORE_XML = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    '<cp:coreProperties '
    'xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
    'xmlns:dc="http://purl.org/dc/elements/1.1/" '
    'xmlns:dcterms="http://purl.org/dc/terms/" '
    'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
    "<dc:title>跨输出链接可见性样例报告</dc:title>"
    "<dc:creator>知识管理组</dc:creator>"
    "<dc:description>同一 DOCX 用于内网知识库与合作方外发。"
    "公开图片、图注与链接文字按 CC0 1.0 另行授权；站外目的地按 link_policy 收起。</dc:description>"
    "<cp:keywords>CC0; link-policy; DLP; mammoth; document-anchors</cp:keywords>"
    '<dcterms:created xsi:type="dcterms:W3CDTF">2026-12-06T00:00:00Z</dcterms:created>'
    '<dcterms:modified xsi:type="dcterms:W3CDTF">2026-12-06T00:00:00Z</dcterms:modified>'
    "</cp:coreProperties>"
)

APP_XML = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">'
    "<Application>Mammoth sample builder</Application>"
    "<Pages>2</Pages>"
    "</Properties>"
)

CUSTOM_XML = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties" '
    'xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">'
    '<property fmtid="{{D5CDD505-2E9C-101B-9397-08002B2CF9AE}}" pid="2" name="PublicItemLicense">'
    "<vt:lpwstr>CC0-1.0</vt:lpwstr></property>"
    '<property fmtid="{{D5CDD505-2E9C-101B-9397-08002B2CF9AE}}" pid="3" name="PublicItemDestination">'
    "<vt:lpwstr>{public}</vt:lpwstr></property>"
    '<property fmtid="{{D5CDD505-2E9C-101B-9397-08002B2CF9AE}}" pid="4" name="ExternalLinkPolicy">'
    "<vt:lpwstr>document_anchors</vt:lpwstr></property>"
    "</Properties>"
).format(public=PUBLIC_DESTINATION)


def build_report_docx_bytes():
    """Return the complete DOCX package as bytes."""
    figure_png = build_figure_png()
    parts = {
        "[Content_Types].xml": CONTENT_TYPES_XML.encode("utf-8"),
        "_rels/.rels": ROOT_RELS_XML.encode("utf-8"),
        "word/document.xml": _document_xml().encode("utf-8"),
        "word/_rels/document.xml.rels": DOCUMENT_RELS_XML.encode("utf-8"),
        "word/styles.xml": STYLES_XML.encode("utf-8"),
        "word/media/figure.png": figure_png,
        "docProps/core.xml": CORE_XML.encode("utf-8"),
        "docProps/app.xml": APP_XML.encode("utf-8"),
        "docProps/custom.xml": CUSTOM_XML.encode("utf-8"),
    }

    import io

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in parts.items():
            info = zipfile.ZipInfo(filename=name, date_time=(2026, 12, 6, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3
            archive.writestr(info, data)
    return buffer.getvalue()


def write_report_docx(path=DOCX_PATH):
    data = build_report_docx_bytes()
    with open(path, "wb") as fileobj:
        fileobj.write(data)
    return path


def main():
    path = write_report_docx()
    print("wrote {0} ({1} bytes)".format(path, os.path.getsize(path)))


if __name__ == "__main__":
    main()
