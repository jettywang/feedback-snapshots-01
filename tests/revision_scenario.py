# -*- coding: utf-8 -*-
"""Synthetic DOCX scenario for revision-publication acceptance checks.

The fixture is built entirely in memory (no binary test-data dependency):

* one ordinary paragraph with public baseline text;
* an approved ``w:ins`` paragraph carrying the SHARED image via
  ``rIdSharedApproved``;
* a pending ``w:ins`` paragraph referencing the SAME media part via
  ``rIdSharedPending`` (a second relationship targeting ``media/shared.png``);
* a pending inline ``w:ins`` paragraph with secret text;
* a table whose second row is wrapped in a pending ``w:ins`` container and
  carries explanatory secret text plus an image unique to that row
  (``media/secret-only.png``);
* a rejected deletion paragraph: both the run-level ``w:del`` (with
  ``w:delText``) and the paragraph-mark ``w:del`` are decided
  ``rejected``, so the deleted paragraph must be restored;
* a normal paragraph after the rejected deletion.

A second builder produces a document with an anonymous revision node
(no ``w:id``) to exercise the "unknown identity must not be published"
rule.
"""

import hashlib
import io
import struct
import zipfile
import zlib

from collections import namedtuple


SHARED_IMAGE_NAME = "shared.png"
SECRET_IMAGE_NAME = "secret-only.png"

OPEN_TEXT = "普通公开段落基线文本 ALPHA-OPEN-001"
APPROVED_INSERT_TEXT = "已核准插入文字 BETA-APPROVED-INSERT-002"
APPROVED_IMAGE_ALT = "共享图片-已核准引用 SHARED-APPROVED-ALT"
PENDING_SHARED_IMAGE_ALT = "共享图片-未核准引用 SHARED-PENDING-ALT"
HELD_INLINE_TEXT = "暂缓行内修订秘密文字 GAMMA-HELD-INLINE-003"
TABLE_OPEN_TEXT = "表格普通行说明 DELTA-TABLE-OPEN-004"
HELD_ROW_TEXT = "未核准表格行说明 EPSILON-HELD-ROW-005"
SECRET_IMAGE_ALT = "未核准表格行机密图 SECRET-IMAGE-ALT-009"
RESTORED_DELETION_TEXT = "被退回删除段恢复文字 ZETA-RESTORED-DELETION-006"
AFTER_DELETION_TEXT = "退回删除段之后普通段落 ETA-AFTER-DELETION-007"
UNKNOWN_IDENTITY_TEXT = "身份不明修订内容 THETA-UNKNOWN-IDENTITY-008"

REV_APPROVED_TEXT = "rev-ins-text-approved"
REV_APPROVED_IMAGE = "rev-img-approved"
REV_PENDING_SHARED_IMAGE = "rev-img-pending"
REV_PENDING_INLINE = "rev-text-pending"
REV_PENDING_ROW = "rev-row-pending"
REV_REJECTED_DELETION_TEXT = "rev-del-text-rejected"
REV_REJECTED_DELETION_MARK = "rev-del-mark-rejected"

DECISIONS = {
    REV_APPROVED_TEXT: "approved",
    REV_APPROVED_IMAGE: "approved",
    REV_PENDING_SHARED_IMAGE: "pending",
    REV_PENDING_INLINE: "pending",
    REV_PENDING_ROW: "pending",
    REV_REJECTED_DELETION_TEXT: "rejected",
    REV_REJECTED_DELETION_MARK: "rejected",
}

HELD_TERMS = [
    HELD_INLINE_TEXT,
    HELD_ROW_TEXT,
    SECRET_IMAGE_ALT,
    "secret-only.png",
    PENDING_SHARED_IMAGE_ALT,
    "EPSILON-HELD-ROW-005",
    "GAMMA-HELD-INLINE-003",
]

PUBLIC_TERMS = [
    OPEN_TEXT,
    APPROVED_INSERT_TEXT,
    APPROVED_IMAGE_ALT,
    TABLE_OPEN_TEXT,
    RESTORED_DELETION_TEXT,
    AFTER_DELETION_TEXT,
    "ALPHA-OPEN-001",
    "BETA-APPROVED-INSERT-002",
    "DELTA-TABLE-OPEN-004",
    "ZETA-RESTORED-DELETION-006",
    "ETA-AFTER-DELETION-007",
    SHARED_IMAGE_NAME,
]

Scenario = namedtuple("Scenario", [
    "docx_bytes",
    "decisions",
    "shared_png",
    "secret_png",
    "shared_sha256",
    "secret_sha256",
    "held_terms",
    "public_terms",
])


def make_png(width=2, height=2, rgb=(220, 40, 40)):
    """Build a small valid 8-bit RGB PNG with a solid colour."""

    def chunk(chunk_type, data):
        return (
            struct.pack(">I", len(data))
            + chunk_type
            + data
            + struct.pack(">I", zlib.crc32(chunk_type + data) & 0xFFFFFFFF)
        )

    signature = b"\x89PNG\r\n\x1a\n"
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    raw_rows = b""
    for _ in range(height):
        raw_rows += b"\x00" + bytes(rgb) * width
    idat = zlib.compress(raw_rows, 9)
    return (
        signature
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", idat)
        + chunk(b"IEND", b"")
    )


def xml_escape(text):
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def text_run(text):
    return '<w:r><w:t xml:space="preserve">{0}</w:t></w:r>'.format(
        xml_escape(text)
    )


def plain_paragraph(text):
    return "<w:p>{0}</w:p>".format(text_run(text))


def revision_ins(revision_id, inner_xml, author="reviewer-a",
                 date="2026-12-01T08:00:00Z"):
    return (
        '<w:ins w:id="{rid}" w:author="{author}" w:date="{date}">{inner}</w:ins>'
    ).format(rid=revision_id, author=author, date=date, inner=inner_xml)


def revision_del_text(revision_id, text, author="reviewer-c",
                      date="2026-12-02T09:30:00Z"):
    return (
        '<w:del w:id="{rid}" w:author="{author}" w:date="{date}">'
        '<w:r><w:delText xml:space="preserve">{text}</w:delText></w:r>'
        "</w:del>"
    ).format(
        rid=revision_id,
        author=author,
        date=date,
        text=xml_escape(text),
    )


def drawing_run(relationship_id, docpr_id, image_name, alt_text,
                cx=914400, cy=914400):
    return (
        '<w:r><w:drawing>'
        '<wp:inline distT="0" distB="0" distL="0" distR="0">'
        '<wp:extent cx="{cx}" cy="{cy}"/>'
        '<wp:docPr id="{docpr_id}" name="{name}" descr="{alt}"/>'
        '<a:graphic>'
        '<a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">'
        '<pic:pic>'
        '<pic:nvPicPr>'
        '<pic:cNvPr id="{c_nv_id}" name="{name}"/>'
        '<pic:cNvPicPr/>'
        "</pic:nvPicPr>"
        '<pic:blipFill>'
        '<a:blip r:embed="{rid}"/>'
        '<a:stretch><a:fillRect/></a:stretch>'
        "</pic:blipFill>"
        '<pic:spPr>'
        '<a:xfrm><a:off x="0" y="0"/>'
        '<a:ext cx="{cx}" cy="{cy}"/></a:xfrm>'
        '<a:prstGeom prst="rect"><a:avLst/></a:prstGeom>'
        "</pic:spPr>"
        "</pic:pic>"
        "</a:graphicData>"
        "</a:graphic>"
        "</wp:inline>"
        "</w:drawing></w:r>"
    ).format(
        cx=cx,
        cy=cy,
        docpr_id=docpr_id,
        c_nv_id=docpr_id + 1000,
        name=xml_escape(image_name),
        alt=xml_escape(alt_text),
        rid=relationship_id,
    )


def _document_xml(body_inner):
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document '
        'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" '
        'xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" '
        'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" '
        'xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture" '
        'xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006" '
        'xmlns:v="urn:schemas-microsoft-com:vml">'
        '<w:body>{body}'
        '<w:sectPr><w:pgSz w:w="11906" w:h="16838"/>'
        '<w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440" '
        'w:header="720" w:footer="720" w:gutter="0"/>'
        "</w:sectPr>"
        "</w:body></w:document>"
    ).format(body=body_inner)


_CONTENT_TYPES_XML = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
    '<Default Extension="rels" '
    'ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
    '<Default Extension="xml" ContentType="application/xml"/>'
    '<Default Extension="png" ContentType="image/png"/>'
    '<Override PartName="/word/document.xml" '
    'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
    "</Types>"
)

_ROOT_RELS_XML = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    '<Relationship Id="rIdOffice" '
    'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
    'Target="word/document.xml"/>'
    "</Relationships>"
)


def _document_rels_xml():
    image_type = (
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/image"
    )
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rIdSharedApproved" Type="{image_type}" '
        'Target="media/{shared}"/>'
        '<Relationship Id="rIdSharedPending" Type="{image_type}" '
        'Target="media/{shared}"/>'
        '<Relationship Id="rIdSecretImg" Type="{image_type}" '
        'Target="media/{secret}"/>'
        "</Relationships>"
    ).format(image_type=image_type, shared=SHARED_IMAGE_NAME,
             secret=SECRET_IMAGE_NAME)


def _build_zip(files):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, contents in files.items():
            if isinstance(contents, str):
                contents = contents.encode("utf-8")
            archive.writestr(name, contents)
    return buffer.getvalue()


def build_revision_scenario():
    shared_png = make_png(rgb=(30, 120, 220))
    secret_png = make_png(rgb=(220, 30, 30))

    approved_text_paragraph = (
        "<w:p>{0}</w:p>".format(revision_ins(
            REV_APPROVED_TEXT, text_run(APPROVED_INSERT_TEXT)
        ))
    )

    approved_image_paragraph = (
        "<w:p>{0}</w:p>".format(revision_ins(
            REV_APPROVED_IMAGE,
            drawing_run("rIdSharedApproved", 100, SHARED_IMAGE_NAME,
                        APPROVED_IMAGE_ALT),
            author="reviewer-a",
        ))
    )

    pending_shared_image_paragraph = (
        "<w:p>{0}</w:p>".format(revision_ins(
            REV_PENDING_SHARED_IMAGE,
            drawing_run("rIdSharedPending", 101, SHARED_IMAGE_NAME,
                        PENDING_SHARED_IMAGE_ALT),
            author="reviewer-b",
        ))
    )

    pending_inline_paragraph = (
        "<w:p>{0}</w:p>".format(revision_ins(
            REV_PENDING_INLINE, text_run(HELD_INLINE_TEXT),
            author="reviewer-b",
        ))
    )

    open_table_row = (
        "<w:tr>"
        '<w:tc><w:tcPr><w:tcW w:w="8000" w:type="dxa"/></w:tcPr>'
        "<w:p>{0}</w:p></w:tc>"
        "</w:tr>"
    ).format(text_run(TABLE_OPEN_TEXT))

    held_table_row = (
        "<w:tr>"
        '<w:trPr><w:trHeight w:val="700" w:hRule="atLeast"/></w:trPr>'
        '<w:tc><w:tcPr><w:tcW w:w="8000" w:type="dxa"/></w:tcPr>'
        "<w:p>{0}</w:p>"
        "<w:p>{1}</w:p>"
        "</w:tc>"
        "</w:tr>"
    ).format(
        text_run(HELD_ROW_TEXT),
        drawing_run("rIdSecretImg", 200, SECRET_IMAGE_NAME, SECRET_IMAGE_ALT),
    )

    secret_table = (
        "<w:tbl>"
        '<w:tblPr><w:tblW w:w="0" w:type="auto"/>'
        '<w:tblBorders>'
        '<w:top w:val="single" w:sz="4" w:space="0" w:color="auto"/>'
        '<w:left w:val="single" w:sz="4" w:space="0" w:color="auto"/>'
        '<w:bottom w:val="single" w:sz="4" w:space="0" w:color="auto"/>'
        '<w:right w:val="single" w:sz="4" w:space="0" w:color="auto"/>'
        "</w:tblBorders></w:tblPr>"
        '<w:tblGrid><w:gridCol w:w="8000"/></w:tblGrid>'
        "{open_row}"
        "{held_wrapper}"
        "</w:tbl>"
    ).format(
        open_row=open_table_row,
        held_wrapper=revision_ins(REV_PENDING_ROW, held_table_row,
                                  author="reviewer-b"),
    )

    rejected_deletion_paragraph = (
        "<w:p>"
        '<w:pPr><w:rPr><w:del w:id="{mark_id}" w:author="reviewer-c" '
        'w:date="2026-12-02T09:30:00Z"/></w:rPr></w:pPr>'
        "{deleted_run}"
        "</w:p>"
    ).format(
        mark_id=REV_REJECTED_DELETION_MARK,
        deleted_run=revision_del_text(REV_REJECTED_DELETION_TEXT,
                                      RESTORED_DELETION_TEXT),
    )

    after_deletion_paragraph = plain_paragraph(AFTER_DELETION_TEXT)
    open_paragraph = plain_paragraph(OPEN_TEXT)

    body_inner = "".join([
        open_paragraph,
        approved_text_paragraph,
        approved_image_paragraph,
        pending_shared_image_paragraph,
        pending_inline_paragraph,
        secret_table,
        rejected_deletion_paragraph,
        after_deletion_paragraph,
    ])

    docx_bytes = _build_zip({
        "[Content_Types].xml": _CONTENT_TYPES_XML,
        "_rels/.rels": _ROOT_RELS_XML,
        "word/document.xml": _document_xml(body_inner),
        "word/_rels/document.xml.rels": _document_rels_xml(),
        "word/media/{0}".format(SHARED_IMAGE_NAME): shared_png,
        "word/media/{0}".format(SECRET_IMAGE_NAME): secret_png,
    })

    return Scenario(
        docx_bytes=docx_bytes,
        decisions=dict(DECISIONS),
        shared_png=shared_png,
        secret_png=secret_png,
        shared_sha256=hashlib.sha256(shared_png).hexdigest(),
        secret_sha256=hashlib.sha256(secret_png).hexdigest(),
        held_terms=list(HELD_TERMS),
        public_terms=list(PUBLIC_TERMS),
    )


def build_anonymous_revision_docx():
    """A document containing a revision wrapper with no ``w:id``."""
    anonymous_insert = (
        '<w:ins w:author="mystery" w:date="2026-12-03T00:00:00Z">'
        "{run}</w:ins>".format(run=text_run(UNKNOWN_IDENTITY_TEXT))
    )
    body_inner = plain_paragraph("匿名修订文档普通文本 IOTA-OPEN-010") + (
        "<w:p>{0}</w:p>".format(anonymous_insert)
    )
    docx_bytes = _build_zip({
        "[Content_Types].xml": _CONTENT_TYPES_XML,
        "_rels/.rels": _ROOT_RELS_XML,
        "word/document.xml": _document_xml(body_inner),
        "word/_rels/document.xml.rels": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>'
        ),
    })
    return docx_bytes
