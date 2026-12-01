"""Dependency-free builder for the DLP export-contract acceptance fixtures.

The two primary documents (``announcement-a`` and ``announcement-b``) carry
*identical* visible announcement text and page layout. They differ only in:

* the global PDF metadata ``Author`` (a placeholder author), and
* the page-level private text annotations (``/T`` title and ``/Contents``).

``announcement-clean`` carries the same announcement text but no annotations,
so the processing report has to record an explicit "no annotation material"
result.

Only the Python standard library is used; the generated PDFs are valid
PDF-1.4 documents with a standard CJK Type0 font (``STSong-Light`` +
``UniGB-UCS2-H``), which pdfminer.six decodes via its bundled CMaps.
"""

from __future__ import annotations

import pathlib
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence

CONTRACT_SCENARIO = "FB-20261202-WORK-58263"

# ---------------------------------------------------------------------------
# The fixed, public announcement text. Every fixture shares these exact lines,
# so any difference between exports of document A and B can only come from the
# sources that the contract is supposed to gate (metadata / annotations).
# ---------------------------------------------------------------------------

ANNOUNCEMENT_TITLE = "关于开展2026年度公开信息核对工作的公告"

ANNOUNCEMENT_PAGES: List[List[str]] = [
    [
        "各相关单位、广大市民：",
        "为做好公共信息服务，现就本年度公告信息的公开核对工作安排如下。",
        "一、核对范围：本公告两页内容均为可对外公开的公告正文与页面结构信息。",
        "二、核对方式：请通过官方渠道查阅全文，页码以每页页脚标注为准。",
        "三、服务时间：公开服务热线12345，工作日9:00至17:00。",
        "四、对外提供的结构化提取仅包含公告文字与页结构，",
        "    不含文档元数据与页内私有注记。",
        "特此公告。",
        "发布单位：示例公共服务中心",
        "发布日期：2026年12月2日",
    ],
    [
        "公告正文（续）",
        "五、本公告共两页，每页均保留独立页码，便于外部检查定位。",
        "六、文档级元数据（如占位作者）与页级注记属于内部来源，",
        "    不进入两种公开导出；内部导出经授权后方可查阅。",
        "七、当PDF没有明示注记资料时，处理报告仍会记录注记来源的",
        "    检查结果（数量为零、状态为缺失），可供事后查询。",
        "八、对提取结果有疑问时，可凭授权编号查阅同一边界产出的",
        "    可定位诊断台账，诊断条目均带页码与来源定位。",
        "示例公共服务中心",
        "2026年12月2日",
    ],
]

PUBLIC_SUBJECT = "公开公告结构化提取样例（可对外）"
PRODUCER = "pdfplumber-export-contract-fixture/stdlib"
CREATION_DATE = "D:20261202000000+08'00'"


@dataclass
class PrivateNote:
    title: str
    contents: str
    name: str


@dataclass
class FixtureSpec:
    key: str
    filename: str
    author: str
    notes: List[List[PrivateNote]] = field(default_factory=list)
    include_annotations: bool = True

    @property
    def secret_strings(self) -> List[str]:
        """All values that must never appear in a public export."""
        secrets = [self.author]
        for page_notes in self.notes:
            for note in page_notes:
                secrets.extend([note.title, note.contents])
        return secrets


NOTE_A_PAGE1 = PrivateNote(
    title="内审员-甲（占位作者甲）",
    contents=(
        "私有注记A-第1页：内部复核标记 PRIVATE-NOTE-A-77；"
        "该作者为占位作者·甲，备注仅供内部留查，禁止随公开导出外发。"
    ),
    name="private-note-a-page-1",
)
NOTE_A_PAGE2 = PrivateNote(
    title="内审员-甲（占位作者甲）",
    contents=(
        "私有注记A-第2页：复核结论 PRIVATE-NOTE-A-88；"
        "页级注记与全局元数据须在同一导出边界内按来源遮蔽。"
    ),
    name="private-note-a-page-2",
)
NOTE_B_PAGE1 = PrivateNote(
    title="内审员-乙（占位作者乙）",
    contents=(
        "私有注记B-第1页：内部复核标记 PRIVATE-NOTE-B-77；"
        "该作者为占位作者·乙，备注仅供内部留查，禁止随公开导出外发。"
    ),
    name="private-note-b-page-1",
)
NOTE_B_PAGE2 = PrivateNote(
    title="内审员-乙（占位作者乙）",
    contents=(
        "私有注记B-第2页：复核结论 PRIVATE-NOTE-B-88；"
        "两种公开导出（CSV与JSON）必须保持一致且不含本注记。"
    ),
    name="private-note-b-page-2",
)

FIXTURE_SPECS: List[FixtureSpec] = [
    FixtureSpec(
        key="a",
        filename="announcement-a.pdf",
        author="占位作者·甲（Placeholder Author A）",
        notes=[[NOTE_A_PAGE1], [NOTE_A_PAGE2]],
    ),
    FixtureSpec(
        key="b",
        filename="announcement-b.pdf",
        author="占位作者·乙（Placeholder Author B）",
        notes=[[NOTE_B_PAGE1], [NOTE_B_PAGE2]],
    ),
    FixtureSpec(
        key="clean",
        filename="announcement-clean.pdf",
        author="占位作者·公开样例（Placeholder Author Clean）",
        notes=[[], []],
        include_annotations=False,
    ),
]


# ---------------------------------------------------------------------------
# Minimal PDF writer
# ---------------------------------------------------------------------------


def _u16be_hex(text: str) -> str:
    return text.encode("utf-16-be").hex().upper()


def _pdf_utf16_string(text: str) -> bytes:
    """A PDF text string carrying a UTF-16BE BOM (hex-encoded)."""
    return ("<FEFF" + _u16be_hex(text) + ">").encode("ascii")


def _pdf_literal(text: str) -> bytes:
    escaped = text.replace("\\", r"\\").replace("(", r"\(").replace(")", r"\)")
    return ("(" + escaped + ")").encode("latin-1")


class _PdfWriter:
    """Tiny deterministic PDF writer with pre-allocated object ids."""

    def __init__(self) -> None:
        self._bodies: List[Optional[bytes]] = []

    def reserve_id(self) -> int:
        self._bodies.append(None)
        return len(self._bodies)

    def set_body(self, obj_id: int, body: bytes) -> None:
        self._bodies[obj_id - 1] = body

    def serialize(self, *, root_id: int, info_id: int) -> bytes:
        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets: List[int] = []
        for obj_id, body in enumerate(self._bodies, start=1):
            if body is None:  # pragma: no cover - defensive
                raise RuntimeError(f"PDF object {obj_id} was never filled")
            offsets.append(len(out))
            out += f"{obj_id} 0 obj\n".encode("ascii") + body + b"\nendobj\n"
        xref_offset = len(out)
        count = len(self._bodies) + 1
        out += f"xref\n0 {count}\n".encode("ascii")
        out += b"0000000000 65535 f \n"
        for offset in offsets:
            out += f"{offset:010d} 00000 n \n".encode("ascii")
        out += (
            f"trailer\n<< /Size {count} /Root {root_id} 0 R "
            f"/Info {info_id} 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n"
        ).encode("ascii")
        return bytes(out)


def _content_stream(
    page_lines: Sequence[str], page_index: int, page_count: int
) -> bytes:
    """Build the visible content stream. Depends only on announcement text."""
    heading = ANNOUNCEMENT_TITLE if page_index == 0 else page_lines[0]
    body_lines = page_lines if page_index == 0 else page_lines[1:]
    commands: List[str] = [
        "BT",
        "/F1 18 Tf",
        "64 806 Td",
        f"<{_u16be_hex(heading)}> Tj",
        "ET",
    ]
    y = 772 if page_index == 0 else 772
    for line in body_lines:
        commands.extend(
            ["BT", "/F1 11 Tf", f"64 {y} Td", f"<{_u16be_hex(line)}> Tj", "ET"]
        )
        y -= 21
    footer = f"第 {page_index + 1} 页 / 共 {page_count} 页"
    commands.extend(
        ["BT", "/F1 10 Tf", "260 40 Td", f"<{_u16be_hex(footer)}> Tj", "ET"]
    )
    stream = ("\n".join(commands) + "\n").encode("latin-1")
    return (
        b"<< /Length "
        + str(len(stream)).encode("ascii")
        + b" >>\nstream\n"
        + stream
        + b"endstream"
    )


def _annotation_body(note: PrivateNote, page_index: int, note_index: int) -> bytes:
    x0, y0, x1, y1 = 516, 800, 540, 824
    parts = [
        b"<< /Type /Annot /Subtype /Text",
        f"/Rect [{x0} {y0} {x1} {y1}]".encode("ascii"),
        b"/T " + _pdf_utf16_string(note.title),
        b"/Contents " + _pdf_utf16_string(note.contents),
        b"/NM " + _pdf_literal(f"{note.name}-p{page_index + 1}-{note_index}"),
        b"/F 4 /C [1 0.85 0.2] /Border [0 0 1] /CA 1",
        b">>",
    ]
    return b"\n".join(parts)


def build_pdf(spec: FixtureSpec) -> bytes:
    page_count = len(ANNOUNCEMENT_PAGES)
    writer = _PdfWriter()

    catalog_id = writer.reserve_id()
    pages_tree_id = writer.reserve_id()
    font_descriptor_id = writer.reserve_id()
    cid_font_id = writer.reserve_id()
    type0_font_id = writer.reserve_id()
    info_id = writer.reserve_id()

    page_ids: List[int] = []
    content_ids: List[int] = []
    annotation_ids: List[List[int]] = []
    for page_index in range(page_count):
        page_ids.append(writer.reserve_id())
        content_ids.append(writer.reserve_id())
        page_annot_ids: List[int] = []
        for _note in spec.notes[page_index]:
            page_annot_ids.append(writer.reserve_id())
        annotation_ids.append(page_annot_ids)

    writer.set_body(
        font_descriptor_id,
        b"<< /Type /FontDescriptor /FontName /STSong-Light /Flags 6 "
        b"/FontBBox [0 -200 1000 900] /ItalicAngle 0 /Ascent 880 "
        b"/Descent -120 /CapHeight 700 /StemV 80 >>",
    )
    writer.set_body(
        cid_font_id,
        (
            b"<< /Type /Font /Subtype /CIDFontType0 /BaseFont /STSong-Light "
            b"/CIDSystemInfo << /Registry (Adobe) /Ordering (GB1) /Supplement 4 >> "
            + f"/FontDescriptor {font_descriptor_id} 0 R /DW 1000 >>".encode("ascii")
        ),
    )
    writer.set_body(
        type0_font_id,
        b"<< /Type /Font /Subtype /Type0 /BaseFont /STSong-Light "
        b"/Encoding /UniGB-UCS2-H /DescendantFonts ["
        + f"{cid_font_id} 0 R".encode("ascii")
        + b"] >>",
    )
    writer.set_body(
        info_id,
        b"<< /Title "
        + _pdf_utf16_string(ANNOUNCEMENT_TITLE)
        + b" /Author "
        + _pdf_utf16_string(spec.author)
        + b" /Subject "
        + _pdf_utf16_string(PUBLIC_SUBJECT)
        + b" /Creator "
        + _pdf_literal("pdfplumber export contract acceptance")
        + b" /Producer "
        + _pdf_literal(PRODUCER)
        + b" /CreationDate ("
        + CREATION_DATE.encode("ascii")
        + b") /ModDate ("
        + CREATION_DATE.encode("ascii")
        + b") >>",
    )

    for page_index in range(page_count):
        writer.set_body(
            content_ids[page_index],
            _content_stream(ANNOUNCEMENT_PAGES[page_index], page_index, page_count),
        )
        for note_index, (note, annot_id) in enumerate(
            zip(spec.notes[page_index], annotation_ids[page_index])
        ):
            writer.set_body(annot_id, _annotation_body(note, page_index, note_index))

        annot_refs = b" ".join(
            f"{annot_id} 0 R".encode("ascii") for annot_id in annotation_ids[page_index]
        )
        annot_entry = (
            b" /Annots [" + annot_refs + b"]"
            if spec.include_annotations and annot_refs
            else b""
        )
        writer.set_body(
            page_ids[page_index],
            b"<< /Type /Page /Parent "
            + f"{pages_tree_id} 0 R".encode("ascii")
            + b" /MediaBox [0 0 595 842] "
            + b"/Resources << /Font << /F1 "
            + f"{type0_font_id} 0 R".encode("ascii")
            + b" >> >> /Contents "
            + f"{content_ids[page_index]} 0 R".encode("ascii")
            + annot_entry
            + b" >>",
        )

    kids = b" ".join(f"{pid} 0 R".encode("ascii") for pid in page_ids)
    writer.set_body(
        pages_tree_id,
        b"<< /Type /Pages /Kids ["
        + kids
        + b"] /Count "
        + str(page_count).encode("ascii")
        + b">>",
    )
    writer.set_body(
        catalog_id,
        b"<< /Type /Catalog /Pages " + f"{pages_tree_id} 0 R".encode("ascii") + b" >>",
    )

    return writer.serialize(root_id=catalog_id, info_id=info_id)


def write_fixtures(directory: str | pathlib.Path) -> Dict[str, pathlib.Path]:
    directory = pathlib.Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    paths: Dict[str, pathlib.Path] = {}
    for spec in FIXTURE_SPECS:
        target = directory / spec.filename
        target.write_bytes(build_pdf(spec))
        paths[spec.key] = target
    return paths


if __name__ == "__main__":
    import sys

    out_dir = (
        sys.argv[1] if len(sys.argv) > 1 else pathlib.Path(__file__).parent / "fixtures"
    )
    written = write_fixtures(out_dir)
    for key, path in written.items():
        print(f"{key}: {path} ({path.stat().st_size} bytes)")
