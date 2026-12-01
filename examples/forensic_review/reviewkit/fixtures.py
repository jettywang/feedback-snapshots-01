"""Generate the two independent small demonstration PDFs and the checklist.

The PDFs are written with a tiny dependency-free PDF writer using the
standard Helvetica font, so the example has no reportlab/network dependency
and the extracted text is deterministic.  Content is ASCII-only on purpose:
unique tokens make duplicate citations and recovered pages easy to assert.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Sequence

ALPHA_PAGES: list[list[str]] = [
    [
        "FORENSIC REVIEW DEMO - SOURCE EVIDENCE ALPHA",
        "DOCUMENT ID: EVID-ALPHA (independent document A)",
        "EXHIBIT: A-1 WITNESS STATEMENT",
        "SESSION: FR-20261202-01 / FORENSIC REVIEW",
        "TOKEN: ALPHA-P1-7K2Q-2026",
        "Statement: the sealed package reached the evidence desk at 09:12.",
    ],
    [
        "FORENSIC REVIEW DEMO - SOURCE EVIDENCE ALPHA",
        "DOCUMENT ID: EVID-ALPHA",
        "EXHIBIT: A-2 CHAIN OF CUSTODY",
        "TOKEN: ALPHA-P2-9M4X-2026",
        "Custody: reviewer Zhou Yan signed for the case at 10:05.",
        "Handover count: 1 box, 2 envelopes, intact seal.",
    ],
    [
        "FORENSIC REVIEW DEMO - SOURCE EVIDENCE ALPHA",
        "DOCUMENT ID: EVID-ALPHA",
        "EXHIBIT: A-3 PHOTO LOG",
        "TOKEN: ALPHA-P3-3T8V-2026",
        "Photo log: 12 frames registered; contact sheet attached.",
    ],
]

BETA_PAGES_V1: list[list[str]] = [
    [
        "FORENSIC REVIEW DEMO - SOURCE EVIDENCE BETA",
        "DOCUMENT ID: EVID-BETA (independent document B)",
        "EXHIBIT: B-1 SERVER ACCESS LOG",
        "TOKEN: BETA-P1-5H7N-2026",
        "Log line: audit-01 logged in from 10.20.0.14 at 08:47.",
        "Log line: export job FR-20261202 started at 08:49.",
    ],
    [
        "FORENSIC REVIEW DEMO - SOURCE EVIDENCE BETA",
        "DOCUMENT ID: EVID-BETA",
        "EXHIBIT: B-2 EXPORT MANIFEST",
        "TOKEN: BETA-P2-8R1W-2026",
        "Manifest: 3 artifacts exported to review workspace.",
        "Note: selection SEL-006 requests B-3, which is pending recovery.",
    ],
]

BETA_RECOVERED_PAGE_3: list[str] = [
    "FORENSIC REVIEW DEMO - SOURCE EVIDENCE BETA",
    "DOCUMENT ID: EVID-BETA",
    "EXHIBIT: B-3 RECOVERED PAGE",
    "TOKEN: BETA-P3-6C2D-2026",
    "Recovery: page restored from the backup volume at 2026-12-02 11:40.",
    "Result: checklist item SEL-006 is now readable and cross-checkable.",
]

EXAMPLE_CHECKLIST: dict[str, Any] = {
    "review_id": "FR-20261202-01",
    "title": "取证复核会示例清单（两份独立小档）",
    "investigator": "调查员 周砚",
    "submitted_at": "2026-12-02T09:00:00+08:00",
    "docs_root": "docs",
    "selections": [
        {
            "item_id": "SEL-001",
            "source_id": "EVID-ALPHA",
            "file": "evidence_alpha.pdf",
            "page": 1,
            "reason": "A-1 证人陈述首页，复核会开场核对",
            "tags": ["陈述", "首页"],
        },
        {
            "item_id": "SEL-002",
            "source_id": "EVID-BETA",
            "file": "evidence_beta.pdf",
            "page": 1,
            "reason": "B-1 服务器访问日志",
            "tags": ["日志"],
        },
        {
            "item_id": "SEL-003",
            "source_id": "EVID-ALPHA",
            "file": "evidence_alpha.pdf",
            "page": 2,
            "reason": "A-2 监管链记录",
            "tags": ["监管链"],
        },
        {
            "item_id": "SEL-004",
            "source_id": "EVID-ALPHA",
            "file": "evidence_alpha.pdf",
            "page": 1,
            "reason": "重复引用：讨论封装时再次指向 A-1 同一页",
            "tags": ["重复引用"],
            "note": "与 SEL-001 指向同一物理页，调查单重复引用",
        },
        {
            "item_id": "SEL-005",
            "source_id": "EVID-BETA",
            "file": "evidence_beta.pdf",
            "page": 2,
            "reason": "B-2 导出清单",
            "tags": ["清单"],
        },
        {
            "item_id": "SEL-006",
            "source_id": "EVID-BETA",
            "file": "evidence_beta.pdf",
            "page": 3,
            "reason": "B-3 恢复页；初次核查时该页在档内不存在",
            "tags": ["缺页", "待恢复"],
        },
        {
            "item_id": "SEL-007",
            "source_id": "EVID-ALPHA",
            "file": "evidence_alpha.pdf",
            "page": 3,
            "reason": "A-3 照片日志",
            "tags": ["照片"],
        },
        {
            "item_id": "SEL-008",
            "source_id": "EVID-BETA",
            "file": "evidence_beta.pdf",
            "page": 1,
            "reason": "重复引用：比对登录时间时第二次引用 B-1",
            "tags": ["重复引用"],
            "note": "与 SEL-002 指向同一物理页",
        },
        {
            "item_id": "SEL-009",
            "source_id": "EVID-GAMMA",
            "file": "evidence_gamma.pdf",
            "page": 1,
            "reason": "清单另列的第三份材料；本次未入库，用于演示源档缺失失败事项",
            "tags": ["源档缺失"],
        },
    ],
}


def _pdf_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _content_stream(lines: Sequence[str]) -> bytes:
    parts = ["BT", "/F1 12 Tf"]
    for index, line in enumerate(lines):
        y = 742 - 18 * index
        parts.append(f"1 0 0 1 72 {y} Tm")
        parts.append(f"({_pdf_escape(line)}) Tj")
    parts.append("ET")
    return "\n".join(parts).encode("latin-1")


def write_pdf(path: str | Path, pages: Sequence[Sequence[str]]) -> Path:
    """Write a small valid one-font PDF with the given text lines per page."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    page_count = len(pages)
    if page_count == 0:
        raise ValueError("a PDF needs at least one page")

    font_object_number = 3 + 2 * page_count
    objects: dict[int, bytes] = {
        1: b"<< /Type /Catalog /Pages 2 0 R >>",
        2: (
            f"<< /Type /Pages /Count {page_count} /Kids "
            f"[{ ' '.join(f'{3 + 2*i} 0 R' for i in range(page_count)) }] >>"
        ).encode("latin-1"),
    }

    for index, lines in enumerate(pages):
        page_number = 3 + 2 * index
        content_number = page_number + 1
        stream = _content_stream(lines)
        objects[content_number] = (
            b"<< /Length "
            + str(len(stream)).encode("ascii")
            + b" >>\nstream\n"
            + stream
            + b"\nendstream"
        )
        objects[page_number] = (
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 {font_object_number} 0 R >> >> "
            f"/Contents {content_number} 0 R >>"
        ).encode("latin-1")

    objects[font_object_number] = (
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
    )

    output = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: dict[int, int] = {}
    for number in range(1, font_object_number + 1):
        offsets[number] = len(output)
        output.extend(f"{number} 0 obj\n".encode("latin-1"))
        output.extend(objects[number])
        output.extend(b"\nendobj\n")

    xref_position = len(output)
    output.extend(f"xref\n0 {font_object_number + 1}\n".encode("ascii"))
    output.extend(b"0000000000 65535 f \n")
    for number in range(1, font_object_number + 1):
        output.extend(f"{offsets[number]:010d} 00000 n \n".encode("ascii"))
    output.extend(
        f"trailer\n<< /Size {font_object_number + 1} /Root 1 0 R >>\n"
        f"startxref\n{xref_position}\n%%EOF\n".encode("ascii")
    )
    target.write_bytes(bytes(output))
    return target


def beta_pages(*, recovered: bool) -> list[list[str]]:
    pages = [list(page) for page in BETA_PAGES_V1]
    if recovered:
        pages.append(list(BETA_RECOVERED_PAGE_3))
    return pages


def write_example_docs(docs_dir: str | Path, *, beta_recovered: bool = False) -> dict[str, Path]:
    """Write the two independent PDFs.

    ``beta_recovered=False`` yields the initial 2-page beta (SEL-006 is out of
    range); ``True`` yields the recovered 3-page beta.  Alpha is always the
    same deterministic 3-page document.
    """
    docs = Path(docs_dir)
    alpha = write_pdf(docs / "evidence_alpha.pdf", ALPHA_PAGES)
    beta = write_pdf(docs / "evidence_beta.pdf", beta_pages(recovered=beta_recovered))
    return {"alpha": alpha, "beta": beta}


def write_example_checklist(path: str | Path) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(EXAMPLE_CHECKLIST, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return target
