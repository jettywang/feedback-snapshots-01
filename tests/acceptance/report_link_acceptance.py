# coding=utf-8
"""Safe end-to-end acceptance for the side-by-side Mammoth report page.

Scenario covered
-----------------
A report aggregation page places two Mammoth HTML outputs next to each other.
The two source ``.docx`` documents both contain a bookmark with the same name
(``chapter-overview``) and an internal table-of-contents hyperlink pointing at
it.  Report Alpha also contains real Word comments (the ``word/comments.xml``
part, i.e. system-generated comments) so that Mammoth emits converter-generated
comment reference links and comment anchors when the
``comment-reference => sup`` style mapping is enabled.

The harness is deliberately black-box: it only uses the public
``mammoth.convert_to_html`` API, writes real ``.docx`` fixtures with the stdlib
``zipfile``/XML stack, produces the final standalone and aggregated HTML files,
and resolves every in-page link from the *final written HTML* against the real
DOM id index.  Nothing here reaches into Mammoth internals.

What it verifies
----------------
1. User-configured per-report ``id_prefix`` values are applied to both body
   bookmarks and TOC hyperlinks.
2. Same-named bookmarks in the two reports resolve to their own report panel
   in the side-by-side page (no collision / cross-report navigation).
3. Body bookmark links are audited together with converter-generated comment
   reference links (``comment-<id>`` targets and ``comment-ref-<id>`` back
   links), including target document and target type.
4. A legal TOC reference whose target is temporarily absent (Beta's
   ``chapter-pending``) is reported as a structured finding instead of
   crashing or being silently treated as resolved.
5. A single document exported on its own keeps the original locating
   semantics: empty prefix -> bare ``#chapter-overview`` / ``#comment-0``
   anchors inside that one document.
6. A dedicated not-found control document (``chapter-ghost``) is flagged as
   missing by the same resolver.

Run directly::

    .venv/bin/python tests/acceptance/report_link_acceptance.py
    .venv/bin/python tests/acceptance/report_link_acceptance.py \
        --output-dir "$TMPDIR/my-acceptance" --config my-prefix-config.json

The module is also imported by ``report_links_acceptance_tests.py``.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import re
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import unquote
from html.parser import HTMLParser
from xml.sax.saxutils import escape

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import mammoth  # noqa: E402


W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
R_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
CT_NS = "http://schemas.openxmlformats.org/package/2006/content-types"
PR_NS = "http://schemas.openxmlformats.org/package/2006/relationships"

COMMENT_STYLE_MAP = "comment-reference => sup"
SHARED_BOOKMARK = "chapter-overview"

#: Default user configuration for the acceptance scenario.  Prefixes are part
#: of the user-facing aggregation configuration; they are never hard-coded into
#: the generated documents, so a standalone export keeps the original semantics.
DEFAULT_CONFIG: Dict[str, Any] = {
    "style_map": COMMENT_STYLE_MAP,
    "page_title": "报告聚合页 · 同名章节链接安全验收",
    "reports": [
        {
            "id": "alpha",
            "title": "Alpha 报告",
            "file": "report-alpha.docx",
            "prefix": "alpha__",
            "bookmark_name": SHARED_BOOKMARK,
            "bookmark_title": "第一章 总览（Alpha 正文）",
            "toc_label": "目录 · 第一章 总览（Alpha）",
            "marker": "alpha-marker-7781",
            "dangling_toc": [],
            "comments": [
                {
                    "id": "0",
                    "author": "验收系统",
                    "initials": "SYS",
                    "annotated_text": "Alpha 报告中被系统批注的关键结论一。",
                    "comment_text": "转换器应为这条系统注释生成 comment 引用与锚点。",
                },
                {
                    "id": "1",
                    "author": "验收系统",
                    "initials": "SYS",
                    "annotated_text": "Alpha 报告中被系统批注的关键结论二。",
                    "comment_text": "第二条系统注释，用于一起核对多组转换引用。",
                },
            ],
        },
        {
            "id": "beta",
            "title": "Beta 报告",
            "file": "report-beta.docx",
            "prefix": "beta__",
            "bookmark_name": SHARED_BOOKMARK,
            "bookmark_title": "第一章 总览（Beta 正文）",
            "toc_label": "目录 · 第一章 总览（Beta）",
            "marker": "beta-marker-9923",
            # A legitimate TOC entry whose target bookmark has not been generated
            # yet.  The combined audit must report it, not fail the whole run.
            "dangling_toc": [
                {
                    "anchor": "chapter-pending",
                    "label": "目录 · 第二章 待补章节（目标暂缺）",
                }
            ],
            "comments": [],
        },
    ],
    "control": {
        "id": "missing-control",
        "title": "未找到目标对照",
        "file": "control-missing.docx",
        "prefix": "",
        "marker": "control-marker-5510",
        "entries": [
            {"anchor": "chapter-ghost", "label": "目录 · 幽灵章节（无目标对照）", "present": False},
            {"anchor": "chapter-real", "label": "目录 · 真实章节", "present": True},
        ],
    },
}


# ---------------------------------------------------------------------------
# Minimal, dependency-free .docx fixture builder
# ---------------------------------------------------------------------------

def _xml_text(value: str) -> str:
    return escape(str(value), {'"': "&quot;"})


def _toc_paragraph(anchor: str, label: str) -> str:
    return (
        '<w:p><w:hyperlink w:anchor="{anchor}">'
        '<w:r><w:t xml:space="preserve">{label}</w:t></w:r>'
        "</w:hyperlink></w:p>"
    ).format(anchor=_xml_text(anchor), label=_xml_text(label))


def _bookmark_paragraph(bookmark_id: int, name: str, title: str) -> str:
    return (
        '<w:p><w:bookmarkStart w:id="{bid}" w:name="{name}"/>'
        '<w:r><w:t xml:space="preserve">{title}</w:t></w:r>'
        '<w:bookmarkEnd w:id="{bid}"/></w:p>'
    ).format(bid=bookmark_id, name=_xml_text(name), title=_xml_text(title))


def _plain_paragraph(text: str) -> str:
    return '<w:p><w:r><w:t xml:space="preserve">{text}</w:t></w:r></w:p>'.format(
        text=_xml_text(text)
    )


def _comment_paragraph(comment_id: str, annotated_text: str) -> str:
    return (
        '<w:p>'
        '<w:commentRangeStart w:id="{cid}"/>'
        '<w:r><w:t xml:space="preserve">{text}</w:t></w:r>'
        '<w:commentRangeEnd w:id="{cid}"/>'
        '<w:r><w:rPr><w:rStyle w:val="CommentReference"/></w:rPr>'
        '<w:commentReference w:id="{cid}"/></w:r>'
        "</w:p>"
    ).format(cid=_xml_text(comment_id), text=_xml_text(annotated_text))


def _document_xml(body: str) -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<w:document xmlns:w="{w}" xmlns:r="{r}"><w:body>{body}'
        '<w:sectPr><w:pgSz w:w="11906" w:h="16838"/>'
        '<w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440"/>'
        "</w:sectPr></w:body></w:document>"
    ).format(w=W_NS, r=R_NS, body=body)


def _comments_xml(comments: List[Dict[str, Any]]) -> str:
    rows = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n',
            '<w:comments xmlns:w="{0}">'.format(W_NS)]
    for comment in comments:
        rows.append(
            '<w:comment w:id="{cid}" w:author="{author}" w:initials="{initials}" '
            'w:date="2026-12-06T00:00:00Z">'
            '<w:p><w:r><w:t xml:space="preserve">{text}</w:t></w:r></w:p>'
            "</w:comment>".format(
                cid=_xml_text(comment["id"]),
                author=_xml_text(comment.get("author", "验收系统")),
                initials=_xml_text(comment.get("initials", "SYS")),
                text=_xml_text(comment["comment_text"]),
            )
        )
    rows.append("</w:comments>")
    return "".join(rows)


def _styles_xml() -> str:
    # Minimal styles part so the CommentReference run style resolves to its
    # name ("annotation reference"), matching Word-generated documents and
    # keeping Mammoth's conversion messages empty.
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<w:styles xmlns:w="{w}">'
        '<w:style w:type="paragraph" w:default="1" w:styleId="Normal">'
        "<w:name w:val=\"Normal\"/></w:style>"
        '<w:style w:type="character" w:styleId="CommentReference">'
        "<w:name w:val=\"annotation reference\"/></w:style>"
        '<w:style w:type="paragraph" w:styleId="CommentText">'
        "<w:name w:val=\"annotation text\"/></w:style>"
        "</w:styles>"
    ).format(w=W_NS)


def _content_types_xml(with_comments: bool, with_styles: bool = True) -> str:
    overrides = [
        '<Override PartName="/word/document.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
    ]
    if with_styles:
        overrides.append(
            '<Override PartName="/word/styles.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>'
        )
    if with_comments:
        overrides.append(
            '<Override PartName="/word/comments.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.comments+xml"/>'
        )
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<Types xmlns="{ct}">'
        '<Default Extension="rels" '
        'ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        "{overrides}</Types>"
    ).format(ct=CT_NS, overrides="".join(overrides))


def _root_rels_xml() -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<Relationships xmlns="{pr}">'
        '<Relationship Id="rIdOfficeDocument" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="word/document.xml"/></Relationships>'
    ).format(pr=PR_NS)


def _document_rels_xml(with_comments: bool, with_styles: bool = True) -> str:
    rels = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n',
            '<Relationships xmlns="{pr}">'.format(pr=PR_NS)]
    if with_styles:
        rels.append(
            '<Relationship Id="rIdStyles" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" '
            'Target="styles.xml"/>'
        )
    if with_comments:
        rels.append(
            '<Relationship Id="rIdComments" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments" '
            'Target="comments.xml"/>'
        )
    rels.append("</Relationships>")
    return "".join(rels)


def build_docx(
    path: Path,
    toc_entries: List[Dict[str, str]],
    bookmarks: List[Dict[str, str]],
    marker: Optional[str] = None,
    comments: Optional[List[Dict[str, Any]]] = None,
) -> Path:
    """Build a small valid .docx fixture at ``path``.

    ``toc_entries``: ``[{"anchor": ..., "label": ...}]`` rendered as internal
    ``w:hyperlink w:anchor`` entries (the chapter directory / TOC links).
    ``bookmarks``: ``[{"name": ..., "title": ...}]`` rendered as
    ``w:bookmarkStart``/``w:bookmarkEnd`` around a heading-like paragraph.
    ``comments``: optional Word comments part plus ``commentReference`` runs.
    """
    comments = comments or []
    body_parts: List[str] = []
    for entry in toc_entries:
        body_parts.append(_toc_paragraph(entry["anchor"], entry["label"]))

    bookmark_id = 100
    for bookmark in bookmarks:
        body_parts.append(_bookmark_paragraph(
            bookmark_id, bookmark["name"], bookmark["title"]
        ))
        bookmark_id += 1

    for comment in comments:
        body_parts.append(_comment_paragraph(comment["id"], comment["annotated_text"]))

    if marker:
        body_parts.append(_plain_paragraph(marker))

    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(str(path), "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml",
                         _content_types_xml(with_comments=bool(comments)))
        archive.writestr("_rels/.rels", _root_rels_xml())
        archive.writestr("word/_rels/document.xml.rels",
                         _document_rels_xml(with_comments=bool(comments)))
        archive.writestr("word/styles.xml", _styles_xml())
        archive.writestr("word/document.xml", _document_xml("".join(body_parts)))
        if comments:
            archive.writestr("word/comments.xml", _comments_xml(comments))
    return path


def build_report_fixture(output_dir: Path, report: Dict[str, Any]) -> Path:
    toc_entries = [{"anchor": report["bookmark_name"], "label": report["toc_label"]}]
    toc_entries.extend(report.get("dangling_toc", []))
    bookmarks = [{
        "name": report["bookmark_name"],
        "title": report["bookmark_title"],
    }]
    return build_docx(
        output_dir / "fixtures" / report["file"],
        toc_entries=toc_entries,
        bookmarks=bookmarks,
        marker=report.get("marker"),
        comments=report.get("comments") or [],
    )


def build_control_fixture(output_dir: Path, control: Dict[str, Any]) -> Path:
    toc_entries = [
        {"anchor": entry["anchor"], "label": entry["label"]}
        for entry in control["entries"]
    ]
    bookmarks = [
        {"name": entry["anchor"], "title": "章节目标 · {0}".format(entry["anchor"])}
        for entry in control["entries"]
        if entry.get("present", True)
    ]
    return build_docx(
        output_dir / "fixtures" / control["file"],
        toc_entries=toc_entries,
        bookmarks=bookmarks,
        marker=control.get("marker"),
    )


# ---------------------------------------------------------------------------
# Mammoth conversion wrappers (public API only)
# ---------------------------------------------------------------------------

def convert_docx_to_html(docx_path: Path, prefix: str, style_map_text: str) -> Dict[str, Any]:
    with open(str(docx_path), "rb") as fileobj:
        result = mammoth.convert_to_html(
            fileobj,
            id_prefix=prefix or "",
            style_map=style_map_text,
        )
    return {"html": result.value, "messages": [str(message) for message in result.messages]}


# ---------------------------------------------------------------------------
# Final-HTML link resolver
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class LinkTrace:
    href: str
    fragment: str
    source_report: str
    link_text: str
    link_own_id: Optional[str]
    status: str  # "resolved" | "missing"
    target_id: Optional[str] = None
    target_report: Optional[str] = None
    target_tag: Optional[str] = None
    target_type: Optional[str] = None


@dataclasses.dataclass
class AuditReport:
    scope: str
    rows: List[LinkTrace]
    id_index: Dict[str, Dict[str, str]]

    @property
    def resolved(self) -> List[LinkTrace]:
        return [row for row in self.rows if row.status == "resolved"]

    @property
    def missing(self) -> List[LinkTrace]:
        return [row for row in self.rows if row.status == "missing"]


class _LinkIndexParser(HTMLParser):
    """Builds an id index and an ordered link list from final HTML.

    Nodes inside ``<section data-report-id="...">`` are attributed to that
    report panel; fragments without sections fall back to ``fallback_report``.
    """

    def __init__(self, fallback_report: str) -> None:
        super().__init__(convert_charrefs=True)
        self._fallback_report = fallback_report
        self.id_index: Dict[str, Dict[str, str]] = {}
        self.links: List[Dict[str, Any]] = []
        self._section_stack: List[str] = []
        self._anchor_stack: List[Dict[str, Any]] = []

    def _current_report(self) -> str:
        return self._section_stack[-1] if self._section_stack else self._fallback_report

    def handle_starttag(self, tag: str, attrs: List[tuple]) -> None:
        attributes = {name.lower(): value for name, value in attrs}

        if tag == "section" and attributes.get("data-report-id"):
            self._section_stack.append(attributes["data-report-id"])

        report_id = self._current_report()
        element_id = attributes.get("id")
        if element_id is not None:
            self.id_index[element_id] = {"tag": tag, "report": report_id}

        if tag == "a" and attributes.get("href") is not None:
            self._anchor_stack.append({
                "href": attributes["href"],
                "own_id": element_id,
                "report": report_id,
                "text_parts": [],
            })

    def handle_data(self, data: str) -> None:
        if self._anchor_stack:
            self._anchor_stack[-1]["text_parts"].append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "a" and self._anchor_stack:
            anchor = self._anchor_stack.pop()
            anchor["text"] = "".join(anchor.pop("text_parts")).strip()
            self.links.append(anchor)
        if tag == "section" and self._section_stack:
            self._section_stack.pop()


def classify_target_type(fragment: str, target_tag: Optional[str], prefix: str) -> str:
    """Classify a resolved target using Mammoth's generated id conventions.

    Body bookmarks keep the Word bookmark name (optionally user-prefixed);
    Mammoth generates ``comment-<id>`` / ``comment-ref-<id>`` for comments
    and the analogous ``footnote-*`` / ``endnote-*`` ids for notes.
    """
    bare = fragment
    if prefix and fragment.startswith(prefix):
        bare = fragment[len(prefix):]

    if re.fullmatch(r"comment-ref-\d+", bare):
        return "comment-back-reference"
    if re.fullmatch(r"comment-\d+", bare):
        return "comment-target"
    if re.fullmatch(r"(?:footnote|endnote)-ref-\d+", bare):
        return "note-back-reference"
    if re.fullmatch(r"(?:footnote|endnote)-\d+", bare):
        return "note-target"
    if target_tag == "dt":
        return "comment-target"
    return "body-bookmark"


def audit_html_text(
    html_text: str,
    fallback_report: str,
    report_prefixes: Optional[Dict[str, str]] = None,
) -> AuditReport:
    """Resolve every in-page ``#fragment`` link in ``html_text``."""
    report_prefixes = report_prefixes or {}
    parser = _LinkIndexParser(fallback_report)
    parser.feed(html_text)
    parser.close()

    rows: List[LinkTrace] = []
    for link in parser.links:
        href = link["href"]
        if not href.startswith("#") or href == "#":
            # External / protocol links are outside the in-document locating
            # semantics exercised by this acceptance.
            continue

        fragment = unquote(href[1:])
        target = parser.id_index.get(fragment)
        row = LinkTrace(
            href=href,
            fragment=fragment,
            source_report=link["report"],
            link_text=link["text"],
            link_own_id=link["own_id"],
            status="missing",
        )
        if target is not None:
            row.status = "resolved"
            row.target_id = fragment
            row.target_report = target["report"]
            row.target_tag = target["tag"]
            row.target_type = classify_target_type(
                fragment, target["tag"], report_prefixes.get(target["report"], "")
            )
        rows.append(row)

    return AuditReport(scope=fallback_report, rows=rows, id_index=dict(parser.id_index))


def audit_html_file(
    html_path: Path,
    fallback_report: str,
    report_prefixes: Optional[Dict[str, str]] = None,
) -> AuditReport:
    return audit_html_text(
        Path(html_path).read_text(encoding="utf-8"),
        fallback_report=fallback_report,
        report_prefixes=report_prefixes,
    )


# ---------------------------------------------------------------------------
# Side-by-side aggregation page
# ---------------------------------------------------------------------------

PAGE_CSS = """
* { box-sizing: border-box; }
body { margin: 0; padding: 24px; font-family: -apple-system, "PingFang SC", "Microsoft YaHei", sans-serif; color: #1f2933; background: #f5f7fa; }
h1 { font-size: 20px; margin: 0 0 16px; }
.report-aggregation { display: flex; flex-direction: row; gap: 24px; align-items: flex-start; }
.report-panel { flex: 1 1 0; min-width: 0; background: #ffffff; border: 1px solid #d9e2ec; border-radius: 10px; padding: 20px 24px; box-shadow: 0 1px 3px rgba(0,0,0,0.06); }
.report-panel-header { border-bottom: 2px solid #e4e7eb; margin-bottom: 14px; padding-bottom: 10px; }
.report-panel-header h2 { margin: 0 0 6px; font-size: 17px; }
.report-prefix { margin: 0; font-size: 12px; color: #52606d; }
.report-prefix code { background: #f0f4f8; padding: 1px 6px; border-radius: 4px; }
.report-panel a { color: #1a73e8; }
.report-panel dl { border-top: 1px dashed #cbd2d9; margin-top: 18px; padding-top: 12px; }
.report-panel dt { font-weight: 600; margin-top: 8px; }
.report-panel dd { margin: 4px 0 0 0; }
""".strip()


def render_aggregation_page(config: Dict[str, Any], panels: List[Dict[str, str]]) -> str:
    sections = []
    for panel in panels:
        sections.append(
            '<section class="report-panel" id="panel-{rid}" '
            'data-report-id="{rid}" data-id-prefix="{prefix}">'
            '<header class="report-panel-header">'
            "<h2>{title}</h2>"
            '<p class="report-prefix">用户配置前缀：<code>{prefix_display}</code></p>'
            "</header>"
            "{fragment}"
            "</section>".format(
                rid=_xml_text(panel["id"]),
                prefix=_xml_text(panel["prefix"]),
                prefix_display=_xml_text(panel["prefix"] or "（空，原始定位语义）"),
                title=_xml_text(panel["title"]),
                fragment=panel["html"],
            )
        )
    return (
        '<!DOCTYPE html>\n<html lang="zh-CN"><head><meta charset="utf-8">'
        "<title>{title}</title>"
        "<style>{css}</style></head>"
        "<body><h1>{title}</h1>"
        '<main class="report-aggregation">'
        "{sections}"
        "</main></body></html>"
    ).format(title=_xml_text(config.get("page_title", "报告聚合页")),
             css=PAGE_CSS, sections="\n".join(sections))


# ---------------------------------------------------------------------------
# Acceptance orchestration
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class CheckResult:
    check_id: str
    name: str
    ok: bool
    detail: str


@dataclasses.dataclass
class AcceptanceResult:
    output_dir: str
    config: Dict[str, Any]
    artifacts: Dict[str, str]
    conversion_messages: Dict[str, List[str]]
    standalone: Dict[str, AuditReport]
    aggregated: AuditReport
    control: AuditReport
    checks: List[CheckResult]

    @property
    def all_checks_passed(self) -> bool:
        return all(check.ok for check in self.checks)

    def to_jsonable(self) -> Dict[str, Any]:
        def convert(value: Any) -> Any:
            if isinstance(value, AuditReport):
                return {
                    "scope": value.scope,
                    "rows": [convert(row) for row in value.rows],
                    "resolved": [convert(row) for row in value.resolved],
                    "missing": [convert(row) for row in value.missing],
                    "id_index": value.id_index,
                }
            if dataclasses.is_dataclass(value):
                return {key: convert(item) for key, item in dataclasses.asdict(value).items()}
            if isinstance(value, dict):
                return {key: convert(item) for key, item in value.items()}
            if isinstance(value, (list, tuple)):
                return [convert(item) for item in value]
            if isinstance(value, Path):
                return str(value)
            return value

        return convert({
            "output_dir": self.output_dir,
            "config": self.config,
            "artifacts": self.artifacts,
            "conversion_messages": self.conversion_messages,
            "standalone": self.standalone,
            "aggregated": self.aggregated,
            "control": self.control,
            "checks": self.checks,
            "all_checks_passed": self.all_checks_passed,
        })


def _find_row(audit: AuditReport, href: str) -> Optional[LinkTrace]:
    for row in audit.rows:
        if row.href == href:
            return row
    return None


def _add_check(checks: List[CheckResult], check_id: str, name: str, ok: bool, detail: str) -> None:
    checks.append(CheckResult(check_id=check_id, name=name, ok=bool(ok), detail=detail))


def run_acceptance(output_dir: Path | str, config: Optional[Dict[str, Any]] = None) -> AcceptanceResult:
    """Build fixtures, run both export modes, audit final links and evaluate."""
    cfg = json.loads(json.dumps(config or DEFAULT_CONFIG))  # deep copy
    out = Path(output_dir)
    (out / "exports").mkdir(parents=True, exist_ok=True)
    (out / "aggregated").mkdir(parents=True, exist_ok=True)
    (out / "report").mkdir(parents=True, exist_ok=True)

    (out / "config" / "user-config.json").parent.mkdir(parents=True, exist_ok=True)
    (out / "config" / "user-config.json").write_text(
        json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    style_map_text = cfg.get("style_map", COMMENT_STYLE_MAP)
    artifacts: Dict[str, str] = {"user_config": str(out / "config" / "user-config.json")}
    conversion_messages: Dict[str, List[str]] = {}

    # --- Build the two same-name-bookmark documents + the control ----------
    docx_paths: Dict[str, Path] = {}
    for report in cfg["reports"]:
        docx_paths[report["id"]] = build_report_fixture(out, report)
        artifacts["fixture_" + report["id"]] = str(docx_paths[report["id"]])

    control = cfg["control"]
    control_path = build_control_fixture(out, control)
    docx_paths[control["id"]] = control_path
    artifacts["fixture_control"] = str(control_path)

    # --- One independent export per report: original locating semantics ---
    standalone_audits: Dict[str, AuditReport] = {}
    for report in cfg["reports"]:
        rid = report["id"]
        exported = convert_docx_to_html(docx_paths[rid], prefix="", style_map_text=style_map_text)
        conversion_messages["standalone_" + rid] = exported["messages"]
        html_path = out / "exports" / "{0}.standalone.html".format(rid)
        html_path.write_text(exported["html"], encoding="utf-8")
        artifacts["standalone_html_" + rid] = str(html_path)
        standalone_audits[rid] = audit_html_file(
            html_path, fallback_report=rid, report_prefixes={rid: ""}
        )

    control_export = convert_docx_to_html(control_path, prefix="", style_map_text=style_map_text)
    conversion_messages["control"] = control_export["messages"]
    control_html_path = out / "exports" / "{0}.html".format(control["id"])
    control_html_path.write_text(control_export["html"], encoding="utf-8")
    artifacts["control_html"] = str(control_html_path)
    control_audit = audit_html_file(
        control_html_path,
        fallback_report=control["id"],
        report_prefixes={control["id"]: control.get("prefix", "")},
    )

    # --- One side-by-side generation with user-configured prefixes -------
    panels: List[Dict[str, str]] = []
    aggregated_fragments: Dict[str, str] = {}
    for report in cfg["reports"]:
        rid = report["id"]
        prefix = report.get("prefix", "")
        exported = convert_docx_to_html(
            docx_paths[rid], prefix=prefix, style_map_text=style_map_text
        )
        conversion_messages["aggregated_" + rid] = exported["messages"]
        aggregated_fragments[rid] = exported["html"]
        panels.append({"id": rid, "title": report["title"], "prefix": prefix,
                       "html": exported["html"]})

    aggregated_html = render_aggregation_page(cfg, panels)
    aggregated_path = out / "aggregated" / "report-aggregation.html"
    aggregated_path.write_text(aggregated_html, encoding="utf-8")
    artifacts["aggregated_html"] = str(aggregated_path)

    prefix_map = {report["id"]: report.get("prefix", "") for report in cfg["reports"]}
    aggregated_audit = audit_html_file(
        aggregated_path, fallback_report="aggregation", report_prefixes=prefix_map
    )

    # --- Evaluate the acceptance predicates --------------------------------
    checks: List[CheckResult] = []
    reports_by_id = {report["id"]: report for report in cfg["reports"]}

    distinct_prefixes = {report.get("prefix", "") for report in cfg["reports"]}
    _add_check(
        checks, "user-prefix-configured",
        "用户配置的前缀互不相同且写入最终并排页",
        len(distinct_prefixes) == len(cfg["reports"])
        and all(prefix_map[rid] for rid in prefix_map)
        and all('data-id-prefix="{0}"'.format(prefix_map[rid]) in aggregated_html
                for rid in prefix_map),
        "prefixes={0}".format(prefix_map),
    )

    # Independent exports keep bare, unprefixed locating semantics.
    standalone_ok = True
    standalone_details: List[str] = []
    for report in cfg["reports"]:
        rid = report["id"]
        bookmark = report["bookmark_name"]
        audit = standalone_audits[rid]
        toc_row = _find_row(audit, "#{0}".format(bookmark))
        html_text = (out / "exports" / "{0}.standalone.html".format(rid)).read_text(encoding="utf-8")
        prefix_leak = report.get("prefix", "") in html_text
        ok = (
            toc_row is not None and toc_row.status == "resolved"
            and toc_row.target_id == bookmark
            and toc_row.target_report == rid
            and toc_row.target_type == "body-bookmark"
            and not prefix_leak
        )
        standalone_ok = standalone_ok and ok
        standalone_details.append(
            "{0}: href=#{1} -> {2} [{3}] leak={4}".format(
                rid, bookmark,
                toc_row.target_id if toc_row else None,
                toc_row.target_type if toc_row else "missing-link",
                prefix_leak,
            )
        )
        if report.get("comments"):
            for comment in report["comments"]:
                cid = comment["id"]
                ref_row = _find_row(audit, "#comment-{0}".format(cid))
                back_row = _find_row(audit, "#comment-ref-{0}".format(cid))
                ok = (
                    ref_row is not None and ref_row.status == "resolved"
                    and ref_row.target_type == "comment-target"
                    and ref_row.target_report == rid
                    and back_row is not None and back_row.status == "resolved"
                    and back_row.target_type == "comment-back-reference"
                    and back_row.target_report == rid
                )
                standalone_ok = standalone_ok and ok
                standalone_details.append(
                    "{0}: comment-{1} -> {2}; comment-ref-{1} -> {3}".format(
                        rid, cid,
                        ref_row.target_type if ref_row else None,
                        back_row.target_type if back_row else None,
                    )
                )
    _add_check(
        checks, "standalone-original-semantics",
        "独立导出仍沿原来的定位语义（空前缀：裸 #书签 / #comment 锚点）",
        standalone_ok, "; ".join(standalone_details),
    )

    # Side-by-side: same-named bookmarks must route to their own panel.
    routing_ok = True
    routing_details: List[str] = []
    for report in cfg["reports"]:
        rid = report["id"]
        prefix = report.get("prefix", "")
        bookmark = report["bookmark_name"]
        expected_href = "#{0}{1}".format(prefix, bookmark)
        row = _find_row(aggregated_audit, expected_href)
        ok = (
            row is not None and row.status == "resolved"
            and row.source_report == rid
            and row.target_report == rid
            and row.target_id == "{0}{1}".format(prefix, bookmark)
            and row.target_type == "body-bookmark"
            and row.target_tag == "a"
        )
        routing_ok = routing_ok and ok
        routing_details.append(
            "{0}: {1} -> report={2} id={3} type={4}".format(
                rid, expected_href,
                row.target_report if row else None,
                row.target_id if row else None,
                row.target_type if row else None,
            )
        )
    # The two same-named targets must be distinct DOM ids in distinct panels.
    alpha_target = _find_row(
        aggregated_audit,
        "#{0}{1}".format(prefix_map["alpha"], reports_by_id["alpha"]["bookmark_name"]),
    )
    beta_target = _find_row(
        aggregated_audit,
        "#{0}{1}".format(prefix_map["beta"], reports_by_id["beta"]["bookmark_name"]),
    )
    distinct_targets = (
        alpha_target is not None and beta_target is not None
        and alpha_target.target_id != beta_target.target_id
        and alpha_target.target_report != beta_target.target_report
    )
    routing_ok = routing_ok and distinct_targets
    _add_check(
        checks, "same-name-bookmark-routing",
        "同名章节目录在并排页分别到达各自报告的正文书签",
        routing_ok, "; ".join(routing_details) + "; distinct_panels={0}".format(distinct_targets),
    )

    # Combined audit: body bookmarks + converter-generated comment references.
    comment_ok = True
    comment_details: List[str] = []
    for report in cfg["reports"]:
        rid = report["id"]
        prefix = report.get("prefix", "")
        for comment in report.get("comments") or []:
            cid = comment["id"]
            target_row = _find_row(aggregated_audit, "#{0}comment-{1}".format(prefix, cid))
            back_row = _find_row(aggregated_audit, "#{0}comment-ref-{1}".format(prefix, cid))
            ok = (
                target_row is not None and target_row.status == "resolved"
                and target_row.source_report == rid
                and target_row.target_report == rid
                and target_row.target_type == "comment-target"
                and target_row.target_tag == "dt"
                and back_row is not None and back_row.status == "resolved"
                and back_row.source_report == rid
                and back_row.target_report == rid
                and back_row.target_type == "comment-back-reference"
                and back_row.target_tag == "a"
            )
            comment_ok = comment_ok and ok
            comment_details.append(
                "{0}: comment-{1}({2}) / comment-ref-{1}({3})".format(
                    rid, cid,
                    target_row.target_type if target_row else "MISSING",
                    back_row.target_type if back_row else "MISSING",
                )
            )
    observed_types = sorted({row.target_type for row in aggregated_audit.resolved})
    expected_types = {"body-bookmark", "comment-target", "comment-back-reference"}
    if not any(report.get("comments") for report in cfg["reports"]):
        expected_types.discard("comment-target")
        expected_types.discard("comment-back-reference")
    combined_ok = comment_ok and expected_types.issubset(set(observed_types))
    _add_check(
        checks, "combined-bookmark-and-comment-audit",
        "拼接核对同时覆盖正文书签与转换器生成的注释引用（含回链）",
        combined_ok,
        "observed_types={0}; {1}".format(observed_types, "; ".join(comment_details)),
    )

    # Every resolved aggregated link stays inside its source report panel.
    cross_report = [
        row for row in aggregated_audit.resolved
        if row.source_report != row.target_report
    ]
    _add_check(
        checks, "no-cross-report-navigation",
        "并排页所有已解析链接均落在来源报告面板内",
        not cross_report,
        "cross_report_rows={0}".format(len(cross_report)),
    )

    # Graceful reporting of a legal TOC reference that temporarily lacks target.
    expected_missing = []
    for report in cfg["reports"]:
        prefix = report.get("prefix", "")
        for dangling in report.get("dangling_toc", []):
            expected_missing.append({
                "href": "#{0}{1}".format(prefix, dangling["anchor"]),
                "source_report": report["id"],
                "anchor": dangling["anchor"],
            })

    def _bare_anchor(row: LinkTrace) -> str:
        prefix = prefix_map.get(row.source_report, "")
        if prefix and row.fragment.startswith(prefix):
            return row.fragment[len(prefix):]
        return row.fragment

    actual_missing = [
        {"href": row.href, "source_report": row.source_report, "anchor": _bare_anchor(row)}
        for row in aggregated_audit.missing
    ]
    missing_reported = sorted(actual_missing, key=lambda item: item["href"]) == sorted(
        expected_missing, key=lambda item: item["href"]
    )
    # The dangling reference must stay unresolved even though another report
    # owns a same-named bookmark elsewhere on the page.
    missing_does_not_hit_other_report = all(
        row.target_report is None and row.status == "missing"
        for row in aggregated_audit.missing
    )
    _add_check(
        checks, "temporary-missing-target-reported",
        "合法目录引用暂时缺目标时输出结构化缺失报告（不崩溃、不误命中他报）",
        missing_reported and missing_does_not_hit_other_report,
        "expected={0}; reported={1}".format(expected_missing, actual_missing),
    )

    # Dedicated not-found control.
    control_missing_hrefs = [row.href for row in control_audit.missing]
    control_ghost = _find_row(control_audit, "#chapter-ghost")
    control_real = _find_row(control_audit, "#chapter-real")
    control_ok = (
        control_missing_hrefs == ["#chapter-ghost"]
        and control_ghost is not None and control_ghost.status == "missing"
        and control_ghost.target_id is None
        and control_real is not None and control_real.status == "resolved"
        and control_real.target_type == "body-bookmark"
    )
    _add_check(
        checks, "not-found-control",
        "单独的未找到目标对照被解析器明确标记为 missing",
        control_ok,
        "missing={0}; ghost={1}; real={2}".format(
            control_missing_hrefs,
            control_ghost.status if control_ghost else None,
            control_real.target_type if control_real else None,
        ),
    )

    # Clean conversions (fixtures ship the styles Mammoth needs).
    noisy = {key: messages for key, messages in conversion_messages.items() if messages}
    _add_check(
        checks, "conversion-messages-clean",
        "全部转换无 warning/error 消息",
        not noisy,
        "noisy={0}".format(noisy) if noisy else "all conversions clean",
    )

    result = AcceptanceResult(
        output_dir=str(out),
        config=cfg,
        artifacts=artifacts,
        conversion_messages=conversion_messages,
        standalone=standalone_audits,
        aggregated=aggregated_audit,
        control=control_audit,
        checks=checks,
    )

    report_json = out / "report" / "acceptance-report.json"
    report_json.write_text(
        json.dumps(result.to_jsonable(), ensure_ascii=False, indent=2), encoding="utf-8"
    )
    artifacts["report_json"] = str(report_json)
    report_txt = out / "report" / "acceptance-report.txt"
    report_txt.write_text(render_text_report(result), encoding="utf-8")
    artifacts["report_txt"] = str(report_txt)

    return result


# ---------------------------------------------------------------------------
# Human-readable evidence report
# ---------------------------------------------------------------------------

def _format_trace(row: LinkTrace, indent: str = "  ") -> List[str]:
    if row.status == "resolved":
        return [
            "{indent}[RESOLVED] {href}".format(indent=indent, href=row.href),
            "{indent}  链接文本: {text}".format(indent=indent, text=row.link_text or "(无文本)"),
            "{indent}  -> 目标文档: {report} | 目标类型: {kind} | 目标标签: <{tag}> | 目标 id: {tid}".format(
                indent=indent,
                report=row.target_report,
                kind=row.target_type,
                tag=row.target_tag,
                tid=row.target_id,
            ),
        ]
    return [
        "{indent}[MISSING ] {href} (来源报告: {source})".format(
            indent=indent, href=row.href, source=row.source_report
        ),
        "{indent}  链接文本: {text}".format(indent=indent, text=row.link_text or "(无文本)"),
        "{indent}  -> 最终 DOM 中不存在 id={fragment} 的目标；已作为缺失发现上报，".format(
            indent=indent, fragment=row.fragment
        ),
        "{indent}     不会回退命中其他报告的同名锚点（前缀命名空间隔离）。".format(indent=indent),
    ]


def render_text_report(result: AcceptanceResult) -> str:
    lines: List[str] = []
    config = result.config
    lines.append("=" * 78)
    lines.append("Mammoth 报告聚合页 · 链接定位安全验收报告")
    lines.append("=" * 78)
    lines.append("输出目录: {0}".format(result.output_dir))
    prefix_summary = ", ".join(
        "{rid}={prefix!r}".format(rid=report["id"], prefix=report.get("prefix", ""))
        for report in config["reports"]
    )
    lines.append("用户前缀配置: {0}".format(prefix_summary))
    lines.append("样式映射: {0}".format(config.get("style_map", COMMENT_STYLE_MAP)))
    lines.append("")

    lines.append("[1] 一次独立导出（单文档外发；id_prefix 为空，沿用原始定位语义）")
    lines.append("-" * 78)
    for report in config["reports"]:
        rid = report["id"]
        lines.append("● {0} ({1})".format(report["title"], report["file"]))
        for row in result.standalone[rid].rows:
            lines.extend(_format_trace(row))
        lines.append("")

    lines.append("[2] 一次并排生成（最终实际链接溯源：{0}）".format(
        Path(result.artifacts["aggregated_html"]).name
    ))
    lines.append("-" * 78)
    for row in result.aggregated.rows:
        lines.extend(_format_trace(row))
    lines.append("")
    lines.append(
        "并排页合计: 链接行 {total}，已解析 {resolved}，缺失 {missing}".format(
            total=len(result.aggregated.rows),
            resolved=len(result.aggregated.resolved),
            missing=len(result.aggregated.missing),
        )
    )
    type_counts: Dict[str, int] = {}
    for row in result.aggregated.resolved:
        type_counts[row.target_type or "unknown"] = type_counts.get(row.target_type or "unknown", 0) + 1
    lines.append("目标类型分布: {0}".format(json.dumps(type_counts, ensure_ascii=False)))
    lines.append("")

    lines.append("[3] 单独的未找到目标对照（{0}）".format(config["control"]["file"]))
    lines.append("-" * 78)
    for row in result.control.rows:
        lines.extend(_format_trace(row))
    lines.append("")

    lines.append("[4] 安全验收核对结论")
    lines.append("-" * 78)
    passed = 0
    for check in result.checks:
        mark = "PASS" if check.ok else "FAIL"
        if check.ok:
            passed += 1
        lines.append("[{mark}] {cid} · {name}".format(mark=mark, cid=check.check_id, name=check.name))
        lines.append("       {detail}".format(detail=check.detail))
    lines.append("-" * 78)
    lines.append("检查项: {passed}/{total} 通过".format(passed=passed, total=len(result.checks)))
    lines.append("验收结论: {verdict}".format(
        verdict="ACCEPTED（全部安全验收通过；预期缺失已合理上报）"
        if result.all_checks_passed
        else "REJECTED（存在未通过验收项，见上）"
    ))
    lines.append("")
    lines.append("产物:")
    for key, path in result.artifacts.items():
        lines.append("  - {key}: {path}".format(key=key, path=path))
    lines.append("=" * 78)
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Mammoth 并排报告页：前缀/书签/注释引用链接安全验收"
    )
    parser.add_argument(
        "--output-dir",
        default=str(Path(tempfile.gettempdir()) / "mammoth-report-link-acceptance"),
        help="验收产物目录（默认: $TMPDIR/mammoth-report-link-acceptance）",
    )
    parser.add_argument(
        "--config",
        default=None,
        help="可选的用户前缀配置 JSON 路径；缺省使用内置双文档场景配置",
    )
    args = parser.parse_args(argv)

    config = None
    if args.config:
        config = json.loads(Path(args.config).read_text(encoding="utf-8"))

    result = run_acceptance(Path(args.output_dir), config=config)
    print(render_text_report(result))
    return 0 if result.all_checks_passed else 1


if __name__ == "__main__":
    sys.exit(main())
