"""Traceable field classification for compliance review.

This module combines four kinds of evidence that pdfplumber can expose:

* marked-content tags attached to characters (``char["tag"]``),
* table geometry and header/data rows (including cell bounding boxes),
* typography for untagged pages, and
* page-boundary context, including tables that continue across a page break.

It deliberately separates "resolved" fields from "pending" candidates.  A
field is only assigned a tier when a configured category can be matched to
evidence; label/value lines that merely look like fields are returned under
``unresolved`` instead of being guessed.

The output is designed to be re-checkable: every finding carries a page
number, a bounding box, excerpts, and locator details for the tag, table
cell, or page region that supplied the evidence.
"""

import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

T_bbox = Tuple[float, float, float, float]

DEFAULT_FIELD_CONFIG: List[Dict[str, Any]] = [
    {
        "name": "document_title",
        "match": ["title", "masthead"],
        "role": "shared",
        "tier": "public",
        "reason": (
            "Document masthead. Treated as a shared, non-detail field and "
            "applied to every page of the report."
        ),
    },
    {
        "name": "section_heading",
        "match": ["h1", "h2", "h3", "h4", "heading", "header"],
        "role": "shared",
        "tier": "internal",
        "reason": (
            "Section-level heading. Shared across the section it introduces, "
            "but lower sensitivity than per-entity detail."
        ),
    },
    {
        "name": "access_metrics",
        "match": ["metrics", "metric", "users", "high risk", "amount"],
        "role": "detail",
        "tier": "restricted",
        "reason": (
            "Per-entity metric cell. Kept at the detail tier because the values "
            "are attributable to a named system and row."
        ),
    },
]

HEADING_TAGS = {"title", "h1", "h2", "h3", "h4", "h5", "h6", "heading"}
TABLE_HEADER_TAGS = {"table heading", "th"}
TABLE_CELL_TAGS = {"table contents", "td"}
TABLE_TAGS = {"table", "tr"}
BODY_TAGS = {"p", "text body", "text", "span", "body"}
UNRESOLVED_TIER = "pending"
DEFAULT_FIELD_PATTERN = re.compile(r"^[^:]{2,48}:\s*\S")
PAGE_NUMBER_PATTERN = re.compile(r"^page\s+\d+\s+of\s+\d+$", re.IGNORECASE)


def _norm(value: Any) -> str:
    return re.sub(r"[^a-z0-9]+", " ", str(value).lower()).strip()


def _bbox(chars: Sequence[Dict[str, Any]]) -> Optional[T_bbox]:
    if not chars:
        return None
    return (
        round(min(c["x0"] for c in chars), 2),
        round(min(c["top"] for c in chars), 2),
        round(max(c["x1"] for c in chars), 2),
        round(max(c["bottom"] for c in chars), 2),
    )


def _text(chars: Sequence[Dict[str, Any]]) -> str:
    return "".join(c["text"] for c in chars).strip()


def _overlap(a: T_bbox, b: T_bbox) -> float:
    x0, top = max(a[0], b[0]), max(a[1], b[1])
    x1, bottom = min(a[2], b[2]), min(a[3], b[3])
    if x1 <= x0 or bottom <= top:
        return 0.0
    inter = (x1 - x0) * (bottom - top)
    area = max((a[2] - a[0]) * (a[3] - a[1]), 1.0)
    return inter / area


def _inside(char: Dict[str, Any], bbox: T_bbox) -> bool:
    x = (char["x0"] + char["x1"]) / 2
    y = (char["top"] + char["bottom"]) / 2
    return bbox[0] <= x < bbox[2] and bbox[1] <= y < bbox[3]


def _body_size(chars: Sequence[Dict[str, Any]]) -> float:
    counts: Dict[float, int] = {}
    for char in chars:
        size = round(float(char.get("size", 0.0)), 1)
        counts[size] = counts.get(size, 0) + 1
    if not counts:
        return 0.0
    return max(counts, key=lambda size: (counts[size], -size))


def _line_groups(
    chars: Sequence[Dict[str, Any]], tolerance: float = 2.5
) -> List[List[Dict[str, Any]]]:
    ordered = sorted(chars, key=lambda c: (c["top"], c["x0"]))
    groups: List[List[Dict[str, Any]]] = []
    for char in ordered:
        if groups and abs(char["top"] - groups[-1][0]["top"]) <= tolerance:
            groups[-1].append(char)
        else:
            groups.append([char])
    return groups


def _tag_kind(char: Dict[str, Any]) -> Optional[str]:
    tag = char.get("tag")
    if not tag:
        return None
    normed = _norm(tag)
    if normed in HEADING_TAGS:
        return "heading"
    if normed in TABLE_HEADER_TAGS:
        return "table_header"
    if normed in TABLE_CELL_TAGS:
        return "table_cell"
    if normed in TABLE_TAGS:
        return "table"
    if normed in BODY_TAGS:
        return "body"
    return None


def _evidence(
    source: str,
    summary: str,
    locator: Dict[str, Any],
    chars: Sequence[Dict[str, Any]] = (),
    weight: float = 0.5,
) -> Dict[str, Any]:
    excerpt_chars = list(chars[:6])
    return {
        "source": source,
        "weight": round(weight, 2),
        "summary": summary,
        "locator": locator,
        "excerpt": [
            {
                "text": char["text"],
                "page_number": char.get("page_number"),
                "bbox": _bbox([char]),
            }
            for char in excerpt_chars
        ],
    }


@dataclass
class FieldFinding:
    field_id: str
    page_number: int
    category: str
    field_name: str
    tier: str
    role: str
    bbox: Optional[T_bbox]
    text: str
    evidence: List[Dict[str, Any]] = field(default_factory=list)
    scope: Dict[str, Any] = field(default_factory=dict)
    inherited_from: Optional[str] = None
    reason: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "field_id": self.field_id,
            "page_number": self.page_number,
            "category": self.category,
            "field_name": self.field_name,
            "tier": self.tier,
            "role": self.role,
            "bbox": self.bbox,
            "text": self.text,
            "reason": self.reason,
            "scope": self.scope,
            "inherited_from": self.inherited_from,
            "evidence": self.evidence,
        }


@dataclass
class TableRecord:
    table_id: str
    name: str
    category: Optional[str]
    tier: Optional[str]
    role: Optional[str]
    caption: str
    columns: List[Dict[str, Any]]
    segments: List[Dict[str, Any]]
    evidence: List[Dict[str, Any]] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "table_id": self.table_id,
            "name": self.name,
            "category": self.category,
            "tier": self.tier,
            "role": self.role,
            "caption": self.caption,
            "columns": self.columns,
            "segments": self.segments,
            "evidence": self.evidence,
            "warnings": self.warnings,
        }


@dataclass
class ClassificationResult:
    fields: List[FieldFinding]
    unresolved: List[Dict[str, Any]]
    tables: List[TableRecord]
    pages: List[Dict[str, Any]]
    field_config: List[Dict[str, Any]]
    warnings: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "summary": {
                "resolved_fields": len(self.fields),
                "unresolved_fields": len(self.unresolved),
                "tables": len(self.tables),
                "tiers": {
                    tier: sum(1 for f in self.fields if f.tier == tier)
                    for tier in ("public", "internal", "restricted", UNRESOLVED_TIER)
                    if any(f.tier == tier for f in self.fields)
                },
            },
            "fields": [f.to_dict() for f in self.fields],
            "unresolved": self.unresolved,
            "tables": [t.to_dict() for t in self.tables],
            "pages": self.pages,
            "field_config": self.field_config,
            "warnings": self.warnings,
        }

    def to_json(self, indent: Optional[int] = None) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)


@dataclass
class _Line:
    text: str
    bbox: T_bbox
    chars: List[Dict[str, Any]]
    tags: List[str]
    size: float

    @property
    def tag(self) -> Optional[str]:
        return self.tags[0] if self.tags else None


@dataclass
class _TableBlock:
    page_number: int
    bbox: T_bbox
    rows: List[Any]
    columns: List[Any]
    column_signature: Tuple[float, ...]
    caption: Optional[_Line]
    caption_text: str
    normalized_caption: str
    header_index: Optional[int]
    header_labels: List[str]
    header_chars: List[Dict[str, Any]]
    tagged_header: bool
    tagged_cells: bool
    data_char_count: int
    evidence: List[Dict[str, Any]] = field(default_factory=list)


class _PageContext:
    def __init__(self, page: Any):
        self.page = page
        self.chars = list(page.chars)
        self.lines = [
            _Line(
                text=_text(group),
                bbox=_bbox(group) or (0.0, 0.0, 0.0, 0.0),
                chars=group,
                tags=sorted({c["tag"] for c in group if c.get("tag")}),
                size=max(float(c.get("size", 0.0)) for c in group),
            )
            for group in _line_groups(self.chars)
        ]
        self.body_size = _body_size(self.chars)
        self.is_tagged = any(c.get("tag") for c in self.chars)
        self.tables: List[_TableBlock] = []
        self.table_caption_lines: Dict[int, _Line] = {}


def _resolve_config_for_tag(
    tag: Optional[str], configs: Sequence[Dict[str, Any]]
) -> Optional[Dict[str, Any]]:
    if not tag:
        return None
    normed = _norm(tag)
    for cfg in configs:
        if normed == _norm(cfg["name"]):
            return cfg
        if any(normed == _norm(alias) for alias in cfg.get("match", [])):
            return cfg
    return None


def _resolve_config_for_text(
    text: str, configs: Sequence[Dict[str, Any]], roles: Optional[set] = None
) -> Optional[Dict[str, Any]]:
    normed = _norm(text)
    if not normed:
        return None
    best: Optional[Dict[str, Any]] = None
    best_score = 0
    for cfg in configs:
        if roles is not None and cfg.get("role") not in roles:
            continue
        aliases = {_norm(cfg.get("name", ""))} | {
            _norm(a) for a in cfg.get("match", []) if a
        }
        score = 0
        for alias in aliases:
            if not alias:
                continue
            if alias in normed or normed in alias:
                score = max(score, len(alias))
        if score > best_score:
            best, best_score = cfg, score
    return best


def _table_settings(extra: Optional[Sequence[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    settings: List[Dict[str, Any]] = [
        {"vertical_strategy": "lines", "horizontal_strategy": "lines"},
    ]
    if extra:
        for item in extra:
            if item not in settings:
                settings.append(dict(item))
    return settings


def _caption_for_table(
    context: _PageContext, bbox: T_bbox, max_gap: float = 42.0
) -> Optional[_Line]:
    candidates = [
        line
        for line in context.lines
        if line.bbox[3] <= bbox[1]
        and 0 <= bbox[1] - line.bbox[3] <= max_gap
        and len(line.text) <= 100
    ]
    if not candidates:
        return None
    candidates.sort(key=lambda line: (bbox[1] - line.bbox[3], -line.size))
    return candidates[0]


def _normalized_caption(text: str) -> str:
    normed = _norm(text)
    for suffix in (" continued", " cont d", " page 2"):
        if normed.endswith(suffix):
            normed = normed[: -len(suffix)]
    return normed.strip()


def _column_signature(rows: Sequence[Any]) -> Tuple[float, ...]:
    if not rows:
        return ()
    cells = rows[0].cells
    signature: List[float] = []
    for cell in cells:
        if cell:
            signature.extend([round(cell[0], 1), round(cell[2], 1)])
    return tuple(signature)


def _detect_table_header(
    context: _PageContext, table: Any, bbox: T_bbox
) -> Tuple[Optional[int], List[str], List[Dict[str, Any]], bool, bool]:
    rows = table.rows
    if not rows:
        return None, [], [], False, False
    chars = [c for c in context.chars if _inside(c, bbox)]
    header_chars = [c for c in chars if _tag_kind(c) == "table_header"]
    cell_chars = [c for c in chars if _tag_kind(c) == "table_cell"]
    tagged_header = bool(header_chars)
    tagged_cells = bool(cell_chars)
    if tagged_header:
        labels = []
        header_row = rows[0]
        for cell in header_row.cells:
            if not cell:
                labels.append("")
                continue
            cell_chars = [c for c in context.chars if _inside(c, cell)]
            labels.append(_text(cell_chars))
        return 0, labels, header_chars, True, tagged_cells

    first_row = rows[0]
    row_chars = [
        c
        for c in context.chars
        if first_row.bbox[1] <= (c["top"] + c["bottom"]) / 2 < first_row.bbox[3]
    ]
    row_text = " ".join(_text(g) for g in _line_groups(row_chars)) if row_chars else ""
    bold = any("bold" in str(c.get("fontname", "")).lower() for c in row_chars)
    numeric = any(_looks_numeric(_text(g)) for g in _line_groups(row_chars))
    labels = []
    for cell in (first_row.cells if first_row.cells else []):
        if not cell:
            labels.append("")
            continue
        labels.append(_text(_cell_chars(context, cell)))
    config_match = _resolve_config_for_text(
        " ".join(labels), DEFAULT_FIELD_CONFIG, {"detail"}
    )
    looks_labelled = any(re.search(r"[A-Za-z]{3,}", label or "") for label in labels)
    header_like = (
        bool(row_text) and not numeric and looks_labelled and bool(bold or config_match)
    )
    if header_like:
        return 0, labels, row_chars, False, tagged_cells
    return None, [], [], False, tagged_cells


def _cell_chars(context: _PageContext, cell: T_bbox) -> List[Dict[str, Any]]:
    return [c for c in context.chars if _inside(c, cell)]


def _looks_numeric(text: str) -> bool:
    stripped = re.sub(r"[\s,.\-]", "", text)
    return bool(stripped) and stripped.isdigit()


def _detect_tables(
    context: _PageContext, settings: Sequence[Dict[str, Any]], warnings: List[str]
) -> None:
    seen: List[T_bbox] = []
    for setting in settings:
        try:
            tables = context.page.find_tables(setting)
        except Exception as exc:  # pragma: nocover - defensive
            warnings.append(
                f"Table strategy failed on page {context.page.page_number}: {exc}"
            )
            continue
        for table in tables:
            bbox = tuple(round(value, 2) for value in table.bbox)
            if any(_overlap(bbox, other) > 0.92 for other in seen):
                continue
            if len(table.rows) < 2 or len(table.columns) < 2:
                continue
            rows = table.rows
            data_chars = [
                c for c in context.chars if _inside(c, bbox) and not c["text"].isspace()
            ]
            if len(data_chars) < 6:
                continue
            caption = _caption_for_table(context, bbox)
            signature = _column_signature(rows)
            if not signature:
                continue
            header_index, labels, header_chars, tagged_header, tagged_cells = (
                _detect_table_header(context, table, bbox)
            )
            context.tables.append(
                _TableBlock(
                    page_number=context.page.page_number,
                    bbox=bbox,
                    rows=rows,
                    columns=table.columns,
                    column_signature=signature,
                    caption=caption,
                    caption_text=caption.text if caption else "",
                    normalized_caption=(
                        _normalized_caption(caption.text) if caption else ""
                    ),
                    header_index=header_index,
                    header_labels=labels,
                    header_chars=header_chars,
                    tagged_header=tagged_header,
                    tagged_cells=tagged_cells,
                    data_char_count=len(data_chars),
                )
            )
            seen.append(bbox)


def _table_evidence(block: _TableBlock, config: Dict[str, Any]) -> List[Dict[str, Any]]:
    evidence: List[Dict[str, Any]] = []
    if block.caption and (
        _resolve_config_for_text(block.caption.text, DEFAULT_FIELD_CONFIG, {"detail"})
        is not None
    ):
        evidence.append(
            _evidence(
                "table_caption",
                f"Table caption names the table {config['name']!r}.",
                {
                    "page_number": block.page_number,
                    "bbox": block.caption.bbox,
                    "caption": block.caption.text,
                },
                block.caption.chars,
                0.65,
            )
        )
    if block.header_index is not None:
        missing = [label for label in block.header_labels if not label]
        if block.tagged_header:
            evidence.append(
                _evidence(
                    "tag",
                    "Header cells are marked as table headings.",
                    {
                        "page_number": block.page_number,
                        "table_bbox": block.bbox,
                        "header_row": block.header_index,
                        "labels": block.header_labels,
                        "tags": sorted(
                            {c.get("tag") for c in block.header_chars if c.get("tag")}
                        ),
                        "mcids": sorted(
                            {
                                c.get("mcid")
                                for c in block.header_chars
                                if c.get("mcid") is not None
                            }
                        ),
                    },
                    block.header_chars,
                    0.9,
                )
            )
        else:
            evidence.append(
                _evidence(
                    "table_header",
                    "First row behaves like a header "
                    "(bold/labelled, no numeric values).",
                    {
                        "page_number": block.page_number,
                        "table_bbox": block.bbox,
                        "header_row": block.header_index,
                        "labels": block.header_labels,
                    },
                    block.header_chars,
                    0.55,
                )
            )
        if missing:
            evidence.append(
                _evidence(
                    "table_header",
                    "Some header cells were blank and are reported as missing labels.",
                    {
                        "page_number": block.page_number,
                        "table_bbox": block.bbox,
                        "missing_columns": missing,
                    },
                    (),
                    0.2,
                )
            )
    return evidence


def _match_table_across_pages(
    block: _TableBlock,
    known: Sequence[TableRecord],
) -> Optional[TableRecord]:
    if not block.normalized_caption:
        return None
    for record in known:
        if (
            record.caption
            and _normalized_caption(record.caption) == block.normalized_caption
        ):
            segment = record.segments[-1] if record.segments else {}
            signature = segment.get("column_signature")
            if (
                signature
                and tuple(round(float(v), 1) for v in signature)
                == block.column_signature
            ):
                return record
    return None


def _classify_headings(
    context: _PageContext,
    configs: Sequence[Dict[str, Any]],
    known_headings: Dict[str, Dict[str, Any]],
    findings: List[FieldFinding],
) -> None:
    caption_bboxes = [caption.bbox for caption in context.table_caption_lines.values()]
    for line in context.lines:
        if any(_overlap(line.bbox, bbox) > 0.5 for bbox in caption_bboxes):
            continue
        if any(_overlap(line.bbox, table.bbox) > 0.5 for table in context.tables):
            continue
        if not line.text:
            continue

        tag_kind = _tag_kind(line.chars[0]) if line.chars else None
        if tag_kind == "heading":
            config = _resolve_config_for_tag(line.tag, configs)
            if config:
                _append_heading(
                    context,
                    line,
                    config,
                    findings,
                    evidence=[
                        _evidence(
                            "tag",
                            f"Character tag {line.tag!r} identifies a heading.",
                            {
                                "page_number": context.page.page_number,
                                "bbox": line.bbox,
                                "tag": line.tag,
                                "mcids": sorted(
                                    {
                                        c.get("mcid")
                                        for c in line.chars
                                        if c.get("mcid") is not None
                                    }
                                ),
                            },
                            line.chars,
                            0.9,
                        )
                    ],
                    known_headings=known_headings,
                )
            continue

        # Layout-only heading: use typography, but consume table captions first.
        if context.tables and any(
            line.bbox == table.caption.bbox for table in context.tables if table.caption
        ):
            continue
        if context.body_size and line.size < context.body_size * 1.15:
            continue
        if len(line.text) > 90:
            continue
        bold = any("bold" in str(c.get("fontname", "")).lower() for c in line.chars)
        top_band = line.bbox[1] <= context.page.height * 0.25
        if not bold and not top_band:
            continue
        if not top_band and line.size < context.body_size * 1.4:
            continue
        config = _resolve_config_for_text(line.text, configs, {"shared"})
        prior_text = known_headings.get(_norm(line.text))
        if not config and prior_text:
            config = next(
                (c for c in configs if c["name"] == prior_text["config"]), None
            )
        if not config and top_band and len(line.text) <= 60:
            # Layout-only title inference: the top-most large/bold line is the
            # masthead; smaller top-band headings are section headings.
            if line.size >= context.body_size * 1.4:
                config = next(c for c in configs if c["name"] == "document_title")
            elif line.size >= context.body_size * 1.15:
                config = next(c for c in configs if c["name"] == "section_heading")
            if config:
                evidence = []
                if prior_text:
                    evidence.append(
                        _evidence(
                            "cross_page_recurrence",
                            "Same heading text appears on an earlier page; the "
                            "layout-only copy inherits its category.",
                            {
                                "page_number": context.page.page_number,
                                "from_page": prior_text["page_number"],
                                "text": line.text,
                                "prior_bbox": prior_text["bbox"],
                            },
                            line.chars,
                            0.6,
                        )
                    )
                evidence.append(
                    _evidence(
                        "typography",
                        "Type is larger and/or bolder than the body text.",
                        {
                            "page_number": context.page.page_number,
                            "bbox": line.bbox,
                            "font_size": line.size,
                            "body_size": context.body_size,
                            "bold": bold,
                        },
                        line.chars,
                        0.5 if not prior_text else 0.4,
                    )
                )
                evidence.append(
                    _evidence(
                        "page_boundary",
                        "Heading sits in the top quarter of the page.",
                        {
                            "page_number": context.page.page_number,
                            "page_bbox": tuple(round(v, 2) for v in context.page.bbox),
                            "position": "top_band",
                        },
                        line.chars,
                        0.2,
                    )
                )
                _append_heading(
                    context,
                    line,
                    config,
                    findings,
                    evidence,
                    known_headings,
                    layout_only=True,
                )
                continue
        if not config:
            continue
        evidence = [
            _evidence(
                "typography",
                "Type is larger and/or bolder than the body text.",
                {
                    "page_number": context.page.page_number,
                    "bbox": line.bbox,
                    "font_size": line.size,
                    "body_size": context.body_size,
                    "bold": bold,
                },
                line.chars,
                0.55,
            )
        ]
        if line.bbox[1] <= context.page.height * 0.25:
            evidence.append(
                _evidence(
                    "page_boundary",
                    "Heading sits in the top quarter of the page.",
                    {
                        "page_number": context.page.page_number,
                        "page_bbox": tuple(round(v, 2) for v in context.page.bbox),
                        "position": "top_band",
                    },
                    line.chars,
                    0.2,
                )
            )
        _append_heading(
            context, line, config, findings, evidence, known_headings, layout_only=True
        )


def _append_heading(
    context: _PageContext,
    line: _Line,
    config: Dict[str, Any],
    findings: List[FieldFinding],
    evidence: List[Dict[str, Any]],
    known_headings: Dict[str, Dict[str, Any]],
    layout_only: bool = False,
) -> None:
    normed = _norm(line.text)
    prior = known_headings.get(normed)
    has_recurrence = any(e["source"] == "cross_page_recurrence" for e in evidence)
    if (
        prior
        and prior["page_number"] != context.page.page_number
        and not has_recurrence
    ):
        evidence.append(
            _evidence(
                "cross_page_recurrence",
                "Same heading text appears on an earlier page, so the "
                "layout-only copy inherits the category.",
                {
                    "page_number": context.page.page_number,
                    "from_page": prior["page_number"],
                    "text": line.text,
                    "prior_bbox": prior["bbox"],
                },
                line.chars,
                0.5,
            )
        )
    applies_to = (
        list(
            range(
                1,
                max(context.page.page_number, prior["page_number"] if prior else 0) + 1,
            )
        )
        if config.get("role") == "shared"
        else [context.page.page_number]
    )
    if config.get("role") == "shared" and prior:
        applies_to = sorted({*prior.get("applies_to", applies_to), *applies_to})
    findings.append(
        FieldFinding(
            field_id="",
            page_number=context.page.page_number,
            category=config["name"],
            field_name=config["name"],
            tier=config.get("tier", UNRESOLVED_TIER),
            role=config.get("role", "shared"),
            bbox=line.bbox,
            text=line.text,
            evidence=evidence,
            scope={
                "kind": "heading",
                "page_number": context.page.page_number,
                "bbox": line.bbox,
                "applies_to_pages": applies_to,
                "layout_only": layout_only,
            },
            reason=config.get("reason", "Matched a configured heading."),
        )
    )
    known_headings[normed] = {
        "page_number": context.page.page_number,
        "bbox": line.bbox,
        "applies_to": applies_to,
        "config": config["name"],
    }


def _cell_char_bbox(
    context: _PageContext, cell: Optional[T_bbox]
) -> List[Dict[str, Any]]:
    if not cell:
        return []
    return [c for c in context.chars if _inside(c, cell)]


def _classify_table_fields(
    context: _PageContext,
    block: _TableBlock,
    config: Dict[str, Any],
    record: TableRecord,
    findings: List[FieldFinding],
) -> None:
    start = 0 if block.header_index is None else block.header_index + 1
    for row_index in range(start, len(block.rows)):
        row = block.rows[row_index]
        for column_index, cell in enumerate(row.cells):
            if not cell:
                continue
            cell_chars = _cell_char_bbox(context, cell)
            text = _text(cell_chars)
            if not text:
                continue
            header_label = (
                block.header_labels[column_index]
                if column_index < len(block.header_labels)
                and block.header_labels[column_index]
                else None
            )
            if header_label:
                header_key = re.sub(r"[^a-z0-9]+", "_", header_label.lower()).strip("_")
                field_name = f"{config['name']}.{header_key}"
            else:
                field_name = f"{config['name']}.column_{column_index + 1}"
            evidence: List[Dict[str, Any]] = list(block.evidence)
            if block.tagged_cells:
                cell_tags = sorted({c.get("tag") for c in cell_chars if c.get("tag")})
                already_tagged = any(
                    e["source"] == "tag" and e["locator"].get("tags") == cell_tags
                    for e in evidence
                )
                if cell_tags and not already_tagged:
                    evidence.append(
                        _evidence(
                            "tag",
                            "Cell values are marked as table contents.",
                            {
                                "page_number": context.page.page_number,
                                "bbox": tuple(round(v, 2) for v in cell),
                                "table_bbox": block.bbox,
                                "tags": cell_tags,
                                "mcids": sorted(
                                    {
                                        c.get("mcid")
                                        for c in cell_chars
                                        if c.get("mcid") is not None
                                    }
                                ),
                            },
                            cell_chars,
                            0.8,
                        )
                    )
            evidence.append(
                _evidence(
                    "table_cell",
                    "Cell belongs to row "
                    f"{row_index + 1}, column {column_index + 1} "
                    f"({header_label or 'unlabelled'}).",
                    {
                        "page_number": context.page.page_number,
                        "bbox": tuple(round(v, 2) for v in cell),
                        "table_bbox": block.bbox,
                        "row": row_index,
                        "column": column_index,
                        "header": header_label,
                        "header_source_page": (
                            record.segments[0]["page_number"]
                            if len(record.segments) > 1
                            else context.page.page_number
                        ),
                        "schema_inherited": bool(
                            len(record.segments) > 1
                            and record.segments[-1]["page_number"]
                            == context.page.page_number
                        ),
                    },
                    cell_chars,
                    0.7,
                )
            )
            findings.append(
                FieldFinding(
                    field_id="",
                    page_number=context.page.page_number,
                    category=config["name"],
                    field_name=field_name,
                    tier=config.get("tier", UNRESOLVED_TIER),
                    role=config.get("role", "detail"),
                    bbox=tuple(round(v, 2) for v in cell),
                    text=text,
                    evidence=evidence,
                    scope={
                        "kind": "table_cell",
                        "page_number": context.page.page_number,
                        "bbox": tuple(round(v, 2) for v in cell),
                        "table_id": record.table_id,
                        "row": row_index,
                        "column": column_index,
                        "header": header_label,
                    },
                    inherited_from=None,
                    reason=config.get("reason", "Inherited from the table header."),
                )
            )


def _pending_line(context: _PageContext, line: _Line, reason: str) -> Dict[str, Any]:
    return {
        "page_number": context.page.page_number,
        "bbox": line.bbox,
        "text": line.text,
        "reason": reason,
        "kind": "label_value" if DEFAULT_FIELD_PATTERN.match(line.text) else "text",
        "excerpt": [{"text": c["text"], "bbox": _bbox([c])} for c in line.chars[:8]],
    }


def _classify_document(
    pages: Sequence[Any],
    field_config: Optional[Sequence[Dict[str, Any]]],
    table_settings: Optional[Sequence[Dict[str, Any]]],
) -> ClassificationResult:
    configs = [dict(cfg) for cfg in DEFAULT_FIELD_CONFIG]
    if field_config:
        overrides = {cfg["name"]: cfg for cfg in field_config}
        for cfg in configs:
            if cfg["name"] in overrides:
                cfg.update(overrides[cfg["name"]])
        for cfg in field_config:
            if cfg["name"] not in {c["name"] for c in configs}:
                configs.append(dict(cfg))

    warnings: List[str] = []
    contexts = [_PageContext(page) for page in pages]
    for context in contexts:
        _detect_tables(context, _table_settings(table_settings), warnings)

    records: List[TableRecord] = []
    findings: List[FieldFinding] = []
    unresolved: List[Dict[str, Any]] = []
    known_headings: Dict[str, Dict[str, Any]] = {}

    for context in contexts:
        page_number = context.page.page_number
        for block in context.tables:
            inherited = _match_table_across_pages(block, records)
            config = _resolve_config_for_text(block.caption_text, configs, {"detail"})
            if not config:
                config = _resolve_config_for_text(
                    " ".join(block.header_labels), configs, {"detail"}
                )
            if inherited:
                config = next(
                    (c for c in configs if c["name"] == inherited.category), None
                )
            if not config or (not inherited and block.header_index is None):
                reason = (
                    "Table detected with a plausible field category, but no "
                    "header row or inherited schema was available to name "
                    "its detail columns."
                    if config and not inherited
                    else "Table detected, but no configured category matched "
                    "its caption/header and no safe cross-page schema "
                    "was available."
                )
                unresolved.append(
                    {
                        "page_number": page_number,
                        "kind": "table",
                        "bbox": block.bbox,
                        "caption": block.caption_text,
                        "header": block.header_labels,
                        "reason": reason,
                        "column_signature": list(block.column_signature),
                    }
                )
                continue

            if inherited:
                block.header_labels = [c["header"] for c in inherited.columns]
                block.header_index = None
                cross_page = _evidence(
                    "cross_page_table",
                    "Caption and column geometry match an earlier table; "
                    "its header schema is inherited across the page break.",
                    {
                        "page_number": page_number,
                        "from_page": inherited.segments[0]["page_number"],
                        "to_page": page_number,
                        "caption": block.caption_text or inherited.caption,
                        "column_signature": list(block.column_signature),
                        "matched_table_id": inherited.table_id,
                    },
                    (),
                    0.85,
                )
                boundary = _evidence(
                    "page_boundary",
                    "This table segment starts on a new physical page, so "
                    "the previous page's header is the closest available schema.",
                    {
                        "page_number": page_number,
                        "from_page": inherited.segments[0]["page_number"],
                        "page_bbox": tuple(round(v, 2) for v in context.page.bbox),
                        "position": "continuation_segment",
                    },
                    (),
                    0.35,
                )
                block.evidence.extend([cross_page, boundary])
                inherited.evidence.extend([cross_page, boundary])
                record = inherited
            else:
                table_id = f"t{len(records) + 1}"
                record = TableRecord(
                    table_id=table_id,
                    name=config["name"],
                    category=config["name"],
                    tier=config.get("tier", UNRESOLVED_TIER),
                    role=config.get("role", "detail"),
                    caption=block.caption_text,
                    columns=[
                        {"index": i, "header": label}
                        for i, label in enumerate(
                            block.header_labels
                            or [
                                "column_%d" % (j + 1) for j in range(len(block.columns))
                            ]
                        )
                    ],
                    segments=[],
                )
                records.append(record)
                record.evidence.extend(_table_evidence(block, config))

            block.evidence = list(block.evidence) or _table_evidence(block, config)
            if not inherited and block.header_index is not None:
                record.columns = [
                    {"index": i, "header": label}
                    for i, label in enumerate(block.header_labels)
                ]
            record.segments.append(
                {
                    "page_number": page_number,
                    "bbox": block.bbox,
                    "caption": block.caption_text,
                    "header_present": block.header_index is not None,
                    "tagged": block.tagged_header or block.tagged_cells,
                    "column_signature": list(block.column_signature),
                    "header_index": block.header_index,
                    "header_source_page": (
                        None if not inherited else inherited.segments[0]["page_number"]
                    ),
                    "row_count": len(block.rows),
                }
            )
            if block.caption:
                context.table_caption_lines[id(block)] = block.caption
            _classify_table_fields(context, block, config, record, findings)

        _classify_headings(context, configs, known_headings, findings)

        # Everything that looks like a label/value but wasn't consumed by a
        # heading or table is explicitly left for human review.
        consumed_bboxes = [
            f.bbox for f in findings if f.page_number == page_number and f.bbox
        ]
        for line in context.lines:
            if not line.text or page_number != context.page.page_number:
                continue
            if any(_overlap(line.bbox, table.bbox) > 0.5 for table in context.tables):
                continue
            if any(
                line.bbox == table.caption.bbox
                for table in context.tables
                if table.caption
            ):
                continue
            if any(
                bbox and _overlap(line.bbox, bbox) > 0.8 for bbox in consumed_bboxes
            ):
                continue
            if PAGE_NUMBER_PATTERN.match(line.text):
                continue
            if DEFAULT_FIELD_PATTERN.match(line.text):
                unresolved.append(
                    _pending_line(
                        context,
                        line,
                        "Label/value line matched no configured category and "
                        "has no table or heading evidence.",
                    )
                )
            elif context.is_tagged and _tag_kind(line.chars[0]) is None:
                unresolved.append(
                    _pending_line(
                        context,
                        line,
                        "Untagged text line could not be tied to a configured "
                        "field category.",
                    )
                )

    total_pages = max((context.page.page_number for context in contexts), default=0)
    for finding in findings:
        if finding.role == "shared" and finding.scope.get("kind") == "heading":
            finding.scope["applies_to_pages"] = list(range(1, total_pages + 1))

    # De-duplicate findings and assign stable ids.
    seen = set()
    deduped: List[FieldFinding] = []
    for finding in findings:
        key = (finding.page_number, finding.category, finding.bbox, finding.text)
        if key in seen:
            continue
        seen.add(key)
        finding.field_id = f"f{len(deduped) + 1:03d}"
        deduped.append(finding)

    page_info = []
    for context in contexts:
        page_info.append(
            {
                "page_number": context.page.page_number,
                "bbox": tuple(round(v, 2) for v in context.page.bbox),
                "width": round(context.page.width, 2),
                "height": round(context.page.height, 2),
                "tagged": context.is_tagged,
                "tag_summary": {
                    tag: sum(1 for c in context.chars if c.get("tag") == tag)
                    for tag in sorted(
                        {c.get("tag") for c in context.chars if c.get("tag")}
                    )
                },
                "table_bboxes": [block.bbox for block in context.tables],
                "line_count": len(context.lines),
            }
        )

    return ClassificationResult(
        fields=deduped,
        unresolved=unresolved,
        tables=records,
        pages=page_info,
        field_config=configs,
        warnings=warnings,
    )


def classify_pdf(
    pdf: Any,
    field_config: Optional[Sequence[Dict[str, Any]]] = None,
    table_settings: Optional[Sequence[Dict[str, Any]]] = None,
) -> ClassificationResult:
    """Classify fields in an opened :class:`pdfplumber.PDF`."""
    return _classify_document(pdf.pages, field_config, table_settings)


def classify_page(
    page: Any,
    field_config: Optional[Sequence[Dict[str, Any]]] = None,
    table_settings: Optional[Sequence[Dict[str, Any]]] = None,
) -> ClassificationResult:
    """Classify fields on a single page."""
    return _classify_document([page], field_config, table_settings)


def synthetic_report_pdf_bytes(tagged: bool = True) -> bytes:
    """Return the deterministic two-page synthetic compliance report."""
    from ._synthetic import build_synthetic_report

    return build_synthetic_report(tagged=tagged)


def main(argv: Optional[Sequence[str]] = None) -> int:
    import argparse
    import io

    from .pdf import PDF

    parser = argparse.ArgumentParser(
        description="Classify PDF fields with traceable evidence."
    )
    parser.add_argument("infile", nargs="?", default="-")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    if args.infile == "-":
        pdf = PDF.open(io.BytesIO(synthetic_report_pdf_bytes()))
    else:
        pdf = PDF.open(args.infile)
    with pdf:
        result = classify_pdf(pdf)
    if args.json:
        print(result.to_json(indent=2))
    else:
        for finding in result.fields:
            print(
                "\t".join(
                    [
                        finding.field_id,
                        f"page {finding.page_number}",
                        finding.tier,
                        finding.field_name,
                        finding.reason,
                    ]
                )
            )
        if result.unresolved:
            print("\nPending review:")
            for item in result.unresolved:
                print(json.dumps(item, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
