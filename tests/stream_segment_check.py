"""Deterministic offline checks for stream-segment invariance.

The secure preview feeds normal HTML samples through a file stream.  This
module builds a fixed batch of small, legal HTML documents, every encoding
source is exercised independently following the repository's encoding
convention (BOM / ``<meta charset>`` / transport encoding / Unicode str), and
a fixed set of reproducible segment-boundary schedules is applied.

For every combination the segmented parse is compared against the whole
document (non-streaming) reference at two levels:

* the actual ``xml.etree.ElementTree`` tree (canonical deterministic form);
* the review-facing values: paragraphs, figure captions and table grid.

The module is stdlib-only apart from tinyhtml5 (and its webencodings dep).
It is imported by ``tests/test_stream_segments.py`` and by
``scripts/check_stream_segments.py``.
"""

from __future__ import annotations

import codecs
import dataclasses
import hashlib
import json
import re
import time
import traceback
from collections.abc import Callable
from pathlib import Path
from typing import Any

from tinyhtml5.parser import HTMLParser

REPO_ROOT = Path(__file__).resolve().parent.parent

# ---------------------------------------------------------------------------
# Fixed sample batch: small-scale legal HTML, non-ASCII content, every sample
# is a complete document.  The newline variant (LF / CRLF) is derived from
# the LF template, so the two line-ending conventions are never mixed.
# ---------------------------------------------------------------------------

_CHARSET = "@CHARSET@"

SAMPLE_PARAGRAPHS = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="{_CHARSET}">
<title>段落样例</title>
</head>
<body>
<h1>段落审阅</h1>
<p>第一段：安全预览按段接收文件流，中文与 café 混排，段落值必须逐字一致。</p>
<p>第二段包含 <strong>加粗文本</strong> 与 <a href="https://example.test/doc">示例链接</a>。</p>
<p>第三段含标点与数字：价格 12.50 元，比例 80%，破折号——结束。</p>
</body>
</html>
"""

SAMPLE_FIGURE = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="{_CHARSET}">
<title>图形标题样例</title>
</head>
<body>
<h1>图形审阅</h1>
<figure>
<figcaption>图 1：流分段位置不影响标题（中文 caption）</figcaption>
<img src="figure-1.png" alt="示意图一">
</figure>
<figure>
<figcaption>图 2：第二个图形标题，含 café 与括号（注）</figcaption>
<img src="figure-2.png" alt="示意图二">
</figure>
</body>
</html>
"""

SAMPLE_TABLE = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="{_CHARSET}">
<title>表格结构样例</title>
</head>
<body>
<h1>表格审阅</h1>
<table>
<caption>表 1：季度上报数据</caption>
<thead>
<tr><th scope="col">季度</th><th scope="col">地区</th><th scope="col">数值</th></tr>
</thead>
<tbody>
<tr><td>一季度</td><td>华东</td><td>12</td></tr>
<tr><td>二季度</td><td>华南</td><td>34</td></tr>
<tr><td colspan="2">合计</td><td>46</td></tr>
</tbody>
</table>
</body>
</html>
"""

SAMPLE_COMBINED = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="{_CHARSET}">
<title>综合审阅样例</title>
</head>
<body>
<h1>综合文档</h1>
<p>导语：同一批样例改变分段位置，段落、图题、表格均不得变化。</p>
<figure>
<figcaption>图 1：综合示意图的标题</figcaption>
<img src="combined.png" alt="综合示意图">
</figure>
<table>
<caption>表 1：综合数据表</caption>
<thead><tr><th>项目</th><th>值</th></tr></thead>
<tbody><tr><td>中文项</td><td>7</td></tr></tbody>
</table>
<p>结尾段：café、中文标点“引号”与破折号——完整。</p>
</body>
</html>
"""

SAMPLE_EMOJI = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="{_CHARSET}">
<title>非 BMP 样例</title>
</head>
<body>
<p>非 ASCII 与非 BMP 字符：笑脸 😀、中文与 café 必须跨段完整。</p>
<figure><figcaption>图 😀：emoji 标题</figcaption><img src="emoji.png" alt="😀"></figure>
</body>
</html>
"""


@dataclasses.dataclass(frozen=True)
class Sample:
    sample_id: str
    label: str
    structures: tuple[str, ...]
    template: str
    gbk_safe: bool = True


SAMPLES: tuple[Sample, ...] = (
    Sample("paragraphs", "段落批次（<p>/<strong>/<a>）", ("paragraph", "heading", "inline"), SAMPLE_PARAGRAPHS),
    Sample("figure-caption", "图形标题批次（<figure>/<figcaption>/<img>）", ("figure", "figcaption"), SAMPLE_FIGURE),
    Sample("table-grid", "表格批次（<table>/<caption>/<thead>/<tr>/<th>/<td colspan>）", ("table", "caption", "grid"), SAMPLE_TABLE),
    Sample("combined-review", "综合批次（段落+图题+表格）", ("paragraph", "figure", "table"), SAMPLE_COMBINED),
    Sample("emoji-nonbmp", "非 BMP/UTF 专用批次（😀）", ("paragraph", "figcaption", "non-bmp"), SAMPLE_EMOJI, gbk_safe=False),
)

NEWLINE_VARIANTS: tuple[tuple[str, str], ...] = (
    ("lf", "LF (\\n)"),
    ("crlf", "CRLF (\\r\\n)"),
)

# ---------------------------------------------------------------------------
# Encoding sources.  Each is an independent convention check; the reference
# and the segmented run always receive the same payload + kwargs.
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class EncodingSource:
    source_id: str
    label: str
    kind: str  # "text" (str stream) or "bytes" (encoded file stream)
    convention: str
    expected_encoding: str
    kwargs: dict[str, str]
    charset_label: str | None = "utf-8"
    remove_meta: bool = False
    gbk_only: bool = False

    def render(self, template: str, newline: str) -> str:
        text = template.replace(_CHARSET, self.charset_label or "utf-8")
        if self.remove_meta:
            text = re.sub(r'<meta charset="[^"]*">\r?\n?', "", text)
        if newline == "crlf":
            text = text.replace("\n", "\r\n")
        return text

    def build_payload(self, text: str) -> Any:
        if self.kind == "text":
            return text
        if self.source_id == "utf8-bom":
            return text.encode("utf-8-sig")
        if self.source_id == "utf16-bom":
            return codecs.BOM_UTF16_LE + text.encode("utf-16-le")
        if self.source_id == "gbk-meta" or self.source_id == "gbk-transport":
            return text.encode("gbk")
        return text.encode("utf-8")


ENCODING_SOURCES: tuple[EncodingSource, ...] = (
    EncodingSource(
        "unicode", "Unicode 文本流（str 直供）", "text",
        "直接提供 str；解析器按 Unicode 流处理，切分单位为码位",
        "utf-8", {},
    ),
    EncodingSource(
        "utf8-meta", "UTF-8 + <meta charset>", "bytes",
        'UTF-8 字节，文档内 <meta charset="utf-8"> 声明，靠预扫描独立判定',
        "utf-8", {},
    ),
    EncodingSource(
        "utf8-bom", "UTF-8 + BOM", "bytes",
        "UTF-8 字节带 EF BB BF BOM，BOM 优先级最高",
        "utf-8", {},
    ),
    EncodingSource(
        "gbk-meta", "GBK + <meta charset=gbk>", "bytes",
        'GBK 字节，文档内 <meta charset="gbk"> 声明（非 UTF 编码来源独立检查）',
        "gbk", {}, charset_label="gbk", gbk_only=True,
    ),
    EncodingSource(
        "gbk-transport", "GBK + transport_encoding", "bytes",
        "GBK 字节且无 charset meta，编码由传输层参数 transport_encoding 约定提供",
        "gbk", {"transport_encoding": "gbk"}, remove_meta=True, gbk_only=True,
    ),
    EncodingSource(
        "utf16-bom", "UTF-16LE + BOM", "bytes",
        "UTF-16LE 字节带 FF FE BOM，覆盖双字节编码与 BOM 路径",
        "utf-16le", {},
    ),
)

SOURCE_BY_ID = {source.source_id: source for source in ENCODING_SOURCES}
SAMPLE_BY_ID = {sample.sample_id: sample for sample in SAMPLES}

# ---------------------------------------------------------------------------
# Fixed segment-boundary schedules.  Cuts are absolute end offsets of each
# returned segment, always ending at len(payload).  The policies are pure
# functions so a re-run produces byte-identical boundaries.
# ---------------------------------------------------------------------------


def cuts_whole(payload: Any) -> list[int]:
    return [len(payload)]


def cuts_unit(payload: Any) -> list[int]:
    return list(range(1, len(payload) + 1))


def make_fixed_cuts(step: int) -> Callable[[Any], list[int]]:
    def cuts_fixed(payload: Any) -> list[int]:
        length = len(payload)
        return [*range(step, length, step), length]

    cuts_fixed.__name__ = f"cuts_fixed_{step}"
    return cuts_fixed


def cuts_crlf_pair(payload: Any) -> list[int]:
    cuts = {len(payload)}
    for index, char in enumerate(payload):
        if char == "\r" and index + 1 < len(payload) and payload[index + 1] == "\n":
            cuts.add(index + 1)  # boundary exactly between CR and LF
    return sorted(cuts)


def cuts_anchor(payload: Any) -> list[int]:
    cuts = {len(payload)}
    if isinstance(payload, str):
        for index, char in enumerate(payload):
            if char in "<>\r\n" or ord(char) > 127:
                cuts.add(index + 1)
    else:
        for index, byte in enumerate(payload):
            if byte in (0x3C, 0x3E, 0x0D, 0x0A) or byte >= 0x80:
                cuts.add(index + 1)
    return sorted(cuts)


@dataclasses.dataclass(frozen=True)
class Schedule:
    schedule_id: str
    label: str
    rule: str
    func: Callable[[Any], list[int]]


SCHEDULES: tuple[Schedule, ...] = (
    Schedule("whole", "单段（对照）", "cuts=[n]，整段一次返回", cuts_whole),
    Schedule("unit", "单位切分（每码位/每字节一段）", "cuts=1..n，最大化碎片", cuts_unit),
    Schedule("fixed-2", "固定 2 单位", "每 2 个码位/字节一个边界", make_fixed_cuts(2)),
    Schedule("fixed-3", "固定 3 单位", "每 3 个码位/字节一个边界", make_fixed_cuts(3)),
    Schedule("fixed-5", "固定 5 单位", "每 5 个码位/字节一个边界", make_fixed_cuts(5)),
    Schedule("fixed-7", "固定 7 单位", "每 7 个码位/字节一个边界", make_fixed_cuts(7)),
    Schedule("fixed-13", "固定 13 单位", "每 13 个码位/字节一个边界", make_fixed_cuts(13)),
    Schedule("crlf-pair", "CRLF 对中切分", "每个 \\r\\n 的 CR 与 LF 之间设边界", cuts_crlf_pair),
    Schedule("anchor", "关键位置锚定切分", "在 < > CR LF 及非 ASCII 单位之后设边界", cuts_anchor),
)

SCHEDULE_BY_ID = {schedule.schedule_id: schedule for schedule in SCHEDULES}

# ---------------------------------------------------------------------------
# Deterministic segment sources.
# ---------------------------------------------------------------------------


class SegmentedText:
    """Text file-like that hands back one scheduled segment per ``read``."""

    def __init__(self, text: str, cuts: list[int]):
        self._text = text
        self._cuts = list(cuts)
        self._position = 0
        self._cut_index = 0

    def read(self, size: int = -1) -> str:
        if size == 0:  # HTMLInputStream sniff call: do not advance
            return ""
        if self._cut_index >= len(self._cuts):
            return ""
        end = self._cuts[self._cut_index]
        segment = self._text[self._position:end]
        self._position = end
        self._cut_index += 1
        return segment


class SegmentedBytes:
    """Seekable binary file-like; reads never cross a scheduled cut point."""

    def __init__(self, data: bytes, cuts: list[int]):
        self._data = data
        self._cuts = list(cuts)
        self._position = 0
        self._cut_index = 0

    def read(self, size: int = -1) -> bytes:
        if size == 0:  # HTMLInputStream sniff call: do not advance
            return b""
        if self._position >= len(self._data):
            return b""
        while self._cut_index < len(self._cuts) and self._cuts[self._cut_index] <= self._position:
            self._cut_index += 1
        boundary = self._cuts[self._cut_index] if self._cut_index < len(self._cuts) else len(self._data)
        end = boundary
        if isinstance(size, int) and size >= 0:
            end = min(end, self._position + size)
        segment = self._data[self._position:end]
        self._position = end
        return segment

    def seekable(self) -> bool:
        return True

    def seek(self, offset: int, whence: int = 0) -> int:
        if whence == 0:
            self._position = offset
        elif whence == 1:
            self._position += offset
        else:
            self._position = len(self._data) + offset
        self._cut_index = 0
        while self._cut_index < len(self._cuts) and self._cuts[self._cut_index] <= self._position:
            self._cut_index += 1
        return self._position

    def tell(self) -> int:
        return self._position


# ---------------------------------------------------------------------------
# Tree + review-value extraction (the actual impact assessment).
# ---------------------------------------------------------------------------


def local_name(tag: Any) -> str:
    if isinstance(tag, str) and tag.startswith("{"):
        return tag.split("}", 1)[1]
    if isinstance(tag, str):
        return tag
    return getattr(tag, "__name__", type(tag).__name__)


def canonical_tree(root: Any) -> str:
    """Stable, complete textual form of the parsed ElementTree."""
    lines: list[str] = []

    def walk(element: Any, depth: int) -> None:
        tag = element.tag
        if isinstance(tag, str):
            attributes = ",".join(f"{key}={value!r}" for key, value in sorted(element.attrib.items()))
            lines.append("  " * depth + f"<{tag}> [{attributes}] text={element.text!r}")
        else:
            lines.append("  " * depth + f"<{local_name(tag)}> text={element.text!r}")
        for child in element:
            walk(child, depth + 1)
            if child.tail is not None:
                lines.append("  " * (depth + 1) + f"tail={child.tail!r}")

    walk(root, 0)
    return "\n".join(lines)


def _visible_text(element: Any) -> str:
    return "".join(element.itertext())


def review_view(root: Any) -> dict[str, Any]:
    """Review-facing structure/values: paragraphs, figure titles, tables."""
    paragraphs = [_visible_text(element) for element in root.iter() if local_name(element.tag) == "p"]

    figure_captions = [
        _visible_text(element) for element in root.iter() if local_name(element.tag) == "figcaption"
    ]

    figures: list[dict[str, Any]] = []
    for figure in root.iter():
        if local_name(figure.tag) != "figure":
            continue
        caption = next(
            (_visible_text(child) for child in figure.iter() if local_name(child.tag) == "figcaption"),
            None,
        )
        figures.append({"caption": caption, "direct_children": [local_name(child.tag) for child in figure]})

    headings: dict[str, list[str]] = {}
    for level in range(1, 7):
        name = f"h{level}"
        values = [_visible_text(element) for element in root.iter() if local_name(element.tag) == name]
        if values:
            headings[name] = values

    tables: list[dict[str, Any]] = []
    for table in root.iter():
        if local_name(table.tag) != "table":
            continue
        caption = next(
            (_visible_text(child) for child in table.iter() if local_name(child.tag) == "caption"),
            None,
        )
        rows: list[list[dict[str, Any]]] = []
        for row in table.iter():
            if local_name(row.tag) != "tr":
                continue
            cells = []
            for cell in row:
                cell_name = local_name(cell.tag)
                if cell_name not in ("th", "td"):
                    continue
                cells.append({
                    "tag": cell_name,
                    "text": _visible_text(cell),
                    "colspan": cell.attrib.get("colspan"),
                    "rowspan": cell.attrib.get("rowspan"),
                })
            rows.append(cells)
        tables.append({"caption": caption, "rows": rows})

    title = next((_visible_text(element) for element in root.iter() if local_name(element.tag) == "title"), None)

    return {
        "title": title,
        "headings": headings,
        "paragraphs": paragraphs,
        "figure_captions": figure_captions,
        "figures": figures,
        "tables": tables,
    }


def _first_tree_difference(reference_canon: str, streamed_canon: str) -> dict[str, Any] | None:
    if reference_canon == streamed_canon:
        return None
    reference_lines = reference_canon.splitlines()
    streamed_lines = streamed_canon.splitlines()
    for index in range(max(len(reference_lines), len(streamed_lines))):
        reference_line = reference_lines[index] if index < len(reference_lines) else "<missing>"
        streamed_line = streamed_lines[index] if index < len(streamed_lines) else "<missing>"
        if reference_line != streamed_line:
            return {"line_index": index, "reference": reference_line, "streamed": streamed_line}
    return None


def _json_diff(reference: Any, streamed: Any, path: str = "$") -> list[dict[str, str]]:
    differences: list[dict[str, str]] = []
    if type(reference) is not type(streamed):
        differences.append({"path": path, "reference": repr(reference)[:200], "streamed": repr(streamed)[:200]})
        return differences
    if isinstance(reference, dict):
        for key in sorted(set(reference) | set(streamed)):
            if key not in reference:
                differences.append({"path": f"{path}.{key}", "reference": "<missing>", "streamed": repr(streamed[key])[:200]})
            elif key not in streamed:
                differences.append({"path": f"{path}.{key}", "reference": repr(reference[key])[:200], "streamed": "<missing>"})
            else:
                differences.extend(_json_diff(reference[key], streamed[key], f"{path}.{key}"))
    elif isinstance(reference, list):
        if len(reference) != len(streamed):
            differences.append({"path": f"{path}.length", "reference": str(len(reference)), "streamed": str(len(streamed))})
        for index, (ref_item, stream_item) in enumerate(zip(reference, streamed)):
            differences.extend(_json_diff(ref_item, stream_item, f"{path}[{index}]"))
    elif reference != streamed:
        differences.append({"path": path, "reference": repr(reference)[:200], "streamed": repr(streamed)[:200]})
    return differences


# ---------------------------------------------------------------------------
# Matrix construction and execution.
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class Cell:
    sample: Sample
    newline: str
    newline_label: str
    source: EncodingSource
    payload: Any
    case_id: str

    @property
    def payload_unit(self) -> str:
        return "code-point" if self.source.kind == "text" else "byte"


def build_cells(only: str | None = None) -> list[Cell]:
    cells: list[Cell] = []
    for sample in SAMPLES:
        for newline, newline_label in NEWLINE_VARIANTS:
            for source in ENCODING_SOURCES:
                if source.gbk_only and not sample.gbk_safe:
                    continue
                text = source.render(sample.template, newline)
                payload = source.build_payload(text)
                case_id = f"{sample.sample_id}--{newline}--{source.source_id}"
                if only and only not in case_id:
                    continue
                cells.append(Cell(sample, newline, newline_label, source, payload, case_id))
    return cells


def _parse_whole(cell: Cell) -> tuple[Any, str]:
    parser = HTMLParser()
    root = parser.parse(cell.payload, **cell.source.kwargs)
    return root, parser.encoding


def _parse_segmented(cell: Cell, schedule: Schedule) -> tuple[Any, str, list[int]]:
    cuts = schedule.func(cell.payload)
    if cell.source.kind == "text":
        source = SegmentedText(cell.payload, cuts)
    else:
        source = SegmentedBytes(cell.payload, cuts)
    parser = HTMLParser()
    root = parser.parse(source, **cell.source.kwargs)
    return root, parser.encoding, cuts


@dataclasses.dataclass
class CaseResult:
    cell: Cell
    schedule: Schedule
    status: str
    tree_equal: bool = False
    review_equal: bool = False
    encoding_reference: str | None = None
    encoding_streamed: str | None = None
    encoding_matches_expected: bool = False
    cut_count: int = 0
    boundaries_sha256: str = ""
    first_cuts: list[int] = dataclasses.field(default_factory=list)
    last_cut: int = 0
    duration_ms: float = 0.0
    tree_difference: dict[str, Any] | None = None
    review_differences: list[dict[str, str]] = dataclasses.field(default_factory=list)
    error: str | None = None
    cuts: list[int] = dataclasses.field(default_factory=list)
    reference_canon: str = ""
    streamed_canon: str = ""
    reference_view: dict[str, Any] | None = None
    streamed_view: dict[str, Any] | None = None

    def to_record(self) -> dict[str, Any]:
        return {
            "case_id": self.cell.case_id,
            "sample_id": self.cell.sample.sample_id,
            "newline": self.cell.newline,
            "encoding_source": self.cell.source.source_id,
            "encoding_kind": self.cell.source.kind,
            "payload_unit": self.cell.payload_unit,
            "payload_length": len(self.cell.payload),
            "schedule_id": self.schedule.schedule_id,
            "schedule_label": self.schedule.label,
            "status": self.status,
            "tree_equal": self.tree_equal,
            "review_equal": self.review_equal,
            "encoding_reference": self.encoding_reference,
            "encoding_streamed": self.encoding_streamed,
            "encoding_matches_expected": self.encoding_matches_expected,
            "cut_count": self.cut_count,
            "boundaries_sha256": self.boundaries_sha256,
            "first_cuts": self.first_cuts,
            "last_cut": self.last_cut,
            "duration_ms": round(self.duration_ms, 2),
            "tree_difference": self.tree_difference,
            "review_differences": self.review_differences[:10],
            "error": self.error,
        }


def run_matrix(only: str | None = None, schedule_ids: set[str] | None = None) -> list[CaseResult]:
    cells = build_cells(only=only)
    results: list[CaseResult] = []
    reference_cache: dict[str, tuple[Any, str, str, dict[str, Any]]] = {}

    for cell in cells:
        if cell.case_id not in reference_cache:
            ref_root, ref_encoding = _parse_whole(cell)
            reference_cache[cell.case_id] = (
                ref_root,
                ref_encoding,
                canonical_tree(ref_root),
                review_view(ref_root),
            )
        ref_root, ref_encoding, ref_canon, ref_view = reference_cache[cell.case_id]

        for schedule in SCHEDULES:
            if schedule_ids and schedule.schedule_id not in schedule_ids:
                continue
            started = time.perf_counter()
            result = CaseResult(cell=cell, schedule=schedule, status="error", encoding_reference=ref_encoding)
            try:
                stream_root, stream_encoding, cuts = _parse_segmented(cell, schedule)
                stream_canon = canonical_tree(stream_root)
                stream_view = review_view(stream_root)
                result.duration_ms = (time.perf_counter() - started) * 1000
                result.cuts = cuts
                result.cut_count = len(cuts)
                result.last_cut = cuts[-1] if cuts else 0
                result.first_cuts = cuts[:12]
                result.boundaries_sha256 = hashlib.sha256(json.dumps(cuts).encode("utf-8")).hexdigest()[:16]
                result.encoding_streamed = stream_encoding
                expected = cell.source.expected_encoding
                result.encoding_matches_expected = (
                    ref_encoding == expected and stream_encoding == expected
                )
                result.tree_equal = ref_canon == stream_canon
                result.review_equal = ref_view == stream_view
                result.reference_canon = ref_canon
                result.streamed_canon = stream_canon
                result.reference_view = ref_view
                result.streamed_view = stream_view
                if result.tree_equal and result.review_equal:
                    result.status = "pass"
                else:
                    result.status = "diff"
                    result.tree_difference = _first_tree_difference(ref_canon, stream_canon)
                    result.review_differences = _json_diff(ref_view, stream_view)
            except Exception as exc:  # the check must record, not crash
                result.duration_ms = (time.perf_counter() - started) * 1000
                result.status = "error"
                result.error = f"{type(exc).__name__}: {exc}\n{traceback.format_exc()}"
            results.append(result)
    return results


# ---------------------------------------------------------------------------
# Minimization (deterministic greedy single-unit deletion with a bounded
# call budget).  The predicate compares the whole reference against the
# segmented run for the same schedule, recomputing boundaries on the shrink.
# ---------------------------------------------------------------------------


def _payload_parse_differs(payload: Any, kind: str, kwargs: dict[str, str], schedule: Schedule) -> bool:
    try:
        ref_parser = HTMLParser()
        ref_root = ref_parser.parse(payload, **kwargs)
        cuts = schedule.func(payload)
        if kind == "text":
            source = SegmentedText(payload, cuts)
        else:
            source = SegmentedBytes(payload, cuts)
        stream_parser = HTMLParser()
        stream_root = stream_parser.parse(source, **kwargs)
        return canonical_tree(ref_root) != canonical_tree(stream_root)
    except Exception:
        return True


def minimize_payload(payload: Any, kind: str, kwargs: dict[str, str], schedule: Schedule,
                     max_calls: int = 1500) -> tuple[Any, int]:
    """Greedy deletion minimizer; returns (smallest failing payload, calls)."""
    calls = 1
    current = payload

    def still_fails(candidate: Any) -> bool:
        nonlocal calls
        calls += 1
        if calls > max_calls:
            return False
        return _payload_parse_differs(candidate, kind, kwargs, schedule)

    if not _payload_parse_differs(current, kind, kwargs, schedule):
        return current, calls

    changed = True
    while changed and calls <= max_calls:
        changed = False
        index = 0
        while index < len(current) and calls <= max_calls:
            candidate = current[:index] + current[index + 1:]
            if still_fails(candidate):
                current = candidate
                changed = True
            else:
                index += 1
    return current, calls


# Curated shortest legal repros, verified against the parser under test.
# These double as the maintainer-facing triage seeds and pytest regressions.
LEGAL_REPROS: tuple[dict[str, Any], ...] = (
    {
        "repro_id": "crlf-lone-cr-segment",
        "description": "CRLF 中 CR 被单独切成一段时，换行被重复计入段落/文本值",
        "kind": "text",
        "payload": "<p>\r\n</p>",
        "kwargs": {},
        "schedule_id": "unit",
        "expected_observable": "reference p.text == '\\n'; segmented (pristine) p.text == '\\n\\n'",
    },
    {
        "repro_id": "utf8-bom-tiny-byte-segments",
        "description": "UTF-8 BOM 被 1 字节分段打散，预扫描短读导致 BOM 未消费、编码判定偏移",
        "kind": "bytes",
        "payload": codecs.BOM_UTF8 + b"<p></p>",
        "kwargs": {},
        "schedule_id": "unit",
        "expected_observable": "reference encoding utf-8 且无 BOM 字符；pristine 分段编码回退 windows-1252/重解析且 body 混入 U+FEFF",
    },
    {
        "repro_id": "utf16-bom-tiny-byte-segments",
        "description": "UTF-16LE BOM 被 1 字节分段打散时 BOM 检测失败",
        "kind": "bytes",
        "payload": codecs.BOM_UTF16_LE + "<p>中文</p>".encode("utf-16-le"),
        "kwargs": {},
        "schedule_id": "unit",
        "expected_observable": "reference encoding utf-16le；pristine 分段编码判定失败并产生乱码树",
    },
)


def verify_legal_repros() -> list[dict[str, Any]]:
    report = []
    for repro in LEGAL_REPROS:
        schedule = SCHEDULE_BY_ID[repro["schedule_id"]]
        payload = repro["payload"]
        ref_parser = HTMLParser()
        ref_root = ref_parser.parse(payload, **repro["kwargs"])
        cuts = schedule.func(payload)
        if repro["kind"] == "text":
            segmented = SegmentedText(payload, cuts)
        else:
            segmented = SegmentedBytes(payload, cuts)
        stream_parser = HTMLParser()
        stream_root = stream_parser.parse(segmented, **repro["kwargs"])
        report.append({
            "repro_id": repro["repro_id"],
            "description": repro["description"],
            "payload_repr": repr(payload),
            "boundaries": cuts,
            "reference_encoding": ref_parser.encoding,
            "streamed_encoding": stream_parser.encoding,
            "tree_equal": canonical_tree(ref_root) == canonical_tree(stream_root),
            "reference_tree": canonical_tree(ref_root),
            "streamed_tree": canonical_tree(stream_root),
        })
    return report
