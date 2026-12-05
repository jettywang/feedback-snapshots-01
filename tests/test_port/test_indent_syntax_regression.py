"""Deterministic indentation-syntax regressions for markdown-it-py.

Context
-------
A downstream Markdown preview collapsed list layout whitespace and, in doing
so, also erased indentation that is *significant* inside fenced code bodies
(and shifted tight/loose list structure).  markdown-it-py itself preserves
that indentation; this module pins the CommonMark behaviour that the preview
must not regress.

Methodology (all offline, deterministic)
----------------------------------------
* ``MiniModel`` is a small, independent line-oriented syntax model for the
  generated dialect (blockquotes containing lists, inline links, fenced
  code).  It computes the expected block tree, 0-based ``[first, end)``
  source maps and an independently serialised HTML string.  It never calls
  markdown-it and the suite never uses two markdown-it outputs as an oracle.
* Samples come from finite combinatorial axes sampled with
  ``random.Random(SEED)`` plus a hand-pinned critical core.  Rebuilding the
  corpus twice yields identical ids and sources.
* Every variant is analysed independently by the model and checked against
  the parser's token parent-child forest, every semantic node's source map,
  the exact rendered HTML and an HTMLParser re-read of that HTML.
* Paired samples differ by exactly one byte-level edit: one extra leading
  space in one fence body line, or one inserted blank line that flips list
  tightness.  The observed parser delta is checked against the model-predicted
  delta.
* Negative controls mutate samples with the over-eager whitespace
  regularisation (spaces/tabs folded or replaced by one uniform surrogate)
  and assert the independent checker reports the drift.
* Any failure message carries the minimal legal fragment and a rerun command;
  ``python tests/test_port/test_indent_syntax_regression.py --repro ID``
  reproduces a single case without pytest.
"""

from __future__ import annotations

import argparse
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
import difflib
from html.parser import HTMLParser
import os
from pathlib import Path
import random
import re
import subprocess
import sys
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:  # pragma: no cover - direct script execution
    sys.path.insert(0, str(REPO_ROOT))

from markdown_it import MarkdownIt  # noqa: E402

SEED = 20261206
PINNED_CASE_COUNT = 116
PINNED_PAIR_COUNT = 16
SURROGATE = "\u2423"  # U+2423 OPEN BOX: one uniform stand-in for every space/tab

MD = MarkdownIt("commonmark")

_BLANK_RE = re.compile(r"[ \t]*\Z")
_FENCE_OPEN_RE = re.compile(r"^(?P<lead> {0,3})(?P<mark>(?:`{3,}|~{3,}))(?P<info>.*)$")
_LIST_MARKER_RE = re.compile(
    r"^(?P<lead> {0,3})(?P<mark>[-+*]|\d{1,9}[.)])(?P<gap>[ \t]+)(?P<rest>.*)$"
)
_HEADING_RE = re.compile(r"^ {0,3}#{1,6}(?:[ \t]|$)")
_HR_RE = re.compile(r"^ {0,3}(?:(?:\*[ \t]*){3,}|(?:-[ \t]*){3,}|(?:_[ \t]*){3,})\Z")


# ---------------------------------------------------------------------------
# Independent mini syntax model
# ---------------------------------------------------------------------------


@dataclass
class LinkExpect:
    """Independent expectation for one inline link."""

    href: str
    title: str | None
    label: str


@dataclass
class Segment:
    """One inline segment: either literal text or a link."""

    text: str | None = None
    link: LinkExpect | None = None


@dataclass
class MNode:
    """Expected semantic block/inline node produced by ``MiniModel``."""

    kind: str
    map: tuple[int, int] | None = None
    children: list[MNode] = field(default_factory=list)
    content: str = ""
    info: str = ""
    lang: str = ""
    markup: str = ""
    ordered: bool = False
    start: int = 1
    tight: bool = True
    segments: list[Segment] = field(default_factory=list)
    text: str = ""


@dataclass
class Line:
    """A logical line at the current model frame, with its physical index."""

    text: str
    phys: int


def normalize_source(source: str) -> str:
    """Core normalize rule: CRLF/CR fold to LF (markdown-it does the same)."""

    return source.replace("\r\n", "\n").replace("\r", "\n")


def physical_lines(source: str) -> list[str]:
    text = normalize_source(source)
    if text.endswith("\n"):
        text = text[:-1]
    return text.split("\n") if text else []


def expanded_width(prefix: str) -> int:
    """Expanded column width of a prefix; tabs advance to the next 4-stop."""

    width = 0
    for char in prefix:
        if char == "\t":
            width += 4 - width % 4
        else:
            width += 1
    return width


def dedent_code_line(line: str, indent: int) -> str:
    """Remove up to ``indent`` columns of leading whitespace.

    This is the CommonMark code-block indentation step, implemented here as
    part of the independent model (tab partial-expansion included).
    """

    line_indent = 0
    first = 0
    length = len(line)
    while first < length and line_indent < indent:
        char = line[first]
        if char == " ":
            line_indent += 1
        elif char == "\t":
            line_indent += 4 - line_indent % 4
        else:
            break
        first += 1
    if line_indent > indent:
        return " " * (line_indent - indent) + line[first:]
    return line[first:]


def _try_inline_link(text: str, start: int) -> tuple[LinkExpect, int] | None:
    """Parse ``[label](dest [title])`` at ``start`` in the model's dialect."""

    end_label = start + 1
    while end_label < len(text) and text[end_label] != "]":
        end_label += 1
    if end_label >= len(text) or end_label + 1 >= len(text):
        return None
    if text[end_label + 1] != "(":
        return None

    pos = end_label + 2
    while pos < len(text) and text[pos] in " \t":
        pos += 1

    if pos < len(text) and text[pos] == "<":
        close = text.find(">", pos + 1)
        if close < 0:
            return None
        href = text[pos + 1 : close]
        pos = close + 1
    else:
        dest_start = pos
        while pos < len(text) and text[pos] not in " \t)":
            pos += 1
        if pos == dest_start:
            return None
        href = text[dest_start:pos]

    while pos < len(text) and text[pos] in " \t":
        pos += 1

    title: str | None = None
    if pos < len(text) and text[pos] in "\"'":
        quote = text[pos]
        pos += 1
        title_start = pos
        while pos < len(text) and text[pos] != quote:
            pos += 1
        if pos >= len(text):
            return None
        title = text[title_start:pos]
        pos += 1
        while pos < len(text) and text[pos] in " \t":
            pos += 1
    elif pos < len(text) and text[pos] == "(":
        depth = 1
        pos += 1
        title_start = pos
        while pos < len(text) and depth:
            if text[pos] == "(":
                depth += 1
            elif text[pos] == ")":
                depth -= 1
                if depth == 0:
                    break
            pos += 1
        if depth:
            return None
        title = text[title_start:pos]
        pos += 1
        while pos < len(text) and text[pos] in " \t":
            pos += 1

    if pos >= len(text) or text[pos] != ")":
        return None

    label = text[start + 1 : end_label]
    return LinkExpect(href=href, title=title, label=label), pos + 1


def split_softbreaks(segments: list[Segment]) -> list[Segment]:
    """Mirror inline tokenisation: line breaks are distinct softbreak segments."""

    expanded: list[Segment] = []
    for segment in segments:
        if segment.text is None or "\n" not in segment.text:
            expanded.append(segment)
            continue
        parts = segment.text.split("\n")
        for index, part in enumerate(parts):
            if part:
                expanded.append(Segment(text=part))
            if index < len(parts) - 1:
                expanded.append(Segment(text="\n"))
    return expanded


def parse_inline(text: str) -> list[Segment]:
    """Tiny inline model: literal text plus the inline-link grammar."""

    segments: list[Segment] = []
    buffer: list[str] = []
    index = 0
    while index < len(text):
        if text[index] == "[":
            parsed = _try_inline_link(text, index)
            if parsed is not None:
                link, next_index = parsed
                if buffer:
                    segments.append(Segment(text="".join(buffer)))
                    buffer.clear()
                segments.append(Segment(link=link))
                index = next_index
                continue
        buffer.append(text[index])
        index += 1
    if buffer:
        segments.append(Segment(text="".join(buffer)))
    return split_softbreaks(segments)


class MiniModel:
    """Hand-written CommonMark-subset parser used as the independent oracle."""

    def analyze(self, source: str) -> MNode:
        lines = [
            Line(text=line, phys=index)
            for index, line in enumerate(physical_lines(source))
        ]
        document = MNode(kind="document", map=(0, len(lines)))
        self._parse_frame(lines, 0, len(lines), document)
        return document

    def _parse_frame(self, lines: list[Line], lo: int, hi: int, parent: MNode) -> None:
        index = lo
        while index < hi:
            line = lines[index]
            if _BLANK_RE.match(line.text):
                index += 1
                continue

            if line.text.startswith(">"):
                end = index
                child_lines: list[Line] = []
                while end < hi and lines[end].text.startswith(">"):
                    child_lines.append(self._strip_blockquote_marker(lines[end]))
                    end += 1
                blockquote = MNode(
                    kind="blockquote",
                    map=(lines[index].phys, lines[end - 1].phys + 1),
                )
                parent.children.append(blockquote)
                self._parse_frame(child_lines, 0, len(child_lines), blockquote)
                index = end
                continue

            fence_match = _FENCE_OPEN_RE.match(line.text)
            if fence_match:
                fence, next_index = self._parse_fence(lines, index, hi, fence_match)
                parent.children.append(fence)
                index = next_index
                continue

            list_match = _LIST_MARKER_RE.match(line.text)
            if list_match:
                list_node, next_index = self._parse_list(lines, index, hi, list_match)
                parent.children.append(list_node)
                index = next_index
                continue

            paragraph, next_index = self._parse_paragraph(lines, index, hi)
            parent.children.append(paragraph)
            index = next_index

    @staticmethod
    def _strip_blockquote_marker(line: Line) -> Line:
        """Remove ``>`` and the single optional space the marker consumes."""

        rest = line.text[1:]
        if rest.startswith(" "):
            rest = rest[1:]
        return Line(text=rest, phys=line.phys)

    def _parse_fence(
        self,
        lines: list[Line],
        index: int,
        hi: int,
        match: re.Match[str],
        opener_column: int | None = None,
    ) -> tuple[MNode, int]:
        lead = match.group("lead")
        markup = match.group("mark")
        info = match.group("info")
        marker_char = markup[0]
        marker_len = len(markup)
        column = expanded_width(lead) if opener_column is None else opener_column

        closer_index: int | None = None
        closer_re = re.compile(
            r"^ {0,3}" + re.escape(marker_char) + r"{" + str(marker_len) + r",}[ \t]*\Z"
        )
        scan = index + 1
        while scan < hi:
            if closer_re.match(lines[scan].text):
                closer_index = scan
                break
            scan += 1

        body_end = closer_index if closer_index is not None else hi
        body_parts: list[str] = []
        for body_index in range(index + 1, body_end):
            body_parts.append(dedent_code_line(lines[body_index].text, column) + "\n")

        map_end_line = closer_index if closer_index is not None else body_end - 1
        node = MNode(
            kind="fence",
            map=(lines[index].phys, lines[map_end_line].phys + 1),
            content="".join(body_parts),
            info=info,
            lang=info.strip().split()[0] if info.strip() else "",
            markup=markup,
        )
        return node, (closer_index + 1 if closer_index is not None else body_end)

    def _parse_list(
        self,
        lines: list[Line],
        index: int,
        hi: int,
        match: re.Match[str],
    ) -> tuple[MNode, int]:
        lead_width = len(match.group("lead"))
        marker = match.group("mark")
        ordered = marker[0].isdigit()
        delimiter = marker[-1] if ordered else ""
        bullet = marker if not ordered else ""
        start_value = int(marker[:-1]) if ordered else 1
        token_markup = marker[-1] if ordered else marker

        item_starts = [index]
        scan = index + 1
        while scan < hi:
            candidate = _LIST_MARKER_RE.match(lines[scan].text)
            if candidate and len(candidate.group("lead")) == lead_width:
                candidate_marker = candidate.group("mark")
                compatible = (
                    candidate_marker == bullet
                    if not ordered
                    else candidate_marker[0].isdigit()
                    and candidate_marker[-1] == delimiter
                )
                if compatible:
                    item_starts.append(scan)
            scan += 1

        last_start = item_starts[-1]
        list_end = hi
        scan = last_start + 1
        while scan < hi:
            if self._is_list_terminator(lines[scan].text, lead_width):
                list_end = scan
                break
            scan += 1

        tight = True
        for position, start in enumerate(item_starts[:-1]):
            next_start = item_starts[position + 1]
            if any(
                _BLANK_RE.match(lines[k].text) for k in range(start + 1, next_start)
            ):
                tight = False
                break

        list_node = MNode(
            kind="list",
            map=(lines[index].phys, lines[list_end - 1].phys + 1),
            ordered=ordered,
            start=start_value,
            tight=tight,
            markup=token_markup,
        )

        for position, start in enumerate(item_starts):
            end = (
                item_starts[position + 1]
                if position + 1 < len(item_starts)
                else list_end
            )
            item_match = _LIST_MARKER_RE.match(lines[start].text)
            assert item_match is not None
            content_column = expanded_width(lines[start].text[: item_match.end("gap")])
            first_text = lines[start].text[item_match.end("gap") :]

            item_lines = [Line(text=first_text, phys=lines[start].phys)]
            for continuation in range(start + 1, end):
                item_lines.append(
                    Line(
                        text=dedent_code_line(lines[continuation].text, content_column),
                        phys=lines[continuation].phys,
                    )
                )

            item_node = MNode(
                kind="list_item",
                map=(lines[start].phys, lines[end - 1].phys + 1),
                markup=token_markup,
            )
            list_node.children.append(item_node)
            self._parse_frame(item_lines, 0, len(item_lines), item_node)

        return list_node, list_end

    @staticmethod
    def _is_list_terminator(text: str, lead_width: int) -> bool:
        """A sibling block starter that ends the current list span."""

        fence = _FENCE_OPEN_RE.match(text)
        if fence and len(fence.group("lead")) <= lead_width:
            return True
        if text.startswith(">"):
            return True
        if _HEADING_RE.match(text) or _HR_RE.match(text):
            return True
        return False

    def _parse_paragraph(
        self, lines: list[Line], index: int, hi: int
    ) -> tuple[MNode, int]:
        end = index + 1
        while end < hi:
            text = lines[end].text
            if _BLANK_RE.match(text):
                break
            if (
                _FENCE_OPEN_RE.match(text)
                or text.startswith(">")
                or _HEADING_RE.match(text)
                or _HR_RE.match(text)
                or _LIST_MARKER_RE.match(text)
            ):
                break
            end += 1
        raw = "\n".join(lines[k].text for k in range(index, end))
        node = MNode(
            kind="paragraph",
            map=(lines[index].phys, lines[end - 1].phys + 1),
            text=raw,
            segments=parse_inline(raw),
        )
        return node, end


# ---------------------------------------------------------------------------
# Independent HTML serialiser for the model tree
# ---------------------------------------------------------------------------


def html_escape(raw: str) -> str:
    return (
        raw.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def render_segments(segments: list[Segment]) -> str:
    output: list[str] = []
    for segment in segments:
        if segment.text is not None:
            output.append(html_escape(segment.text))
        elif segment.link is not None:
            link = segment.link
            tag = f'<a href="{html_escape(link.href)}"'
            if link.title is not None:
                tag += f' title="{html_escape(link.title)}"'
            tag += f">{html_escape(link.label)}</a>"
            output.append(tag)
    return "".join(output)


def render_model_html(node: MNode) -> str:
    if node.kind == "document":
        return "".join(render_model_html(child) for child in node.children)
    if node.kind == "blockquote":
        inner = "".join(render_model_html(child) for child in node.children)
        return f"<blockquote>\n{inner}</blockquote>\n"
    if node.kind == "list":
        tag = "ol" if node.ordered else "ul"
        start_attr = (
            f' start="{node.start}"' if node.ordered and node.start != 1 else ""
        )
        items: list[str] = []
        for item in node.children:
            if node.tight:
                rendered_children = "".join(
                    render_segments(child.segments)
                    if child.kind == "paragraph"
                    else render_model_html(child)
                    for child in item.children
                )
                prefix = (
                    "<li>\n"
                    if item.children and item.children[0].kind != "paragraph"
                    else "<li>"
                )
                items.append(f"{prefix}{rendered_children}</li>\n")
            else:
                inner = "".join(render_model_html(child) for child in item.children)
                items.append(f"<li>\n{inner}</li>\n")
        return f"<{tag}{start_attr}>\n{''.join(items)}</{tag}>\n"
    if node.kind == "paragraph":
        return f"<p>{render_segments(node.segments)}</p>\n"
    if node.kind == "fence":
        class_attr = f' class="language-{node.lang}"' if node.lang else ""
        return f"<pre><code{class_attr}>{html_escape(node.content)}</code></pre>\n"
    raise ValueError(f"cannot render model node kind {node.kind!r}")


# ---------------------------------------------------------------------------
# Re-read of the rendered HTML through the standard library (independent reader)
# ---------------------------------------------------------------------------


class _CanonicalHTMLReader(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.root: tuple[str, tuple[tuple[str, str], ...], list[Any]] = (
            "#root",
            (),
            [],
        )
        self.stack: list[tuple[str, tuple[tuple[str, str], ...], list[Any]]] = [
            self.root
        ]

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        node = (tag, tuple(sorted((key, value or "") for key, value in attrs)), [])
        self.stack[-1][2].append(node)
        self.stack.append(node)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        node = (tag, tuple(sorted((key, value or "") for key, value in attrs)), [])
        self.stack[-1][2].append(node)

    def handle_endtag(self, tag: str) -> None:
        for depth in range(len(self.stack) - 1, 0, -1):
            if self.stack[depth][0] == tag:
                del self.stack[depth:]
                return

    def handle_data(self, data: str) -> None:
        if data:
            self.stack[-1][2].append(data)


def canonical_html(html_text: str) -> tuple[Any, ...]:
    reader = _CanonicalHTMLReader()
    reader.feed(html_text)
    reader.close()
    return reader.root


# ---------------------------------------------------------------------------
# Actual token tree extracted from markdown-it (the system under test)
# ---------------------------------------------------------------------------


@dataclass
class ANode:
    kind: str
    map: tuple[int, int] | None
    content: str
    attrs: dict[str, str]
    hidden: bool
    markup: str
    info: str
    children: list[ANode] = field(default_factory=list)


def build_token_forest(tokens: list[Any]) -> list[ANode]:
    root = ANode("__root__", None, "", {}, False, "", "")
    stack = [root]
    for token in tokens:
        node = ANode(
            kind=token.type,
            map=tuple(token.map) if token.map is not None else None,
            content=token.content,
            attrs={key: str(value) for key, value in dict(token.attrs).items()},
            hidden=token.hidden,
            markup=token.markup,
            info=token.info,
        )
        if token.type == "inline" and token.children:
            node.children = build_token_forest(token.children)
        if token.nesting == 1:
            stack[-1].children.append(node)
            stack.append(node)
        elif token.nesting == -1:
            if len(stack) > 1:
                stack.pop()
        else:
            stack[-1].children.append(node)
    return root.children


def _walk_text(node: ANode) -> Iterator[str]:
    if node.kind == "text":
        yield node.content
    for child in node.children:
        yield from _walk_text(child)


def segments_from_forest(nodes: list[ANode]) -> list[Segment]:
    segments: list[Segment] = []
    for node in nodes:
        if node.kind == "text":
            segments.append(Segment(text=node.content))
        elif node.kind in ("softbreak", "hardbreak"):
            segments.append(Segment(text="\n"))
        elif node.kind == "code_inline":
            segments.append(Segment(text=node.content))
        elif node.kind == "link_open":
            title = node.attrs.get("title")
            segments.append(
                Segment(
                    link=LinkExpect(
                        href=node.attrs.get("href", ""),
                        title=title,
                        label="".join(_walk_text(node)),
                    )
                )
            )
    return segments


def reduce_actual(nodes: list[ANode]) -> list[MNode]:
    reduced: list[MNode] = []
    for node in nodes:
        if node.kind == "blockquote_open":
            reduced.append(
                MNode(
                    kind="blockquote",
                    map=node.map,
                    children=reduce_actual(node.children),
                )
            )
        elif node.kind in ("bullet_list_open", "ordered_list_open"):
            ordered = node.kind == "ordered_list_open"
            paragraph_flags = [
                paragraph.hidden
                for item in node.children
                if item.kind == "list_item_open"
                for paragraph in item.children
                if paragraph.kind == "paragraph_open"
            ]
            list_node = MNode(
                kind="list",
                map=node.map,
                ordered=ordered,
                start=int(node.attrs.get("start", "1")),
                tight=all(paragraph_flags) if paragraph_flags else True,
                markup=node.markup,
                children=reduce_actual(node.children),
            )
            reduced.append(list_node)
        elif node.kind == "list_item_open":
            reduced.append(
                MNode(
                    kind="list_item",
                    map=node.map,
                    markup=node.markup,
                    children=reduce_actual(node.children),
                )
            )
        elif node.kind == "paragraph_open":
            inline = next(
                (child for child in node.children if child.kind == "inline"), None
            )
            paragraph = MNode(kind="paragraph", map=node.map)
            if inline is not None:
                paragraph.text = inline.content
                paragraph.segments = segments_from_forest(inline.children)
            reduced.append(paragraph)
        elif node.kind == "fence":
            info = node.info
            reduced.append(
                MNode(
                    kind="fence",
                    map=node.map,
                    content=node.content,
                    info=info,
                    lang=info.strip().split()[0] if info.strip() else "",
                    markup=node.markup,
                )
            )
        elif node.kind in ("inline", "link_open", "link_close", "text"):
            continue
        else:
            reduced.append(MNode(kind=f"token:{node.kind}", map=node.map))
    return reduced


# ---------------------------------------------------------------------------
# Comparison and reports
# ---------------------------------------------------------------------------


@dataclass
class Diff:
    path: str
    expected: Any
    actual: Any


@dataclass
class Report:
    case_id: str
    source: str
    expected: MNode
    actual: MNode
    html_expected: str
    html_actual: str
    diffs: list[Diff]

    @property
    def ok(self) -> bool:
        return not self.diffs


def _short(value: Any, limit: int = 160) -> str:
    text = repr(value)
    return text if len(text) <= limit else text[: limit - 1] + "…'"


def compare_segments(
    expected: list[Segment], actual: list[Segment], path: str, diffs: list[Diff]
) -> None:
    if len(expected) != len(actual):
        diffs.append(Diff(f"{path}.segments.length", len(expected), len(actual)))
    for index, (exp, act) in enumerate(zip(expected, actual)):
        segment_path = f"{path}.segments[{index}]"
        if exp.text is not None or act.text is not None:
            if exp.text != act.text:
                diffs.append(Diff(f"{segment_path}.text", exp.text, act.text))
            continue
        assert exp.link is not None and act.link is not None
        if exp.link.href != act.link.href:
            diffs.append(
                Diff(f"{segment_path}.link.href", exp.link.href, act.link.href)
            )
        if exp.link.title != act.link.title:
            diffs.append(
                Diff(f"{segment_path}.link.title", exp.link.title, act.link.title)
            )
        if exp.link.label != act.link.label:
            diffs.append(
                Diff(f"{segment_path}.link.label", exp.link.label, act.link.label)
            )


def compare_nodes(expected: MNode, actual: MNode, path: str, diffs: list[Diff]) -> None:
    if expected.kind != actual.kind:
        diffs.append(Diff(f"{path}.kind", expected.kind, actual.kind))
        return
    if expected.map != actual.map:
        diffs.append(Diff(f"{path}.map", expected.map, actual.map))
    if expected.kind == "fence":
        if expected.content != actual.content:
            diffs.append(Diff(f"{path}.content", expected.content, actual.content))
        if expected.lang != actual.lang:
            diffs.append(Diff(f"{path}.lang", expected.lang, actual.lang))
        if expected.markup != actual.markup:
            diffs.append(Diff(f"{path}.markup", expected.markup, actual.markup))
    elif expected.kind == "list":
        for field_name in ("ordered", "start", "tight", "markup"):
            exp_value = getattr(expected, field_name)
            act_value = getattr(actual, field_name)
            if exp_value != act_value:
                diffs.append(Diff(f"{path}.{field_name}", exp_value, act_value))
    elif expected.kind == "list_item" and expected.markup != actual.markup:
        diffs.append(Diff(f"{path}.markup", expected.markup, actual.markup))
    elif expected.kind == "paragraph":
        compare_segments(expected.segments, actual.segments, path, diffs)

    if len(expected.children) != len(actual.children):
        diffs.append(
            Diff(
                f"{path}.children.length", len(expected.children), len(actual.children)
            )
        )
    for index, (exp_child, act_child) in enumerate(
        zip(expected.children, actual.children)
    ):
        compare_nodes(exp_child, act_child, f"{path}.{index}", diffs)


def verify_source(
    source: str, expected: MNode | None = None, case_id: str = "case"
) -> Report:
    model_doc = expected if expected is not None else MiniModel().analyze(source)
    tokens = MD.parse(source)
    actual_doc = MNode(kind="document", map=(0, len(physical_lines(source))))
    actual_doc.children = reduce_actual(build_token_forest(tokens))

    diffs: list[Diff] = []
    compare_nodes(model_doc, actual_doc, "$", diffs)

    html_expected = render_model_html(model_doc)
    html_actual = MD.render(source)
    if html_actual != html_expected:
        diffs.append(Diff("$html.exact", html_expected, html_actual))
    tree_expected = canonical_html(html_expected)
    tree_actual = canonical_html(html_actual)
    if tree_expected != tree_actual:
        diffs.append(Diff("$html.reread-tree", tree_expected, tree_actual))

    return Report(
        case_id, source, model_doc, actual_doc, html_expected, html_actual, diffs
    )


@dataclass
class Case:
    cid: str
    domain: str
    source: str
    doc: MNode
    tags: tuple[str, ...] = ()


def make_case(cid: str, domain: str, source: str, tags: tuple[str, ...] = ()) -> Case:
    return Case(
        cid=cid,
        domain=domain,
        source=source,
        doc=MiniModel().analyze(source),
        tags=tags,
    )


def verify_case(case: Case) -> Report:
    return verify_source(case.source, case.doc, case.cid)


def walk_nodes(node: MNode) -> Iterator[MNode]:
    yield node
    for child in node.children:
        yield from walk_nodes(child)


def find_nodes(node: MNode, kind: str) -> list[MNode]:
    return [candidate for candidate in walk_nodes(node) if candidate.kind == kind]


def format_report(report: Report) -> str:
    lines = [
        f"[indent-regression] case={report.case_id} seed={SEED} diffs={len(report.diffs)}",
        "Minimal legal Markdown fragment (rerun this exact text):",
        "```markdown",
        *report.source.split("\n"),
        "```",
        "Rerun one case:",
        "  .venv/bin/pytest tests/test_port/test_indent_syntax_regression.py::"
        f"test_independent_model_matches_parser['{report.case_id}'] -vv",
        f"  .venv/bin/python tests/test_port/test_indent_syntax_regression.py --repro {report.case_id}",
    ]
    for diff in report.diffs[:15]:
        lines.append(
            f"  DIFF {diff.path}: expected={_short(diff.expected)} actual={_short(diff.actual)}"
        )
    if len(report.diffs) > 15:
        lines.append(f"  … {len(report.diffs) - 15} more diffs")
    return "\n".join(lines)


def failure_message(report: Report) -> str:
    message = format_report(report)
    minimized = minimize_source(
        report.source,
        lambda candidate: not verify_source(
            candidate, report.expected, report.case_id
        ).ok,
    )
    if minimized != report.source:
        message += (
            "\nMinimized legal fragment still reproducing a mismatch:\n"
            "```markdown\n" + minimized + "\n```"
        )
    return message


def minimize_source(source: str, still_failing: Callable[[str], bool]) -> str:
    """Greedy line-removal delta debug; returns the smallest failing variant."""

    current = source
    for _ in range(len(source.split("\n")) + 1):
        parts = current.split("\n")
        removed = False
        for index in range(len(parts)):
            candidate = "\n".join(parts[:index] + parts[index + 1 :])
            if candidate and still_failing(candidate):
                current = candidate
                removed = True
                break
        if not removed:
            break
    return current


# ---------------------------------------------------------------------------
# Corpus construction: fixed seed + finite combinatorial axes + pinned core
# ---------------------------------------------------------------------------


def doc_lines(*lines: str) -> str:
    return "\n".join(lines) + "\n"


_BQ_SPACES = {"bare": 0, "one": 1, "two": 2, "three": 3}


def bq_wrap(logical_lines: list[str], prefix_style: str = "one") -> str:
    """Wrap logical child lines in a blockquote using a fixed ``>`` prefix."""

    prefix = ">" + " " * _BQ_SPACES[prefix_style]
    rendered = [">" if line == "" else prefix + line for line in logical_lines]
    return "\n".join(rendered) + "\n"


def render_fence_source(
    marker: str,
    marker_len: int,
    opener_indent: int,
    info: str,
    body_lines: list[str],
    closer_indent: int | None = None,
) -> str:
    mark = marker * marker_len
    closer_indent = opener_indent if closer_indent is None else closer_indent
    lines = [" " * opener_indent + mark + info, *body_lines, " " * closer_indent + mark]
    return "\n".join(lines) + "\n"


def build_core_cases() -> list[Case]:
    specs: list[tuple[str, str, str]] = [
        # --- fenced code: indentation inside the body is significant ---
        ("fence-core-01", "fence", doc_lines("```", "    keep", "```")),
        ("fence-core-02", "fence", doc_lines("```", "  a", "    b", "  c", "```")),
        ("fence-core-03", "fence", doc_lines("```py", "    print(1)", "```")),
        ("fence-core-04", "fence", doc_lines("~~~", "  x", "~~~")),
        ("fence-core-05", "fence", doc_lines("  ```", "    a", "  ```")),
        ("fence-core-06", "fence", bq_wrap(["```", "    code", "```"])),
        ("fence-core-07", "fence", bq_wrap(["```", "      a", "    b", "```"])),
        (
            "fence-core-08",
            "fence",
            bq_wrap(["- ```py", "    print(1)", "  ```"]),
        ),
        ("fence-core-09", "fence", doc_lines("- ```", "    code", "  ```")),
        (
            "fence-core-10",
            "fence",
            bq_wrap(["- ```", "      code4", "  ```"]),
        ),
        ("fence-core-11", "fence", doc_lines("```", "    a", "", "    b", "```")),
        ("fence-core-12", "fence", doc_lines("```", "\tx = 1", "```")),
        # --- lists inside blockquotes: prefix/gap/tightness whitespace ---
        ("bqlist-core-01", "blockquote_list", bq_wrap(["- a", "- b"])),
        ("bqlist-core-02", "blockquote_list", bq_wrap(["- a", "- b"], "bare")),
        ("bqlist-core-03", "blockquote_list", bq_wrap(["- a", "- b"], "two")),
        ("bqlist-core-04", "blockquote_list", bq_wrap(["- a", "- b"], "three")),
        ("bqlist-core-05", "blockquote_list", bq_wrap(["- a", "", "- b"])),
        ("bqlist-core-06", "blockquote_list", bq_wrap(["- a", "", "- b"], "bare")),
        ("bqlist-core-07", "blockquote_list", bq_wrap(["* x", "* y"])),
        ("bqlist-core-08", "blockquote_list", bq_wrap(["-   a", "-   b"])),
        ("bqlist-core-09", "blockquote_list", bq_wrap(["1. one", "2. two"])),
        ("bqlist-core-10", "blockquote_list", bq_wrap(["1) one", "2) two"])),
        (
            "bqlist-core-11",
            "blockquote_list",
            bq_wrap(["- see [docs](http://example.com/docs) now", "- [home](/home)"]),
        ),
        (
            "bqlist-core-12",
            "blockquote_list",
            bq_wrap(["- first line", "  second line", "- next"]),
        ),
        ("bqlist-core-13", "blockquote_list", bq_wrap(["3. three", "4. four"])),
        # --- inline links: whitespace around destination/title is neutral ---
        ("link-core-01", "inline_link", doc_lines("[home](http://example.com/)")),
        ("link-core-02", "inline_link", doc_lines("[x]( http://example.com/a )")),
        ("link-core-03", "inline_link", doc_lines("[x](\thttp://example.com/a\t)")),
        ("link-core-04", "inline_link", doc_lines('[a](u "Title")')),
        ("link-core-05", "inline_link", doc_lines("[b](u 'Title')")),
        ("link-core-06", "inline_link", doc_lines("[c](u (Title))")),
        ("link-core-07", "inline_link", doc_lines('[x](u  " t " )')),
        ("link-core-08", "inline_link", doc_lines("[q](https://e.org/x?a=1&b=2)")),
        ("link-core-09", "inline_link", doc_lines("[go home](/path)")),
        ("link-core-10", "inline_link", doc_lines("[x](<http://example.com/a>)")),
        ("link-core-11", "inline_link", doc_lines("[a](/a) and [b](/b)")),
        ("link-core-12", "inline_link", bq_wrap(["[l](http://x)"])),
        # --- combined documents exercising all three domains together ---
        (
            "combo-core-01",
            "combined",
            bq_wrap(
                [
                    "- one",
                    "- two",
                    "",
                    "```py",
                    "    print(1)",
                    "```",
                    "",
                    "[l](http://x)",
                ]
            ),
        ),
        (
            "combo-core-02",
            "combined",
            doc_lines(
                "[top](http://top)",
                "",
                "```",
                "    code",
                "```",
                "",
                "- a",
                "- b",
            ),
        ),
        (
            "combo-core-03",
            "combined",
            bq_wrap(
                [
                    "1. read [docs](http://docs)",
                    "2. run:",
                    "",
                    "```py",
                    "    print('ok')",
                    "```",
                ]
            ),
        ),
        # --- line-ending whitespace variant (normalized by the core rule) ---
        (
            "crlf-fence",
            "crlf",
            doc_lines("```", "    keep", "```").replace("\n", "\r\n"),
        ),
        (
            "crlf-bqlist",
            "crlf",
            bq_wrap(["- a", "- b"]).replace("\n", "\r\n"),
        ),
    ]
    return [make_case(cid, domain, source) for cid, domain, source in specs]


def build_seeded_cases() -> list[Case]:
    rng = random.Random(SEED)

    fence_body_patterns = [
        ["    answer = 42"],
        ["plain"],
        ["  def f():", "      return 1"],
        ["  a", "    b", "  c"],
        ["    x = 1", "", "    y = 2"],
        ["\tx = 1"],
    ]
    fence_pool: list[str] = []
    for marker in ("`", "~"):
        for marker_len in (3, 4):
            for opener_indent in (0, 0, 1, 2):
                for info in ("", "py", "js"):
                    for body in fence_body_patterns:
                        fence_pool.append(
                            render_fence_source(
                                marker, marker_len, opener_indent, info, body
                            )
                        )
    rng.shuffle(fence_pool)
    fence_cases = [
        make_case(f"seed-fence-{index:02d}", "fence", source, ("seeded",))
        for index, source in enumerate(fence_pool[:16])
    ]

    bqlist_pool: list[str] = []
    for prefix_style in ("bare", "one", "two", "three"):
        for marker in ("-", "*", "+"):
            for gap in (" ", "  ", "   "):
                for loose in (False, True):
                    for link_item in (False, True):
                        if link_item:
                            logical = [
                                f"{marker}{gap}see [docs](http://example.com/d) now",
                                f"{marker}{gap}[home](/h)",
                            ]
                        else:
                            logical = [f"{marker}{gap}alpha", f"{marker}{gap}beta"]
                        if loose:
                            logical.insert(1, "")
                        bqlist_pool.append(bq_wrap(logical, prefix_style))
    rng.shuffle(bqlist_pool)
    bqlist_cases = [
        make_case(f"seed-bqlist-{index:02d}", "blockquote_list", source, ("seeded",))
        for index, source in enumerate(bqlist_pool[:12])
    ]

    link_pool: list[str] = []
    labels = ["home", "go home", "Docs"]
    hrefs = [
        "http://example.com/",
        "/docs/intro",
        "https://e.org/a?x=1&y=2",
        "#section",
        "mailto:a@example.com",
    ]
    interiors = [
        "{label}]({href}",
        "{label}]( {href} ",
        "{label}](\t{href}\t",
        "{label}](  {href}  ",
    ]
    titles = ["", ' "Title"', " 'Title'", " (Title)"]
    for label in labels:
        for href in hrefs:
            for interior in interiors:
                for title in titles:
                    link_body = interior.format(label=label, href=href) + title + ")"
                    link_pool.append(f"[{link_body}\n")
    rng.shuffle(link_pool)
    link_cases = [
        make_case(f"seed-link-{index:02d}", "inline_link", source, ("seeded",))
        for index, source in enumerate(link_pool[:14])
    ]

    return [*fence_cases, *bqlist_cases, *link_cases]


@dataclass
class Pair:
    pid: str
    kind: str
    case_a: Case
    case_b: Case
    inserted_fragment: str
    labels: tuple[str, ...] = ()
    edit_note: str = ""


def _pair_cases(
    pid: str, source_a: str, source_b: str, domain: str
) -> tuple[Case, Case]:
    return (
        make_case(f"{pid}-a", domain, source_a, ("pair-member",)),
        make_case(f"{pid}-b", domain, source_b, ("pair-member",)),
    )


def build_pairs() -> list[Pair]:
    fence_specs: list[tuple[str, str, str, str]] = [
        (
            "pair-fence-top-indent",
            doc_lines("```", "    keep", "```"),
            doc_lines("```", "     keep", "```"),
            "one extra leading space on the body line",
        ),
        (
            "pair-fence-top-zero",
            doc_lines("```", "keep", "```"),
            doc_lines("```", " keep", "```"),
            "one leading space added to a bare body line",
        ),
        (
            "pair-fence-mix-middle",
            doc_lines("```", "  a", "    b", "  c", "```"),
            doc_lines("```", "  a", "     b", "  c", "```"),
            "the middle body line gains one indent column",
        ),
        (
            "pair-fence-py",
            doc_lines("```py", "    print(1)", "```"),
            doc_lines("```py", "     print(1)", "```"),
            "the fenced Python body gains one indent column",
        ),
        (
            "pair-fence-tilde",
            doc_lines("~~~", "  x", "~~~"),
            doc_lines("~~~", "   x", "~~~"),
            "the tilde-fence body gains one indent column",
        ),
        (
            "pair-fence-opener2",
            doc_lines("  ```", "    a", "  ```"),
            doc_lines("  ```", "     a", "  ```"),
            "body indent grows by one beyond the opener dedent",
        ),
        (
            "pair-fence-bq",
            bq_wrap(["```", "    code", "```"]),
            bq_wrap(["```", "     code", "```"]),
            "fence body inside a blockquote gains one indent",
        ),
        (
            "pair-fence-headline-bqlist",
            bq_wrap(["- ```py", "    print(1)", "  ```"]),
            bq_wrap(["- ```py", "     print(1)", "  ```"]),
            "the reported shape: fence in a blockquote list gains one body indent",
        ),
        (
            "pair-fence-list-top",
            doc_lines("- ```", "    code", "  ```"),
            doc_lines("- ```", "     code", "  ```"),
            "fence in a top-level list gains one body indent",
        ),
        (
            "pair-fence-bqlist-deep",
            bq_wrap(["- ```", "      code4", "  ```"]),
            bq_wrap(["- ```", "       code4", "  ```"]),
            "deeply indented fence body gains one more column",
        ),
    ]
    pairs: list[Pair] = []
    for pid, source_a, source_b, note in fence_specs:
        case_a, case_b = _pair_cases(pid, source_a, source_b, "pair_fence_indent")
        pairs.append(
            Pair(
                pid=pid,
                kind="fence_indent",
                case_a=case_a,
                case_b=case_b,
                inserted_fragment=" ",
                edit_note=note,
            )
        )

    tight_specs: list[tuple[str, str, str, str, tuple[str, ...]]] = [
        (
            "pair-tight-top-bullet",
            doc_lines("- a", "- b"),
            doc_lines("- a", "", "- b"),
            "\n",
            ("a", "b"),
        ),
        (
            "pair-tight-bq",
            bq_wrap(["- a", "- b"]),
            bq_wrap(["- a", "", "- b"]),
            ">\n",
            ("a", "b"),
        ),
        (
            "pair-tight-bq-bare",
            bq_wrap(["- a", "- b"], "bare"),
            bq_wrap(["- a", "", "- b"], "bare"),
            ">\n",
            ("a", "b"),
        ),
        (
            "pair-tight-bq-prefix2",
            bq_wrap(["- a", "- b"], "two"),
            bq_wrap(["- a", "", "- b"], "two"),
            ">\n",
            ("a", "b"),
        ),
        (
            "pair-tight-top-ordered",
            doc_lines("1. one", "2. two"),
            doc_lines("1. one", "", "2. two"),
            "\n",
            ("one", "two"),
        ),
        (
            "pair-tight-bq-ordered",
            bq_wrap(["1. one", "2. two"]),
            bq_wrap(["1. one", "", "2. two"]),
            ">\n",
            ("one", "two"),
        ),
    ]
    for pid, source_a, source_b, inserted, labels in tight_specs:
        case_a, case_b = _pair_cases(pid, source_a, source_b, "pair_list_tight")
        pairs.append(
            Pair(
                pid=pid,
                kind="list_tight",
                case_a=case_a,
                case_b=case_b,
                inserted_fragment=inserted,
                labels=labels,
                edit_note="insert one separator blank line to loosen the list",
            )
        )
    return pairs


def build_corpus() -> tuple[list[Case], list[Pair]]:
    core = build_core_cases()
    seeded = build_seeded_cases()
    pairs = build_pairs()
    pair_members = [case for pair in pairs for case in (pair.case_a, pair.case_b)]
    return [*core, *seeded, *pair_members], pairs


CASES, PAIRS = build_corpus()
CASE_BY_ID: dict[str, Case] = {case.cid: case for case in CASES}


def doc_has_indented_fence(doc: MNode) -> bool:
    for node in walk_nodes(doc):
        if node.kind == "fence":
            for line in node.content.split("\n"):
                if line.startswith((" ", "\t")):
                    return True
    return False


INDENT_CASE_IDS = [case.cid for case in CASES if doc_has_indented_fence(case.doc)]


# ---------------------------------------------------------------------------
# Buggy whitespace transforms used by the negative controls
# ---------------------------------------------------------------------------


def uniform_surrogate(source: str, marker: str = SURROGATE) -> str:
    """Replace every space/tab with the SAME surrogate character.

    This is the anti-pattern the negative control exists to catch: folding
    all indentation and spacing into one undifferentiated stand-in destroys
    the distinction between layout whitespace and significant code indent.
    """

    return "".join(marker if char in " \t" else char for char in source)


def collapse_whitespace_runs(source: str) -> str:
    """Simulate the preview's over-eager contraction of whitespace runs."""

    return re.sub(r"[ \t]+", " ", source)


def erase_fence_body_indent(source: str) -> str:
    """Strip leading indentation from lines inside fenced regions only."""

    output: list[str] = []
    in_fence = False
    marker_char = "`"
    marker_len = 3
    for line in source.split("\n"):
        opening = _FENCE_OPEN_RE.match(line)
        if not in_fence and opening:
            in_fence = True
            marker_char = opening.group("mark")[0]
            marker_len = len(opening.group("mark"))
            output.append(line)
            continue
        if in_fence:
            closing = re.compile(
                r"^ {0,3}"
                + re.escape(marker_char)
                + r"{"
                + str(marker_len)
                + r",}[ \t]*\Z"
            ).match(line)
            if closing:
                in_fence = False
                output.append(line)
                continue
            output.append(re.sub(r"^[ \t]+", "", line))
        else:
            output.append(line)
    return "\n".join(output)


FENCE_MIN_SNIPPET = doc_lines("```", "    keep", "```")
HEADLINE_CASE_ID = "fence-core-08"
HEADLINE_PAIR_A_ID = "pair-fence-headline-bqlist-a"


# ---------------------------------------------------------------------------
# Pytest suite
# ---------------------------------------------------------------------------


def test_corpus_uses_fixed_seed_finite_combos_and_is_deterministic() -> None:
    rebuilt_cases, rebuilt_pairs = build_corpus()
    assert len(CASES) == PINNED_CASE_COUNT
    assert len(PAIRS) == PINNED_PAIR_COUNT
    assert len(rebuilt_cases) == len(CASES)
    assert [(case.cid, case.source) for case in rebuilt_cases] == [
        (case.cid, case.source) for case in CASES
    ]
    assert [pair.pid for pair in rebuilt_pairs] == [pair.pid for pair in PAIRS]
    assert len({case.cid for case in CASES}) == len(CASES)
    assert len({pair.pid for pair in PAIRS}) == len(PAIRS)
    assert len(INDENT_CASE_IDS) >= 20


def semantic_signature(node: MNode) -> Any:
    """Map-free semantic fingerprint: structure plus significant payloads.

    Raw source spelling (paragraph ``text`` and source maps) is excluded so
    that whitespace variants which preserve CommonMark semantics compare
    equal; fence ``content`` is included because its indentation is data.
    """

    return (
        node.kind,
        node.content,
        node.lang,
        node.markup,
        node.ordered,
        node.start,
        node.tight,
        tuple(
            (
                segment.text,
                None
                if segment.link is None
                else (segment.link.href, segment.link.title, segment.link.label),
            )
            for segment in node.segments
        ),
        tuple(semantic_signature(child) for child in node.children),
    )


def model_signature(source: str) -> Any:
    return semantic_signature(MiniModel().analyze(source))


def test_semantics_preserving_whitespace_variants_share_signature() -> None:
    bq_prefix_variants = [
        bq_wrap(["- a", "- b"], style) for style in ("one", "bare", "two", "three")
    ]
    bq_gap_variant = bq_wrap(["-   a", "-   b"], "one")
    bq_variants = [*bq_prefix_variants, bq_gap_variant]
    assert len({model_signature(source) for source in bq_variants}) == 1

    link_padding_variants = [
        doc_lines("[x](http://e.com/a)"),
        doc_lines("[x]( http://e.com/a )"),
        doc_lines("[x](\thttp://e.com/a\t)"),
        doc_lines("[x](http://e.com/a  )"),
    ]
    assert len({model_signature(source) for source in link_padding_variants}) == 1

    title_quote_variants = [
        doc_lines('[x](u "t")'),
        doc_lines("[x](u 't')"),
        doc_lines("[x](u (t))"),
    ]
    assert len({model_signature(source) for source in title_quote_variants}) == 1

    for source in [*bq_variants, *link_padding_variants, *title_quote_variants]:
        report = verify_source(source)
        assert report.ok, failure_message(report)

    tight_base = bq_wrap(["- a", "- b"])
    loose_variant = bq_wrap(["- a", "", "- b"])
    assert model_signature(tight_base) != model_signature(loose_variant)

    fence_base = doc_lines("```", "    keep", "```")
    fence_one_more_indent = doc_lines("```", "     keep", "```")
    assert model_signature(fence_base) != model_signature(fence_one_more_indent)
    assert model_signature(fence_base) != model_signature(uniform_surrogate(fence_base))


@pytest.mark.parametrize("case", CASES, ids=lambda case: case.cid)
def test_independent_model_matches_parser(case: Case) -> None:
    report = verify_case(case)
    assert report.ok, failure_message(report)


@pytest.mark.parametrize("pair", PAIRS, ids=lambda pair: pair.pid)
def test_paired_samples_differ_by_one_edit_and_output_tracks_it(pair: Pair) -> None:
    report_a = verify_case(pair.case_a)
    report_b = verify_case(pair.case_b)
    assert report_a.ok, failure_message(report_a)
    assert report_b.ok, failure_message(report_b)

    opcodes = [
        opcode
        for opcode in difflib.SequenceMatcher(
            None, pair.case_a.source, pair.case_b.source
        ).get_opcodes()
        if opcode[0] != "equal"
    ]
    assert len(opcodes) == 1, (pair.pid, opcodes)
    tag, _i1, _i2, j1, j2 = opcodes[0]
    assert tag == "insert"
    if pair.kind == "fence_indent":
        assert pair.case_b.source[j1:j2] == pair.inserted_fragment == " "
    else:
        old_lines = pair.case_a.source.split("\n")
        new_lines = pair.case_b.source.split("\n")
        inserted_line = "" if pair.inserted_fragment == "\n" else ">"
        assert len(new_lines) == len(old_lines) + 1
        assert new_lines.count(inserted_line) == old_lines.count(inserted_line) + 1
        without_inserted = new_lines.copy()
        without_inserted.remove(inserted_line)
        assert without_inserted == old_lines

    if pair.kind == "fence_indent":
        model_a = find_nodes(report_a.expected, "fence")
        model_b = find_nodes(report_b.expected, "fence")
        actual_a = find_nodes(report_a.actual, "fence")
        actual_b = find_nodes(report_b.actual, "fence")
        assert len(model_a) == len(model_b) == len(actual_a) == len(actual_b) == 1
        fence_a = model_a[0]
        fence_b = model_b[0]
        assert actual_a[0].content == fence_a.content
        assert actual_b[0].content == fence_b.content

        lines_a = fence_a.content.split("\n")[:-1]
        lines_b = fence_b.content.split("\n")[:-1]
        assert len(lines_a) == len(lines_b)
        changed = [
            (index, left, right)
            for index, (left, right) in enumerate(zip(lines_a, lines_b))
            if left != right
        ]
        assert len(changed) == 1, (pair.pid, changed)
        _index, left, right = changed[0]
        assert right == " " + left, (pair.pid, repr(left), repr(right))
        assert report_a.html_actual != report_b.html_actual
    else:
        list_a = find_nodes(report_a.expected, "list")
        list_b = find_nodes(report_b.expected, "list")
        actual_list_a = find_nodes(report_a.actual, "list")
        actual_list_b = find_nodes(report_b.actual, "list")
        assert len(list_a) == len(list_b) == 1
        assert list_a[0].tight is True
        assert list_b[0].tight is False
        assert actual_list_a[0].tight is True
        assert actual_list_b[0].tight is False
        for label in pair.labels:
            assert f"<li>{label}</li>" in report_a.html_actual, pair.pid
            assert f"<li>\n<p>{label}</p>\n</li>" in report_b.html_actual, pair.pid
        assert report_a.html_actual != report_b.html_actual


def test_negative_control_uniform_surrogate_is_caught() -> None:
    expected = MiniModel().analyze(FENCE_MIN_SNIPPET)
    mutated = uniform_surrogate(FENCE_MIN_SNIPPET)
    assert mutated != FENCE_MIN_SNIPPET
    report = verify_source(mutated, expected, "neg-surrogate-fence")
    assert not report.ok
    assert any(diff.path.endswith("content") for diff in report.diffs), report.diffs
    minimized = minimize_source(
        mutated,
        lambda candidate: (
            not verify_source(candidate, expected, "neg-surrogate-fence").ok
            and any(
                diff.path.endswith("content")
                for diff in verify_source(
                    candidate, expected, "neg-surrogate-fence"
                ).diffs
            )
        ),
    )
    assert minimized
    message = format_report(report)
    assert "neg-surrogate-fence" in message
    assert "```markdown" in message
    assert "--repro" in message


@pytest.mark.parametrize("cid", INDENT_CASE_IDS)
def test_negative_control_surrogate_normalization_fails_every_indented_case(
    cid: str,
) -> None:
    case = CASE_BY_ID[cid]
    mutated = uniform_surrogate(case.source)
    report = verify_source(mutated, case.doc, f"neg-surrogate:{cid}")
    assert not report.ok, (cid, format_report(report))


@pytest.mark.parametrize(
    "cid",
    ["fence-core-01", HEADLINE_CASE_ID, "fence-core-09", HEADLINE_PAIR_A_ID],
)
def test_negative_control_whitespace_collapse_erases_significant_indent(
    cid: str,
) -> None:
    case = CASE_BY_ID[cid]
    mutated = collapse_whitespace_runs(case.source)
    report = verify_source(mutated, case.doc, f"neg-collapse:{cid}")
    assert not report.ok, (cid, format_report(report))
    assert any(diff.path.endswith("content") for diff in report.diffs), (
        cid,
        report.diffs,
    )

    erased = erase_fence_body_indent(case.source)
    if erased != case.source:
        erased_report = verify_source(erased, case.doc, f"neg-erase:{cid}")
        assert not erased_report.ok
        assert any(diff.path.endswith("content") for diff in erased_report.diffs)


def test_positive_control_unmutated_headline_passes() -> None:
    report = verify_case(CASE_BY_ID[HEADLINE_CASE_ID])
    assert report.ok, failure_message(report)


def test_surrogate_transform_is_visible_inside_fence_text() -> None:
    """The re-read HTML must carry code indentation as text, not layout."""

    report = verify_case(CASE_BY_ID["fence-core-01"])
    assert report.ok
    code_nodes = [
        node
        for node in _iter_html_nodes(canonical_html(report.html_actual))
        if node[0] == "code"
    ]
    assert len(code_nodes) == 1
    assert _node_text(code_nodes[0]) == "    keep\n"


def _node_text(node: Any) -> str:
    parts: list[str] = []
    for child in node[2]:
        if isinstance(child, str):
            parts.append(child)
        elif isinstance(child, tuple):
            parts.append(_node_text(child))
    return "".join(parts)


def _iter_html_nodes(
    node: Any,
) -> Iterator[tuple[str, tuple[tuple[str, str], ...], list[Any]]]:
    if isinstance(node, tuple) and len(node) == 3 and isinstance(node[0], str):
        yield node
        for child in node[2]:
            if isinstance(child, tuple):
                yield from _iter_html_nodes(child)


def test_cli_repro_corpus_case() -> None:
    env = {**os.environ, "PYTHONPATH": str(REPO_ROOT)}
    proc = subprocess.run(
        [sys.executable, str(Path(__file__).resolve()), "--repro", "fence-core-01"],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert "PASS fence-core-01" in proc.stdout


def test_cli_repro_negative_control() -> None:
    env = {**os.environ, "PYTHONPATH": str(REPO_ROOT)}
    proc = subprocess.run(
        [
            sys.executable,
            str(Path(__file__).resolve()),
            "--repro",
            "neg-surrogate-fence",
        ],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert "CAUGHT" in proc.stdout


# ---------------------------------------------------------------------------
# Standalone reproduction entry point
# ---------------------------------------------------------------------------


def negative_surrogate_demo() -> int:
    expected = MiniModel().analyze(FENCE_MIN_SNIPPET)
    report = verify_source(
        uniform_surrogate(FENCE_MIN_SNIPPET), expected, "neg-surrogate-fence"
    )
    print(format_report(report))
    caught = not report.ok and any(
        diff.path.endswith("content") for diff in report.diffs
    )
    print(
        "NEGATIVE CONTROL uniform-surrogate whitespace: CAUGHT"
        if caught
        else "NOT CAUGHT"
    )
    return 0 if caught else 1


def negative_collapse_demo() -> int:
    case = CASE_BY_ID[HEADLINE_CASE_ID]
    report = verify_source(
        collapse_whitespace_runs(case.source), case.doc, "neg-collapse-headline"
    )
    print(format_report(report))
    caught = not report.ok and any(
        diff.path.endswith("content") for diff in report.diffs
    )
    print(
        "NEGATIVE CONTROL whitespace-run collapse: CAUGHT" if caught else "NOT CAUGHT"
    )
    return 0 if caught else 1


NEGATIVE_REPRO = {
    "neg-surrogate-fence": negative_surrogate_demo,
    "neg-collapse-headline": negative_collapse_demo,
}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Deterministic indentation regression runner"
    )
    parser.add_argument(
        "--list", action="store_true", help="list generated case and pair ids"
    )
    parser.add_argument(
        "--repro", metavar="ID", help="rerun one case or negative-control id"
    )
    args = parser.parse_args(argv)

    if args.list:
        for case in CASES:
            print(f"{case.cid:32s} {case.domain:18s} {case.source!r}")
        for pair in PAIRS:
            print(f"{pair.pid:32s} pair/{pair.kind}")
        return 0

    if args.repro:
        if args.repro in NEGATIVE_REPRO:
            return NEGATIVE_REPRO[args.repro]()
        case = CASE_BY_ID.get(args.repro)
        if case is None:
            print(f"unknown id: {args.repro!r}")
            print("known ids: --list")
            return 2
        report = verify_case(case)
        print(format_report(report))
        if report.ok:
            print(f"PASS {case.cid}")
            return 0
        minimized = minimize_source(
            case.source,
            lambda candidate: not verify_source(candidate, case.doc, case.cid).ok,
        )
        if minimized != case.source:
            print("Minimized fragment:\n```markdown\n" + minimized + "\n```")
        return 1

    return pytest.main([str(Path(__file__).resolve()), "-q"])


if __name__ == "__main__":
    raise SystemExit(main())
