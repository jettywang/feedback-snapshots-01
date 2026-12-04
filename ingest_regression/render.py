"""Equivalent XML serializations of the source model.

Two render styles produce byte-different but information-equivalent documents:

* ``PREFIXED`` declares both namespaces on the root and always uses prefixes.
* ``DEFAULT_NS`` makes the alpha namespace the default; a beta parent switches
  the prefix exactly once for the beta-namespaced child elements.

Layout whitespace (indentation, blank lines) is randomized but never appears
inside mixed-content body elements, so business-meaningful body whitespace is
rendered verbatim.
"""
from __future__ import annotations

import random
from dataclasses import dataclass
from typing import List, Sequence
from xml.sax.saxutils import escape

from .model import (
    ALPHA_CODE,
    ALPHA_NOTE,
    BODY_TAG,
    BETA_CODE,
    BETA_NOTE,
    EM_TAG,
    ID_TAG,
    NS_ALPHA,
    NS_BETA,
    RecordModel,
)

PREFIXED = "prefixed"
DEFAULT_NS = "default_ns"
RENDER_STYLES = (PREFIXED, DEFAULT_NS)

ALPHA_PREFIX = "a"
BETA_PREFIX = "b"


@dataclass(frozen=True)
class Layout:
    indent_unit: str
    newline: str
    blank_line_between_records: bool
    extra_record_indent: bool


def random_layout(rng: random.Random) -> Layout:
    return Layout(
        indent_unit=rng.choice(("", " ", "  ", "\t", "    ")),
        newline=rng.choice(("\n", "\r\n")),
        blank_line_between_records=rng.choice((True, False)),
        extra_record_indent=rng.choice((True, False)),
    )


def render_document(
    records: Sequence[RecordModel], style: str, layout: Layout
) -> bytes:
    lines: List[str] = []
    if style == PREFIXED:
        lines.append(
            '<docs xmlns:%s="%s" xmlns:%s="%s">'
            % (ALPHA_PREFIX, NS_ALPHA, BETA_PREFIX, NS_BETA)
        )
        for index, record in enumerate(records):
            _emit_record(lines, record, style, layout, index)
        lines.append("</docs>")
    elif style == DEFAULT_NS:
        lines.append('<docs xmlns="%s" xmlns:%s="%s">' % (NS_ALPHA, BETA_PREFIX, NS_BETA))
        for index, record in enumerate(records):
            _emit_record(lines, record, style, layout, index)
        lines.append("</docs>")
    else:  # pragma: no cover - defensive branch
        raise ValueError("unknown render style %r" % style)
    return layout.newline.join(lines).encode("utf-8")


def _qname(style: str, clark_tag: str) -> str:
    namespace, local = clark_tag[1:].split("}", 1)
    if namespace == NS_BETA:
        return "%s:%s" % (BETA_PREFIX, local)
    if style == PREFIXED:
        return "%s:%s" % (ALPHA_PREFIX, local)
    return local


def _indent(layout: Layout, depth: int) -> str:
    return layout.indent_unit * depth


def _emit_record(
    lines: List[str],
    record: RecordModel,
    style: str,
    layout: Layout,
    record_index: int,
) -> None:
    if record_index > 0 and layout.blank_line_between_records:
        lines.append("")
    depth = 2 if layout.extra_record_indent else 1
    record_qname = _qname(style, "{%s}record" % NS_ALPHA)
    if style == DEFAULT_NS:
        # One prefix switch for the beta parent, declared at the record level.
        open_tag = '<%s xmlns:%s="%s">' % (
            record_qname,
            BETA_PREFIX,
            NS_BETA,
        )
    else:
        open_tag = "<%s>" % record_qname
    lines.append(_indent(layout, depth) + open_tag)
    field_depth = depth + 1
    _emit_simple_field(lines, layout, style, field_depth, ID_TAG, record.record_id)
    _emit_simple_field(lines, layout, style, field_depth, ALPHA_CODE, record.alpha_code)
    _emit_simple_field(lines, layout, style, field_depth, BETA_CODE, record.beta_code)
    _emit_simple_field(lines, layout, style, field_depth, ALPHA_NOTE, record.alpha_note)
    _emit_simple_field(lines, layout, style, field_depth, BETA_NOTE, record.beta_note)
    _emit_body(lines, layout, style, field_depth, record)
    lines.append(_indent(layout, depth) + "</%s>" % record_qname)


def _emit_simple_field(
    lines: List[str],
    layout: Layout,
    style: str,
    depth: int,
    clark_tag: str,
    value: str,
) -> None:
    qname = _qname(style, clark_tag)
    lines.append(
        "%s<%s>%s</%s>"
        % (_indent(layout, depth), qname, escape(value), qname)
    )


def _emit_body(
    lines: List[str],
    layout: Layout,
    style: str,
    depth: int,
    record: RecordModel,
) -> None:
    qname = _qname(style, BODY_TAG)
    em_qname = _qname(style, EM_TAG)
    chunks: List[str] = [
        "%s<%s>%s"
        % (_indent(layout, depth), qname, escape(record.body_leading))
    ]
    for node in record.body:
        chunks.append(
            "<%s>%s</%s>%s"
            % (em_qname, escape(node.child), em_qname, escape(node.tail))
        )
    chunks.append("</%s>" % qname)
    lines.append("".join(chunks))
