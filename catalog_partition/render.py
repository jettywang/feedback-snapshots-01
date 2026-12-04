"""Equivalent ordinary-XML serializations of the canonical catalog model.

Four legal prefix layouts render the *same* logical short directory.  Byte
different documents must yield the same ingestion scope through both entries:

* :data:`REBIND_SHARED_PREFIX` -- the signature case: the alpha and beta
  blocks both declare the display prefix ``cat`` but bind it to different
  namespace URIs (prefix rebinding in sibling scopes).
* :data:`DISTINCT_PREFIXES` -- each partition gets a unique prefix declared
  once on the root; no rebinding.
* :data:`DEFAULT_NAMESPACES` -- each block sets its own default namespace so
  entry/field names are unprefixed.
* :data:`RENAMED_SHARED_PREFIX` -- the same rebinding as the first style but
  the reused display prefix is ``pz`` instead of ``cat``.

All fixtures are plain XML (no DTD, no entities, no external references).
"""
from __future__ import annotations

import random
from dataclasses import dataclass
from typing import List, Optional

from xml.sax.saxutils import escape

from .model import CatalogModel, PartitionModel

REBIND_SHARED_PREFIX = "rebind_shared_prefix"
DISTINCT_PREFIXES = "distinct_prefixes"
DEFAULT_NAMESPACES = "default_namespaces"
RENAMED_SHARED_PREFIX = "renamed_shared_prefix"

RENDER_STYLES = (
    REBIND_SHARED_PREFIX,
    DISTINCT_PREFIXES,
    DEFAULT_NAMESPACES,
    RENAMED_SHARED_PREFIX,
)

_RENAMED_PREFIXES = {"cat": "pz", "com": "sh"}


@dataclass(frozen=True)
class Layout:
    """Cosmetic layout knobs; never changes element names or values."""

    indent: str = "  "
    newline: str = "\n"
    blank_between_blocks: bool = False


def random_layout(rng: random.Random) -> Layout:
    return Layout(
        indent=rng.choice(("", " ", "  ", "\t", "    ")),
        newline=rng.choice(("\n", "\r\n")),
        blank_between_blocks=rng.choice((True, False)),
    )


def render_catalog(
    model: CatalogModel,
    style: str = REBIND_SHARED_PREFIX,
    layout: Optional[Layout] = None,
) -> bytes:
    """Render ``model`` to UTF-8 XML bytes in the requested prefix style."""
    if style not in RENDER_STYLES:
        raise ValueError("unknown render style %r" % style)
    layout = layout or Layout()
    lines: List[str] = ['<?xml version="1.0" encoding="UTF-8"?>']

    if style == DISTINCT_PREFIXES:
        root_decl = "".join(
            ' xmlns:%s="%s"' % (partition.partition_id, _xml_escape_attr(partition.namespace))
            for partition in model.partitions
        )
        lines.append("<catalog%s>" % root_decl)
    elif style == DEFAULT_NAMESPACES:
        lines.append("<catalog>")
    else:
        lines.append(
            '<catalog xmlns="%s">' % _xml_escape_attr(model.root_namespace)
        )

    for index, partition in enumerate(model.partitions):
        if index > 0 and layout.blank_between_blocks:
            lines.append("")
        _render_block(lines, model, partition, style, layout)

    lines.append("</catalog>")
    return layout.newline.join(lines).encode("utf-8")


def _prefix_for(style: str, partition: PartitionModel) -> Optional[str]:
    if style == REBIND_SHARED_PREFIX:
        return partition.shared_prefix
    if style == RENAMED_SHARED_PREFIX:
        return _RENAMED_PREFIXES.get(partition.shared_prefix, partition.shared_prefix)
    if style == DISTINCT_PREFIXES:
        return partition.partition_id
    return None  # DEFAULT_NAMESPACES: unprefixed names


def _qname(style: str, partition: PartitionModel, local_name: str) -> str:
    prefix = _prefix_for(style, partition)
    if prefix is None:
        return local_name
    return "%s:%s" % (prefix, local_name)


def _render_block(
    lines: List[str],
    model: CatalogModel,
    partition: PartitionModel,
    style: str,
    layout: Layout,
) -> None:
    depth = 1
    indent = layout.indent * depth
    attrs = [
        'id="%s"' % _xml_escape_attr(partition.block_id),
        'partition="%s"' % _xml_escape_attr(partition.partition_id),
    ]
    if style == DEFAULT_NAMESPACES:
        attrs.append('xmlns="%s"' % _xml_escape_attr(partition.namespace))
    elif style in (REBIND_SHARED_PREFIX, RENAMED_SHARED_PREFIX):
        prefix = _prefix_for(style, partition)
        attrs.append(
            'xmlns:%s="%s"' % (prefix, _xml_escape_attr(partition.namespace))
        )
    # DISTINCT_PREFIXES declares every prefix on the root.
    lines.append("%s<block %s>" % (indent, " ".join(attrs)))

    for entry in partition.entries:
        entry_qname = _qname(style, partition, entry.local_name)
        entry_indent = layout.indent * (depth + 1)
        lines.append(
            '%s<%s id="%s">'
            % (entry_indent, entry_qname, _xml_escape_attr(entry.entry_id))
        )
        for field in entry.fields:
            field_qname = _qname(style, partition, field.local_name)
            field_indent = layout.indent * (depth + 2)
            lines.append(
                "%s<%s>%s</%s>"
                % (
                    field_indent,
                    field_qname,
                    escape(field.value),
                    field_qname,
                )
            )
        lines.append("%s</%s>" % (entry_indent, entry_qname))

    lines.append("%s</block>" % indent)


def _xml_escape_attr(value: str) -> str:
    return escape(value, {'"': "&quot;", "'": "&apos;"})
