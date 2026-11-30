"""
Offline export and merge of :class:`MachOGraph` dependency graphs.

This module turns one or more :class:`macholib.MachOGraph.MachOGraph`
instances into a plain, JSON-serialisable structure that keeps the identity of
every node (including references that could not be resolved) and records which
source artifact produced every edge.

A node's identity is never derived from a file's basename. It is composed from
the *source artifact* the node was reached from together with the *location*
that was actually resolved on disk (or the raw install name when nothing could
be resolved). A reference that cannot be resolved is exported as its own
``missing`` node and is never merged into a found node that happens to share
the same name.

The structure is intentionally made of plain dictionaries and strings so it
can be written to disk with :func:`write_export`, read back with
:func:`read_export` and merged offline with :func:`merge_exports`.
:func:`to_dot` renders the same structure as GraphDOT text without changing
the existing :meth:`macholib.MachOGraph.MachOGraph.graphreport` view.
"""

import json
import os

from macholib.MachOGraph import MissingMachO

__all__ = [
    "EXPORT_VERSION",
    "FORMAT_NAME",
    "export_graph",
    "merge_exports",
    "to_dot",
    "write_export",
    "read_export",
]

FORMAT_NAME = "macholib-graph-export"
EXPORT_VERSION = 1

try:
    text_type = unicode  # noqa: F821
except NameError:
    text_type = str


def _node_kind(node):
    if isinstance(node, MissingMachO):
        return "missing"
    return "macho"


def _node_id(source, node):
    """Stable, human readable identifier used in JSON and DOT."""
    return "%s::%s::%s" % (source, _node_kind(node), node.graphident)


def _base_name(location):
    name = os.path.basename(location.rstrip("/"))
    return name or location


def _build_labels(records):
    """
    Map every node id to a readable label.

    The label is normally the file's basename. When several nodes share a
    basename the enclosing directory and the source artifact are added so the
    nodes stay distinguishable. A final suffix guarantees uniqueness.
    """
    groups = {}
    base_of = {}
    for rec in records:
        base = _base_name(rec["location"])
        base_of[rec["id"]] = base
        groups.setdefault(base, set()).add(rec["id"])

    labels = {}
    for rec in records:
        node_id = rec["id"]
        base = base_of[node_id]
        if len(groups[base]) == 1:
            labels[node_id] = base
            continue
        location = rec["location"].rstrip("/")
        parent = os.path.basename(os.path.dirname(location))
        source = os.path.basename(rec["source"].rstrip("/")) or rec["source"]
        if parent:
            labels[node_id] = "%s/%s/%s" % (source, parent, base)
        else:
            labels[node_id] = "%s/%s" % (source, base)

    # The structured id is the real key, but keep the labels unique as well so
    # two disambiguated nodes can never render the same text.
    used = set()
    for rec in records:
        node_id = rec["id"]
        label = labels[node_id]
        if label not in used:
            used.add(label)
            continue
        counter = 2
        candidate = "%s #%d" % (label, counter)
        while candidate in used:
            counter += 1
            candidate = "%s #%d" % (label, counter)
        labels[node_id] = candidate
        used.add(candidate)
    return labels


def export_graph(graph, source):
    """
    Export one :class:`MachOGraph` as a JSON-serialisable dictionary.

    *source* identifies the analyzed artifact. It namespaces every node and
    edge, so exports produced from different artifacts never overwrite each
    other when merged.
    """
    if not isinstance(source, text_type) or not source:
        raise TypeError("source must be a non-empty string artifact path")

    records = []
    ident_to_id = {}
    for node in graph.nodes():
        kind = _node_kind(node)
        location = node.graphident
        node_id = _node_id(source, node)
        record = {
            "id": node_id,
            "source": source,
            "kind": kind,
            "missing": kind == "missing",
            # For a found node this is the resolved on-disk location; for a
            # missing node it is the raw load-command name that could not be
            # resolved, which keeps the broken reference as evidence.
            "location": location,
        }
        records.append(record)
        ident_to_id[location] = node_id

    labels = _build_labels(records)
    for record in records:
        record["label"] = labels[record["id"]]

    edges = []
    for raw_edge in graph.graph.edge_list():
        _edge, data, head, tail = graph.graph.describe_edge(raw_edge)
        if head is graph or head not in ident_to_id or tail not in ident_to_id:
            # Skip the synthetic ObjectGraph root -> entry ("run_file") edge.
            continue
        edges.append(
            {
                "source": source,
                "kind": data if data is not None else "reference",
                "head": ident_to_id[head],
                "tail": ident_to_id[tail],
            }
        )

    return {
        "format": FORMAT_NAME,
        "version": EXPORT_VERSION,
        "source": source,
        "nodes": records,
        "edges": edges,
    }


def _validate(export, require_source=True):
    if not isinstance(export, dict):
        raise ValueError("export must be a dictionary")
    if export.get("format") != FORMAT_NAME:
        raise ValueError("unexpected export format %r" % (export.get("format"),))
    if export.get("version") != EXPORT_VERSION:
        raise ValueError(
            "unsupported export version %r" % (export.get("version"),)
        )
    required = ["nodes", "edges"]
    if require_source and not export.get("merged"):
        required.append("source")
    for field in required:
        if field not in export:
            raise ValueError("export is missing %r" % (field,))


def merge_exports(exports):
    """
    Merge several graph exports into one while preserving every identity.

    Nodes are only joined when they have the same source, kind and location.
    Missing nodes are never joined with found nodes, even when their names are
    identical. Every input edge is kept and attributed to its source, so the
    number of edges in the result is the sum of the input edge counts.
    """
    exports = list(exports)
    if not exports:
        raise ValueError("merge_exports requires at least one export")

    node_map = {}
    node_order = []
    sources = []
    source_counts = {}
    expected_edge_count = 0

    for export in exports:
        _validate(export)
        source = export["source"]
        if source not in source_counts:
            sources.append(source)
            source_counts[source] = {"source": source, "nodes": 0, "edges": 0}
        for record in export["nodes"]:
            key = (record["source"], record["kind"], record["location"])
            if key not in node_map:
                node_map[key] = dict(record)
                node_order.append(key)
                source_counts[source]["nodes"] += 1
        source_counts[source]["edges"] += len(export["edges"])
        expected_edge_count += len(export["edges"])

    merged_nodes = [node_map[key] for key in node_order]
    labels = _build_labels(merged_nodes)
    for record in merged_nodes:
        record["label"] = labels[record["id"]]

    merged_edges = []
    edge_index = 0
    for export in exports:
        source = export["source"]
        for edge in export["edges"]:
            merged_edges.append(
                {
                    "id": "edge-%d" % (edge_index,),
                    "source": source,
                    "kind": edge["kind"],
                    "head": edge["head"],
                    "tail": edge["tail"],
                }
            )
            edge_index += 1

    if edge_index != expected_edge_count:  # pragma: no cover - defensive
        raise AssertionError("edge count changed while merging")

    node_ids = [record["id"] for record in merged_nodes]
    if len(set(node_ids)) != len(node_ids):
        raise AssertionError("merged graph contains duplicate node ids")

    return {
        "format": FORMAT_NAME,
        "version": EXPORT_VERSION,
        "merged": True,
        "sources": [source_counts[source] for source in sources],
        "nodes": merged_nodes,
        "edges": merged_edges,
    }


def _dot_escape(value):
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def to_dot(export, name="G"):
    """
    Render an exported (or merged) graph as GraphDOT text.

    Node ids are the stable export ids, so a clicked node or edge can be traced
    back to a source artifact and resolved location. Labels stay readable, and
    references that could not be resolved are rendered with a dashed style.
    """
    _validate(export)
    lines = ["digraph %s {" % (name,), '\trankdir="LR";']

    for record in export["nodes"]:
        attributes = [
            'label="%s"' % (_dot_escape(record["label"]),),
            'tooltip="%s"' % (_dot_escape(record["location"]),),
            'URL="%s"' % (_dot_escape(record["location"]),),
        ]
        if record.get("missing"):
            attributes.append('style="dashed"')
        lines.append(
            '\t"%s" [%s];'
            % (_dot_escape(record["id"]), ", ".join(attributes))
        )

    for edge in export["edges"]:
        attributes = [
            'label="%s"' % (_dot_escape(edge["kind"]),),
            'tooltip="%s"' % (_dot_escape(edge["source"]),),
            'URL="%s"' % (_dot_escape(edge["source"]),),
        ]
        lines.append(
            '\t"%s" -> "%s" [%s];'
            % (
                _dot_escape(edge["head"]),
                _dot_escape(edge["tail"]),
                ", ".join(attributes),
            )
        )

    lines.append("}")
    return "\n".join(lines) + "\n"


def write_export(path, export):
    """Write an export to *path* as pretty-printed JSON."""
    with open(path, "w") as fileobj:
        json.dump(export, fileobj, indent=2, ensure_ascii=False)
        fileobj.write("\n")


def read_export(path):
    """Read an export previously written with :func:`write_export`."""
    with open(path, "r") as fileobj:
        export = json.load(fileobj)
    _validate(export)
    return export
