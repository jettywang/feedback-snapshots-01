"""
Utilities for creating dot output from a MachOGraph
"""

from collections import deque

try:
    from itertools import imap
except ImportError:
    imap = map

__all__ = ["itergraphreport"]

_DEPENDENCY_EDGES = {
    "load_dylib",
    "load_upward_dylib",
    "load_weak_dylib",
    "prebound_dylib",
    "reexport_dylib",
}


def _dot_escape(value):
    return str(value).replace("\\", "\\\\").replace('"', '\\"')


def itergraphreport(nodes, describe_edge, name="G"):
    edges = deque()
    nodetoident = {}

    def nodevisitor(node, data, outgoing, incoming):
        return {"label": str(node)}

    def edgevisitor(edge, data, head, tail):
        attribs = {}
        command_name = getattr(data, "command_name", None)
        if command_name is not None:
            attribs["label"] = _dot_escape(command_name)
            command = getattr(data, "command", None)
            if command is not None:
                attribs["command"] = "%d" % (command,)
            command_index = getattr(data, "command_index", None)
            if command_index is not None:
                attribs["command_index"] = "%d" % (command_index,)
            slice_info = getattr(data, "slice", None)
            if slice_info is not None:
                attribs["slice"] = _dot_escape(
                    "%s/%s" % (slice_info.arch, slice_info.subtype)
                )
                attribs["slice_offset"] = "%d" % (slice_info.offset,)
            requested = getattr(data, "requested", None)
            if requested is not None:
                attribs["requested"] = _dot_escape(requested)
            resolved = getattr(data, "resolved", None)
            if resolved is not None:
                attribs["resolved"] = _dot_escape(resolved)
            if getattr(data, "missing", False):
                attribs["missing"] = "true"
        return attribs

    yield "digraph %s {\n" % (name,)
    attr = {"rankdir": "LR", "concentrate": "true"}
    cpatt = '%s="%s"'
    for item in attr.items():
        yield "\t%s;\n" % (cpatt % item,)

    # find all packages (subgraphs)
    for node, data, _outgoing, _incoming in nodes:
        nodetoident[node] = getattr(data, "identifier", node)

    # create sets for subgraph, write out descriptions
    for node, data, outgoing, incoming in nodes:
        # update edges
        for edge in imap(describe_edge, outgoing):
            edges.append(edge)

        # describe node
        yield '\t"%s" [%s];\n' % (
            node,
            ",".join(
                [
                    (cpatt % item)
                    for item in nodevisitor(node, data, outgoing, incoming).items()
                ]
            ),
        )

    graph = []

    while edges:
        edge, data, head, tail = edges.popleft()
        if data in ("run_file", "load_dylib") or data in _DEPENDENCY_EDGES:
            graph.append((edge, data, head, tail))

    def do_graph(edges, tabs):
        edgestr = tabs + '"%s" -> "%s" [%s];\n'
        # describe edge
        for edge, data, head, tail in edges:
            attribs = edgevisitor(edge, data, head, tail)
            yield edgestr % (
                head,
                tail,
                ",".join([(cpatt % item) for item in attribs.items()]),
            )

    for s in do_graph(graph, "\t"):
        yield s

    yield "}\n"
