"""
Utilities for reading and writing Mach-O headers
"""

import os
import sys
from collections import namedtuple

from altgraph.ObjectGraph import ObjectGraph

from macholib.dyld import dyld_find
from macholib.itergraphreport import itergraphreport
from macholib.MachO import MachO
from macholib.mach_o import LC_LOAD_WEAK_DYLIB, CPU_TYPE_NAMES, get_cpu_subtype

__all__ = ["MachOGraph", "MachOEdge", "MachOSlice"]

try:
    unicode
except NameError:
    unicode = str


MachOSlice = namedtuple(
    "MachOSlice", "offset size arch subtype cputype cpusubtype magic"
)


def _slice_for_header(header):
    arch = CPU_TYPE_NAMES.get(header.header.cputype, header.header.cputype)
    subtype = get_cpu_subtype(header.header.cputype, header.header.cpusubtype)
    return MachOSlice(
        header.offset,
        header.size,
        arch,
        subtype,
        int(header.header.cputype),
        int(header.header.cpusubtype),
        header.MH_MAGIC,
    )


def _resolved_path(node):
    if _is_unresolved_missing(node):
        return None
    return node.graphident


def _is_unresolved_missing(node):
    return type(node) is MissingMachO


class MachOEdge(str):
    """
    Dependency edge data.

    The value of the edge is the historical command name (such as
    ``"load_dylib"``), while the attributes record the exact reference
    that produced the edge.  Keeping the value a string preserves the
    existing graph and dot report interfaces.
    """

    def __new__(
        cls,
        command_name,
        loader=None,
        slice=None,
        command=None,
        command_index=None,
        requested=None,
        resolved=None,
        missing=False,
    ):
        self = str.__new__(cls, command_name)
        self.loader = loader
        self.slice = slice
        self.command = command
        self.command_index = command_index
        self.command_name = command_name
        self.requested = requested
        self.resolved = resolved
        self.missing = missing
        return self

    def missing_is_tolerated(self):
        """
        Weak references may be missing without failing the release.

        This is an edge property: a missing weak load is acceptable
        while a missing strong load of the very same library from
        another slice still blocks the release.
        """
        return self.missing and self.command == LC_LOAD_WEAK_DYLIB

    @property
    def identity(self):
        """
        Full identity of the reference behind this edge.

        The command name alone is not an identity: two edges for the
        same library name can come from different slices, use different
        load commands and resolve to different files.
        """
        return (
            self.loader,
            self.slice,
            self.command,
            self.command_index,
            self.requested,
            self.resolved,
        )

    def approval_key(self):
        """
        Key for an optional-dependency approval.

        An approval covers the optional reference that was reviewed,
        not the basename of the library.  The reference is identified
        by the load command kind, the slice that contains it and the
        exact path named in the load command.  A resolved location is
        included when available because the same name can resolve
        differently in different loader contexts.

        Approval is keyed on the reference itself; ``resolved`` is
        deliberately not part of the key because a weak optional load
        is missing precisely when it has no resolved location.  The
        resolved location is recorded separately in ``resolved`` so two
        loader contexts that find different files remain distinguishable.
        """
        return (
            self.loader,
            (
                self.slice.offset,
                self.slice.cputype,
                self.slice.cpusubtype,
            ),
            self.command,
            self.requested,
        )


class MissingMachO(object):
    def __init__(self, filename):
        self.graphident = filename
        self.headers = ()

    def __repr__(self):
        return "<%s graphident=%r>" % (type(self).__name__, self.graphident)


class MachOGraph(ObjectGraph):
    """
    Graph data structure of Mach-O dependencies
    """

    def __init__(
        self, debug=0, graph=None, env=None, executable_path=None, finder=None
    ):
        super(MachOGraph, self).__init__(debug=debug, graph=graph)
        self.env = env
        self.trans_table = {}
        self.executable_path = executable_path
        self.finder = finder

    def _find(self, filename, loader=None):
        finder = self.finder or dyld_find
        if filename.startswith("@loader_path/") and loader is not None:
            return finder(
                filename,
                env=self.env,
                executable_path=self.executable_path,
                loader_path=loader.loader_path,
            )
        return finder(filename, env=self.env, executable_path=self.executable_path)

    def locate(self, filename, loader=None):
        if not isinstance(filename, (str, unicode)):
            raise TypeError("%r is not a string" % (filename,))
        if filename.startswith("@loader_path/") and loader is not None:
            fn = self.trans_table.get((loader.filename, filename))
            if fn is None:
                try:
                    fn = self._find(filename, loader=loader)
                except ValueError:
                    return None
                if not fn:
                    return None
                self.trans_table[(loader.filename, filename)] = fn

        else:
            fn = self.trans_table.get(filename)
            if fn is None:
                try:
                    fn = self._find(filename)
                except ValueError:
                    return None
                if not fn:
                    return None
                self.trans_table[filename] = fn
        return fn

    def findNode(self, name, loader=None):
        assert isinstance(name, (str, unicode))
        data = super(MachOGraph, self).findNode(name)
        if data is not None:
            return data
        newname = self.locate(name, loader=loader)
        if newname is not None and newname != name:
            return self.findNode(newname)
        return None

    def run_file(self, pathname, caller=None):
        assert isinstance(pathname, (str, unicode))
        self.msgin(2, "run_file", pathname)
        m = self.findNode(pathname, loader=caller)
        if m is None:
            if not os.path.exists(pathname):
                raise ValueError("%r does not exist" % (pathname,))
            m = self.createNode(MachO, pathname)
            self.createReference(caller, m, edge_data="run_file")
            self.scan_node(m)
        self.msgout(2, "")
        return m

    def load_file(self, name, caller=None):
        assert isinstance(name, (str, unicode))
        self.msgin(2, "load_file", name, caller)
        if name.startswith("@loader_path/") and caller is not None:
            newname = self.locate(name, loader=caller)
            if newname is not None and newname != name:
                m = self.findNode(newname)
                if m is None:
                    if os.path.exists(newname):
                        m = self.createNode(MachO, newname)
                        self.scan_node(m)
                    else:
                        m = self.createNode(MissingMachO, newname)
                self.msgout(2, "")
                return m
        m = self.findNode(name, loader=caller)
        if m is None:
            newname = self.locate(name, loader=caller)
            if newname is not None and newname != name:
                return self.load_file(newname, caller=caller)
            if os.path.exists(name):
                m = self.createNode(MachO, name)
                self.scan_node(m)
            else:
                m = self.createNode(MissingMachO, name)
        elif type(m) is MissingMachO:
            newname = self.locate(name, loader=caller)
            if newname is not None and newname != name:
                return self.load_file(newname, caller=caller)
        self.msgout(2, "")
        return m

    def scan_node(self, node):
        self.msgin(2, "scan_node", node)
        for header in node.headers:
            slice_info = _slice_for_header(header)
            for idx, name, filename in header.walkRelocatables():
                assert isinstance(name, (str, unicode))
                assert isinstance(filename, (str, unicode))
                command = header.commands[idx][0].cmd
                m = self.load_file(filename, caller=node)
                self.createReference(
                    node,
                    m,
                    edge_data=MachOEdge(
                        name,
                        loader=node.graphident,
                        slice=slice_info,
                        command=command,
                        command_index=idx,
                        requested=filename,
                        resolved=_resolved_path(m),
                        missing=_is_unresolved_missing(m),
                    ),
                )
        self.msgout(2, "", node)

    def itergraphreport(self, name="G"):
        nodes = [
            self.graph.describe_node(node) for node in self.graph.iterdfs(self)
        ]
        describe_edge = self.graph.describe_edge
        return itergraphreport(nodes, describe_edge, name=name)

    def graphreport(self, fileobj=None):
        if fileobj is None:
            fileobj = sys.stdout
        fileobj.writelines(self.itergraphreport())


def main(args):
    g = MachOGraph()
    for arg in args:
        g.run_file(arg)
    g.graphreport()


if __name__ == "__main__":
    main(sys.argv[1:] or ["/bin/ls"])
