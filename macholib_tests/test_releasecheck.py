"""
Offline regression for edge-level release decisions on synthetic fat
Mach-O copies with a fake file finder.

The scenario has two slices that both reference ``Optional.dylib``:

* the ARM64 slice has an approved missing weak reference, and a
  normally resolved strong reference;
* the x86_64 slice has a missing strong reference to the same library
  name.

An approval of the weak reference must not waive the strong one, even
though both use the same library name.  The decision has to stay stable
when the scan order changes.
"""

import contextlib
import os
import struct
import tempfile
import unittest

from macholib import mach_o
from macholib.MachO import MachO
from macholib.MachOGraph import MachOEdge
from macholib.MachOGraph import MachOGraph
from macholib.releasecheck import (
    ReviewApproval,
    approval_for_edge,
    evaluate_graph,
    library_name,
    name_level_approval_leaks,
)

ARM64 = 0x0100000C
ARM64_ALL = 0x00000000
X86_64 = 0x01000007
X86_64_ALL = 0x00000003

MH_EXECUTE = 0x2
MH_DYLIB = 0x6

OPTIONAL = "@loader_path/Libs/Optional.dylib"
NORMAL = "@loader_path/Libs/Normal.dylib"


def lc_dylib(command, path):
    header_offset = 24
    encoded = path.encode("utf-8")
    size = (header_offset + len(encoded) + 1 + 7) & ~7
    return (
        struct.pack(">IIIIII", command, size, header_offset, 0, 0, 0)
        + encoded
        + b"\0" * (size - header_offset - len(encoded))
    )


def thin_macho(cputype, cpusubtype, load_commands, filetype=MH_EXECUTE):
    commands = b"".join(load_commands)
    header = struct.pack(
        ">IiIIIIII",
        mach_o.MH_MAGIC_64,
        cputype,
        cpusubtype,
        filetype,
        len(load_commands),
        len(commands),
        0,
        0,
    )
    return header + commands


def fat_macho(slices):
    offset = (8 + 20 * len(slices) + 0xFFF) & ~0xFFF
    entries = []
    blobs = []
    for cputype, cpusubtype, blob in slices:
        entries.append(
            struct.pack(">iIIII", cputype, cpusubtype, offset, len(blob), 12)
        )
        blobs.append((offset, blob))
        offset = (offset + len(blob) + 0xFFF) & ~0xFFF
    out = struct.pack(">II", mach_o.FAT_MAGIC, len(slices)) + b"".join(entries)
    for blob_offset, blob in blobs:
        out += b"\0" * (blob_offset - len(out)) + blob
    return out


def write_file(path, data):
    with open(path, "wb") as fp:
        fp.write(data)
    return path


def fake_finder(name, env=None, executable_path=None, loader_path=None):
    """
    Offline finder: @loader_path is relative to the calling loader, no
    system paths and no shared cache.
    """
    if name.startswith("@loader_path/"):
        if loader_path is None:
            raise ValueError("cannot resolve %s without a loader" % (name,))
        path = os.path.join(loader_path, name[len("@loader_path/") :])  # noqa: E203
    else:
        path = name
    if os.path.isfile(path):
        return path
    raise ValueError("dylib %s could not be found" % (name,))


class BridgeFixture(object):
    """
    Two-slice loader plus a fat dependency with one arm64 and one x86_64
    slice.

    The loader references the same Optional.dylib from both slices: the
    ARM64 slice uses LC_LOAD_WEAK_DYLIB and the x86_64 slice uses
    LC_LOAD_DYLIB.  Normal.dylib resolves from the ARM64 slice of the
    loader.
    """

    def __init__(self, base):
        self.base = base
        self.loader_path = os.path.join(base, "Loader")
        self.optional_path = os.path.join(base, "Libs", "Optional.dylib")
        self.normal_path = os.path.join(base, "Libs", "Normal.dylib")

    def write(self):
        os.makedirs(os.path.join(self.base, "Libs"))
        write_file(
            self.loader_path,
            fat_macho(
                [
                    (
                        ARM64,
                        ARM64_ALL,
                        thin_macho(
                            ARM64,
                            ARM64_ALL,
                            [
                                lc_dylib(mach_o.LC_LOAD_WEAK_DYLIB, OPTIONAL),
                                lc_dylib(mach_o.LC_LOAD_DYLIB, NORMAL),
                            ],
                        ),
                    ),
                    (
                        X86_64,
                        X86_64_ALL,
                        thin_macho(
                            X86_64,
                            X86_64_ALL,
                            [lc_dylib(mach_o.LC_LOAD_DYLIB, OPTIONAL)],
                        ),
                    ),
                ]
            ),
        )
        write_file(
            self.normal_path,
            thin_macho(ARM64, ARM64_ALL, [], filetype=MH_DYLIB),
        )
        return self


@contextlib.contextmanager
def bridge_fixture():
    with tempfile.TemporaryDirectory() as base:
        yield BridgeFixture(base).write()


@contextlib.contextmanager
def scan_order(reverse):
    """
    Reverse the order in which MachO yields its slices.

    MachOGraph walks ``Macho.headers``; reversing that list reverses
    every reported edge without changing the file contents.
    """
    original_load = MachO.load

    def load(macho, fh):
        original_load(macho, fh)
        if reverse:
            macho.headers.reverse()

    MachO.load = load
    try:
        yield
    finally:
        MachO.load = original_load


def build_graph(loader_path, reverse=False):
    with scan_order(reverse):
        graph = MachOGraph(
            finder=fake_finder, executable_path=os.path.dirname(loader_path)
        )
        graph.run_file(loader_path)
    return graph


def dependency_edges(graph):
    edges = []
    for edge_id in sorted(graph.graph.edges):
        _head, _tail, data = graph.graph.edges[edge_id]
        if isinstance(data, MachOEdge):
            edges.append(data)
    return edges


class TestEdgeModel(unittest.TestCase):
    def test_edges_keep_slice_command_and_resolution(self):
        with bridge_fixture() as fixture:
            graph = build_graph(fixture.loader_path)
            edges = dependency_edges(graph)
            self.assertEqual(len(edges), 3)

            weak = [edge for edge in edges if edge == "load_weak_dylib"]
            strong = [edge for edge in edges if edge == "load_dylib"]
            self.assertEqual(len(weak), 1)
            self.assertEqual(len(strong), 2)

            weak_edge = weak[0]
            self.assertEqual(weak_edge.requested, OPTIONAL)
            self.assertEqual(weak_edge.command, mach_o.LC_LOAD_WEAK_DYLIB)
            self.assertEqual(weak_edge.slice.cputype, ARM64)
            self.assertTrue(weak_edge.missing)
            self.assertTrue(weak_edge.missing_is_tolerated())
            self.assertIsNone(weak_edge.resolved)

            strong_missing = [
                edge
                for edge in strong
                if edge.requested == OPTIONAL and edge.slice.cputype == X86_64
            ][0]
            self.assertTrue(strong_missing.missing)
            self.assertFalse(strong_missing.missing_is_tolerated())

            normal = [
                edge for edge in strong if edge.requested == NORMAL
            ][0]
            self.assertFalse(normal.missing)
            self.assertEqual(normal.resolved, fixture.normal_path)
            self.assertEqual(normal.slice.cputype, ARM64)

    def test_strong_load_of_same_name_from_other_slice_does_not_share_approval(self):
        with bridge_fixture() as fixture:
            graph = build_graph(fixture.loader_path)
            edges = dependency_edges(graph)
            weak = [edge for edge in edges if edge == "load_weak_dylib"][0]
            strong_missing = [
                edge
                for edge in edges
                if edge == "load_dylib"
                and edge.requested == OPTIONAL
                and edge.slice.cputype == X86_64
            ][0]

            self.assertNotEqual(weak.approval_key(), strong_missing.approval_key())
            approval = approval_for_edge(weak)
            self.assertEqual(
                approval,
                ReviewApproval(
                    weak.loader,
                    (weak.slice.offset, ARM64, ARM64_ALL),
                    mach_o.LC_LOAD_WEAK_DYLIB,
                    OPTIONAL,
                ),
            )


class TestReleaseDecision(unittest.TestCase):
    def test_prior_weak_approval_does_not_release_strong_reference(self):
        with bridge_fixture() as fixture:
            graph = build_graph(fixture.loader_path)
            edges = dependency_edges(graph)
            weak = [edge for edge in edges if edge == "load_weak_dylib"][0]
            approvals = [approval_for_edge(weak)]

            decision = evaluate_graph(graph, approvals)
            self.assertFalse(decision.ready)
            self.assertEqual(len(decision.findings), 3)

            by_identity = {
                finding.edge.identity: finding for finding in decision.findings
            }
            self.assertEqual(by_identity[weak.identity].status, "approved-missing")
            self.assertEqual(decision.waived, (weak,))

            blocked = [
                finding
                for finding in decision.blockers
                if finding.edge.requested == OPTIONAL
                and finding.edge.slice.cputype == X86_64
            ]
            self.assertEqual(len(blocked), 1)
            self.assertEqual(blocked[0].status, "blocked")
            self.assertTrue(blocked[0].edge.missing)
            self.assertFalse(blocked[0].edge.missing_is_tolerated())

            normal = [
                finding
                for finding in decision.findings
                if finding.edge.requested == NORMAL
            ][0]
            self.assertEqual(normal.status, "resolved")

    def test_without_approval_the_same_release_waits(self):
        with bridge_fixture() as fixture:
            graph = build_graph(fixture.loader_path)
            decision = evaluate_graph(graph)
            self.assertFalse(decision.ready)

            pending = decision.pending
            weak = [
                finding for finding in pending if finding.edge == "load_weak_dylib"
            ]
            self.assertEqual(len(weak), 1)
            self.assertEqual(weak[0].status, "pending-approval")

            blocked = [
                finding for finding in decision.blockers if finding.edge == "load_dylib"
            ]
            self.assertEqual(len(blocked), 1)

    def test_reversed_scan_order_keeps_the_same_conclusion(self):
        with bridge_fixture() as fixture:
            forward = build_graph(fixture.loader_path, reverse=False)
            reverse = build_graph(fixture.loader_path, reverse=True)

            forward_approval = [
                approval_for_edge(edge)
                for edge in dependency_edges(forward)
                if edge == "load_weak_dylib"
            ][0]
            reverse_approval = [
                approval_for_edge(edge)
                for edge in dependency_edges(reverse)
                if edge == "load_weak_dylib"
            ][0]
            self.assertEqual(forward_approval, reverse_approval)

            forward_decision = evaluate_graph(forward, [forward_approval])
            reverse_decision = evaluate_graph(reverse, [reverse_approval])

            self.assertEqual(forward_decision.ready, reverse_decision.ready)
            self.assertFalse(forward_decision.ready)
            self.assertEqual(
                [finding.status for finding in forward_decision.findings],
                [finding.status for finding in reverse_decision.findings],
            )
            self.assertEqual(
                [finding.edge.identity for finding in forward_decision.findings],
                [finding.edge.identity for finding in reverse_decision.findings],
            )

    def test_name_level_approval_detects_leak(self):
        with bridge_fixture() as fixture:
            graph = build_graph(fixture.loader_path)
            edges = dependency_edges(graph)
            weak = [edge for edge in edges if edge == "load_weak_dylib"][0]

            decision = evaluate_graph(graph, [approval_for_edge(weak)])
            leaks = name_level_approval_leaks(decision)
            leaked_paths = {finding.edge.requested for finding in leaks}
            self.assertEqual(leaked_paths, {OPTIONAL})
            leaked_strong = [
                finding
                for finding in leaks
                if finding.edge.command_name == "load_dylib"
            ]
            self.assertEqual(len(leaked_strong), 1)
            self.assertFalse(leaked_strong[0].edge.missing_is_tolerated())

    def test_same_name_resolved_differently_by_loader(self):
        """
        The same basename in a different loader context is not the same
        library and must not inherit the other context's approval.
        """
        with tempfile.TemporaryDirectory() as base:
            for context in ("A", "B"):
                os.makedirs(os.path.join(base, context))
            loader_a = write_file(
                os.path.join(base, "A", "Bridge"),
                thin_macho(
                    ARM64,
                    ARM64_ALL,
                    [lc_dylib(mach_o.LC_LOAD_WEAK_DYLIB, OPTIONAL)],
                ),
            )
            loader_b = write_file(
                os.path.join(base, "B", "Bridge"),
                thin_macho(
                    ARM64,
                    ARM64_ALL,
                    [lc_dylib(mach_o.LC_LOAD_DYLIB, OPTIONAL)],
                ),
            )

            graph = MachOGraph(finder=fake_finder)
            graph.run_file(loader_a)
            graph.run_file(loader_b)
            edges = dependency_edges(graph)
            self.assertEqual(len(edges), 2)

            weak = [edge for edge in edges if edge == "load_weak_dylib"][0]
            strong = [edge for edge in edges if edge == "load_dylib"][0]
            self.assertEqual(weak.loader, loader_a)
            self.assertEqual(strong.loader, loader_b)
            self.assertEqual(weak.requested, strong.requested)
            self.assertIsNone(weak.resolved)
            self.assertIsNone(strong.resolved)
            self.assertTrue(weak.missing_is_tolerated())
            self.assertFalse(strong.missing_is_tolerated())
            self.assertNotEqual(weak.approval_key(), strong.approval_key())

            decision = evaluate_graph(graph, [approval_for_edge(weak)])
            self.assertFalse(decision.ready)
            self.assertEqual(len(decision.waived), 1)
            blocked = [
                finding for finding in decision.blockers if finding.edge is strong
            ]
            self.assertEqual(len(blocked), 1)
            self.assertEqual(library_name(weak.requested), "Optional.dylib")
            appear_as_leaks = name_level_approval_leaks(decision)
            self.assertEqual([finding.edge for finding in appear_as_leaks], [strong])

    def test_same_name_resolved_in_different_loader_has_distinct_approval(self):
        with tempfile.TemporaryDirectory() as base:
            for context in ("A", "B"):
                os.makedirs(os.path.join(base, context, "Libs"))
            loader_a = write_file(
                os.path.join(base, "A", "Bridge"),
                thin_macho(
                    ARM64,
                    ARM64_ALL,
                    [lc_dylib(mach_o.LC_LOAD_WEAK_DYLIB, OPTIONAL)],
                ),
            )
            loader_b = write_file(
                os.path.join(base, "B", "Bridge"),
                thin_macho(
                    ARM64,
                    ARM64_ALL,
                    [lc_dylib(mach_o.LC_LOAD_WEAK_DYLIB, OPTIONAL)],
                ),
            )
            optional_a = write_file(
                os.path.join(base, "A", "Libs", "Optional.dylib"),
                thin_macho(ARM64, ARM64_ALL, [], filetype=MH_DYLIB),
            )
            optional_b = write_file(
                os.path.join(base, "B", "Libs", "Optional.dylib"),
                thin_macho(ARM64, ARM64_ALL, [], filetype=MH_DYLIB),
            )

            graph = MachOGraph(finder=fake_finder)
            graph.run_file(loader_a)
            graph.run_file(loader_b)
            edges = dependency_edges(graph)
            self.assertEqual(len(edges), 2)

            edge_a = [edge for edge in edges if edge.loader == loader_a][0]
            edge_b = [edge for edge in edges if edge.loader == loader_b][0]
            self.assertEqual(edge_a.requested, edge_b.requested)
            self.assertEqual(edge_a.resolved, optional_a)
            self.assertEqual(edge_b.resolved, optional_b)
            self.assertNotEqual(edge_a.resolved, edge_b.resolved)
            self.assertNotEqual(
                approval_for_edge(edge_a), approval_for_edge(edge_b)
            )

    def test_findings_compare_by_edge_identity_not_command_name(self):
        with bridge_fixture() as fixture:
            graph = build_graph(fixture.loader_path)
            edges = dependency_edges(graph)
            # Both edges stringify to "load_dylib" but come from
            # different slices and have opposite outcomes.
            resolved_edge = [
                edge
                for edge in edges
                if edge == "load_dylib" and edge.requested == NORMAL
            ][0]
            blocked_edge = [
                edge
                for edge in edges
                if edge == "load_dylib" and edge.requested == OPTIONAL
            ][0]
            self.assertEqual(resolved_edge, blocked_edge)
            self.assertNotEqual(resolved_edge.identity, blocked_edge.identity)

            decision = evaluate_graph(graph)
            resolved = [
                finding
                for finding in decision.findings
                if finding.edge.identity == resolved_edge.identity
            ][0]
            blocked = [
                finding
                for finding in decision.findings
                if finding.edge.identity == blocked_edge.identity
            ][0]
            self.assertEqual(resolved.status, "resolved")
            self.assertEqual(blocked.status, "blocked")
            self.assertNotEqual(resolved, blocked)

    def test_report_keeps_weak_edges_with_context(self):
        with bridge_fixture() as fixture:
            graph = build_graph(fixture.loader_path)
            report = "".join(graph.itergraphreport())
            self.assertEqual(report.count("load_weak_dylib"), 1)
            self.assertEqual(report.count("load_dylib"), 2)
            self.assertIn('missing="true"', report)
            self.assertIn('slice="ARM64/CPU_SUBTYPE_ARM64_ALL"', report)
            self.assertIn('slice="x86_64/CPU_SUBTYPE_X86_64_ALL"', report)
            self.assertIn('requested="%s"' % (OPTIONAL,), report)

    def test_macho_finds_both_slices(self):
        with bridge_fixture() as fixture:
            macho = MachO(fixture.loader_path)
            self.assertEqual(len(macho.headers), 2)
            self.assertEqual(
                [header.header.cputype for header in macho.headers],
                [ARM64, X86_64],
            )


if __name__ == "__main__":
    unittest.main()
