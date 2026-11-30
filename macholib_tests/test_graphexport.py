import json
import os
import struct
import sys
import tempfile

from macholib import mach_o
from macholib.graphexport import (
    EXPORT_VERSION,
    FORMAT_NAME,
    export_graph,
    merge_exports,
    read_export,
    to_dot,
    write_export,
)
from macholib.MachOGraph import MachOGraph, MissingMachO

if sys.version_info[:2] <= (2, 6):
    import unittest2 as unittest
else:
    import unittest


def lc_load_dylib(path):
    name = path.encode("utf-8") + b"\x00"
    # dylib_command: cmd, cmdsize, name offset, timestamp, current,
    # compatibility, followed by the name itself.
    cmdsize = 24 + len(name)
    fixed = struct.pack(
        ">IIIIIII",
        mach_o.LC_LOAD_DYLIB,
        cmdsize,
        24,
        0,
        0x10000,
        0x10000,
        0,
    )
    return fixed[:24] + name


def make_macho(path, dependencies):
    commands = [lc_load_dylib(dep) for dep in dependencies]
    header = struct.pack(
        ">IIIIIIII",
        mach_o.MH_MAGIC_64,
        0x100000C,  # arm64
        0,
        0x2,  # MH_EXECUTE
        len(commands),
        sum(len(command) for command in commands),
        0,
        0,
    )
    with open(path, "wb") as fileobj:
        fileobj.write(header)
        for command in commands:
            fileobj.write(command)


class TwoGraphFixture(object):
    """
    Two offline artifacts whose dependency graphs both contain a
    ``common.dylib`` at a different resolved location. The first artifact also
    references a library that cannot be found.
    """

    def __init__(self, base):
        self.base = base
        dir_a = os.path.join(base, "artifactA")
        dir_b = os.path.join(base, "artifactB")
        os.makedirs(os.path.join(dir_a, "Frameworks"))
        os.makedirs(os.path.join(dir_b, "Frameworks"))

        self.entry_a = os.path.join(dir_a, "app")
        self.entry_b = os.path.join(dir_b, "app")
        self.lib_a = os.path.join(dir_a, "Frameworks", "common.dylib")
        self.lib_b = os.path.join(dir_b, "Frameworks", "common.dylib")
        self.missing_ref = "@loader_path/Frameworks/missing.dylib"

        make_macho(self.lib_a, [])
        make_macho(self.lib_b, [])
        make_macho(
            self.entry_a,
            [
                "@loader_path/Frameworks/common.dylib",
                self.missing_ref,
            ],
        )
        make_macho(self.entry_b, ["@loader_path/Frameworks/common.dylib"])

        self.graph_a = MachOGraph(env={}, executable_path=dir_a)
        self.graph_a.run_file(self.entry_a)
        self.graph_b = MachOGraph(env={}, executable_path=dir_b)
        self.graph_b.run_file(self.entry_b)

        self.export_a = export_graph(self.graph_a, self.entry_a)
        self.export_b = export_graph(self.graph_b, self.entry_b)


class GraphExportTest(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.fixture = TwoGraphFixture(self.tmpdir)

    def tearDown(self):
        import shutil

        shutil.rmtree(self.tmpdir)

    def test_export_keeps_source_and_resolved_identity(self):
        export = self.fixture.export_a
        self.assertEqual(export["format"], FORMAT_NAME)
        self.assertEqual(export["version"], EXPORT_VERSION)
        self.assertEqual(export["source"], self.fixture.entry_a)

        ids = [node["id"] for node in export["nodes"]]
        # Every id carries the source artifact and the resolved location.
        self.assertTrue(
            all(node_id.startswith(self.fixture.entry_a + "::") for node_id in ids)
        )
        self.assertIn(
            "%s::macho::%s" % (self.fixture.entry_a, self.fixture.lib_a), ids
        )
        # The raw missing install name is preserved verbatim in the id.
        self.assertIn(
            "%s::missing::%s" % (self.fixture.entry_a, self.fixture.missing_ref),
            ids,
        )

    def test_same_basename_nodes_are_distinct_and_readable(self):
        merged = merge_exports(
            [self.fixture.export_a, self.fixture.export_b]
        )
        common = [
            node
            for node in merged["nodes"]
            if node["location"].endswith("common.dylib")
        ]
        # Two different on-disk locations must stay two separate nodes.
        self.assertEqual(len(common), 2)
        self.assertEqual(len({node["id"] for node in common}), 2)
        locations = {node["location"] for node in common}
        self.assertEqual(locations, {self.fixture.lib_a, self.fixture.lib_b})

        labels = [node["label"] for node in common]
        # Labels stay readable but never collapse onto one identical string.
        self.assertTrue(all("common.dylib" in label for label in labels))
        self.assertEqual(len(labels), len(set(labels)))

    def test_missing_reference_is_evidence_not_filled_by_found_node(self):
        merged = merge_exports(
            [self.fixture.export_a, self.fixture.export_b]
        )
        missing = [
            node for node in merged["nodes"] if node["kind"] == "missing"
        ]
        self.assertEqual(len(missing), 1)
        missing_node = missing[0]
        self.assertTrue(missing_node["missing"])
        self.assertEqual(missing_node["location"], self.fixture.missing_ref)

        # The missing node and every found node keep disjoint identities, even
        # though a found library shares the "dylib" basename space.
        found_ids = {
            node["id"] for node in merged["nodes"] if node["kind"] == "macho"
        }
        self.assertNotIn(missing_node["id"], found_ids)

        # The edge that pointed at the unresolved reference is retained.
        missing_edges = [
            edge
            for edge in merged["edges"]
            if edge["tail"] == missing_node["id"]
        ]
        self.assertEqual(len(missing_edges), 1)
        self.assertEqual(missing_edges[0]["source"], self.fixture.entry_a)

    def test_merge_edge_count_and_attribution(self):
        edges_a = len(self.fixture.export_a["edges"])
        edges_b = len(self.fixture.export_b["edges"])
        merged = merge_exports(
            [self.fixture.export_a, self.fixture.export_b]
        )

        # The merged graph keeps every edge from both graphs.
        self.assertEqual(len(merged["edges"]), edges_a + edges_b)
        by_source = {}
        for edge in merged["edges"]:
            by_source.setdefault(edge["source"], 0)
            by_source[edge["source"]] += 1
        self.assertEqual(
            by_source,
            {self.fixture.entry_a: edges_a, self.fixture.entry_b: edges_b},
        )

        # Every edge endpoint resolves to a real merged node.
        node_ids = {node["id"] for node in merged["nodes"]}
        for edge in merged["edges"]:
            self.assertIn(edge["head"], node_ids)
            self.assertIn(edge["tail"], node_ids)
            self.assertEqual(edge["kind"], "load_dylib")

    def test_merge_is_idempotent_and_namespace_aware(self):
        merged_once = merge_exports(
            [self.fixture.export_a, self.fixture.export_b]
        )
        merged_twice = merge_exports(
            [self.fixture.export_a, self.fixture.export_b, self.fixture.export_a]
        )
        # Re-adding a source merges identical nodes instead of duplicating them.
        self.assertEqual(
            sorted(node["id"] for node in merged_once["nodes"]),
            sorted(node["id"] for node in merged_twice["nodes"]),
        )
        # Edges are additive: a duplicated export contributes its edges again.
        self.assertEqual(
            len(merged_twice["edges"]),
            len(merged_once["edges"]) + len(self.fixture.export_a["edges"]),
        )

    def test_dot_view_uses_stable_ids_and_marks_missing(self):
        merged = merge_exports(
            [self.fixture.export_a, self.fixture.export_b]
        )
        dot = to_dot(merged)
        self.assertTrue(dot.startswith("digraph G {"))
        self.assertTrue(dot.rstrip().endswith("}"))

        # Stable export ids are the DOT node ids, so a clicked edge maps back.
        for node in merged["nodes"]:
            self.assertIn('"%s" [' % (node["id"],), dot)
        # Missing references are visually distinct.
        missing_id = next(
            node["id"]
            for node in merged["nodes"]
            if node["kind"] == "missing"
        )
        self.assertIn('"%s" [' % (missing_id,), dot)
        self.assertIn("dashed", dot)
        # Every merged edge is rendered with its source attribution.
        for edge in merged["edges"]:
            self.assertIn(
                '"%s" -> "%s"' % (edge["head"], edge["tail"]), dot
            )

    def test_json_round_trip_preserves_evidence(self):
        merged = merge_exports(
            [self.fixture.export_a, self.fixture.export_b]
        )
        path = os.path.join(self.tmpdir, "merged.json")
        write_export(path, merged)
        loaded = read_export(path)
        self.assertEqual(loaded, merged)
        # The file is ordinary text JSON that a human can inspect.
        with open(path, "r") as fileobj:
            text = fileobj.read()
        self.assertIn(self.fixture.missing_ref, text)
        json.loads(text)

    def test_export_rejects_invalid_source(self):
        with self.assertRaises(TypeError):
            export_graph(self.fixture.graph_a, "")

    def test_merge_requires_an_export(self):
        with self.assertRaises(ValueError):
            merge_exports([])

    def test_read_export_rejects_foreign_document(self):
        path = os.path.join(self.tmpdir, "foreign.json")
        with open(path, "w") as fileobj:
            json.dump({"format": "something-else", "version": 1}, fileobj)
        with self.assertRaises(ValueError):
            read_export(path)

    def test_graph_contains_missing_node_object(self):
        # Guards the underlying behaviour the export relies on.
        self.assertTrue(
            any(
                isinstance(node, MissingMachO)
                for node in self.fixture.graph_a.nodes()
            )
        )


if __name__ == "__main__":
    unittest.main()
