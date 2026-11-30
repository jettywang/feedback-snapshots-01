import os
import struct
import sys
import tempfile

from macholib import mach_o
from macholib.MachOGraph import MachOGraph, MissingMachO

if sys.version_info[:2] <= (2, 6):
    import unittest2 as unittest
else:
    import unittest


def lc_load_dylib(path):
    name = path.encode("utf-8") + b"\x00"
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
        0x100000C,
        0,
        0x2,
        len(commands),
        sum(len(command) for command in commands),
        0,
        0,
    )
    with open(path, "wb") as fileobj:
        fileobj.write(header)
        for command in commands:
            fileobj.write(command)


class MachOGraphIdentityTest(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.entry = os.path.join(self.tmpdir, "app")
        self.library = os.path.join(self.tmpdir, "Frameworks", "common.dylib")
        os.makedirs(os.path.dirname(self.library))
        self.missing_ref = "@loader_path/Frameworks/missing.dylib"
        make_macho(self.library, [])
        make_macho(
            self.entry,
            [
                "@loader_path/Frameworks/common.dylib",
                self.missing_ref,
            ],
        )

        self.graph = MachOGraph(env={}, executable_path=self.tmpdir)
        self.graph.run_file(self.entry)

    def tearDown(self):
        import shutil

        shutil.rmtree(self.tmpdir)

    def test_found_node_uses_resolved_location_as_identity(self):
        node = self.graph.findNode(self.library)
        self.assertIsNotNone(node)
        self.assertEqual(node.graphident, self.library)
        self.assertNotIsInstance(node, MissingMachO)

    def test_missing_reference_becomes_distinct_missing_node(self):
        node = self.graph.findNode(self.missing_ref)
        self.assertIsNotNone(node)
        self.assertIsInstance(node, MissingMachO)
        self.assertEqual(node.graphident, self.missing_ref)
        self.assertEqual(node.headers, ())

    def test_missing_node_is_not_replaced_by_same_named_found_node(self):
        missing = self.graph.findNode(self.missing_ref)
        # A node sharing the same basename exists on disk, but the missing
        # reference must not be silently retargeted to it.
        found = self.graph.findNode(self.library)
        self.assertIsNotNone(found)
        self.assertIsNot(missing, found)
        self.assertNotEqual(missing.graphident, found.graphident)


if __name__ == "__main__":
    unittest.main()
