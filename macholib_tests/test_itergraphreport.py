import os
import struct
import sys
import tempfile

from macholib import mach_o
from macholib.MachOGraph import MachOGraph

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


class IterGraphReportTest(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.entry = os.path.join(self.tmpdir, "app")
        self.library = os.path.join(self.tmpdir, "libcommon.dylib")
        self.missing_ref = "@loader_path/missing.dylib"
        make_macho(self.library, [])
        make_macho(self.entry, [self.library, self.missing_ref])

        self.graph = MachOGraph(
            env={}, executable_path=self.tmpdir
        )
        self.graph.run_file(self.entry)

    def tearDown(self):
        import shutil

        shutil.rmtree(self.tmpdir)

    def test_report_lists_every_node_including_missing(self):
        report = "".join(self.graph.itergraphreport())

        self.assertTrue(report.startswith("digraph G {"))
        self.assertIn('"%s"' % (self.entry,), report)
        self.assertIn('"%s"' % (self.library,), report)
        # The unresolved reference is still shown, not dropped from the view.
        self.assertIn('"%s"' % (self.missing_ref,), report)

    def test_report_lists_every_dependency_edge(self):
        report = "".join(self.graph.itergraphreport())

        self.assertIn(
            '"%s" -> "%s"' % (self.entry, self.library), report
        )
        self.assertIn(
            '"%s" -> "%s"' % (self.entry, self.missing_ref), report
        )


if __name__ == "__main__":
    unittest.main()
