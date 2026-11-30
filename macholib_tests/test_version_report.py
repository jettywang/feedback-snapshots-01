import os
import sys
import tempfile

from macholib import __main__ as main_module
from macholib import mach_o, version_report

if sys.version_info[:2] <= (2, 6):
    import unittest2 as unittest
else:
    import unittest

try:
    from StringIO import StringIO
except ImportError:
    from io import StringIO


CPU_TYPE_X86_64 = 0x01000007
CPU_TYPE_ARM64 = 0x0100000C


def pack_version(major, minor, patch):
    return (major << 16) | (minor << 8) | patch


def build_version(platform, minos, sdk, tools=()):
    command = mach_o.build_version_command(
        platform=platform,
        minos=minos,
        sdk=sdk,
        ntools=len(tools),
    )
    body = command.to_str()
    for tool, version in tools:
        body += mach_o.build_tool_version(tool=tool, version=version).to_str()
    return (
        mach_o.load_command(cmd=mach_o.LC_BUILD_VERSION, cmdsize=8 + len(body)).to_str()
        + body
    )


def version_min(cmd, version, sdk):
    command = mach_o.version_min_command(version=version, sdk=sdk)
    load = mach_o.load_command(cmd=cmd, cmdsize=8 + len(command.to_str()))
    return load.to_str() + command.to_str()


def macho_bytes(commands, cputype=CPU_TYPE_ARM64, cpusubtype=0):
    sizeofcmds = sum(len(command) for command in commands)
    header = mach_o.mach_header_64(
        magic=mach_o.MH_MAGIC_64,
        cputype=cputype,
        cpusubtype=cpusubtype,
        filetype=mach_o.MH_EXECUTE,
        ncmds=len(commands),
        sizeofcmds=sizeofcmds,
        flags=0,
        reserved=0,
    )
    return header.to_str() + b"".join(commands)


def fat_bytes(slices):
    count = len(slices)
    header = mach_o.fat_header(magic=mach_o.FAT_MAGIC, nfat_arch=count).to_str()
    offset = 0x1000
    archs = []
    payloads = []
    for cputype, data in slices:
        archs.append(
            mach_o.fat_arch(
                cputype=cputype,
                cpusubtype=0,
                offset=offset,
                size=len(data),
                align=0,
            ).to_str()
        )
        payloads.append((offset, data))
        offset += 0x1000
    body = header + b"".join(archs)
    body += b"\x00" * (0x1000 - len(body))
    for start, data in payloads:
        body += b"\x00" * (start - len(body))
        body += data
    return body


class ReportTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="version-report-")
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        for name in os.listdir(self.tmpdir):
            os.unlink(os.path.join(self.tmpdir, name))
        os.rmdir(self.tmpdir)

    def write(self, name, data):
        path = os.path.join(self.tmpdir, name)
        with open(path, "wb") as fp:
            fp.write(data)
        return path

    def report(self, data, name="binary"):
        return version_report.report(self.write(name, data))


class TestDeclarations(ReportTestCase):
    def test_build_version_and_version_min_confirmed_same(self):
        data = macho_bytes(
            [
                build_version(
                    mach_o.PLATFORM_MACOS,
                    pack_version(11, 0, 0),
                    pack_version(13, 0, 0),
                    [(mach_o.TOOL_LD, pack_version(1, 2, 3))],
                ),
                version_min(
                    mach_o.LC_VERSION_MIN_MACOSX,
                    pack_version(11, 0, 0),
                    pack_version(13, 0, 0),
                ),
            ]
        )
        result = self.report(data)
        self.assertEqual(len(result["slices"]), 1)
        slice_data = result["slices"][0]
        self.assertEqual(slice_data["status"], version_report.COMPATIBLE)
        self.assertEqual(slice_data["platform"], "macOS")
        self.assertEqual(len(slice_data["declarations"]), 2)
        self.assertEqual(
            [item["command"] for item in slice_data["declarations"]],
            ["LC_BUILD_VERSION", "LC_VERSION_MIN_MACOSX"],
        )
        self.assertEqual(slice_data["conflicts"], [])
        self.assertEqual(slice_data["declarations"][0]["tools"][0]["tool"], "ld")
        self.assertEqual(slice_data["declarations"][0]["tools"][0]["version"], "1.2.3")

    def test_only_version_min_is_reported(self):
        data = macho_bytes(
            [
                version_min(
                    mach_o.LC_VERSION_MIN_MACOSX,
                    pack_version(10, 15, 0),
                    pack_version(11, 0, 0),
                )
            ]
        )
        slice_data = self.report(data)["slices"][0]
        self.assertEqual(slice_data["status"], version_report.ONLY_VERSION_MIN)
        self.assertEqual(len(slice_data["declarations"]), 1)
        declaration = slice_data["declarations"][0]
        self.assertEqual(declaration["command"], "LC_VERSION_MIN_MACOSX")
        self.assertEqual(declaration["minimum"], "10.15.0")
        self.assertEqual(declaration["sdk"], "11.0.0")
        self.assertNotIn("tools", declaration)

    def test_only_build_version_is_reported(self):
        data = macho_bytes(
            [
                build_version(
                    mach_o.PLATFORM_MACOS,
                    pack_version(12, 1, 0),
                    pack_version(13, 1, 0),
                )
            ]
        )
        slice_data = self.report(data)["slices"][0]
        self.assertEqual(slice_data["status"], version_report.ONLY_BUILD_VERSION)
        self.assertEqual(slice_data["platform"], "macOS")
        self.assertEqual(slice_data["declarations"][0]["minimum"], "12.1.0")
        self.assertEqual(slice_data["declarations"][0]["sdk"], "13.1.0")

    def test_no_versions_is_reported(self):
        data = macho_bytes([])
        slice_data = self.report(data)["slices"][0]
        self.assertEqual(slice_data["status"], version_report.NO_DECLARATION)
        self.assertEqual(slice_data["declarations"], [])


class TestConflicts(ReportTestCase):
    def test_minimum_disagreement_keeps_both_and_routes_device_check(self):
        data = macho_bytes(
            [
                build_version(
                    mach_o.PLATFORM_MACOS,
                    pack_version(12, 0, 0),
                    pack_version(13, 0, 0),
                ),
                version_min(
                    mach_o.LC_VERSION_MIN_MACOSX,
                    pack_version(11, 0, 0),
                    pack_version(13, 0, 0),
                ),
            ]
        )
        slice_data = self.report(data)["slices"][0]
        self.assertEqual(slice_data["status"], version_report.CONFLICT)
        self.assertEqual(len(slice_data["declarations"]), 2)
        self.assertEqual(
            sorted(item["minimum"] for item in slice_data["declarations"]),
            ["11.0.0", "12.0.0"],
        )
        fields = [item["field"] for item in slice_data["conflicts"]]
        self.assertEqual(fields, ["minimum"])
        self.assertEqual(slice_data["reviewer_action"], [version_report.DEVICE_CHECK])

    def test_same_conflict_when_declaration_order_is_reversed(self):
        commands = [
            version_min(
                mach_o.LC_VERSION_MIN_MACOSX,
                pack_version(11, 0, 0),
                pack_version(13, 0, 0),
            ),
            build_version(
                mach_o.PLATFORM_MACOS,
                pack_version(12, 0, 0),
                pack_version(13, 0, 0),
            ),
        ]
        first = self.report(macho_bytes(commands), "first")["slices"][0]
        second = self.report(macho_bytes(list(reversed(commands))), "second")["slices"][
            0
        ]
        self.assertEqual(first["status"], second["status"])
        self.assertEqual(first["conflicts"], second["conflicts"])
        self.assertEqual(
            sorted(item["minimum"] for item in first["declarations"]),
            sorted(item["minimum"] for item in second["declarations"]),
        )

    def test_sdk_disagreement_routes_release_note(self):
        data = macho_bytes(
            [
                build_version(
                    mach_o.PLATFORM_MACOS,
                    pack_version(12, 0, 0),
                    pack_version(14, 0, 0),
                ),
                version_min(
                    mach_o.LC_VERSION_MIN_MACOSX,
                    pack_version(12, 0, 0),
                    pack_version(13, 0, 0),
                ),
            ]
        )
        slice_data = self.report(data)["slices"][0]
        self.assertEqual(slice_data["status"], version_report.CONFLICT)
        self.assertEqual([item["field"] for item in slice_data["conflicts"]], ["sdk"])
        self.assertEqual(slice_data["reviewer_action"], [version_report.RELEASE_NOTE])

    def test_platform_disagreement_routes_release_note(self):
        data = macho_bytes(
            [
                build_version(
                    mach_o.PLATFORM_IOS,
                    pack_version(12, 0, 0),
                    pack_version(14, 0, 0),
                ),
                version_min(
                    mach_o.LC_VERSION_MIN_MACOSX,
                    pack_version(12, 0, 0),
                    pack_version(14, 0, 0),
                ),
            ]
        )
        slice_data = self.report(data)["slices"][0]
        self.assertEqual(slice_data["status"], version_report.CONFLICT)
        self.assertEqual(
            [item["field"] for item in slice_data["conflicts"]], ["platform"]
        )
        self.assertEqual(slice_data["reviewer_action"], [version_report.RELEASE_NOTE])


    def test_two_build_version_commands_keep_both(self):
        data = macho_bytes(
            [
                build_version(
                    mach_o.PLATFORM_MACOS,
                    pack_version(11, 0, 0),
                    pack_version(13, 0, 0),
                ),
                build_version(
                    mach_o.PLATFORM_MACOS,
                    pack_version(12, 0, 0),
                    pack_version(13, 0, 0),
                ),
            ]
        )
        slice_data = self.report(data)["slices"][0]
        self.assertEqual(slice_data["status"], version_report.CONFLICT)
        self.assertEqual(len(slice_data["declarations"]), 2)
        self.assertEqual(
            [item["index"] for item in slice_data["declarations"]], [0, 1]
        )
        self.assertEqual(
            [item["field"] for item in slice_data["conflicts"]], ["minimum"]
        )


class TestSlices(ReportTestCase):
    def test_fat_file_reports_each_slice_separately(self):
        x86 = macho_bytes(
            [
                version_min(
                    mach_o.LC_VERSION_MIN_MACOSX,
                    pack_version(10, 13, 0),
                    pack_version(11, 0, 0),
                )
            ],
            cputype=CPU_TYPE_X86_64,
        )
        arm = macho_bytes(
            [
                build_version(
                    mach_o.PLATFORM_MACOS,
                    pack_version(11, 0, 0),
                    pack_version(13, 0, 0),
                )
            ]
        )
        result = self.report(fat_bytes([(CPU_TYPE_X86_64, x86), (CPU_TYPE_ARM64, arm)]))
        self.assertEqual(len(result["slices"]), 2)
        self.assertEqual(
            [item["status"] for item in result["slices"]],
            [version_report.ONLY_VERSION_MIN, version_report.ONLY_BUILD_VERSION],
        )
        self.assertEqual(
            [item["slice"]["architecture"] for item in result["slices"]],
            ["x86_64", "ARM64"],
        )

    def test_report_does_not_modify_the_file(self):
        path = self.write(
            "readonly",
            macho_bytes(
                [
                    build_version(
                        mach_o.PLATFORM_MACOS,
                        pack_version(11, 0, 0),
                        pack_version(13, 0, 0),
                    )
                ]
            ),
        )
        with open(path, "rb") as fp:
            before = fp.read()
        version_report.report(path)
        with open(path, "rb") as fp:
            after = fp.read()
        self.assertEqual(before, after)

    def test_format_names_the_source_command(self):
        data = macho_bytes(
            [
                build_version(
                    mach_o.PLATFORM_MACOS,
                    pack_version(11, 0, 0),
                    pack_version(13, 0, 0),
                ),
                version_min(
                    mach_o.LC_VERSION_MIN_MACOSX,
                    pack_version(10, 15, 0),
                    pack_version(13, 0, 0),
                ),
            ]
        )
        text = version_report.format_report(self.report(data))
        self.assertIn("slice 0", text)
        self.assertIn("declaration 0: LC_BUILD_VERSION", text)
        self.assertIn("declaration 1: LC_VERSION_MIN_MACOSX", text)
        self.assertIn("minimum=11.0.0", text)
        self.assertIn("minimum=10.15.0", text)
        self.assertIn(version_report.DEVICE_CHECK, text)


class TestCommandLine(ReportTestCase):
    def test_versions_command_prints_each_slice(self):
        path = self.write(
            "cli",
            macho_bytes(
                [
                    version_min(
                        mach_o.LC_VERSION_MIN_MACOSX,
                        pack_version(10, 15, 0),
                        pack_version(11, 0, 0),
                    )
                ]
            ),
        )
        saved_argv = sys.argv
        saved_stdout = sys.stdout
        try:
            sys.argv = ["python -mmacholib", "versions", path]
            sys.stdout = StringIO()
            main_module.main()
            output = sys.stdout.getvalue()
        finally:
            sys.argv = saved_argv
            sys.stdout = saved_stdout
        self.assertIn(path, output)
        self.assertIn("status: version-min-only", output)
        self.assertIn("LC_VERSION_MIN_MACOSX", output)


if __name__ == "__main__":
    unittest.main()
