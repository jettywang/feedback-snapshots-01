import contextlib
import io
import os
import shutil
import stat
import struct
import sys
import tempfile
import unittest

from macholib import __main__ as cli_main
from macholib import artifacts, util, _cmdline
from macholib.mach_o import MH_MAGIC, MH_MAGIC_64


def write_macho(path, magic=MH_MAGIC, cputype=0x01000007, subtype=3):
    if magic == MH_MAGIC_64:
        fmt = ">IIIIIIII"
        header = struct.pack(fmt, magic, cputype, subtype, 2, 0, 0, 0, 0)
        with open(path, "wb") as fp:
            fp.write(header)
        return
    fmt = ">IIIIIII"
    header = struct.pack(fmt, magic, cputype, subtype, 2, 0, 0, 0)
    with open(path, "wb") as fp:
        fp.write(header)


def write_not_macho(path):
    with open(path, "wb") as fp:
        fp.write(b"not a mach-o file\n")


@contextlib.contextmanager
def local_tree():
    root = tempfile.mkdtemp(prefix="macholib-scope-")
    try:
        yield root
    finally:
        for dirpath, _dirnames, filenames in os.walk(root):
            for name in filenames:
                os.chmod(os.path.join(dirpath, name), stat.S_IWRITE)
        shutil.rmtree(root, ignore_errors=True)


def capture_runtime(callback, argv):
    saved_argv = sys.argv
    saved_stdout = sys.stdout
    saved_stderr = sys.stderr
    out = io.StringIO()
    err = io.StringIO()
    try:
        sys.argv = argv
        sys.stdout = out
        sys.stderr = err
        status = callback()
    finally:
        sys.argv = saved_argv
        sys.stdout = saved_stdout
        sys.stderr = saved_stderr
    return status, out.getvalue(), err.getvalue()


class TestArtifactScope(unittest.TestCase):
    def test_two_sources_with_same_name_keep_distinct_identity(self):
        with local_tree() as root:
            left = os.path.join(root, "left")
            right = os.path.join(root, "right")
            os.mkdir(left)
            os.mkdir(right)
            left_bin = os.path.join(left, "tool")
            right_bin = os.path.join(right, "tool")
            write_macho(left_bin, magic=MH_MAGIC)
            write_macho(right_bin, magic=MH_MAGIC_64)

            records = [
                artifacts.artifact_record(item)
                for item in artifacts.iter_platform_artifacts(
                    trees=(left, right)
                )
            ]

            self.assertEqual(len(records), 2)
            self.assertEqual(
                sorted(record["path"] for record in records),
                sorted([left_bin, right_bin]),
            )

            by_path = {record["path"]: record for record in records}
            left_record = by_path[left_bin]
            right_record = by_path[right_bin]
            self.assertEqual(left_record["approval"]["kind"], "tree")
            self.assertEqual(left_record["approval"]["path"], left)
            self.assertEqual(right_record["approval"]["path"], right)
            self.assertEqual(
                left_record["approval"]["inode"], os.stat(left).st_ino
            )
            self.assertEqual(
                right_record["approval"]["inode"], os.stat(right).st_ino
            )
            self.assertNotEqual(
                (left_record["device"], left_record["inode"]),
                (right_record["device"], right_record["inode"]),
            )
            self.assertEqual(
                (left_record["device"], left_record["inode"]),
                (
                    os.stat(left_bin).st_dev,
                    os.stat(left_bin).st_ino,
                ),
            )
            self.assertEqual(
                (right_record["device"], right_record["inode"]),
                (
                    os.stat(right_bin).st_dev,
                    os.stat(right_bin).st_ino,
                ),
            )

    def test_approved_alias_is_resolved_with_approved_path_policy(self):
        with local_tree() as root:
            tree = os.path.join(root, "approved")
            outside = os.path.join(root, "outside")
            os.mkdir(tree)
            os.mkdir(outside)
            target = os.path.join(outside, "outside-tool")
            write_macho(target)
            alias = os.path.join(tree, "alias-tool")
            os.symlink(target, alias)

            records = [
                artifacts.artifact_record(item)
                for item in artifacts.iter_platform_artifacts(
                    trees=(tree,)
                )
            ]

            self.assertEqual(len(records), 1)
            record = records[0]
            self.assertEqual(record["path"], alias)
            self.assertTrue(record["is_alias"])
            self.assertEqual(record["resolved_path"], os.path.realpath(target))
            self.assertEqual(
                (record["device"], record["inode"]),
                (os.stat(target).st_dev, os.stat(target).st_ino),
            )
            self.assertEqual(
                record["approval"]["path"], tree
            )
            self.assertEqual(record["approval"]["kind"], "tree")
            with self.assertRaises(artifacts.ArtifactScopeError):
                artifacts.ArtifactScope().approve_file(outside)

    def test_single_file_approval_is_auditable_and_scope_narrow(self):
        with local_tree() as root:
            approved = os.path.join(root, "approved.bin")
            neighbour = os.path.join(root, "neighbour.bin")
            write_macho(approved)
            write_macho(neighbour)

            records = [
                artifacts.artifact_record(item)
                for item in artifacts.iter_platform_artifacts(
                    approved_files=(approved,)
                )
            ]

            self.assertEqual(len(records), 1)
            record = records[0]
            self.assertEqual(record["path"], approved)
            self.assertEqual(record["approval"]["kind"], "file")
            self.assertEqual(record["approval"]["path"], approved)
            self.assertEqual(
                record["approval"]["inode"], os.stat(approved).st_ino
            )

            scope = artifacts.ArtifactScope()
            scope.approve_file(approved)
            with self.assertRaises(artifacts.ArtifactScopeError):
                scope.approve_tree(approved)
            self.assertIsNone(scope.approval_for(neighbour))

    def test_read_error_is_scoped_and_other_inputs_continue(self):
        with local_tree() as root:
            readable = os.path.join(root, "readable")
            broken = os.path.join(root, "broken")
            os.mkdir(readable)
            os.mkdir(broken)
            good = os.path.join(readable, "good")
            write_macho(good)
            unreadable = os.path.join(broken, "unreadable")
            write_macho(unreadable)
            os.chmod(unreadable, 0)

            items = list(
                artifacts.scan_artifacts(trees=(readable, broken))
            )
            errors = [item for item in items if item.kind == "error"]
            artifacts_found = [
                item for item in items if item.kind == "artifact"
            ]

            self.assertEqual(len(errors), 1)
            self.assertEqual(errors[0].path, unreadable)
            self.assertEqual(errors[0].approval.path, broken)
            self.assertIsNotNone(errors[0].error)
            self.assertEqual(
                [item.path for item in artifacts_found], [good]
            )


class TestSharedCliAndLibrary(unittest.TestCase):
    def test_cli_find_and_library_agree_on_identity(self):
        with local_tree() as root:
            left = os.path.join(root, "left")
            right = os.path.join(root, "right")
            os.mkdir(left)
            os.mkdir(right)
            left_bin = os.path.join(left, "tool")
            right_bin = os.path.join(right, "tool")
            write_macho(left_bin)
            write_macho(right_bin)

            status, stdout, stderr = capture_runtime(
                lambda: cli_main.walk_tree(
                    lambda fp, path: print(path, file=fp), (left, right)
                ),
                ["python -mmacholib", "find"],
            )
            cli_paths = sorted(stdout.splitlines())
            library_paths = sorted(
                record["path"]
                for record in map(
                    artifacts.artifact_record,
                    artifacts.iter_platform_artifacts(
                        trees=(left, right)
                    ),
                )
            )
            self.assertEqual(status, 0)
            self.assertEqual(stderr, "")
            self.assertEqual(cli_paths, library_paths)
            self.assertEqual(
                cli_paths, sorted([left_bin, right_bin])
            )

            cli_records = []
            cli_status, _cli_out, cli_err = capture_runtime(
                lambda: cli_main.walk_tree(
                    lambda fp, artifact: cli_records.append(
                        artifacts.artifact_record(artifact)
                    ),
                    (left, right),
                    with_artifact=True,
                ),
                ["python -mmacholib", "find"],
            )
            self.assertEqual(cli_status, 0)
            self.assertEqual(cli_err, "")

            library_by_path = {
                record["path"]: record
                for record in map(
                    artifacts.artifact_record,
                    artifacts.iter_platform_artifacts(
                        trees=(left, right)
                    ),
                )
            }
            for path in cli_paths:
                record = library_by_path[path]
                info = os.stat(path)
                self.assertEqual(
                    (record["device"], record["inode"]),
                    (info.st_dev, info.st_ino),
                )
                self.assertIn(record["approval"]["path"], (left, right))
                self.assertEqual(
                    record["approval"]["inode"],
                    os.stat(record["approval"]["path"]).st_ino,
                )

            cli_by_path = {
                record["path"]: record for record in cli_records
            }
            self.assertEqual(
                sorted(cli_by_path), sorted(library_by_path)
            )
            for path in cli_by_path:
                self.assertEqual(
                    cli_by_path[path], library_by_path[path]
                )

    def test_cli_approved_file_reaches_same_artifact(self):
        with local_tree() as root:
            tree = os.path.join(root, "approved")
            outside = os.path.join(root, "outside")
            os.mkdir(tree)
            os.mkdir(outside)
            target = os.path.join(outside, "outside-tool")
            write_macho(target)
            alias = os.path.join(tree, "alias-tool")
            os.symlink(target, alias)

            status, stdout, stderr = capture_runtime(
                lambda: _cmdline.main(
                    lambda fp, path: print(path, file=fp)
                ),
                ["macho_tool", alias],
            )
            self.assertEqual(status, 0)
            self.assertEqual(stderr, "")
            self.assertEqual(stdout.splitlines(), [alias])

            cli_records = []
            cli_status, _cli_out, cli_err = capture_runtime(
                lambda: _cmdline.main(
                    lambda fp, artifact: cli_records.append(
                        artifacts.artifact_record(artifact)
                    ),
                    with_artifact=True,
                ),
                ["macho_tool", "--approved-file", alias],
            )
            self.assertEqual(cli_status, 0)
            self.assertEqual(cli_err, "")

            library_records = [
                artifacts.artifact_record(item)
                for item in artifacts.iter_platform_artifacts(
                    approved_files=(alias,)
                )
            ]
            self.assertEqual(len(library_records), 1)
            self.assertEqual(library_records[0]["path"], alias)
            self.assertEqual(
                library_records[0]["resolved_path"], os.path.realpath(target)
            )
            alias_info = os.stat(alias)
            self.assertEqual(
                (
                    library_records[0]["device"],
                    library_records[0]["inode"],
                ),
                (alias_info.st_dev, alias_info.st_ino),
            )
            self.assertEqual(
                library_records[0]["approval"]["kind"], "file"
            )
            self.assertEqual(
                library_records[0]["approval"]["path"], alias
            )
            self.assertEqual(
                [record["path"] for record in cli_records], [alias]
            )
            self.assertEqual(cli_records[0], library_records[0])

            status, stdout, stderr = capture_runtime(
                lambda: _cmdline.main(
                    lambda fp, path: print(path, file=fp)
                ),
                ["macho_tool", "--approved-file", alias],
            )
            self.assertEqual(status, 0)
            self.assertEqual(stderr, "")
            self.assertEqual(stdout.splitlines(), [alias])

    def test_cli_read_error_does_not_stop_other_inputs(self):
        with local_tree() as root:
            readable = os.path.join(root, "readable")
            broken = os.path.join(root, "broken")
            os.mkdir(readable)
            os.mkdir(broken)
            good = os.path.join(readable, "good")
            write_macho(good)
            unreadable = os.path.join(broken, "unreadable")
            write_macho(unreadable)
            os.chmod(unreadable, 0)

            status, stdout, stderr = capture_runtime(
                lambda: cli_main.walk_tree(
                    lambda fp, path: print(path, file=fp),
                    (readable, broken),
                ),
                ["python -mmacholib", "find"],
            )
            self.assertEqual(status, 1)
            self.assertEqual(stdout.splitlines(), [good])
            self.assertIn(unreadable, stderr)
            self.assertIn("Permission denied", stderr)

            library_errors = [
                item
                for item in artifacts.scan_artifacts(
                    trees=(readable, broken)
                )
                if item.kind == "error"
            ]
            self.assertEqual(len(library_errors), 1)
            self.assertEqual(library_errors[0].path, unreadable)
            self.assertEqual(library_errors[0].approval.path, broken)

    def test_library_iter_platform_files_uses_boundary(self):
        with local_tree() as root:
            tree = os.path.join(root, "tree")
            os.mkdir(tree)
            good = os.path.join(tree, "good")
            write_macho(good)
            write_not_macho(os.path.join(tree, "text"))

            items = list(util.iter_platform_artifacts(tree))
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0].kind, "artifact")
            self.assertEqual(items[0].path, good)
            self.assertEqual(
                (items[0].identity.device, items[0].identity.inode),
                (os.stat(good).st_dev, os.stat(good).st_ino),
            )
            self.assertEqual(items[0].approval.path, tree)

            self.assertEqual(
                list(util.iter_platform_files(tree)), [good]
            )

            os.symlink(good, os.path.join(tree, "alias"))
            legacy = list(util.iter_platform_files(tree))
            self.assertEqual(legacy, [good])


if __name__ == "__main__":
    unittest.main()
