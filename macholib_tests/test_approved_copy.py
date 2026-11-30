import json
import os
import shutil
import tempfile
import unittest

from macholib import approved_copy
from macholib.approved_copy import (
    ApprovalMissing,
    DestinationMismatch,
    approve,
    execute,
    preview,
)


class ApprovedCopyTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="approved-copy-")
        self.addCleanup(shutil.rmtree, self.tmpdir, True)
        self.srcdir = os.path.join(self.tmpdir, "sources")
        os.makedirs(self.srcdir)
        self.dest = os.path.join(self.tmpdir, "App.app", "Contents", "Frameworks")
        self.approval_path = os.path.join(self.tmpdir, "approval.json")

    def make_lib(self, name, content):
        path = os.path.join(self.srcdir, name)
        with open(path, "wb") as fp:
            fp.write(content)
        return path

    def approve_job(self, sources):
        manifest = preview(sources, self.dest)
        approve(manifest, self.approval_path)
        return manifest


class TestPreviewAndApprove(ApprovedCopyTestCase):
    def test_manifest_binds_sources_content_and_dest(self):
        lib = self.make_lib("libalpha.dylib", b"alpha-v1")
        manifest = preview([lib], self.dest)

        self.assertEqual(manifest["dest"], os.path.abspath(self.dest))
        self.assertEqual(len(manifest["entries"]), 1)
        entry = manifest["entries"][0]
        self.assertEqual(entry["source"], os.path.abspath(lib))
        self.assertEqual(
            entry["target"],
            os.path.join(os.path.abspath(self.dest), "libalpha.dylib"),
        )
        self.assertEqual(len(entry["sha256"]), 64)
        self.assertEqual(entry["size"], len(b"alpha-v1"))

    def test_approval_records_manifest(self):
        lib = self.make_lib("libalpha.dylib", b"alpha-v1")
        manifest = self.approve_job([lib])

        with open(self.approval_path) as fp:
            record = json.load(fp)
        self.assertTrue(record["approved"])
        self.assertEqual(record["dest"], manifest["dest"])
        self.assertEqual(record["entries"], manifest["entries"])

    def test_duplicate_targets_rejected(self):
        other = os.path.join(self.tmpdir, "other")
        os.makedirs(other)
        lib1 = self.make_lib("libsame.dylib", b"one")
        lib2 = os.path.join(other, "libsame.dylib")
        with open(lib2, "wb") as fp:
            fp.write(b"two")
        self.assertRaises(ValueError, preview, [lib1, lib2], self.dest)


class TestExecute(ApprovedCopyTestCase):
    def test_unchanged_manifest_releases_artifact(self):
        lib1 = self.make_lib("libalpha.dylib", b"alpha-v1")
        lib2 = self.make_lib("libbeta.dylib", b"beta-v1")
        self.approve_job([lib1, lib2])

        result = execute(self.approval_path)

        self.assertTrue(result.released)
        self.assertEqual(result.changed, [])
        self.assertEqual(result.missing, [])
        for name, content in [
            ("libalpha.dylib", b"alpha-v1"),
            ("libbeta.dylib", b"beta-v1"),
        ]:
            with open(os.path.join(self.dest, name), "rb") as fp:
                self.assertEqual(fp.read(), content)
        # Candidate directory was consumed by the release.
        self.assertFalse(os.path.exists(result.candidate_dir))

    def test_execute_without_approval_refused(self):
        self.assertRaises(ApprovalMissing, execute, self.approval_path)

    def test_destination_mismatch_refused(self):
        lib = self.make_lib("libalpha.dylib", b"alpha-v1")
        self.approve_job([lib])
        other_dest = os.path.join(self.tmpdir, "Elsewhere.app")
        self.assertRaises(
            DestinationMismatch, execute, self.approval_path, dest=other_dest
        )


class TestChangedSource(ApprovedCopyTestCase):
    def test_changed_source_stops_before_release(self):
        lib1 = self.make_lib("libalpha.dylib", b"alpha-v1")
        lib2 = self.make_lib("libbeta.dylib", b"beta-v1")
        self.approve_job([lib1, lib2])

        # First release: the approved application goes live.
        first = execute(self.approval_path)
        self.assertTrue(first.released)

        # A source is legitimately updated after approval.
        with open(lib2, "wb") as fp:
            fp.write(b"beta-v2")

        result = execute(self.approval_path)

        # The job stops before release and asks for re-review.
        self.assertFalse(result.released)
        self.assertEqual(result.changed, [os.path.abspath(lib2)])
        self.assertEqual(result.missing, [])

        # The previously approved application is still usable.
        with open(os.path.join(self.dest, "libbeta.dylib"), "rb") as fp:
            self.assertEqual(fp.read(), b"beta-v1")

        # The candidate work started so far is kept for inspection.
        self.assertTrue(os.path.isdir(result.candidate_dir))
        with open(
            os.path.join(result.candidate_dir, "libalpha.dylib"), "rb"
        ) as fp:
            self.assertEqual(fp.read(), b"alpha-v1")
        self.assertFalse(
            os.path.exists(os.path.join(result.candidate_dir, "libbeta.dylib"))
        )
        with open(
            os.path.join(result.candidate_dir, approved_copy.REPORT_NAME)
        ) as fp:
            report = json.load(fp)
        self.assertEqual(report["status"], "needs-reapproval")
        self.assertEqual(report["changed"], [os.path.abspath(lib2)])

    def test_missing_source_stops_before_release(self):
        lib = self.make_lib("libalpha.dylib", b"alpha-v1")
        self.approve_job([lib])
        os.unlink(lib)

        result = execute(self.approval_path)

        self.assertFalse(result.released)
        self.assertEqual(result.missing, [os.path.abspath(lib)])
        self.assertFalse(os.path.exists(self.dest))

    def test_changed_source_can_be_reapproved(self):
        lib = self.make_lib("libalpha.dylib", b"alpha-v1")
        self.approve_job([lib])
        self.assertTrue(execute(self.approval_path).released)

        # Source updated after approval: job stops, then gets re-reviewed.
        with open(lib, "wb") as fp:
            fp.write(b"alpha-v2")
        stopped = execute(self.approval_path)
        self.assertFalse(stopped.released)

        manifest = preview([lib], self.dest)
        approve(manifest, self.approval_path)
        result = execute(self.approval_path)

        self.assertTrue(result.released)
        with open(os.path.join(self.dest, "libalpha.dylib"), "rb") as fp:
            self.assertEqual(fp.read(), b"alpha-v2")


if __name__ == "__main__":
    unittest.main()
