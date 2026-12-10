# test_pack_audit.py -- Compatibility tests for multi-algorithm pack auditing
# Copyright (C) 2026 The Dulwich contributors
#
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
# Dulwich is dual-licensed under the Apache License, Version 2.0 and the GNU
# General Public License as published by the Free Software Foundation; version 2.0
# or (at your option) any later version. You can redistribute it and/or
# modify it under the terms of either of these two licenses.
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#

"""Git compatibility tests for :mod:`dulwich.pack_audit`.

These exercise the audit against packs and indexes produced by the real git
command line, in particular SHA-256 packs (which git writes as version 2
indexes with 32-byte names and trailer digests).
"""

import os
import shutil
import tempfile

from dulwich.object_format import SHA1, SHA256
from dulwich.pack_audit import (
    PackAlgorithmError,
    audit_directory,
    audit_pack,
    detect_index_object_format,
    open_healthy_pack,
)

from .utils import CompatTestCase, rmtree_ro, run_git_or_fail


class GitPackAuditCompatTests(CompatTestCase):
    """Audit git-produced packs for both object formats."""

    min_git_version = (2, 29, 0)

    def _git(self, args, cwd=None):
        return run_git_or_fail(args, cwd=cwd)

    def _init_repo(self, object_format=None):
        path = tempfile.mkdtemp()
        self.addCleanup(rmtree_ro, path)
        args = ["init", "-q"]
        if object_format is not None:
            args.append(f"--object-format={object_format}")
        args.append(path)
        self._git(args)
        identity = [
            "-c",
            "user.email=audit@example.invalid",
            "-c",
            "user.name=Audit",
        ]
        self._git(
            [
                *identity,
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                "initial",
            ],
            cwd=path,
        )
        for i in range(12):
            with open(os.path.join(path, f"file{i}.txt"), "w") as f:
                f.write(f"contents {i}\n" * 5)
        self._git(["add", "."], cwd=path)
        self._git([*identity, "commit", "-q", "-m", "files"], cwd=path)
        self._git(["gc", "-q"], cwd=path)
        return path

    def _pack_base(self, repo_path):
        pack_dir = os.path.join(repo_path, ".git", "objects", "pack")
        pack_name = next(
            name for name in os.listdir(pack_dir) if name.endswith(".pack")
        )
        return os.path.join(pack_dir, pack_name[: -len(".pack")])

    def test_audit_git_sha1_pack(self):
        repo_path = self._init_repo()
        base = self._pack_base(repo_path)
        self.assertIs(detect_index_object_format(base + ".idx"), SHA1)
        report = audit_pack(base)
        self.assertTrue(report.healthy, report.errors)
        with open_healthy_pack(base) as pack:
            self.assertEqual(len(pack), report.num_objects)

    def test_audit_git_sha256_pack(self):
        repo_path = self._init_repo(object_format="sha256")
        base = self._pack_base(repo_path)
        self.assertIs(detect_index_object_format(base + ".idx"), SHA256)
        report = audit_pack(base)
        self.assertTrue(report.healthy, report.errors)
        self.assertEqual(report.object_format, SHA256)
        with open_healthy_pack(base) as pack:
            self.assertTrue(
                all(len(name) == 64 for name in pack.index)
            )

    def test_sha256_pack_rejected_when_forcing_sha1(self):
        repo_path = self._init_repo(object_format="sha256")
        base = self._pack_base(repo_path)
        report = audit_pack(base, object_format=SHA1)
        self.assertFalse(report.healthy)
        self.assertIsInstance(report.errors[0], PackAlgorithmError)

    def test_mixed_algorithm_directory(self):
        sha1_repo = self._init_repo()
        sha256_repo = self._init_repo(object_format="sha256")
        mixed = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, mixed)
        for source, prefix in (
            (self._pack_base(sha1_repo), "sha1"),
            (self._pack_base(sha256_repo), "sha256"),
        ):
            shutil.copy(source + ".pack", os.path.join(mixed, prefix + ".pack"))
            shutil.copy(source + ".idx", os.path.join(mixed, prefix + ".idx"))

        reports = {r.object_format: r for r in audit_directory(mixed)}
        self.assertTrue(reports[SHA1].healthy)
        self.assertTrue(reports[SHA256].healthy)

    def test_corrupt_pack_does_not_hide_healthy_neighbour(self):
        good_repo = self._init_repo()
        bad_repo = self._init_repo(object_format="sha256")
        mixed = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, mixed)
        good = self._pack_base(good_repo)
        bad = self._pack_base(bad_repo)
        shutil.copy(good + ".pack", os.path.join(mixed, "good.pack"))
        shutil.copy(good + ".idx", os.path.join(mixed, "good.idx"))
        shutil.copy(bad + ".pack", os.path.join(mixed, "bad.pack"))
        shutil.copy(bad + ".idx", os.path.join(mixed, "bad.idx"))
        os.chmod(os.path.join(mixed, "bad.idx"), 0o644)
        with open(os.path.join(mixed, "bad.idx"), "r+b") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.truncate(size - 20)

        reports = {os.path.basename(r.path): r for r in audit_directory(mixed)}
        self.assertTrue(reports["good"].healthy)
        self.assertFalse(reports["bad"].healthy)
