# test_pack_audit.py -- Tests for offline multi-algorithm pack auditing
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

"""Tests for :mod:`dulwich.pack_audit`."""

import os
import shutil
import struct
import tempfile
from hashlib import sha256

from dulwich.object_format import SHA1, SHA256
from dulwich.objects import Blob
from dulwich.pack import (
    PackData,
    write_pack,
    write_pack_index_v2,
)
from dulwich.pack_audit import (
    PackAlgorithmError,
    PackAuditError,
    PackIndexError,
    PackObjectError,
    audit_directory,
    audit_pack,
    detect_index_object_format,
    iter_healthy_packs,
    open_healthy_pack,
    verify_pack,
)

from . import TestCase


def write_sha256_index_v2(path, entries, pack_checksum):
    """Write a *correct* SHA-256 version 2 index.

    Dulwich's generic v2 writer sizes object-name slots for SHA-1 even when
    the entries and checksums are 32 bytes wide, which produces an index that
    cannot be parsed. Build the layout explicitly with 32-byte slots so the
    audit tests have a valid SHA-256 index without invoking git.
    """
    entries = sorted(entries)
    fanout = [0] * 256
    for name, _offset, _crc in entries:
        fanout[name[0]] += 1
    for i in range(1, 256):
        fanout[i] += fanout[i - 1]

    body = bytearray()
    body += b"\377tOc"
    body += struct.pack(">L", 2)
    body += b"".join(struct.pack(">L", value) for value in fanout)
    for name, _offset, _crc in entries:
        assert len(name) == 32
        body += name
    for _name, _offset, crc in entries:
        body += struct.pack(">L", crc)
    large = []
    for _name, offset, _crc in entries:
        if offset < 2**31:
            body += struct.pack(">L", offset)
        else:
            body += struct.pack(">L", 2**31 + len(large))
            large.append(offset)
    for offset in large:
        body += struct.pack(">Q", offset)
    body += pack_checksum
    index_checksum = sha256(bytes(body)).digest()
    with open(path, "wb") as f:
        f.write(bytes(body))
        f.write(index_checksum)


class PackAuditTestMixin:
    """Shared setup that builds a small delta-capable pack."""

    object_format = SHA1

    def make_blobs(self):
        base = Blob.from_string(b"x" * 300)
        rest = [
            Blob.from_string(b"x" * (300 - i) + bytes([65 + i]))
            for i in range(1, 10)
        ]
        return [base, *rest]

    def write_pack_pair(self, base_path, blobs, *, deltify):
        return write_pack(
            base_path, blobs, self.object_format, deltify=deltify
        )

    def copy_pack(self, src, dst):
        shutil.copy(src + ".pack", dst + ".pack")
        shutil.copy(src + ".idx", dst + ".idx")


class Sha1PackAuditTests(TestCase, PackAuditTestMixin):
    object_format = SHA1

    def setUp(self):
        super().setUp()
        self.tempdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tempdir)
        self.base = os.path.join(self.tempdir, "pack")
        self.blobs = self.make_blobs()
        self.write_pack_pair(self.base, self.blobs, deltify=True)

    def test_detect_sha1(self):
        self.assertIs(
            detect_index_object_format(self.base + ".idx"), SHA1
        )

    def test_healthy_pack_passes(self):
        report = audit_pack(self.base)
        self.assertTrue(report.healthy)
        self.assertEqual(report.object_format, SHA1)
        self.assertEqual(report.num_objects, len(self.blobs))
        self.assertEqual(report.errors, [])
        self.assertTrue(report)

    def test_verify_pack_returns_report_when_healthy(self):
        report = verify_pack(self.base)
        self.assertTrue(report.healthy)

    def test_every_object_key_matches_contents(self):
        expected = {blob.id for blob in self.blobs}
        with open_healthy_pack(self.base) as pack:
            self.assertEqual(set(pack.index), expected)

    def test_truncated_index_is_index_error(self):
        broken = os.path.join(self.tempdir, "truncated")
        self.copy_pack(self.base, broken)
        with open(broken + ".idx", "r+b") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.truncate(size - 25)
        report = audit_pack(broken)
        self.assertFalse(report.healthy)
        self.assertIsInstance(report.errors[0], PackIndexError)
        self.assertNotIsInstance(report.errors[0], PackAlgorithmError)

    def test_corrupt_index_checksum_is_index_error(self):
        broken = os.path.join(self.tempdir, "badsum")
        self.copy_pack(self.base, broken)
        with open(broken + ".idx", "r+b") as f:
            data = bytearray(f.read())
            data[len(data) // 2] ^= 0xFF
            f.seek(0)
            f.write(data)
        report = audit_pack(broken)
        self.assertFalse(report.healthy)
        self.assertIsInstance(report.errors[0], PackIndexError)

    def test_verify_raises_first_error(self):
        broken = os.path.join(self.tempdir, "strict")
        self.copy_pack(self.base, broken)
        with open(broken + ".idx", "r+b") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.truncate(size - 10)
        with self.assertRaises(PackIndexError):
            verify_pack(broken)

    def test_corrupt_pack_body_is_index_family_error(self):
        broken = os.path.join(self.tempdir, "badpack")
        self.copy_pack(self.base, broken)
        with open(broken + ".pack", "r+b") as f:
            data = bytearray(f.read())
            data[55] ^= 0x01
            f.seek(0)
            f.write(data)
        report = audit_pack(broken)
        self.assertFalse(report.healthy)
        self.assertTrue(
            all(isinstance(err, PackAuditError) for err in report.errors)
        )

    def test_object_name_mismatch_is_distinct_from_index_error(self):
        broken = os.path.join(self.tempdir, "badobject")
        self.copy_pack(self.base, broken)
        data = PackData(broken + ".pack", object_format=SHA1)
        entries = data.sorted_entries()
        name, offset, crc = entries[0]
        tampered = [(bytes([name[0] ^ 0x01]) + name[1:], offset, crc)]
        tampered += entries[1:]
        with open(broken + ".idx", "wb") as f:
            write_pack_index_v2(f, tampered, data.calculate_checksum())
        data.close()

        report = audit_pack(broken)
        self.assertFalse(report.healthy)
        # The index checksum is valid, so this must not be an index error.
        self.assertNotIsInstance(report.errors[0], PackIndexError)
        self.assertIsInstance(report.errors[0], PackObjectError)
        error = report.errors[0]
        self.assertEqual(error.offset, offset)
        self.assertNotEqual(error.expected, error.got)

    def test_forced_wrong_algorithm_is_algorithm_error(self):
        report = audit_pack(self.base, object_format="sha256")
        self.assertFalse(report.healthy)
        self.assertIsInstance(report.errors[0], PackAlgorithmError)

    def test_directory_isolates_broken_from_healthy(self):
        good = os.path.join(self.tempdir, "good")
        bad = os.path.join(self.tempdir, "bad")
        self.copy_pack(self.base, good)
        self.copy_pack(self.base, bad)
        with open(bad + ".idx", "r+b") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.truncate(size - 12)

        reports = {
            os.path.basename(r.path): r for r in audit_directory(self.tempdir)
        }
        self.assertTrue(reports["good"].healthy)
        self.assertFalse(reports["bad"].healthy)
        self.assertIsInstance(reports["bad"].errors[0], PackIndexError)

    def test_iter_healthy_packs_skips_broken(self):
        good = os.path.join(self.tempdir, "good")
        bad = os.path.join(self.tempdir, "bad")
        self.copy_pack(self.base, good)
        self.copy_pack(self.base, bad)
        with open(bad + ".idx", "r+b") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.truncate(size - 12)

        seen = []
        for report, pack in iter_healthy_packs(self.tempdir):
            seen.append(os.path.basename(report.path))
            self.assertEqual(len(pack), len(self.blobs))
            pack.close()
        self.assertIn("good", seen)
        self.assertNotIn("bad", seen)

    def test_hostile_fanout_count_is_index_error(self):
        broken = os.path.join(self.tempdir, "hostile")
        self.copy_pack(self.base, broken)
        with open(broken + ".idx", "r+b") as f:
            raw = bytearray(f.read())
            struct.pack_into(">L", raw, 8 + 255 * 4, 99)
            f.seek(0)
            f.write(raw)
        report = audit_pack(broken)
        self.assertFalse(report.healthy)
        self.assertIsInstance(report.errors[0], PackIndexError)

    def test_missing_index_is_reported_not_raised(self):
        isolated = tempfile.mkdtemp(dir=self.tempdir)
        orphan = os.path.join(isolated, "orphan")
        shutil.copy(self.base + ".pack", orphan + ".pack")
        # No matching .idx: audit_directory simply finds no complete pair.
        self.assertEqual(audit_directory(isolated), [])
        report = audit_pack(orphan)
        self.assertFalse(report.healthy)
        self.assertIsInstance(report.errors[0], PackIndexError)


class Sha256PackAuditTests(TestCase, PackAuditTestMixin):
    object_format = SHA256

    def setUp(self):
        super().setUp()
        self.tempdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tempdir)
        self.base = os.path.join(self.tempdir, "pack256")
        self.blobs = [
            Blob.from_string(f"sha256 object {i}\n".encode() * 4)
            for i in range(7)
        ]
        # Write the pack data with Dulwich, then replace the index with a
        # geometrically correct SHA-256 v2 index.
        data_sum, _ = write_pack(
            self.base, self.blobs, SHA256, deltify=False
        )
        data = PackData(self.base + ".pack", object_format=SHA256)
        entries = data.sorted_entries()
        data.close()
        write_sha256_index_v2(self.base + ".idx", entries, data_sum)

    def test_detect_sha256_from_geometry(self):
        self.assertIs(
            detect_index_object_format(self.base + ".idx"), SHA256
        )

    def test_healthy_sha256_pack_passes(self):
        report = audit_pack(self.base)
        self.assertTrue(report.healthy, report.errors)
        self.assertEqual(report.object_format, SHA256)
        self.assertEqual(report.num_objects, len(self.blobs))

    def test_sha256_object_keys_attested_under_sha256(self):
        expected = {blob.get_id(SHA256) for blob in self.blobs}
        with open_healthy_pack(self.base) as pack:
            self.assertEqual(set(pack.index), expected)

    def test_sha256_index_rejected_when_forced_sha1(self):
        report = audit_pack(self.base, object_format=SHA1)
        self.assertFalse(report.healthy)
        self.assertIsInstance(report.errors[0], PackAlgorithmError)

    def test_truncated_sha256_index_detected(self):
        broken = os.path.join(self.tempdir, "trunc256")
        self.copy_pack(self.base, broken)
        with open(broken + ".idx", "r+b") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.truncate(size - 40)
        report = audit_pack(broken)
        self.assertFalse(report.healthy)
        self.assertIsInstance(report.errors[0], PackIndexError)

    def test_mixed_algorithms_are_separately_audited(self):
        # Add a healthy SHA-1 pack alongside the SHA-256 one.
        sha1_base = os.path.join(self.tempdir, "pack1")
        write_pack(
            sha1_base,
            [Blob.from_string(b"one"), Blob.from_string(b"two")],
            SHA1,
            deltify=False,
        )
        reports = {
            r.object_format: r for r in audit_directory(self.tempdir)
        }
        self.assertTrue(reports[SHA1].healthy)
        self.assertTrue(reports[SHA256].healthy)
