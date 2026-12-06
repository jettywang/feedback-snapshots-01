#!/usr/bin/python
# -*- coding: utf-8 -*-
"""Evidence descriptor tests.

These exercises cover the forensic read entry point added to Registry.Registry:
  * a local path and a segmented, forward-only stream must yield the same hive,
  * the material hashes and the parsed header must describe the same bytes,
  * hives sharing an internal name but differing in content stay distinct,
  * read counts come from the stream itself, and
  * incomplete, unknown-type and confirmed acquisitions are disjoint states.

The hive bytes are committed fixtures under tests/reg_samples/evidence; the
fixed hashes below pin their contents. The tests neither construct nor modify
the fixture files.
"""
from __future__ import print_function
from __future__ import unicode_literals

import hashlib
import io
import os
import unittest

from Registry import Registry
from Registry.RegistryParse import ParseException

FIXTURE_DIR = os.path.join(os.path.dirname(__file__), "reg_samples", "evidence")

FIXTURE_SHA256 = {
    "case-A-system.hive":
        "b3759aa0cca003c6fd223a500111280b01a241efd11833ed74e7d5d673bb7fe5",
    "case-B-system-same-name.hive":
        "1e62549aea658328c8036cca439ab1dbe243b60e7f46426ae1447a8a74e331ca",
    "unknown-name.hive":
        "8c07023d99090b354194b319264762a3107e2e5d0614f03368de64e8ca5db11e",
    "truncated.hive":
        "d29092a4aa189c0b5987cb3c12e73836402b57d236e6a637537e9de6a6330a00",
    "garbage.bin":
        "3e24edc41c473a1cc1a811961a390d4841f89ea370634171e8454a92f27e0c3f",
}

INTERNAL_NAME = "\\??\\C:\\config\\SYSTEM"
CHUNK_SIZE = 777  # deliberately not aligned to the 0x1000 read chunk size


def fixture_path(name):
    return os.path.join(FIXTURE_DIR, name)


def fixture_bytes(name):
    with open(fixture_path(name), "rb") as f:
        data = f.read()
    assert hashlib.sha256(data).hexdigest() == FIXTURE_SHA256[name]
    return data


class ForwardOnlyStream(object):
    """
    A strictly forward-only, non-seekable stream. It exposes only read(),
    so any attempt to seek/tell would fail, and it records every read call.
    Data is handed back in fixed-size segments to emulate a pipe upload.
    """
    def __init__(self, data, segment_size=CHUNK_SIZE):
        self._buf = data
        self._pos = 0
        self._segment_size = segment_size
        self.read_calls = 0
        self.read_sizes = []

    def read(self, size=-1):
        self.read_calls += 1
        if size is None or size < 0:
            size = len(self._buf) - self._pos
        self.read_sizes.append(size)
        remaining = len(self._buf) - self._pos
        take = min(size, self._segment_size, remaining)
        chunk = self._buf[self._pos:self._pos + take]
        self._pos += take
        return chunk

    def seek(self, *args):
        raise AssertionError("forward-only stream must never be seeked")

    def tell(self):
        raise AssertionError("forward-only stream must never be seeked")


class EvidenceTestBase(unittest.TestCase):
    def assertHashMatchesFixture(self, descriptor, name):
        data = fixture_bytes(name)
        self.assertEqual(descriptor.sha256(), hashlib.sha256(data).hexdigest())
        self.assertEqual(descriptor.md5(), hashlib.md5(data).hexdigest())
        self.assertEqual(descriptor.sha1(), hashlib.sha1(data).hexdigest())
        self.assertEqual(descriptor.size(), len(data))

    def assertHeaderMatchesBytes(self, descriptor, name):
        # Independently re-parse the header straight from the on-disk bytes
        # and require the descriptor's header to match field by field.
        data = fixture_bytes(name)
        header = descriptor.header()
        self.assertIsNotNone(header)
        self.assertEqual(header["signature"], 0x66676572)
        self.assertEqual(header["signature"],
                         int.from_bytes(data[0:4], "little"))
        self.assertEqual(header["major_version"],
                         int.from_bytes(data[0x14:0x18], "little"))
        self.assertEqual(header["minor_version"],
                         int.from_bytes(data[0x18:0x1C], "little"))
        self.assertEqual(header["hive_sequence1"],
                         int.from_bytes(data[0x4:0x8], "little"))
        self.assertEqual(header["hive_sequence2"],
                         int.from_bytes(data[0x8:0xC], "little"))
        self.assertEqual(header["hbins_size"],
                         int.from_bytes(data[0x28:0x2C], "little"))
        self.assertEqual(header["hive_flags"],
                         int.from_bytes(data[0x90:0x94], "little"))
        self.assertEqual(header["checksum"],
                         int.from_bytes(data[0x1FC:0x200], "little"))
        self.assertEqual(header["hive_name"],
                         data[0x30:0x70].decode("utf-16le").rstrip("\x00"))


class TestPathAndStreamEquivalence(EvidenceTestBase):
    def test_path_and_forward_stream_produce_same_hive(self):
        name = "case-A-system.hive"
        path_reg = Registry.Registry(fixture_path(name), evidence_label="case")

        stream = ForwardOnlyStream(fixture_bytes(name))
        stream_reg = Registry.Registry(stream, evidence_label="case")

        self.assertEqual(path_reg.hive_name(), stream_reg.hive_name())
        self.assertEqual(path_reg.hive_type(), stream_reg.hive_type())
        self.assertEqual(
            path_reg.root().path(), stream_reg.root().path())
        self.assertEqual(
            path_reg.root().subkeys_number(),
            stream_reg.root().subkeys_number())

        path_ev = path_reg.evidence()
        stream_ev = stream_reg.evidence()
        self.assertEqual(path_ev.sha256(), stream_ev.sha256())
        self.assertEqual(path_ev.header(), stream_ev.header())
        self.assertHashMatchesFixture(stream_ev, name)
        self.assertHeaderMatchesBytes(stream_ev, name)

    def test_standard_file_object_still_accepted(self):
        name = "case-A-system.hive"
        with open(fixture_path(name), "rb") as f:
            reg = Registry.Registry(f)
        self.assertHashMatchesFixture(reg.evidence(), name)
        self.assertEqual(reg.hive_type(), Registry.HiveType.SYSTEM)

    def test_bytesio_still_accepted(self):
        name = "case-A-system.hive"
        reg = Registry.Registry(io.BytesIO(fixture_bytes(name)))
        self.assertHashMatchesFixture(reg.evidence(), name)


class TestStreamReadCounts(EvidenceTestBase):
    def test_read_count_reflects_segmented_forward_stream(self):
        name = "case-A-system.hive"
        data = fixture_bytes(name)
        stream = ForwardOnlyStream(data)
        reg = Registry.Registry(stream)

        descriptor = reg.evidence()
        # The descriptor count must equal the calls the stream actually saw.
        self.assertEqual(descriptor.read_count(), stream.read_calls)
        self.assertGreater(stream.read_calls, 1)
        # Independently derive the expected count from pure segmentation:
        # the hive spans ceil(size / 777) non-empty segments, then one final
        # read returns b"" to signal EOF.
        non_empty_segments = -(-len(data) // CHUNK_SIZE)
        expected_calls = non_empty_segments + 1
        self.assertEqual(descriptor.read_count(), expected_calls)
        # Reconstruct the consumed length independently from the segments.
        self.assertEqual(descriptor.size(),
                         sum(len(data[i:i + CHUNK_SIZE])
                             for i in range(0, len(data), CHUNK_SIZE)))
        # Nothing left unread in the source.
        self.assertEqual(stream.read(), b"")

    def test_path_opens_use_chunked_reads(self):
        name = "case-A-system.hive"
        reg = Registry.Registry(fixture_path(name))
        self.assertEqual(reg.evidence().read_count(), 3)
        self.assertHashMatchesFixture(reg.evidence(), name)


class TestHashAndHeaderShareSameBytes(EvidenceTestBase):
    def test_hash_covers_exactly_buffer_that_header_was_parsed_from(self):
        name = "case-A-system.hive"
        data = fixture_bytes(name)
        stream = ForwardOnlyStream(data)
        reg = Registry.Registry(stream, evidence_label="ev")
        descriptor = reg.evidence()

        # Hash is over the bytes the stream actually handed over.
        consumed = data  # the stream is fully drained by the constructor
        self.assertEqual(descriptor.sha256(),
                         hashlib.sha256(consumed).hexdigest())
        self.assertHeaderMatchesBytes(descriptor, name)
        # The header dict must be derived from the same buffer, not the file.
        self.assertEqual(descriptor.header()["hive_name"], reg.hive_name())

    def test_same_internal_name_but_different_content_stays_distinct(self):
        name_a = "case-A-system.hive"
        name_b = "case-B-system-same-name.hive"
        reg_a = Registry.Registry(fixture_path(name_a))
        reg_b = Registry.Registry(fixture_path(name_b))

        # Internal name and derived type are intentionally identical...
        self.assertEqual(reg_a.hive_name(), INTERNAL_NAME)
        self.assertEqual(reg_a.hive_name(), reg_b.hive_name())
        self.assertEqual(reg_a.hive_type(), reg_b.hive_type())
        self.assertEqual(reg_a.hive_type(), Registry.HiveType.SYSTEM)

        # ...but the material hashes (and thus evidence identity) differ.
        self.assertNotEqual(reg_a.evidence().sha256(),
                            reg_b.evidence().sha256())
        self.assertNotEqual(reg_a.evidence().md5(),
                            reg_b.evidence().md5())
        self.assertHashMatchesFixture(reg_a.evidence(), name_a)
        self.assertHashMatchesFixture(reg_b.evidence(), name_b)
        # Collection labels can disambiguate same-name evidence.
        relabeled_b = Registry.Registry(
            fixture_path(name_b), evidence_label="case-B")
        self.assertEqual(relabeled_b.evidence().label(), "case-B")
        self.assertEqual(relabeled_b.hive_name(), INTERNAL_NAME)


class TestDisjointReadStates(EvidenceTestBase):
    def test_confirmed_state(self):
        reg = Registry.Registry(fixture_path("case-A-system.hive"),
                                evidence_label="confirmed")
        descriptor = reg.evidence()
        self.assertEqual(descriptor.state(), Registry.ReadState.CONFIRMED)
        self.assertTrue(descriptor.is_confirmed())
        self.assertTrue(descriptor.is_complete())
        self.assertEqual(reg.hive_type(), Registry.HiveType.SYSTEM)

    def test_unknown_type_state(self):
        reg = Registry.Registry(fixture_path("unknown-name.hive"))
        descriptor = reg.evidence()
        self.assertEqual(descriptor.state(),
                         Registry.ReadState.UNKNOWN_TYPE)
        self.assertFalse(descriptor.is_confirmed())
        self.assertTrue(descriptor.is_complete())
        self.assertEqual(reg.hive_type(), Registry.HiveType.UNKNOWN)
        self.assertHashMatchesFixture(descriptor, "unknown-name.hive")

    def test_incomplete_state_for_truncated_hive(self):
        reg = Registry.Registry(fixture_path("truncated.hive"))
        descriptor = reg.evidence()
        self.assertEqual(descriptor.state(), Registry.ReadState.INCOMPLETE)
        self.assertFalse(descriptor.is_confirmed())
        self.assertFalse(descriptor.is_complete())
        # Header still parsed from the bytes that were read.
        self.assertHeaderMatchesBytes(descriptor, "truncated.hive")
        self.assertHashMatchesFixture(descriptor, "truncated.hive")
        self.assertLess(
            descriptor.size(),
            descriptor.header()["hbins_size"] + 0x1000)

    def test_unparseable_input_raises_and_keeps_incomplete_evidence(self):
        name = "garbage.bin"
        data = fixture_bytes(name)
        stream = ForwardOnlyStream(data)

        with self.assertRaises(ParseException):
            Registry.Registry(stream, evidence_label="broken")

        # The source was fully consumed before the header was rejected.
        self.assertEqual(stream.read(), b"")

        # Build the descriptor the same way the constructor does and confirm
        # it records the failure as INCOMPLETE with the read bytes hashed.
        descriptor = Registry.Registry._load_evidence(
            ForwardOnlyStream(data), "broken")
        self.assertEqual(descriptor.state(), Registry.ReadState.INCOMPLETE)
        self.assertIsNone(descriptor.header())
        self.assertEqual(descriptor.sha256(),
                         hashlib.sha256(data).hexdigest())
        self.assertEqual(descriptor.label(), "broken")

    def test_three_states_are_distinct(self):
        states = {
            Registry.Registry(fixture_path("truncated.hive")).evidence().state(),
            Registry.Registry(fixture_path("unknown-name.hive")).evidence().state(),
            Registry.Registry(fixture_path("case-A-system.hive")).evidence().state(),
        }
        self.assertEqual(states, {
            Registry.ReadState.INCOMPLETE,
            Registry.ReadState.UNKNOWN_TYPE,
            Registry.ReadState.CONFIRMED,
        })


class TestLegacyBehavior(unittest.TestCase):
    def test_positional_path_call_unchanged(self):
        reg = Registry.Registry(fixture_path("case-A-system.hive"))
        self.assertEqual(reg.hive_name(), INTERNAL_NAME)
        self.assertEqual(reg.hive_type(), Registry.HiveType.SYSTEM)
        self.assertEqual(reg.evidence().label(),
                         fixture_path("case-A-system.hive"))

    def test_repr_format_unchanged(self):
        reg = Registry.Registry(fixture_path("case-A-system.hive"))
        self.assertEqual(
            repr(reg),
            'Registry(hive_name="{0}", hive_type="{1}")'.format(
                reg.hive_name(), reg.hive_type()))

    def test_issue22_still_parses(self):
        path = os.path.join(os.path.dirname(__file__),
                            "reg_samples", "issue22.hive")
        reg = Registry.Registry(path)
        self.assertEqual(
            reg.root().value("TimeZoneKeyName").value(),
            u"W. Europe Standard Time")


if __name__ == "__main__":
    unittest.main(verbosity=2)
