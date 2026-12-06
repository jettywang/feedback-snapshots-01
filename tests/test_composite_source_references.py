#!/usr/bin/python
# -*- coding: utf-8 -*-
"""Acceptance tests for AppData composite field-level source references.

The canonical local sample is the normal two-layer composite built by
``tests/composite_fixture.py`` and committed as
``testing/reg_samples/appdata_composite/two_layer_composite.bin`` plus a minimal
``acceptance-settings.hive``.  It arranges:

* outer and inner layers each containing an item named ``Name`` (two
  independent source locations, disambiguated by full hierarchy path);
* adjacent record lengths that produce ordinary 8-byte alignment padding at
  both layers;
* a nested ``Profile`` composite (type 0x00D) with string/boolean/int32/
  string-array children.

The tests verify that:

* the historical dictionary API (``ParseAppDataCompositeStream`` and
  ``Registry.Value.value()``) keeps its existing representation;
* optional structured references preserve full hierarchy, original type
  codes, sibling order and exact root-relative value byte intervals;
* alignment padding is reported separately and never included in a leaf value
  range;
* when content is not authorized/expanded, a fresh walk of the original input
  still reports whether the cited range is actually located;
* allowed sub-items are re-acquired from the original input;
* missing identities are distinguished from truncated/unparseable bytes,
  including adversarial padding and length corruption.
"""
import io
import json
import os
import struct
import subprocess
import sys
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

from Registry import Registry
from Registry import SettingsParse as SP
import composite_fixture as fixture

STREAM_PATH = fixture.committed_stream_path()
HIVE_PATH = fixture.committed_hive_path()
SAMPLE = fixture.build_two_layer_sample()
STREAM = SAMPLE["stream"]
RAW_VALUE = SAMPLE["raw_value"]
LAYOUT = SAMPLE["layout"]

OUTER_NAME_PATH = ("Name",)
INNER_NAME_PATH = ("Profile", "Name")
ALLOWED_PATHS = [OUTER_NAME_PATH, INNER_NAME_PATH]

# Canonical root-absolute spans (verified against the deterministic builder).
# path -> (record_start, record_end, value_start, value_end, padding or None)
CANONICAL = {
    ("AppName",):              (0x0000, 0x002A, 0x001C, 0x002A, (0x002A, 0x0030)),
    ("LaunchCount",):          (0x0030, 0x0058, 0x0054, 0x0058, None),
    ("Name",):                 (0x0058, 0x0086, 0x006E, 0x0086, (0x0086, 0x0088)),
    ("Profile",):              (0x0088, 0x0140, 0x00A4, 0x0140, None),
    ("Profile", "Name"):       (0x00A4, 0x00D2, 0x00BA, 0x00D2, (0x00D2, 0x00D4)),
    ("Profile", "Enabled"):    (0x00D4, 0x00F1, 0x00F0, 0x00F1, (0x00F1, 0x00F4)),
    ("Profile", "Threshold"):  (0x00F4, 0x0118, 0x0114, 0x0118, (0x0118, 0x011C)),
    ("Profile", "Tags"):       (0x011C, 0x0140, 0x0132, 0x0140, None),
    ("SchemaVersion",):        (0x0140, 0x016A, 0x0168, 0x016A, None),
}
CANONICAL_PADDING = [(0x2A, 0x30), (0x86, 0x88), (0xD2, 0xD4),
                    (0xF1, 0xF4), (0x118, 0x11C)]

LEAF_PAYLOADS = {
    ("AppName",): fixture.utf16(fixture.APP_NAME),
    ("LaunchCount",): struct.pack("<I", 3),
    ("Name",): fixture.utf16(fixture.OUTER_STRING),
    ("Profile", "Name"): fixture.utf16(fixture.INNER_STRING),
    ("Profile", "Enabled"): b"\x01",
    ("Profile", "Threshold"): struct.pack("<i", -7),
    ("Profile", "Tags"): fixture.string_array(["a", "bb"]),
    ("SchemaVersion",): struct.pack("<H", 12),
}


def open_committed_hive():
    with open(HIVE_PATH, "rb") as handle:
        return Registry.Registry(io.BytesIO(handle.read()))


def settings_value(registry):
    values = {value.name(): value for value in registry.root().values()}
    return values[fixture.SETTINGS_VALUE_NAME]


class TestFixtureConsistency(unittest.TestCase):
    def test_committed_stream_matches_builder(self):
        with open(STREAM_PATH, "rb") as handle:
            self.assertEqual(handle.read(), STREAM)

    def test_committed_hive_matches_builder(self):
        with open(HIVE_PATH, "rb") as handle:
            committed = handle.read()
        self.assertEqual(committed, fixture.build_acceptance_hive(RAW_VALUE))

    def test_canonical_offsets(self):
        self.assertEqual(len(STREAM), 0x16A)
        for path, (rec_start, rec_end, val_start, val_end, padding) in CANONICAL.items():
            item = LAYOUT[path]
            self.assertEqual((item["record_start"], item["record_end"]),
                             (rec_start, rec_end), path)
            self.assertEqual((item["value_start"], item["value_end"]),
                             (val_start, val_end), path)
            if padding is not None:
                self.assertEqual((item["padding_start"], item["padding_end"]),
                                 padding, path)
        self.assertEqual(SAMPLE["padding_ranges"], CANONICAL_PADDING)

    def test_committed_hive_opens(self):
        value = settings_value(open_committed_hive())
        self.assertEqual(value.name(), fixture.SETTINGS_VALUE_NAME)
        self.assertEqual(value.value_type(), fixture.REG_COMPOSITE_VALUE)


class TestLegacyDictionaryUnchanged(unittest.TestCase):
    def test_stream_parser_returns_expected_nested_dict(self):
        self.assertEqual(SP.ParseAppDataCompositeStream(STREAM),
                         SAMPLE["expected_dict"])
        with open(STREAM_PATH, "rb") as handle:
            self.assertEqual(SP.ParseAppDataCompositeStream(handle.read()),
                             SAMPLE["expected_dict"])

    def test_built_hive_value_uses_legacy_dictionary(self):
        registry = Registry.Registry(
            io.BytesIO(fixture.build_acceptance_hive(RAW_VALUE)))
        value = settings_value(registry)
        self.assertEqual(value.value_type(), fixture.REG_COMPOSITE_VALUE)
        self.assertEqual(value.value(), SAMPLE["expected_dict"])

    def test_committed_hive_legacy_value(self):
        value = settings_value(open_committed_hive())
        self.assertEqual(value.value(), SAMPLE["expected_dict"])
        self.assertEqual(value.timestamp().year, 2026)


class TestStructuredReferences(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = SP.ParseAppDataCompositeStreamWithReferences(STREAM)
        cls.refs = cls.report.all_references()
        cls.by_path = {ref.path: ref for ref in cls.refs}

    def test_report_is_complete_and_ordered(self):
        self.assertTrue(self.report.complete)
        self.assertEqual([entry.name for entry in self.report.entries],
                         ["AppName", "LaunchCount", "Name", "Profile",
                          "SchemaVersion"])
        self.assertEqual([ref.path for ref in self.refs], [
            ("AppName",), ("LaunchCount",), ("Name",), ("Profile",),
            ("Profile", "Name"), ("Profile", "Enabled"),
            ("Profile", "Threshold"), ("Profile", "Tags"),
            ("SchemaVersion",)])
        self.assertEqual([ref.path for ref in self.report.references],
                         [ref.path for ref in self.refs])
        self.assertIs(self.report.items, self.report.entries)

    def test_hierarchy_order_and_original_types(self):
        outer_name = self.by_path[OUTER_NAME_PATH]
        inner_name = self.by_path[INNER_NAME_PATH]
        self.assertEqual(outer_name.depth, 0)
        self.assertEqual(outer_name.index, 2)
        self.assertEqual(outer_name.path_indices, (2,))
        self.assertEqual(outer_name.item_type, SP.RegUnicodeString)
        self.assertEqual(outer_name.type_name, "RegUnicodeString")
        self.assertTrue(outer_name.type_known)
        self.assertEqual(inner_name.depth, 1)
        self.assertEqual(inner_name.index, 0)
        self.assertEqual(inner_name.path_indices, (3, 0))
        self.assertEqual(inner_name.parent_path, ("Profile",))
        self.assertEqual(inner_name.item_type, SP.RegUnicodeString)
        profile = self.by_path[("Profile",)]
        self.assertTrue(profile.is_composite)
        self.assertEqual(profile.item_type, SP.RegCompositeValue)
        self.assertEqual([child.name for child in profile.children],
                         ["Name", "Enabled", "Threshold", "Tags"])
        # The assembled nested mapping matches the historical dictionary.
        self.assertEqual(profile.value, SAMPLE["expected_dict"]["Profile"])

    def test_same_name_has_two_independent_locations(self):
        same = self.report.find(name="Name")
        self.assertEqual(len(same), 2)
        self.assertEqual({ref.path for ref in same},
                         {OUTER_NAME_PATH, INNER_NAME_PATH})
        outer = self.report.locate(OUTER_NAME_PATH)
        inner = self.report.locate(INNER_NAME_PATH)
        self.assertEqual((outer.value_range.start, outer.value_range.end),
                         (0x6E, 0x86))
        self.assertEqual((inner.value_range.start, inner.value_range.end),
                         (0xBA, 0xD2))
        self.assertNotEqual(outer.value_range, inner.value_range)
        self.assertEqual(outer.value_range.read(STREAM),
                         fixture.utf16(fixture.OUTER_STRING))
        self.assertEqual(inner.value_range.read(STREAM),
                         fixture.utf16(fixture.INNER_STRING))
        # Convenience attributes agree with the range object.
        self.assertEqual((outer.start, outer.end), (0x6E, 0x86))
        self.assertIs(outer.range, outer.value_range)
        # Path filter disambiguates the duplicate identity.
        self.assertEqual(
            [ref.path for ref in self.report.find(path=INNER_NAME_PATH)],
            [INNER_NAME_PATH])

    def test_ranges_match_independent_builder_layout(self):
        for ref in self.refs:
            item = LAYOUT[ref.path]
            self.assertEqual((ref.value_range.start, ref.value_range.end),
                             (item["value_start"], item["value_end"]), ref.path)
            self.assertEqual((ref.record_range.start, ref.record_range.end),
                             (item["record_start"], item["record_end"]), ref.path)
            self.assertEqual((ref.header_range.start, ref.header_range.end),
                             (item["header_start"], item["header_end"]), ref.path)
            self.assertEqual((ref.name_range.start, ref.name_range.end),
                             (item["name_chars_start"], item["name_chars_end"]),
                             ref.path)

    def test_leaf_value_ranges_slice_exact_payloads(self):
        for ref in self.refs:
            if ref.is_composite:
                continue
            payload = ref.value_range.read(STREAM)
            self.assertEqual(payload, LEAF_PAYLOADS[ref.path], ref.path)
            self.assertEqual(ref.read_value_bytes(STREAM), payload)
        tags = self.by_path[("Profile", "Tags")]
        self.assertEqual(SP.ReadUnicodeStringArray(tags.value_range.read(STREAM)),
                         ["a", "bb"])
        self.assertEqual(self.by_path[("Profile", "Enabled")].value, True)
        self.assertEqual(self.by_path[("Profile", "Threshold")].value, -7)

    def test_padding_ranges_are_separate_and_excluded_from_leaf_values(self):
        self.assertEqual([(r.start, r.end) for r in self.report.padding_ranges],
                         CANONICAL_PADDING)
        padding_spans = list(CANONICAL_PADDING)
        for ref in self.refs:
            if ref.padding_range is not None and ref.padding_range.length:
                own = (ref.padding_range.start, ref.padding_range.end)
                self.assertIn(own, padding_spans)
                # The gap follows the declared record and never overlaps it.
                self.assertGreaterEqual(ref.padding_range.start,
                                        ref.record_range.end)
            if not ref.is_composite:
                for start, end in padding_spans:
                    self.assertFalse(
                        ref.value_range.start < end and start < ref.value_range.end,
                        "leaf value %s overlaps padding %s" % (ref.path, (start, end)))

    def test_report_dict_is_json_serializable(self):
        encoded = json.dumps(self.report.to_dict(), ensure_ascii=False)
        decoded = json.loads(encoded)
        self.assertEqual(decoded["buffer_length"], len(STREAM))
        self.assertTrue(decoded["complete"])
        self.assertEqual(len(decoded["entries"]), 5)
        inner = decoded["entries"][3]["children"][0]
        self.assertEqual(inner["path"], ["Profile", "Name"])
        self.assertEqual(inner["value_range"],
                         {"start": 0xBA, "end": 0xD2, "length": 24,
                          "kind": "value"})

    def test_render_lists_hierarchy_and_ranges(self):
        text = self.report.render()
        self.assertIn("Profile/Name", text)
        self.assertIn("[186, 210)", text)
        self.assertIn("alignment padding", text)

    def test_reference_verify_rechecks_original_input(self):
        inner = self.report.locate(INNER_NAME_PATH)
        # Re-verify the carried citation against a fresh read of the committed
        # original bytes (the imported material), not the in-memory report.
        with open(STREAM_PATH, "rb") as handle:
            original = handle.read()
        location = inner.verify(original)
        self.assertTrue(location.found)
        self.assertEqual(location.range, inner.value_range)
        self.assertEqual(location.range.read(original),
                         fixture.utf16(fixture.INNER_STRING))
        # A citation whose bytes were tampered with no longer verifies.
        tampered = bytearray(original)
        tampered[0xBA:0xD2] = b"\x00" * (0xD2 - 0xBA)
        bad = inner.verify(bytes(tampered))
        self.assertTrue(bad.found)  # framing/range still located by identity
        self.assertNotEqual(bad.range.read(bytes(tampered)),
                            fixture.utf16(fixture.INNER_STRING))


class TestAuthorizationAndReparse(unittest.TestCase):
    def test_restricted_report_keeps_ranges_withholds_values(self):
        report = SP.ParseAppDataCompositeStreamWithReferences(
            STREAM, allowed_paths=ALLOWED_PATHS)
        paths = {ref.path: ref for ref in report.all_references()}
        outer = paths[OUTER_NAME_PATH]
        inner = paths[INNER_NAME_PATH]
        profile = paths[("Profile",)]
        enabled = paths[("Profile", "Enabled")]

        self.assertEqual(outer.status, SP.COMPOSITE_STATUS_OK)
        self.assertTrue(outer.authorized)
        self.assertEqual(outer.value, fixture.OUTER_STRING)
        self.assertEqual(inner.status, SP.COMPOSITE_STATUS_OK)
        self.assertTrue(inner.authorized)
        self.assertEqual(inner.value, fixture.INNER_STRING)

        # The unauthorized container is still structurally located with its
        # exact container span; its decoded dictionary is withheld.
        self.assertEqual(profile.status, SP.COMPOSITE_STATUS_RESTRICTED)
        self.assertFalse(profile.authorized)
        self.assertIsNone(profile.value)
        self.assertTrue(profile.located)
        self.assertEqual((profile.value_range.start, profile.value_range.end),
                         (0xA4, 0x140))
        # Structural children remain visible for range verification.
        self.assertIsNotNone(report.locate(INNER_NAME_PATH))
        self.assertEqual(enabled.status, SP.COMPOSITE_STATUS_RESTRICTED)
        self.assertIsNone(enabled.value)

        allowed_paths = [ref.path for ref in report.allowed_references()]
        self.assertEqual(allowed_paths, [OUTER_NAME_PATH, INNER_NAME_PATH])

        serialized = json.loads(json.dumps(report.to_dict(), ensure_ascii=False))
        profile_dict = serialized["entries"][3]
        self.assertIsNone(profile_dict["value"])
        self.assertIsNotNone(profile_dict["value_range"])
        inner_dict = profile_dict["children"][0]
        self.assertEqual(inner_dict["value"], fixture.INNER_STRING)
        # The restricted container's serialized tree does not leak other values.
        self.assertIsNone(profile_dict["children"][1]["value"])

    def test_location_only_walk_confirms_range_without_authorization(self):
        # Policy permits only the outer Name; the inner Name is not allowed.
        location = SP.locate_composite_path(
            STREAM, INNER_NAME_PATH, allowed_paths=[OUTER_NAME_PATH])
        self.assertEqual(location.status, SP.COMPOSITE_STATUS_RESTRICTED)
        self.assertTrue(location.found)
        self.assertTrue(location.located)
        self.assertFalse(location.reference.authorized)
        self.assertIsNone(location.reference.value)
        self.assertEqual((location.range.start, location.range.end),
                         (0xBA, 0xD2))
        self.assertEqual(location.range.read(STREAM),
                         fixture.utf16(fixture.INNER_STRING))

        # Default (no policy) re-location decodes the same identity and range.
        full = SP.locate_composite_path(STREAM, INNER_NAME_PATH)
        self.assertEqual(full.status, SP.COMPOSITE_STATUS_OK)
        self.assertEqual(full.reference.value, fixture.INNER_STRING)
        self.assertEqual(full.range, location.range)

    def test_extract_allowed_reacquires_from_original_input(self):
        requested = ALLOWED_PATHS + [("Profile", "Ghost")]
        extraction = SP.extract_allowed_composite_items(STREAM, requested)
        self.assertEqual(
            extraction.to_dict()["obtained"],
            [list(OUTER_NAME_PATH), list(INNER_NAME_PATH)])
        self.assertEqual(extraction.missing_paths, (("Profile", "Ghost"),))
        self.assertEqual(len(extraction.locations), 3)
        self.assertEqual([loc.status for loc in extraction.locations],
                         [SP.COMPOSITE_STATUS_OK, SP.COMPOSITE_STATUS_OK,
                          SP.COMPOSITE_STATUS_MISSING])
        # Re-running against a fresh read of the committed original yields
        # the same ranges (no cached dictionary is reused).
        with open(STREAM_PATH, "rb") as handle:
            original = handle.read()
        again = SP.extract_allowed_composite_items(original, ALLOWED_PATHS)
        self.assertEqual(
            [(ref.path, (ref.value_range.start, ref.value_range.end))
             for ref in again.references],
            [(OUTER_NAME_PATH, (0x6E, 0x86)),
             (INNER_NAME_PATH, (0xBA, 0xD2))])
        json.dumps(extraction.to_dict(), ensure_ascii=False)

    def test_value_method_applies_policy_to_hive_bytes(self):
        value = settings_value(open_committed_hive())
        report = value.composite_source_report(allowed_paths=ALLOWED_PATHS)
        self.assertEqual(report.locate(INNER_NAME_PATH).value,
                         fixture.INNER_STRING)
        profile = report.locate(("Profile",))
        self.assertEqual(profile.status, SP.COMPOSITE_STATUS_RESTRICTED)
        self.assertIsNone(profile.value)


class TestMissingVsUnparseable(unittest.TestCase):
    def test_missing_identities_are_distinct(self):
        root_missing = SP.locate_composite_path(STREAM, ("DoesNotExist",))
        self.assertEqual(root_missing.status, SP.COMPOSITE_STATUS_MISSING)
        self.assertFalse(root_missing.found)
        nested_missing = SP.locate_composite_path(STREAM, ("Profile", "Nope"))
        self.assertEqual(nested_missing.status, SP.COMPOSITE_STATUS_MISSING)
        self.assertTrue(nested_missing.is_missing)
        # A prefix that exists but is not a composite cannot contain the child.
        wrong_type = SP.locate_composite_path(STREAM, ("Name", "Child"))
        self.assertEqual(wrong_type.status, SP.COMPOSITE_STATUS_MISSING)

    def test_truncated_tail_flags_fault_but_keeps_intact_prefix(self):
        truncated = STREAM[:-10]  # cuts into the final SchemaVersion record
        report = SP.ParseAppDataCompositeStreamWithReferences(truncated)
        self.assertFalse(report.complete)
        self.assertTrue(any(fault.status == SP.COMPOSITE_STATUS_TRUNCATED
                             for fault in report.faults))
        # The two-layer Profile region ends at 0x140, before the cut.
        inner = SP.locate_composite_path(truncated, INNER_NAME_PATH)
        self.assertEqual(inner.status, SP.COMPOSITE_STATUS_OK)
        self.assertEqual(inner.range.read(truncated),
                         fixture.utf16(fixture.INNER_STRING))
        tail = SP.locate_composite_path(truncated, ("SchemaVersion",))
        self.assertTrue(tail.is_unparseable)

    def test_corrupt_nested_length_is_unparseable_not_missing(self):
        corrupted = bytearray(STREAM)
        tags_record_start = LAYOUT[("Profile", "Tags")]["record_start"]  # 0x11C
        struct.pack_into("<I", corrupted, tags_record_start, 1)  # absurd length
        corrupted = bytes(corrupted)

        report = SP.ParseAppDataCompositeStreamWithReferences(corrupted)
        nested_faults = [fault for fault in report.faults
                         if fault.path == ("Profile",)]
        self.assertTrue(nested_faults)
        self.assertEqual(nested_faults[0].status,
                         SP.COMPOSITE_STATUS_UNPARSEABLE)
        # Earlier inner siblings remain mapped; the broken trailing record is
        # absent from the child list rather than silently treated as missing.
        self.assertIsNotNone(report.locate(("Profile", "Name")))
        self.assertIsNotNone(report.locate(("Profile", "Threshold")))
        self.assertIsNone(report.locate(("Profile", "Tags")))

        location = SP.locate_composite_path(corrupted, ("Profile", "Tags"))
        self.assertTrue(location.is_unparseable)
        self.assertNotEqual(location.status, SP.COMPOSITE_STATUS_MISSING)
        # Enumeration of the corrupted layer cannot complete, so a name after
        # the fault is reported unparseable rather than confidently missing;
        # the healthy original still answers the same query as missing.
        after_fault = SP.locate_composite_path(corrupted, ("Profile", "Ghost"))
        self.assertTrue(after_fault.is_unparseable)
        healthy_missing = SP.locate_composite_path(STREAM, ("Profile", "Ghost"))
        self.assertEqual(healthy_missing.status, SP.COMPOSITE_STATUS_MISSING)

    def test_corrupt_outer_header_keeps_preceding_items(self):
        corrupted = bytearray(STREAM)
        struct.pack_into("<I", corrupted, 0x58, 0xFFFFFFFF)  # outer Name length
        location = SP.locate_composite_path(bytes(corrupted), OUTER_NAME_PATH)
        self.assertEqual(location.status, SP.COMPOSITE_STATUS_TRUNCATED)
        earlier = SP.locate_composite_path(bytes(corrupted), ("AppName",))
        self.assertEqual(earlier.status, SP.COMPOSITE_STATUS_OK)
        self.assertEqual(earlier.range.read(bytes(corrupted)),
                         fixture.utf16(fixture.APP_NAME))

    def test_garbage_and_empty_input_never_raise(self):
        for garbage in (b"", b"\x00" * 20, b"not a composite stream at all"):
            report = SP.ParseAppDataCompositeStreamWithReferences(garbage)
            self.assertIsInstance(report.entries, tuple)
            location = SP.locate_composite_path(garbage, ("Name",))
            self.assertIn(location.status,
                          (SP.COMPOSITE_STATUS_UNPARSEABLE,
                           SP.COMPOSITE_STATUS_TRUNCATED,
                           SP.COMPOSITE_STATUS_MISSING))

    def test_padding_bytes_including_nuls_do_not_become_values(self):
        mutated = bytearray(STREAM)
        mutated[0x2A:0x30] = b"PAD!\x00\x00"          # AppName gap (6 bytes)
        mutated[0xD2:0xD4] = b"P\x00"                 # inner Name gap
        mutated[0xF1:0xF4] = b"\x00A\x00"             # Enabled gap (3 bytes)
        mutated = bytes(mutated)

        report = SP.ParseAppDataCompositeStreamWithReferences(mutated)
        self.assertTrue(report.complete)
        outer = report.locate(OUTER_NAME_PATH)
        inner = report.locate(INNER_NAME_PATH)
        app = report.locate(("AppName",))
        self.assertEqual(app.value, fixture.APP_NAME)
        self.assertEqual(outer.value, fixture.OUTER_STRING)
        self.assertEqual(inner.value, fixture.INNER_STRING)
        self.assertEqual(app.value_range.read(mutated),
                         fixture.utf16(fixture.APP_NAME))
        pad_app = report.locate(("AppName",)).padding_range
        self.assertEqual(pad_app.read(mutated), b"PAD!\x00\x00")
        for ref in report.all_references():
            if not ref.is_composite and ref.status == SP.COMPOSITE_STATUS_OK:
                self.assertLessEqual(ref.value_range.end, len(mutated))


class TestRegistryValueIntegration(unittest.TestCase):
    def test_report_from_built_hive_value(self):
        registry = Registry.Registry(
            io.BytesIO(fixture.build_acceptance_hive(RAW_VALUE)))
        value = settings_value(registry)
        report = value.composite_source_report()
        self.assertEqual(report.registry_type, fixture.REG_COMPOSITE_VALUE)
        self.assertTrue(report.complete)
        self.assertEqual(len(report.all_references()), 9)
        inner = report.locate(INNER_NAME_PATH)
        # Ranges are stream-relative; the timestamp trailer is at the end of
        # raw_data so the same offsets slice the raw registry value.
        self.assertEqual(inner.value_range.read(value.raw_data()),
                         fixture.utf16(fixture.INNER_STRING))
        self.assertEqual(value.value(), SAMPLE["expected_dict"])

    def test_report_from_committed_hive_file(self):
        value = settings_value(open_committed_hive())
        report = value.composite_source_report()
        self.assertEqual(report.locate(OUTER_NAME_PATH).value_range,
                         SP.SourceRange(0x6E, 0x86, SP.COMPOSITE_RANGE_VALUE))
        self.assertEqual(report.locate(INNER_NAME_PATH).value_range,
                         SP.SourceRange(0xBA, 0xD2, SP.COMPOSITE_RANGE_VALUE))

    def test_legacy_and_evidence_apis_coexist(self):
        value = settings_value(open_committed_hive())
        legacy = value.value()
        report = value.composite_source_report()
        self.assertIsInstance(legacy, dict)
        self.assertEqual(legacy["Profile"]["Name"], fixture.INNER_STRING)
        self.assertEqual(report.locate(INNER_NAME_PATH).value,
                         fixture.INNER_STRING)
        self.assertEqual(set(legacy.keys()),
                         {"AppName", "LaunchCount", "Name", "Profile",
                          "SchemaVersion"})


class TestSampleScript(unittest.TestCase):
    def test_sample_script_runs_and_reports_both_locations(self):
        script = os.path.join(REPO_ROOT, "samples",
                              "composite_source_reference.py")
        completed = subprocess.run(
            [sys.executable, script], cwd=REPO_ROOT,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        self.assertEqual(completed.returncode, 0,
                         completed.stderr.decode("utf-8", "replace"))
        output = completed.stdout.decode("utf-8", "replace")
        self.assertIn("two distinct ranges: True", output)
        self.assertIn("Profile/Name", output)
        self.assertIn("status=missing (missing=True)", output)
        self.assertIn("status=unparseable", output)

    def test_sample_script_json_mode(self):
        script = os.path.join(REPO_ROOT, "samples",
                              "composite_source_reference.py")
        completed = subprocess.run(
            [sys.executable, script, "--json"], cwd=REPO_ROOT,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        self.assertEqual(completed.returncode, 0,
                         completed.stderr.decode("utf-8", "replace"))
        report = json.loads(completed.stdout.decode("utf-8", "replace"))
        self.assertEqual(len(report["entries"]), 5)


if __name__ == "__main__":
    unittest.main(verbosity=2)
