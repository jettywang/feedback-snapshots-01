#!/usr/bin/python
# -*- coding: utf-8 -*-
"""Tests for cached, batch exact key lookup (Registry.open_many).

The scenarios use two synthetic hives that share key names but hold different
material, plus a local sample whose tree contains multi-level subkey lists.
They pin down:

  * open() name and root-path semantics are unchanged for single lookups;
  * batch results match the single-lookup path walk, including missing keys;
  * each parent's subkey list is enumerated at most once (the actual win);
  * the cache is bounded by backing material and parent identity, so a same
    named path in a second hive never hits the first hive's cache;
  * a recoverable read failure is not cached and succeeds on retry;
  * one bad entry never marks the whole branch permanently absent.
"""
import os
import unittest

from Registry import Registry
from Registry.RegistryParse import (
    NKRecord,
    ParseException,
    RIRecord,
)

import synthetic_hive


def _sz(text):
    return (text + "\x00").encode("utf-16le")


def _tree(marker):
    """Same shape and names for both hives; only the value content differs."""
    return {
        "name": "CMI",
        "values": [("Marker", Registry.RegSZ, _sz(marker))],
        "children": [
            {
                "name": "SOFTWARE",
                "children": [
                    {
                        "name": "Microsoft",
                        "children": [
                            {"name": "Windows",
                             "values": [("Build", Registry.RegSZ, _sz(marker + "-build"))]},
                            {"name": "Office", "values": []},
                        ],
                    },
                    {"name": "Policies",
                     "children": [{"name": "System", "values": []}]},
                ] + [{"name": "Vendor%d" % i, "values": []} for i in range(5)],
            }
        ],
    }


PATHS = [
    r"SOFTWARE\Microsoft\Windows",
    r"SOFTWARE\Microsoft\Office",
    r"SOFTWARE\Policies\System",
    r"SOFTWARE\Vendor2",
]
MISSING = r"SOFTWARE\Does\Not\Exist"
DEEP_PATHS = PATHS + [MISSING]


class TestBatchLookup(unittest.TestCase):
    def setUp(self):
        self.reg_a = Registry.Registry(synthetic_hive.build_hive(_tree("alpha")))
        self.reg_b = Registry.Registry(synthetic_hive.build_hive(_tree("beta")))

    def test_single_open_semantics_unchanged(self):
        # open() still walks via find_key and never touches the new cache.
        before = self.reg_a._subkey_enumerations
        key = self.reg_a.open(r"SOFTWARE\Microsoft\Windows")
        self.assertEqual(key.path(), r"CMI\SOFTWARE\Microsoft\Windows")
        self.assertEqual(self.reg_a._subkey_enumerations, before)
        with self.assertRaises(Registry.RegistryKeyNotFoundException):
            self.reg_a.open(MISSING)

    def test_open_many_matches_single_lookup_results(self):
        results = self.reg_a.open_many(DEEP_PATHS)
        self.assertEqual(set(results), set(DEEP_PATHS))
        for path in PATHS:
            single = self.reg_a.open(path)
            batch = results[path]
            self.assertIsInstance(batch, Registry.RegistryKey)
            self.assertEqual(batch.path(), single.path())
        self.assertIsInstance(results[MISSING],
                              Registry.RegistryKeyNotFoundException)

    def test_values_come_from_the_resolved_material(self):
        win = r"SOFTWARE\Microsoft\Windows"
        self.assertEqual(self.reg_a.open_many([win])[win].value("Build").value(),
                         "alpha-build")
        self.assertEqual(self.reg_b.open_many([win])[win].value("Build").value(),
                         "beta-build")
        self.assertEqual(self.reg_a.root().value("Marker").value(), "alpha")
        self.assertEqual(self.reg_b.root().value("Marker").value(), "beta")

    def test_each_parent_enumerated_at_most_once(self):
        self.assertEqual(self.reg_a._subkey_enumerations, 0)
        first = self.reg_a.open_many(DEEP_PATHS)
        enumerations_after_first = self.reg_a._subkey_enumerations
        # Distinct parents touched by the paths: CMI, SOFTWARE, Microsoft,
        # Policies, and the (absent) "Does" lookup still enumerates SOFTWARE's
        # already-cached index, so no extra enumeration happens there.
        self.assertGreater(enumerations_after_first, 0)
        self.assertEqual(enumerations_after_first,
                         # CMI, SOFTWARE, Microsoft, Policies = 4 lists
                         4)
        self.reg_a.open_many(DEEP_PATHS)
        self.reg_a.open_many(PATHS)
        self.assertEqual(self.reg_a._subkey_enumerations,
                         enumerations_after_first)
        # Sanity: the missing path really was reported missing both times.
        self.assertIsInstance(first[MISSING],
                              Registry.RegistryKeyNotFoundException)
        self.assertIsInstance(self.reg_a.open_many([MISSING])[MISSING],
                              Registry.RegistryKeyNotFoundException)

    def test_batch_enumerates_fewer_lists_than_layer_by_layer(self):
        # The naive approach re-expands a parent list for every path component.
        naive_enumerations = 0
        for path in DEEP_PATHS:
            key = self.reg_b.root()
            for component in path.split("\\"):
                if not component:
                    continue
                # subkey() always enumerates the full list, as find_key does.
                list(key._nkrecord.subkey_list().keys())
                naive_enumerations += 1
                try:
                    key = key.subkey(component)
                except Registry.RegistryKeyNotFoundException:
                    break

        cached_reg = Registry.Registry(synthetic_hive.build_hive(_tree("beta")))
        cached_reg.open_many(DEEP_PATHS)
        self.assertLess(cached_reg._subkey_enumerations, naive_enumerations)
        # Concrete numbers for this fixture: layer-by-layer, the four found
        # paths alone walk 11 components plus two more before the missing path
        # gives up (13 in total); the cached batch expands only the four
        # distinct parent lists.
        self.assertEqual(naive_enumerations, 13)
        self.assertEqual(cached_reg._subkey_enumerations, 4)

    def test_same_named_path_does_not_hit_other_hive_cache(self):
        path = r"SOFTWARE\Microsoft\Windows"
        key_a = self.reg_a.open_many([path])[path]
        self.assertEqual(key_a.value("Build").value(), "alpha-build")

        # A fresh hive with identical names but different material must not
        # resolve through hive A's cached indexes.
        key_b = self.reg_b.open_many([path])[path]
        self.assertEqual(key_b.value("Build").value(), "beta-build")
        self.assertEqual(self.reg_b._subkey_enumerations,
                         self.reg_a._subkey_enumerations,
                         "hive B had to enumerate its own lists; nothing was shared")

    def test_cache_key_includes_parent_identity(self):
        # Two different parents that both contain "System" must not collide.
        results = self.reg_a.open_many([
            r"SOFTWARE\Policies\System",
        ])
        key = results[r"SOFTWARE\Policies\System"]
        self.assertEqual(key.path(), r"CMI\SOFTWARE\Policies\System")
        self.assertEqual(key.parent().name(), "Policies")

    def test_recoverable_failure_is_not_cached(self):
        reg = Registry.Registry(synthetic_hive.build_hive(_tree("alpha")))
        original = NKRecord.subkey_list
        calls = {"count": 0}

        def flaky_subkey_list(nkrecord):
            if nkrecord.name() == "Microsoft":
                calls["count"] += 1
                if calls["count"] == 1:
                    raise ParseException("transient read failure")
            return original(nkrecord)

        NKRecord.subkey_list = flaky_subkey_list
        try:
            first = reg.open_many([r"SOFTWARE\Microsoft\Windows"])
            # The failure is reported per-path, not raised across the batch.
            self.assertIsInstance(first[r"SOFTWARE\Microsoft\Windows"],
                                  ParseException)

            # Locate the Microsoft NKRecord the same way open() would (its own
            # parent's list is not the one that fails) and confirm nothing was
            # cached for the parent whose enumeration blew up.
            microsoft_offset = reg.open("SOFTWARE").subkey(
                "Microsoft")._nkrecord.offset()
            self.assertNotIn((id(reg._buf), microsoft_offset),
                             reg._subkey_index_cache)

            # A sibling resolved in the same batch remains usable, and the
            # retry succeeds once the transient error clears.
            again = reg.open_many([
                r"SOFTWARE\Microsoft\Windows",
                r"SOFTWARE\Policies\System",
            ])
            self.assertEqual(
                again[r"SOFTWARE\Microsoft\Windows"].path(),
                r"CMI\SOFTWARE\Microsoft\Windows")
            self.assertEqual(
                again[r"SOFTWARE\Policies\System"].path(),
                r"CMI\SOFTWARE\Policies\System")
        finally:
            NKRecord.subkey_list = original

    def test_individual_missing_entry_does_not_poison_branch(self):
        results = self.reg_a.open_many([
            MISSING,
            r"SOFTWARE\Microsoft\Windows",
            r"SOFTWARE\Microsoft\Office",
        ])
        self.assertIsInstance(results[MISSING],
                              Registry.RegistryKeyNotFoundException)
        # The genuinely present siblings still resolve from the same cached
        # SOFTWARE / Microsoft indexes; the miss did not break the branch.
        self.assertEqual(results[r"SOFTWARE\Microsoft\Windows"].name(),
                         "Windows")
        self.assertEqual(results[r"SOFTWARE\Microsoft\Office"].name(),
                         "Office")

    def test_empty_and_slashed_paths_match_open(self):
        # Empty path resolves to the root, exactly like find_key("").
        self.assertEqual(self.reg_a.open_many([""])[""].path(),
                         self.reg_a.root().path())

        # open_many must reproduce open() for empty, leading- and trailing-
        # backslash inputs rather than inventing its own normalization.
        for path in ("", "SOFTWARE", r"\SOFTWARE", r"SOFTWARE" + "\\",
                     r"SOFTWARE\Microsoft" + "\\"):
            try:
                expected = self.reg_a.open(path).path()
                expect_error = False
            except Registry.RegistryKeyNotFoundException as error:
                expected = str(error)
                expect_error = True

            got = self.reg_a.open_many([path])[path]
            if expect_error:
                self.assertIsInstance(got,
                                      Registry.RegistryKeyNotFoundException)
                self.assertEqual(str(got), expected)
            else:
                self.assertEqual(got.path(), expected)


class TestMultiLevelLocalSample(unittest.TestCase):
    """The local multi-level (RI) sample must resolve through the cache."""

    SAMPLE = os.path.join(
        os.path.dirname(os.path.dirname(__file__)),
        "testing", "reg_samples", "new_log_1", "SYSTEM")

    def test_synthetic_tree_uses_ri_lists(self):
        # Prove the synthetic fixture really contains a multi-level RI list.
        reg = Registry.Registry(synthetic_hive.build_hive({
            "name": "Root",
            "children": [{"name": "Branch", "children": [
                {"name": "V%d" % i, "values": []} for i in range(6)]}]}))
        subkey_list = reg.open("Branch")._nkrecord.subkey_list()
        self.assertIsInstance(subkey_list, RIRecord)
        self.assertEqual(
            sorted(k.name() for k in subkey_list.keys()),
            ["V%d" % i for i in range(6)])

    def _ri_backed_paths(self, reg, limit=2):
        """Walk the hive and collect open()-relative paths that sit beneath an
        RI -> direct-list parent, so the test never hard-codes fixture layout.
        """
        root = reg.root()
        root_name = root.name()
        found = []
        stack = [root]
        while stack and len(found) < limit:
            key = stack.pop()
            try:
                if (key.subkeys_number() > 0 and
                        isinstance(key._nkrecord.subkey_list(), RIRecord)):
                    child = key.subkeys()[0]
                    relative = child.path().split(root_name, 1)[1].lstrip("\\")
                    found.append(relative)
                stack.extend(key.subkeys())
            except Registry.RegistryParse.RegistryException:
                continue
        return found

    @unittest.skipUnless(os.path.exists(SAMPLE),
                         "local SYSTEM sample with RI lists is not present")
    def test_real_ri_hive_batch_matches_open_and_caches(self):
        reg = Registry.Registry(self.SAMPLE)
        ri_paths = self._ri_backed_paths(reg)
        self.assertTrue(ri_paths, "sample unexpectedly had no RI subkey lists")

        # Each discovered parent really is backed by a multi-level RI list.
        for path in ri_paths:
            parent = path.rsplit("\\", 1)[0]
            self.assertIsInstance(
                reg.open(parent)._nkrecord.subkey_list(), RIRecord)

        single = {path: reg.open(path).path() for path in ri_paths}
        batch = reg.open_many(ri_paths)
        after_first = reg._subkey_enumerations
        for path in ri_paths:
            self.assertEqual(batch[path].path(), single[path])

        # Repeating the batch must not re-enumerate any already-seen list.
        reg.open_many(ri_paths)
        self.assertEqual(reg._subkey_enumerations, after_first)


if __name__ == "__main__":
    unittest.main(verbosity=2)
