# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""
<Program Name>
  test_releasecache.py

<Purpose>
  Tests for the offline release link cache (``in_toto.releasecache``).
"""

import json
import os
import tempfile
import unittest

from in_toto.exceptions import ThresholdVerificationError
from in_toto.models.layout import Layout, Step
from in_toto.models.link import Link
from in_toto.models.metadata import Metablock
from in_toto.releasecache import (
    DEFAULT_INDEX_FILENAME,
    INDEX_FORMAT_VERSION,
    STATUS_CURRENT,
    STATUS_STALE_KEY,
    STATUS_STALE_STEP,
    STATUS_TAMPERED,
    STATUS_UNVERIFIED,
    CacheEntry,
    CacheError,
    LayoutMismatchError,
    ReleaseCache,
    layout_id,
)
from tests.common import SignerStore, TmpDirMixin


class ReleaseCacheTestCase(unittest.TestCase, TmpDirMixin):
    """Base test case building keys, layouts and signed links."""

    @classmethod
    def setUpClass(cls):
        cls.set_up_test_dir()

        # Three functionaries, mimicking builders allowed to sign links
        cls.alice = SignerStore.rsa
        cls.alice_pub = SignerStore.rsa_pub
        cls.alice_keyid = cls.alice_pub["keyid"]

        cls.bob = SignerStore.ecdsa
        cls.bob_pub = SignerStore.ecdsa_pub
        cls.bob_keyid = cls.bob_pub["keyid"]

        cls.carol = SignerStore.ed25519
        cls.carol_pub = SignerStore.ed25519_pub
        cls.carol_keyid = cls.carol_pub["keyid"]

        cls.cache_dir = os.path.join(os.getcwd(), "cache")
        cls.incoming = os.path.join(os.getcwd(), "incoming")
        os.makedirs(cls.incoming)

    @classmethod
    def tearDownClass(cls):
        cls.tear_down_test_dir()

    def make_layout(self, step_pubkeys, threshold=1, steps=None):
        """Builds a layout authorizing the given keyids per step."""
        keys = {
            self.alice_keyid: self.alice_pub,
            self.bob_keyid: self.bob_pub,
            self.carol_keyid: self.carol_pub,
        }
        if steps is None:
            steps = [
                Step(
                    name="build",
                    pubkeys=list(step_pubkeys),
                    threshold=threshold,
                )
            ]
        return Layout(keys=keys, steps=steps)

    def make_link(self, signer, name="build"):
        """Creates, signs and dumps a link file; returns its path."""
        link = Metablock(signed=Link(name=name))
        link.create_signature(signer)
        keyid = signer.public_key.keyid[:8]
        path = os.path.join(self.incoming, f"{name}.{keyid}.link")
        link.dump(path)
        return path

    @staticmethod
    def read_bytes(path):
        """Returns the raw bytes of a file."""
        with open(path, "rb") as fp:
            return fp.read()

    def fresh_cache(self):
        """Returns a new empty cache in a unique directory."""
        path = tempfile.mkdtemp(dir=os.getcwd())
        return ReleaseCache(path)


class TestLayoutId(unittest.TestCase):
    def test_stable_and_distinct(self):
        layout_a = Layout(steps=[Step(name="a")])
        layout_b = Layout(steps=[Step(name="b")])

        self.assertEqual(layout_id(layout_a), layout_id(layout_a))
        self.assertNotEqual(layout_id(layout_a), layout_id(layout_b))

    def test_independent_of_container(self):
        layout = Layout(steps=[Step(name="a")])
        # The id derives from layout content, not Metablock signatures
        self.assertEqual(
            layout_id(layout),
            layout_id(Layout(steps=[Step(name="a")])),
        )


class TestCacheEntry(unittest.TestCase):
    def test_status_helpers_and_roundtrip(self):
        entry = CacheEntry(
            link_path="x.link",
            step_name="build",
            signer_keyid="abc",
            layout_id="def",
            sha256="123",
            status=STATUS_CURRENT,
        )
        self.assertTrue(entry.usable)
        self.assertFalse(entry.needs_reconfirm)

        entry.status = STATUS_STALE_KEY
        self.assertFalse(entry.usable)
        self.assertTrue(entry.needs_reconfirm)

        self.assertEqual(CacheEntry.from_dict(entry.to_dict()), entry)


class TestAddLink(ReleaseCacheTestCase):
    def test_add_and_persist(self):
        layout = self.make_layout([self.alice_keyid])
        cache = self.fresh_cache()
        link_path = self.make_link(self.alice)
        original_bytes = self.read_bytes(link_path)

        entry = cache.add_link(link_path, layout)

        self.assertEqual(entry.status, STATUS_CURRENT)
        self.assertEqual(entry.signer_keyid, self.alice_keyid)
        self.assertEqual(entry.layout_id, layout_id(layout))
        # Cached bytes are identical to the received bytes
        cached_path = os.path.join(cache.cache_dir, entry.link_path)
        self.assertEqual(self.read_bytes(cached_path), original_bytes)

        # Index persists and reloads
        reloaded = ReleaseCache(cache.cache_dir).load()
        self.assertEqual(reloaded.bound_layout_id, layout_id(layout))
        self.assertEqual(
            reloaded.get_entry(entry.link_path).sha256, entry.sha256
        )

    def test_duplicate_content_not_copied_twice(self):
        layout = self.make_layout([self.alice_keyid])
        cache = self.fresh_cache()
        link_path = self.make_link(self.alice)

        first = cache.add_link(link_path, layout)
        second = cache.add_link(link_path, layout)

        self.assertEqual(first, second)
        self.assertEqual(len(cache.entries), 1)

    def test_add_under_different_layout_rejected(self):
        layout_v1 = self.make_layout([self.alice_keyid])
        layout_v2 = self.make_layout([self.bob_keyid])
        cache = self.fresh_cache()
        cache.add_link(self.make_link(self.alice), layout_v1)

        with self.assertRaises(LayoutMismatchError):
            cache.add_link(self.make_link(self.bob), layout_v2)

    def test_unauthorized_signer_marked_stale_on_add(self):
        layout = self.make_layout([self.alice_keyid])
        cache = self.fresh_cache()
        entry = cache.add_link(self.make_link(self.bob), layout)

        self.assertEqual(entry.status, STATUS_STALE_KEY)
        self.assertIn("no longer authorized", entry.detail)
        self.assertEqual(cache.reconfirm_entries()[entry.link_path], entry)

    def test_unverified_signature_preserved(self):
        layout = self.make_layout([self.alice_keyid, self.bob_keyid])
        cache = self.fresh_cache()
        link_path = self.make_link(self.bob)

        # Tamper the layout key store so signature verification cannot pass,
        # while the signer stays authorized for the step
        layout.keys[self.bob_keyid] = self.alice_pub
        entry = cache.add_link(link_path, layout)

        self.assertEqual(entry.status, STATUS_UNVERIFIED)
        self.assertTrue(entry.needs_reconfirm)
        # The evidence itself is still on disk, untouched
        self.assertTrue(
            os.path.exists(os.path.join(cache.cache_dir, entry.link_path))
        )

    def test_link_files_never_modified(self):
        layout = self.make_layout([self.alice_keyid])
        cache = self.fresh_cache()
        link_path = self.make_link(self.alice)
        before = self.read_bytes(link_path)

        cache.add_link(link_path, layout)
        cache.reindex(layout)
        cache.reindex(self.make_layout([self.bob_keyid]))

        self.assertEqual(self.read_bytes(link_path), before)


class TestReindex(ReleaseCacheTestCase):
    def test_rollover_marks_and_preserves_states(self):
        # Generation 1: alice and bob may sign; both deliver links
        layout_v1 = self.make_layout(
            [self.alice_keyid, self.bob_keyid], threshold=1
        )
        cache = self.fresh_cache()
        alice_entry = cache.add_link(self.make_link(self.alice), layout_v1)
        bob_entry = cache.add_link(self.make_link(self.bob), layout_v1)
        self.assertEqual(len(cache.usable_entries()), 2)

        # Generation 2: only alice remains authorized (builders narrowed)
        layout_v2 = self.make_layout([self.alice_keyid])
        usable, reconfirm = cache.reindex(layout_v2)

        self.assertEqual(cache.bound_layout_id, layout_id(layout_v2))
        self.assertEqual(set(usable), {alice_entry.link_path})
        self.assertEqual(set(reconfirm), {bob_entry.link_path})
        self.assertEqual(
            cache.get_entry(bob_entry.link_path).status, STATUS_STALE_KEY
        )
        self.assertEqual(
            cache.get_entry(alice_entry.link_path).status, STATUS_CURRENT
        )

        # Original cached link files, including the stale one, are retained
        for entry in (alice_entry, bob_entry):
            self.assertTrue(
                os.path.exists(os.path.join(cache.cache_dir, entry.link_path))
            )

    def test_removed_step_marks_links_stale(self):
        layout_v1 = self.make_layout([self.alice_keyid])
        cache = self.fresh_cache()
        entry = cache.add_link(self.make_link(self.alice), layout_v1)

        layout_v2 = Layout(
            keys={self.alice_keyid: self.alice_pub},
            steps=[Step(name="release", pubkeys=[self.alice_keyid])],
        )
        _, reconfirm = cache.reindex(layout_v2)

        self.assertEqual(reconfirm[entry.link_path].status, STATUS_STALE_STEP)

    def test_unchanged_content_stays_usable(self):
        layout_v1 = self.make_layout([self.alice_keyid, self.bob_keyid])
        cache = self.fresh_cache()
        entry = cache.add_link(self.make_link(self.alice), layout_v1)

        # New layout generation but alice keeps her authorization
        layout_v2 = self.make_layout([self.alice_keyid, self.carol_keyid])
        usable, reconfirm = cache.reindex(layout_v2)

        self.assertIn(entry.link_path, usable)
        self.assertEqual(usable[entry.link_path].status, STATUS_CURRENT)
        self.assertEqual(reconfirm, {})

    def test_tampered_bytes_detected(self):
        layout = self.make_layout([self.alice_keyid])
        cache = self.fresh_cache()
        entry = cache.add_link(self.make_link(self.alice), layout)

        # Simulate out-of-band modification of a cached link file
        cached_path = os.path.join(cache.cache_dir, entry.link_path)
        with open(cached_path, "rb") as fp:
            data = fp.read()
        with open(cached_path, "wb") as fp:
            fp.write(data.replace(b"link", b"linx"))

        _, reconfirm = cache.reindex(layout)
        self.assertEqual(reconfirm[entry.link_path].status, STATUS_TAMPERED)

    def test_reindex_is_atomic_and_idempotent(self):
        layout_v1 = self.make_layout([self.alice_keyid])
        cache = self.fresh_cache()
        entry = cache.add_link(self.make_link(self.alice), layout_v1)

        cache.reindex(layout_v1)
        cache.reindex(layout_v1)
        self.assertEqual(
            cache.get_entry(entry.link_path).status, STATUS_CURRENT
        )

        # Index file is the only side-car, written with expected schema
        with open(cache.index_path, encoding="utf8") as fp:
            data = json.load(fp)
        self.assertEqual(data["format_version"], INDEX_FORMAT_VERSION)
        self.assertEqual(data["layout_id"], layout_id(layout_v1))
        self.assertIn(entry.link_path, data["entries"])

    def test_default_index_filename(self):
        cache = self.fresh_cache()
        cache.add_link(
            self.make_link(self.alice), self.make_layout([self.alice_keyid])
        )
        self.assertTrue(
            os.path.exists(
                os.path.join(cache.cache_dir, DEFAULT_INDEX_FILENAME)
            )
        )


class TestHistoricalVerification(ReleaseCacheTestCase):
    def test_historical_layout_reproduces_old_premises(self):
        # Generation 1 layout authorizes alice and bob
        layout_v1 = self.make_layout([self.alice_keyid, self.bob_keyid])
        cache = self.fresh_cache()
        alice_entry = cache.add_link(self.make_link(self.alice), layout_v1)
        bob_entry = cache.add_link(self.make_link(self.bob), layout_v1)

        # Generation 2 narrows signers; bob becomes stale in the live index
        layout_v2 = self.make_layout([self.alice_keyid])
        cache.reindex(layout_v2)
        self.assertEqual(
            cache.get_entry(bob_entry.link_path).status, STATUS_STALE_KEY
        )

        # Re-checking against the historical v1 layout still passes and does
        # not mutate the bound layout or the persisted index
        bound_before = cache.bound_layout_id
        evaluated = cache.verify_against_layout(layout_v1)

        self.assertEqual(
            evaluated[alice_entry.link_path].status, STATUS_CURRENT
        )
        self.assertEqual(evaluated[bob_entry.link_path].status, STATUS_CURRENT)
        self.assertEqual(cache.bound_layout_id, bound_before)
        self.assertEqual(
            cache.get_entry(bob_entry.link_path).status, STATUS_STALE_KEY
        )

    def test_threshold_enforcement(self):
        layout_v1 = self.make_layout(
            [self.alice_keyid, self.bob_keyid], threshold=2
        )
        cache = self.fresh_cache()
        cache.add_link(self.make_link(self.alice), layout_v1)

        with self.assertRaises(ThresholdVerificationError):
            cache.verify_against_layout(layout_v1, require_threshold=True)

        # Adding the second distinct signer satisfies the threshold
        cache.add_link(self.make_link(self.bob), layout_v1)
        evaluated = cache.verify_against_layout(
            layout_v1, require_threshold=True
        )
        self.assertTrue(
            all(e.status == STATUS_CURRENT for e in evaluated.values())
        )


class TestIndexPersistenceErrors(ReleaseCacheTestCase):
    def test_load_missing_index(self):
        cache = self.fresh_cache()
        with self.assertRaises(CacheError):
            cache.load()

    def test_load_malformed_index(self):
        cache = self.fresh_cache()
        os.makedirs(cache.cache_dir, exist_ok=True)
        with open(cache.index_path, "w", encoding="utf8") as fp:
            json.dump({"format_version": 999, "entries": {}}, fp)

        with self.assertRaises(CacheError):
            cache.load()

    def test_get_unknown_entry(self):
        cache = self.fresh_cache()
        cache.add_link(
            self.make_link(self.alice), self.make_layout([self.alice_keyid])
        )
        with self.assertRaises(CacheError):
            cache.get_entry("does-not-exist.link")

    def test_cache_error_is_exception(self):
        self.assertTrue(issubclass(CacheError, Exception))


class TestHalfFinishedRollover(ReleaseCacheTestCase):
    """The cache must tolerate a rollover that only completed partially."""

    def test_links_added_under_old_layout_still_auditable(self):
        layout_v1 = self.make_layout([self.alice_keyid, self.bob_keyid])
        cache = self.fresh_cache()
        old_entry = cache.add_link(self.make_link(self.alice), layout_v1)

        # Half-finished rollover: the new layout only authorizes carol, and no
        # fresh links have been cached yet
        layout_v2 = self.make_layout([self.carol_keyid])
        usable, reconfirm = cache.reindex(layout_v2)

        self.assertEqual(usable, {})
        self.assertEqual(set(reconfirm), {old_entry.link_path})
        self.assertEqual(
            reconfirm[old_entry.link_path].status, STATUS_STALE_KEY
        )

        # Once the replacement evidence arrives it becomes usable, while the
        # old evidence remains on disk for the audit trail
        new_entry = cache.add_link(self.make_link(self.carol), layout_v2)
        self.assertEqual(
            cache.get_entry(new_entry.link_path).status, STATUS_CURRENT
        )
        self.assertEqual(
            cache.get_entry(old_entry.link_path).status, STATUS_STALE_KEY
        )
        self.assertTrue(
            os.path.exists(os.path.join(cache.cache_dir, old_entry.link_path))
        )

        # And historical v1 verification still reproduces the old decision
        historical = cache.verify_against_layout(layout_v1)
        self.assertEqual(historical[old_entry.link_path].status, STATUS_CURRENT)


class TestEdgeCases(ReleaseCacheTestCase):
    def test_missing_cached_file_marked_tampered(self):
        layout = self.make_layout([self.alice_keyid])
        cache = self.fresh_cache()
        entry = cache.add_link(self.make_link(self.alice), layout)

        os.remove(os.path.join(cache.cache_dir, entry.link_path))
        _, reconfirm = cache.reindex(layout)

        self.assertEqual(reconfirm[entry.link_path].status, STATUS_TAMPERED)
        self.assertIn("missing", reconfirm[entry.link_path].detail)

    def test_unsigned_link_uses_unknown_filename(self):
        layout = self.make_layout([self.alice_keyid])
        cache = self.fresh_cache()
        unsigned = Metablock(signed=Link(name="build"))
        path = os.path.join(self.incoming, "unsigned.link")
        unsigned.dump(path)

        entry = cache.add_link(path, layout, verify_signature=False)

        self.assertIsNone(entry.signer_keyid)
        self.assertTrue(entry.link_path.startswith("build.unknown"))
        # Without an authorized signer it cannot be current
        self.assertEqual(entry.status, STATUS_STALE_KEY)

    def test_filename_collision_gets_suffix(self):
        layout = self.make_layout([self.alice_keyid])
        cache = self.fresh_cache()
        first = cache.add_link(self.make_link(self.alice), layout)

        # A second, byte-different link from the same signer would claim the
        # same in-toto file name, so the cache must pick a suffixed name.
        second_link = Metablock(
            signed=Link(name="build", environment={"note": "second"})
        )
        second_link.create_signature(self.alice)
        second_path = os.path.join(self.incoming, "second.link")
        second_link.dump(second_path)

        second = cache.add_link(second_path, layout)
        self.assertNotEqual(second.link_path, first.link_path)
        self.assertTrue(second.link_path.endswith(".1.link"))

    def test_skip_signature_verification_marks_current(self):
        layout = self.make_layout([self.alice_keyid])
        cache = self.fresh_cache()
        entry = cache.add_link(
            self.make_link(self.alice), layout, verify_signature=False
        )
        self.assertEqual(entry.status, STATUS_CURRENT)
        self.assertIn("not checked", entry.detail)

        usable, _ = cache.reindex(layout, verify_signature=False)
        self.assertIn(entry.link_path, usable)

    def test_entries_by_status_helper(self):
        layout = self.make_layout([self.alice_keyid, self.bob_keyid])
        cache = self.fresh_cache()
        good = cache.add_link(self.make_link(self.alice), layout)
        bad = cache.add_link(self.make_link(self.bob), layout)
        # bob is authorized here, so force a stale state via a narrowed layout
        narrow = self.make_layout([self.alice_keyid])
        cache.reindex(narrow)

        current = cache.entries_by_status(STATUS_CURRENT)
        stale = cache.entries_by_status(STATUS_STALE_KEY)
        self.assertIn(good.link_path, current)
        self.assertIn(bad.link_path, stale)

    def test_get_entry_by_absolute_path(self):
        layout = self.make_layout([self.alice_keyid])
        cache = self.fresh_cache()
        entry = cache.add_link(self.make_link(self.alice), layout)

        absolute = os.path.join(cache.cache_dir, entry.link_path)
        self.assertEqual(cache.get_entry(absolute), entry)


if __name__ == "__main__":
    unittest.main()
