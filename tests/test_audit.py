# Copyright 2025, New York University and the TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Tests for the download/verification audit layer."""

from __future__ import annotations

import os
import tempfile
import unittest

from tuf.api import exceptions
from tuf.api.metadata import TargetFile
from tuf.ngclient import (
    AuditFetcher,
    FetchStage,
    FetchTracker,
    InMemoryFetcher,
)

ALLOWED_URL = "https://example.com/alpha.txt"
PRIVATE_URL = "https://secret.internal/deep/alpha.txt?token=hush#frag"
MISSING_URL = "https://example.com/missing.txt"


def make_verifier(content: bytes) -> TargetFile:
    """Return a TargetFile whose verifier only accepts ``content``."""
    return TargetFile.from_data("alpha.txt", content, ["sha256"])


class InMemoryFetcherTest(unittest.TestCase):
    def test_two_samples_are_loaded(self) -> None:
        fetcher = InMemoryFetcher.with_samples()
        self.assertEqual(
            sorted(fetcher.files), ["alpha.txt", "beta.txt"]
        )
        # The two materials are distinct.
        self.assertNotEqual(
            fetcher.files["alpha.txt"], fetcher.files["beta.txt"]
        )

    def test_fetch_serves_bytes(self) -> None:
        fetcher = InMemoryFetcher.with_samples()
        data = b"".join(fetcher.fetch("https://any/alpha.txt"))
        self.assertEqual(data, fetcher.files["alpha.txt"])

    def test_missing_material_raises_http_error(self) -> None:
        fetcher = InMemoryFetcher.with_samples()
        with self.assertRaises(exceptions.DownloadHTTPError) as ctx:
            next(fetcher.fetch(MISSING_URL))
        self.assertEqual(ctx.exception.status_code, 404)

    def test_add_and_replace(self) -> None:
        fetcher = InMemoryFetcher()
        self.assertEqual(fetcher.files, {})
        fetcher.add("new.bin", b"one")
        self.assertEqual(fetcher.files["new.bin"], b"one")
        fetcher.add("new.bin", b"two")
        self.assertEqual(fetcher.files["new.bin"], b"two")


class FetchTrackerTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tracker = FetchTracker(allowed_hosts={"example.com"})

    def test_budget_and_bytes_are_tracked_per_material(self) -> None:
        first = self.tracker.begin("a", ALLOWED_URL, 10)
        second = self.tracker.begin("b", PRIVATE_URL, 99)
        self.tracker.add_bytes("a", 4)
        self.tracker.add_bytes("a", 6)
        self.tracker.add_bytes("b", 7)

        self.assertEqual(first.bytes_received, 10)
        self.assertEqual(second.bytes_received, 7)
        # Independent budgets: only "a" is exactly at its limit.
        self.assertFalse(first.over_budget)
        self.assertFalse(second.over_budget)

    def test_negative_budget_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.tracker.begin("a", ALLOWED_URL, -1)

    def test_unknown_key_raises(self) -> None:
        with self.assertRaises(KeyError):
            self.tracker.add_bytes("unknown", 1)

    def test_retry_replaces_record(self) -> None:
        self.tracker.begin("a", ALLOWED_URL, 10)
        self.tracker.add_bytes("a", 5)
        self.tracker.begin("a", ALLOWED_URL, 10)
        self.assertEqual(self.tracker.get("a").bytes_received, 0)
        self.assertEqual(len(self.tracker.records()), 1)

    def test_stage_monotonicity(self) -> None:
        self.tracker.begin("a", ALLOWED_URL, 10)
        self.tracker.mark_verified("a")
        self.tracker.mark_received("a")
        # Moving backwards is ignored: verified (3) >= received (2).
        self.assertEqual(self.tracker.get("a").stage, FetchStage.VERIFIED)

    def test_report_filters_locations(self) -> None:
        self.tracker.begin("public", ALLOWED_URL, 10)
        self.tracker.begin("private", PRIVATE_URL, 10)
        entries = {entry.key: entry for entry in self.tracker.report()}

        # Allowed host keeps scheme/host/path but drops query and fragment.
        self.assertEqual(
            entries["public"].location, "https://example.com/alpha.txt"
        )
        # Non-allowed host reveals only the path.
        self.assertEqual(entries["private"].location, "/deep/alpha.txt")

    def test_report_does_not_leak_raw_url(self) -> None:
        self.tracker.begin("private", PRIVATE_URL, 10)
        entry = self.tracker.report()[0]
        self.assertNotIn("secret.internal", entry.location)
        self.assertNotIn("token", entry.location)


class AuditFetcherTest(unittest.TestCase):
    def setUp(self) -> None:
        self.memory = InMemoryFetcher.with_samples()
        self.alpha = self.memory.files["alpha.txt"]
        self.tracker = FetchTracker(allowed_hosts={"example.com"})
        self.fetcher = AuditFetcher(self.memory, self.tracker)

    def test_complete_download_is_marked_received(self) -> None:
        with self.fetcher.download_file(
            ALLOWED_URL, len(self.alpha), key="alpha.txt"
        ) as f:
            self.assertEqual(f.read(), self.alpha)

        record = self.tracker.get("alpha.txt")
        self.assertEqual(record.bytes_received, len(self.alpha))
        self.assertTrue(record.is_complete)
        self.assertFalse(record.is_verified)
        self.assertFalse(record.written)
        self.assertIsNone(record.error)

    def test_budget_exceeded_keeps_known_bytes(self) -> None:
        with self.assertRaises(exceptions.DownloadLengthMismatchError):
            with self.fetcher.download_file(
                ALLOWED_URL, 5, key="alpha.txt"
            ):
                pass

        record = self.tracker.get("alpha.txt")
        # The whole payload was observed before the budget check fired.
        self.assertEqual(record.bytes_received, len(self.alpha))
        self.assertTrue(record.over_budget)
        self.assertFalse(record.is_complete)
        self.assertFalse(record.written)
        self.assertEqual(record.error.type, "DownloadLengthMismatchError")

    def test_http_error_is_recorded_and_reraised(self) -> None:
        with self.assertRaises(exceptions.DownloadHTTPError):
            with self.fetcher.download_file(
                MISSING_URL, 100, key="missing.txt"
            ):
                pass

        record = self.tracker.get("missing.txt")
        self.assertEqual(record.bytes_received, 0)
        self.assertEqual(record.error.type, "DownloadHTTPError")
        self.assertFalse(record.written)

    def test_two_materials_tracked_together(self) -> None:
        with self.fetcher.download_file(
            "https://example.com/alpha.txt", 64, key="alpha.txt"
        ) as f:
            f.read()
        with self.fetcher.download_file(
            "https://example.com/beta.txt", 64, key="beta.txt"
        ) as f:
            f.read()

        keys = {record.key for record in self.tracker.records()}
        self.assertEqual(keys, {"alpha.txt", "beta.txt"})
        for record in self.tracker.records():
            self.assertTrue(record.is_complete)
            self.assertEqual(
                record.bytes_received, len(self.memory.files[record.key])
            )

    def test_custom_key_overrides_url_path(self) -> None:
        with self.fetcher.download_file(
            ALLOWED_URL, 64, key="material-42"
        ) as f:
            f.read()
        self.assertIsNotNone(self.tracker.get("material-42"))

    def test_verify_success_and_persist(self) -> None:
        target = make_verifier(self.alpha)
        with tempfile.TemporaryDirectory() as tmp:
            destination = os.path.join(tmp, "out.bin")
            record = self.fetcher.download_verify(
                ALLOWED_URL,
                len(self.alpha),
                target.verify_length_and_hashes,
                destination,
                key="alpha.txt",
            )
            self.assertTrue(record.is_complete)
            self.assertTrue(record.is_verified)
            self.assertTrue(record.written)
            with open(destination, "rb") as written:
                self.assertEqual(written.read(), self.alpha)

    def test_verify_failure_not_persisted(self) -> None:
        # TargetFile describes different bytes -> verification must fail.
        target = make_verifier(b"totally different content")
        with tempfile.TemporaryDirectory() as tmp:
            destination = os.path.join(tmp, "out.bin")
            with self.assertRaises(exceptions.LengthOrHashMismatchError):
                self.fetcher.download_verify(
                    ALLOWED_URL,
                    len(self.alpha),
                    target.verify_length_and_hashes,
                    destination,
                    key="alpha.txt",
                )
            # Fully received and verified=false, nothing written to disk.
            record = self.tracker.get("alpha.txt")
            self.assertFalse(record.is_complete)
            self.assertFalse(record.is_verified)
            self.assertFalse(record.written)
            self.assertFalse(os.path.exists(destination))
            self.assertEqual(record.error.type, "LengthOrHashMismatchError")

    def test_received_but_unverified_is_distinct_state(self) -> None:
        # Download only (no verify): complete but not verified, not written.
        with self.fetcher.download_file(
            ALLOWED_URL, len(self.alpha), key="alpha.txt"
        ):
            pass
        entry = self.tracker.report()[0]
        self.assertTrue(entry.complete)
        self.assertFalse(entry.verified)
        self.assertFalse(entry.written)

    def test_report_distinguishes_three_states(self) -> None:
        # 1) fully received only
        with self.fetcher.download_file(
            "https://example.com/alpha.txt", 64, key="received"
        ):
            pass
        # 2) verified but not persisted
        target = make_verifier(self.alpha)
        self.fetcher.download_verify(
            ALLOWED_URL, len(self.alpha), target.verify_length_and_hashes,
            key="verified",
        )
        # 3) failed before landing on disk
        with self.assertRaises(exceptions.DownloadLengthMismatchError):
            with self.fetcher.download_file(
                "https://example.com/beta.txt", 1, key="failed"
            ):
                pass

        by_key = {entry.key: entry for entry in self.tracker.report()}
        self.assertTrue(by_key["received"].complete)
        self.assertFalse(by_key["received"].verified)
        self.assertTrue(by_key["verified"].verified)
        self.assertFalse(by_key["verified"].written)
        self.assertFalse(by_key["failed"].complete)
        self.assertIsNotNone(by_key["failed"].error)

    def test_inner_fetcher_is_used(self) -> None:
        # The wrapper delegates to the caller's fetcher.
        self.assertIs(self.fetcher.tracker, self.tracker)
        with self.fetcher.download_file(
            ALLOWED_URL, len(self.alpha), key="alpha.txt"
        ) as f:
            self.assertEqual(f.read(), self.alpha)


if __name__ == "__main__":
    unittest.main()
