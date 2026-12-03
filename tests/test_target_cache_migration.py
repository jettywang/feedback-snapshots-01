# Copyright 2026, the TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Offline audit of target cache reuse across two local naming layouts."""

from __future__ import annotations

import os
import tempfile
import unittest
from urllib import parse

from examples.cache_audit._audit import (
    CandidateState,
    Decision,
    audit_target_cache,
    build_demo_scenario,
    current_target_path,
    legacy_target_path,
    write_current_target,
)
from tuf.ngclient import Updater, UpdaterConfig


class TestTargetCacheMigration(unittest.TestCase):
    """Drive the real Updater cache lookup and download paths."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.scenario = build_demo_scenario(self.temp_dir.name)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_layouts_name_the_same_target_differently(self) -> None:
        target_path = "nested/dir/pkg.bin"
        self.assertEqual(
            legacy_target_path(self.scenario.legacy_dir, target_path),
            os.path.join(self.scenario.legacy_dir, "nested", "dir", "pkg.bin"),
        )
        self.assertEqual(
            current_target_path(self.scenario.current_dir, target_path),
            os.path.join(
                self.scenario.current_dir, parse.quote(target_path, "")
            ),
        )

    def test_find_cached_target_uses_content_not_legacy_filename(self) -> None:
        updater = self.scenario.updater

        info = updater.get_targetinfo("stable/pkg.bin")
        assert info is not None
        # Legacy content matches current metadata: accepted at legacy path.
        legacy = legacy_target_path(self.scenario.legacy_dir, "stable/pkg.bin")
        self.assertEqual(updater.find_cached_target(info, legacy), legacy)
        # The current generated path does not exist yet.
        self.assertIsNone(updater.find_cached_target(info))

        info = updater.get_targetinfo("updated/pkg.bin")
        assert info is not None
        # Same target path exists in both layouts, but both are old content.
        legacy = legacy_target_path(self.scenario.legacy_dir, "updated/pkg.bin")
        current = current_target_path(
            self.scenario.current_dir, "updated/pkg.bin"
        )
        self.assertIsNone(updater.find_cached_target(info, legacy))
        self.assertIsNone(updater.find_cached_target(info, current))

    def test_audit_reports_reuse_download_and_undetermined(self) -> None:
        scenario = self.scenario
        report = audit_target_cache(
            scenario.updater,
            scenario.target_paths,
            scenario.legacy_dir,
            scenario.current_dir,
        )

        by_path = {audit.target_path: audit for audit in report.targets}
        self.assertEqual(set(by_path), set(scenario.target_paths))

        stable = by_path["stable/pkg.bin"]
        self.assertIs(stable.decision, Decision.REUSABLE)
        self.assertIs(stable.legacy_state, CandidateState.HIT)
        self.assertIs(stable.current_state, CandidateState.MISSING)
        self.assertEqual(stable.reused_from, "legacy layout")
        self.assertIsNotNone(stable.migrated_to)
        self.assertIsNone(stable.downloaded_to)

        current_only = by_path["current-only/pkg.bin"]
        self.assertIs(current_only.decision, Decision.REUSABLE)
        self.assertEqual(current_only.reused_from, "current layout")
        self.assertIsNone(current_only.migrated_to)
        self.assertIsNone(current_only.downloaded_to)

        updated = by_path["updated/pkg.bin"]
        self.assertIs(updated.decision, Decision.DOWNLOAD_REQUIRED)
        self.assertIs(updated.legacy_state, CandidateState.STALE)
        self.assertIs(updated.current_state, CandidateState.STALE)
        self.assertIsNotNone(updated.downloaded_to)

        new = by_path["new/pkg.bin"]
        self.assertIs(new.decision, Decision.DOWNLOAD_REQUIRED)
        self.assertIs(new.legacy_state, CandidateState.MISSING)
        self.assertIs(new.current_state, CandidateState.MISSING)
        self.assertIsNotNone(new.downloaded_to)

        # The legacy-only file is not silently reused or deleted.
        self.assertEqual(len(report.undetermined), 1)
        self.assertEqual(report.undetermined[0].layout, "legacy")
        self.assertEqual(
            report.undetermined[0].path,
            legacy_target_path(
                scenario.legacy_dir, "obsolete/pkg.bin"
            ),
        )
        self.assertIn("left in place", report.undetermined[0].action)

    def test_audit_only_downloads_targets_without_content_match(self) -> None:
        scenario = self.scenario
        audit_target_cache(
            scenario.updater,
            scenario.target_paths,
            scenario.legacy_dir,
            scenario.current_dir,
        )

        # Only stale or missing targets cause target downloads. Metadata is
        # fetched from the in-memory repository, never from the network.
        self.assertEqual(
            sorted(scenario.fetcher.target_requests),
            ["new/pkg.bin", "updated/pkg.bin"],
        )
        self.assertNotIn("stable/pkg.bin", scenario.fetcher.target_requests)
        self.assertNotIn(
            "current-only/pkg.bin", scenario.fetcher.target_requests
        )

    def test_prefix_config_keeps_cache_identity(self) -> None:
        # Switching the download naming configuration changes the URL used for
        # target fetches, not the verified local cache identity.
        with tempfile.TemporaryDirectory() as temp_dir:
            scenario = build_demo_scenario(
                temp_dir, consistent_snapshot=True
            )
            target_path = "updated/pkg.bin"
            current = current_target_path(scenario.current_dir, target_path)

            # Download once with hash prefixing disabled.
            first = Updater(
                scenario.metadata_dir,
                "https://offline.invalid/metadata/",
                scenario.current_dir,
                "https://offline.invalid/targets/",
                scenario.fetcher,
                config=UpdaterConfig(prefix_targets_with_hash=False),
                bootstrap=None,
            )
            first.refresh()
            info = first.get_targetinfo(target_path)
            assert info is not None
            first.download_target(info)
            self.assertEqual(
                scenario.fetcher.target_requests[-1], target_path
            )
            self.assertEqual(
                first.find_cached_target(info), current
            )

            # The same local file is still verified by a new Updater whose
            # download naming configuration prefixes targets with hashes.
            prefixed = Updater(
                scenario.metadata_dir,
                "https://offline.invalid/metadata/",
                scenario.current_dir,
                "https://offline.invalid/targets/",
                scenario.fetcher,
                config=UpdaterConfig(prefix_targets_with_hash=True),
                bootstrap=None,
            )
            prefixed.refresh()
            prefixed_info = prefixed.get_targetinfo(target_path)
            assert prefixed_info is not None
            self.assertEqual(
                prefixed.find_cached_target(prefixed_info), current
            )

            # A forced download uses the new URL but stores at the same
            # verified local cache path.
            prefixed.download_target(prefixed_info)
            expected = (
                f"updated/{prefixed_info.hashes['sha256']}.pkg.bin"
            )
            self.assertEqual(
                scenario.fetcher.target_requests[-1], expected
            )
            self.assertEqual(
                prefixed.find_cached_target(prefixed_info), current
            )

    def test_legacy_content_is_verified_by_current_metadata(self) -> None:
        scenario = self.scenario
        target_path = "stable/pkg.bin"
        legacy = legacy_target_path(scenario.legacy_dir, target_path)

        # Corrupt the legacy bytes *after* the scenario is created: the file is
        # still in the legacy layout, but no longer matches current metadata.
        with open(legacy, "wb") as f:
            f.write(b"tampered-content")

        report = audit_target_cache(
            scenario.updater,
            scenario.target_paths,
            scenario.legacy_dir,
            scenario.current_dir,
        )
        stable = next(
            audit
            for audit in report.targets
            if audit.target_path == target_path
        )

        self.assertIs(stable.decision, Decision.DOWNLOAD_REQUIRED)
        self.assertIs(stable.legacy_state, CandidateState.STALE)
        self.assertIsNotNone(stable.downloaded_to)
        self.assertIn("stale", stable.note)
        self.assertEqual(
            scenario.fetcher.target_requests.count(target_path), 1
        )

    def test_current_layout_stale_file_at_generated_path(self) -> None:
        scenario = self.scenario
        target_path = "updated/pkg.bin"
        current = current_target_path(scenario.current_dir, target_path)

        # The scenario already writes an old file at the current generated
        # path: existence alone must not make it a hit.
        self.assertTrue(os.path.isfile(current))
        info = scenario.updater.get_targetinfo(target_path)
        assert info is not None
        self.assertIsNone(scenario.updater.find_cached_target(info, current))

        # After a real download through Updater, the path matches metadata.
        scenario.updater.download_target(info)
        self.assertEqual(
            scenario.updater.find_cached_target(info, current), current
        )

    def test_no_metadata_entry_for_reachable_file(self) -> None:
        scenario = self.scenario
        target_path = "orphan/pkg.bin"
        write_current_target(
            scenario.current_dir, target_path, b"orphan-bytes"
        )

        report = audit_target_cache(
            scenario.updater,
            scenario.target_paths,
            scenario.legacy_dir,
            scenario.current_dir,
        )
        self.assertEqual(len(report.undetermined), 2)
        layouts = sorted(u.layout for u in report.undetermined)
        self.assertListEqual(layouts, ["current", "legacy"])


if __name__ == "__main__":
    unittest.main()
