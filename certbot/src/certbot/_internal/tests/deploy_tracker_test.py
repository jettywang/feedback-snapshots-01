"""Tests for certbot._internal.deploy_tracker and tracked deploy-hook dispatch."""
import json
import os
import unittest
from unittest import mock

from certbot._internal import deploy_tracker
from certbot._internal import hooks
from certbot._internal import storage
from certbot.compat import filesystem
from certbot.tests import util as test_util


def _instruction(instruction_id="inst-1", lineage="/live/example",
                 lineagename="example", cert_version=2, hook="/hooks/end-a",
                 sans=("example.org",)):
    return deploy_tracker.DeployInstruction(
        instruction_id=instruction_id, lineage=lineage,
        lineagename=lineagename, cert_version=cert_version, hook=hook,
        sans=tuple(sans))


class DeployTrackerUnitTest(test_util.ConfigTestCase):
    """Unit tests for the three independent tracking logs."""

    def setUp(self):
        super().setUp()
        self.tracker = deploy_tracker.DeployTracker(self.config).load()

    def _state_on_disk(self):
        with open(self.tracker.state_path, encoding="utf-8") as file_h:
            return json.load(file_h)

    def test_load_missing_file_starts_empty(self):
        assert not os.path.exists(self.tracker.state_path)
        assert self.tracker.pending_instructions(2) == []

    def test_save_call_and_confirmation_are_separate_logs(self):
        instruction = _instruction()
        self.tracker.save_instruction(instruction)
        self.tracker.record_call(instruction, 0, "out", "err")
        self.tracker.confirm(instruction)

        state = self._state_on_disk()
        assert set(state) == {"saves", "calls", "confirmations"}
        assert len(state["saves"]) == 1
        assert len(state["calls"]) == 1
        assert len(state["confirmations"]) == 1
        assert state["calls"][0]["returncode"] == 0
        assert state["calls"][0]["succeeded"] is True
        assert state["calls"][0]["cert_version"] == 2

    def test_save_is_idempotent(self):
        instruction = _instruction()
        self.tracker.save_instruction(instruction)
        self.tracker.save_instruction(instruction)
        assert len(self._state_on_disk()["saves"]) == 1

    def test_confirmation_is_registered_once(self):
        instruction = _instruction()
        self.tracker.save_instruction(instruction)
        first = self.tracker.confirm(instruction)
        second = self.tracker.confirm(instruction)
        confirmations = self._state_on_disk()["confirmations"]
        assert len(confirmations) == 1
        assert first is second
        assert self.tracker.is_confirmed(instruction.lineage, instruction.hook, 2)

    def test_pending_excludes_confirmed_and_other_versions(self):
        end_a = _instruction(instruction_id="a", hook="/hooks/a", cert_version=2)
        end_b = _instruction(instruction_id="b", hook="/hooks/b", cert_version=2)
        stale = _instruction(instruction_id="old", hook="/hooks/c", cert_version=1)
        for instruction in (end_a, end_b, stale):
            self.tracker.save_instruction(instruction)
        # Endpoint A already confirmed version 2; endpoint B is still pending.
        self.tracker.confirm(end_a)

        pending = self.tracker.pending_instructions(2)
        pending_hooks = {item.hook for item in pending}
        assert pending_hooks == {"/hooks/b"}

    def test_stale_instruction_not_treated_as_current_work(self):
        # An instruction saved against version 1 must not surface once the
        # lineage has advanced to version 2, even if it was never confirmed.
        stale = _instruction(instruction_id="old", hook="/hooks/b", cert_version=1)
        self.tracker.save_instruction(stale)
        assert self.tracker.pending_instructions(2) == []
        # The stale record is still retained for the record, just not pending.
        assert len(self._state_on_disk()["saves"]) == 1

    def test_latest_cert_version_called_tracks_each_endpoint(self):
        end_a_v1 = _instruction(instruction_id="a1", hook="/hooks/a", cert_version=1)
        end_a_v2 = _instruction(instruction_id="a2", hook="/hooks/a", cert_version=2)
        end_b_v2 = _instruction(instruction_id="b2", hook="/hooks/b", cert_version=2)
        for instruction in (end_a_v1, end_a_v2, end_b_v2):
            self.tracker.record_call(instruction, 0, "", "")

        assert self.tracker.latest_cert_version_called("/live/example", "/hooks/a") == 2
        assert self.tracker.latest_cert_version_called("/live/example", "/hooks/b") == 2
        assert self.tracker.latest_cert_version_called("/live/example", "/hooks/missing") is None

    def test_state_survives_reload(self):
        instruction = _instruction()
        self.tracker.save_instruction(instruction)
        self.tracker.record_call(instruction, 1, "", "boom")

        reloaded = deploy_tracker.DeployTracker(self.config).load()
        assert reloaded.has_saved_instruction(instruction.instruction_id)
        assert reloaded.calls_for(instruction.lineage, instruction.hook)[0]["stderr"] == "boom"
        assert not reloaded.is_confirmed(instruction.lineage, instruction.hook, 2)

    def test_corrupt_state_raises_tracker_error(self):
        filesystem.makedirs(self.config.deploy_tracker_dir)
        with open(os.path.join(self.config.deploy_tracker_dir,
                               "deploy-state.json"), "w", encoding="utf-8") as file_h:
            file_h.write("{not json")
        with self.assertRaises(deploy_tracker.DeployTrackerError):
            deploy_tracker.DeployTracker(self.config).load()


class TrackedDeployHooksAcceptanceTest(test_util.ConfigTestCase):
    """End-to-end behavior of tracked deploy-hook dispatch with retries."""

    def setUp(self):
        super().setUp()
        self.config.directory_hooks = False
        self.config.dry_run = False
        self.config.run_deploy_hooks = False

        rc_path = test_util.make_lineage(self.config.config_dir,
                                         "sample-renewal.conf")
        self.lineage = storage.RenewableCert(rc_path, self.config)
        # Capture SANs up front: successor fixtures are simple byte payloads
        # rather than parseable certificates, just as renew_cert reuses the
        # originally requested SAN list instead of re-reading the new cert.
        self.cert_sans = self.lineage.sans()

        self.hooks_dir = os.path.join(self.tempdir, "endpoints")
        filesystem.makedirs(self.hooks_dir)
        # A file whose presence makes the second endpoint fail on demand.
        self.failure_sentinel = os.path.join(self.tempdir, "fail-second")
        self.endpoint_one = self._write_endpoint("endpoint-one")
        self.endpoint_two = self._write_endpoint("endpoint-two")
        self.config.deploy_hook = None

    def _write_endpoint(self, name):
        log_path = os.path.join(self.tempdir, f"{name}.log")
        sentinel = self.failure_sentinel
        script = os.path.join(self.hooks_dir, name)
        body = (
            "#!/bin/sh\n"
            f"echo \"version=$RENEWED_LINEAGE\" >> {log_path}\n"
            # Only the second endpoint honors the failure sentinel.
            + ("if [ \"%s\" = \"endpoint-two\" ] && [ -f %s ]; then exit 1; fi\n"
               % (name, sentinel))
        )
        with open(script, "w", encoding="utf-8") as file_h:
            file_h.write(body)
        filesystem.chmod(script, 0o755)
        return script

    def _endpoint_log(self, name):
        log_path = os.path.join(self.tempdir, f"{name}.log")
        if not os.path.exists(log_path):
            return []
        with open(log_path, encoding="utf-8") as file_h:
            return [line.strip() for line in file_h if line.strip()]

    def _bump_lineage_version(self, cert_version):
        """Create a complete new archive version and point live links at it."""
        prior = self.lineage.latest_common_version()
        new_version = self.lineage.save_successor(
            prior, f"cert{cert_version}".encode(), b"key",
            f"chain{cert_version}".encode(), self.config)
        self.lineage.update_all_links_to(new_version)
        assert new_version == cert_version
        return new_version

    def _tracker(self):
        return deploy_tracker.DeployTracker(self.config).load()

    def test_partial_failure_then_retry_with_new_candidate(self):
        # Two recording hooks act as the two integration endpoints.
        with mock.patch.object(hooks, "collect_deploy_hooks",
                               return_value=[self.endpoint_one, self.endpoint_two]):
            # --- First renewal: candidate version 2, second endpoint fails. ---
            open(self.failure_sentinel, "w").close()
            self._bump_lineage_version(2)
            invoked = hooks.tracked_deploy_hooks(self.config, self.cert_sans,
                                                 self.lineage)

            # Both endpoints were asked to deploy version 2.
            assert invoked == {self.endpoint_one: 2, self.endpoint_two: 2}
            tracker = self._tracker()
            assert tracker.latest_cert_version_called(
                self.lineage.live_dir, self.endpoint_one) == 2
            assert tracker.latest_cert_version_called(
                self.lineage.live_dir, self.endpoint_two) == 2
            # Only the first endpoint confirmed; the second stays pending.
            assert tracker.is_confirmed(
                self.lineage.live_dir, self.endpoint_one, 2)
            assert not tracker.is_confirmed(
                self.lineage.live_dir, self.endpoint_two, 2)
            pending = tracker.pending_instructions(2)
            assert [item.hook for item in pending] == [self.endpoint_two]

            # --- Retry before a new candidate: first endpoint not re-confirmed. ---
            retry_invoked = hooks.tracked_deploy_hooks(
                self.config, self.cert_sans, self.lineage)
            # The already-confirmed endpoint is skipped entirely.
            assert retry_invoked == {self.endpoint_two: 2}
            tracker = self._tracker()
            assert len(tracker.confirmed_endpoints(self.lineage.live_dir)) == 1
            # The endpoint-one shell script still ran exactly once.
            assert len(self._endpoint_log("endpoint-one")) == 1
            # Endpoint two failed again while the sentinel remains.
            assert len(self._endpoint_log("endpoint-two")) == 2

            # --- A new candidate (version 3) is prepared before the next retry. ---
            os.remove(self.failure_sentinel)
            self._bump_lineage_version(3)
            final_invoked = hooks.tracked_deploy_hooks(
                self.config, self.cert_sans, self.lineage)

            # The old version-2 instruction must not be treated as current work;
            # both endpoints dispatch the fresh version-3 candidate.
            assert final_invoked == {
                self.endpoint_one: 3, self.endpoint_two: 3}
            tracker = self._tracker()
            assert tracker.pending_instructions(3) == []
            assert tracker.is_confirmed(
                self.lineage.live_dir, self.endpoint_one, 3)
            assert tracker.is_confirmed(
                self.lineage.live_dir, self.endpoint_two, 3)

        # Acceptance: which certificate version each endpoint actually ran.
        assert self._endpoint_log("endpoint-one") == [
            f"version={self.lineage.live_dir}",
            f"version={self.lineage.live_dir}",
        ]
        assert self._endpoint_log("endpoint-two") == [
            f"version={self.lineage.live_dir}",
            f"version={self.lineage.live_dir}",
            f"version={self.lineage.live_dir}",
        ]

        # Confirmations are never double-registered per (lineage, hook, version).
        # Endpoint one confirmed both versions; endpoint two failed version 2
        # twice and therefore only ever confirmed version 3.
        state = self._read_state()
        confirmation_keys = [
            (record["hook"], record["cert_version"])
            for record in state["confirmations"]
        ]
        assert sorted(confirmation_keys) == sorted([
            (self.endpoint_one, 2),
            (self.endpoint_one, 3),
            (self.endpoint_two, 3),
        ])
        assert len(confirmation_keys) == len(set(confirmation_keys))
        # Endpoint two's failed v2 attempts live in the call log, not the
        # confirmation log, proving the three logs stay independent.
        two_calls = [
            record for record in state["calls"]
            if record["hook"] == self.endpoint_two
        ]
        assert [record["cert_version"] for record in two_calls] == [2, 2, 3]
        assert [record["succeeded"] for record in two_calls] == [False, False, True]
        # The three logs remain distinct end to end.
        assert set(state) == {"saves", "calls", "confirmations"}

    def _read_state(self):
        with open(self._tracker().state_path, encoding="utf-8") as file_h:
            return json.load(file_h)

    def test_dry_run_keeps_untracked_entry_point(self):
        # Dry runs use the legacy entry point and must persist no tracker state.
        self.config.dry_run = True
        with mock.patch.object(hooks, "_run_deploy_hook") as mock_run:
            hooks.deploy_hook(self.config, self.cert_sans,
                              self.lineage.live_dir)
            assert mock_run.call_count == 0  # no hooks configured here

        self.config.deploy_hook = self.endpoint_one
        with mock.patch.object(hooks, "_run_deploy_hook") as mock_run:
            hooks.deploy_hook(self.config, self.cert_sans,
                              self.lineage.live_dir)
            mock_run.assert_called_once()
        assert not os.path.exists(
            os.path.join(self.config.deploy_tracker_dir, "deploy-state.json"))


if __name__ == "__main__":
    unittest.main()
