# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""
<Program Name>
  test_byproducts.py

<Purpose>
  Test byproduct retention policies and their use in runlib entry points.

"""

import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

from in_toto.byproducts import ByproductRetentionPolicy
from in_toto.models.link import FILENAME_FORMAT
from in_toto.models.metadata import Metadata
from in_toto.runlib import (
    _subprocess_run_duplicate_streams,
    execute_link,
    in_toto_record_start,
    in_toto_record_stop,
    in_toto_run,
)
from tests.common import PEMS, SignerStore, TmpDirMixin, VersionedPython

_COMMAND = [
    VersionedPython,
    "-c",
    (
        "import sys;"
        "print('artifact: pkg.tar.gz');"
        "print('token: super-secret');"
        "sys.stderr.write('artifact: pkg.tar.gz\\n');"
        "sys.stderr.write('internal-note\\n');"
        "sys.exit(3)"
    ),
]


class TestByproductRetentionPolicy(unittest.TestCase):
    """Test policy parsing, matching, and byproduct rewriting."""

    def test_policy_digest_is_stable(self):
        """Same configuration yields same digest; changed config differs."""
        policy1 = ByproductRetentionPolicy(stdout=["ok: .*"])
        policy2 = ByproductRetentionPolicy(stdout=["ok: .*"])
        policy3 = ByproductRetentionPolicy(stdout=["other: .*"])

        self.assertEqual(policy1.policy_digest, policy2.policy_digest)
        self.assertNotEqual(policy1.policy_digest, policy3.policy_digest)
        self.assertEqual(
            policy1.apply({})["byproduct-policy-digest"],
            {"sha256": policy1.policy_digest},
        )

    def test_policy_rejects_unknown_fields(self):
        """A typo in a policy file is reported, not ignored."""
        with self.assertRaises(ValueError):
            ByproductRetentionPolicy.from_dict({"stdoutt": [".*"]})

    def test_policy_rejects_bad_regex(self):
        """Invalid regexes are rejected."""
        with self.assertRaises(ValueError):
            ByproductRetentionPolicy(stdout=["("])
        with self.assertRaises(ValueError):
            ByproductRetentionPolicy(stderr=[1])

    def test_policy_rejects_reserved_retain_keys(self):
        """Generated keys cannot be overwritten through retain."""
        for key in ["stdout", "stdout-digest", "byproduct-policy-digest"]:
            with self.assertRaises(ValueError):
                ByproductRetentionPolicy(retain=[key])

    def test_policy_rejects_bad_digest_algorithm(self):
        """Unsupported digest algorithms fail early."""
        with self.assertRaises(ValueError):
            ByproductRetentionPolicy(digest_algorithm="rot13")

    def test_apply_keeps_exit_status_and_filters_streams(self):
        """Only allowlisted lines survive; counts and digests are recorded."""
        policy = ByproductRetentionPolicy(stdout=["artifact: .*"])
        byproducts = {
            "stdout": "artifact: a\nsecret: b\nartifact: c\n",
            "stderr": "warning\n",
            "return-value": 7,
            "extra": "ignored",
        }

        result = policy.apply(byproducts)

        self.assertEqual(result["stdout"], "artifact: a\nartifact: c\n")
        self.assertEqual(result["stderr"], "")
        self.assertEqual(result["return-value"], 7)
        self.assertNotIn("extra", result)

        self.assertEqual(result["stdout-lines"], 3)
        self.assertEqual(result["stdout-retained-lines"], 2)
        self.assertEqual(result["stdout-suppressed-lines"], 1)
        self.assertEqual(result["stderr-lines"], 1)
        self.assertEqual(result["stderr-retained-lines"], 0)

        self.assertEqual(
            result["stdout-digest"],
            {"sha256": _sha256(byproducts["stdout"])},
        )
        self.assertEqual(
            result["stdout-retained-digest"],
            {"sha256": _sha256(result["stdout"])},
        )
        self.assertEqual(result["stdout-bytes"], len(byproducts["stdout"]))
        self.assertEqual(result["stdout-retained-bytes"], len(result["stdout"]))

    def test_apply_handles_crlf_and_unterminated_lines(self):
        """Windows line endings and missing final newlines are handled."""
        policy = ByproductRetentionPolicy(stdout=["keep"])
        result = policy.apply(
            {"stdout": "keep\r\ndrop\r\nkeep", "return-value": 0}
        )

        self.assertEqual(result["stdout"], "keep\nkeep\n")
        self.assertEqual(result["stdout-retained-lines"], 2)
        self.assertEqual(result["stdout-suppressed-lines"], 1)

    def test_apply_requires_string_streams(self):
        """Non-string stream values are rejected."""
        policy = ByproductRetentionPolicy()
        with self.assertRaises(ValueError):
            policy.apply({"stdout": 42})


class TestByproductRetentionInSubprocess(unittest.TestCase):
    """Test the public console is filtered while raw streams are captured."""

    def test_console_is_filtered_before_output(self):
        """Disallowed lines never reach parent stdout/stderr."""
        policy = ByproductRetentionPolicy(
            stdout=["artifact: .*"], stderr=["artifact: .*"]
        )

        real_stdout = sys.stdout
        real_stderr = sys.stderr
        fake_stdout = io.StringIO()
        fake_stderr = io.StringIO()
        try:
            sys.stdout = fake_stdout
            sys.stderr = fake_stderr
            code, out, err = _subprocess_run_duplicate_streams(
                _COMMAND, 10, byproduct_policy=policy
            )
        finally:
            sys.stdout = real_stdout
            sys.stderr = real_stderr

        self.assertEqual(code, 3)
        self.assertEqual(fake_stdout.getvalue(), "artifact: pkg.tar.gz\n")
        self.assertEqual(fake_stderr.getvalue(), "artifact: pkg.tar.gz\n")

        # Raw streams are still available internally for digesting.
        self.assertIn("token: super-secret", out)
        self.assertIn("internal-note", err)

    def test_echo_streams_can_be_disabled(self):
        """record_only mode captures without writing to the public log."""
        policy = ByproductRetentionPolicy(stdout=[".*"], stderr=[".*"])

        real_stdout = sys.stdout
        fake_stdout = io.StringIO()
        try:
            sys.stdout = fake_stdout
            code, out, _ = _subprocess_run_duplicate_streams(
                _COMMAND, 10, byproduct_policy=policy, echo_streams=False
            )
        finally:
            sys.stdout = real_stdout

        self.assertEqual(code, 3)
        self.assertEqual(fake_stdout.getvalue(), "")
        self.assertIn("token: super-secret", out)


class TestExecuteLinkWithPolicy(unittest.TestCase):
    """Test execute_link returns only retained stream content."""

    def test_execute_link_applies_policy(self):
        """Returned byproducts hold filtered streams and the exit status."""
        policy = ByproductRetentionPolicy(stdout=["artifact: .*"])

        with contextlib.redirect_stdout(
            io.StringIO()
        ), contextlib.redirect_stderr(io.StringIO()):
            byproducts = execute_link(_COMMAND, True, 10, policy)

        self.assertEqual(byproducts["stdout"], "artifact: pkg.tar.gz\n")
        self.assertEqual(byproducts["stderr"], "")
        self.assertEqual(byproducts["return-value"], 3)
        self.assertEqual(byproducts["stdout-suppressed-lines"], 1)

    def test_timeout_raises_before_any_unfiltered_output(self):
        """A timed-out command does not leak disallowed partial output."""
        policy = ByproductRetentionPolicy(stdout=["build: .*"])
        command = [
            VersionedPython,
            "-c",
            (
                "import time; print('secret: partial');"
                " print('build: partial'); time.sleep(10)"
            ),
        ]

        fake_stdout = io.StringIO()
        with (
            contextlib.redirect_stdout(fake_stdout),
            self.assertRaises(subprocess.TimeoutExpired),
        ):
            _subprocess_run_duplicate_streams(
                command, 1, byproduct_policy=policy
            )

        self.assertNotIn("secret", fake_stdout.getvalue())

    def test_execute_link_policy_implies_recording(self):
        """A policy records streams even when record_streams is False."""
        policy = ByproductRetentionPolicy(stdout=["artifact: .*"])

        with contextlib.redirect_stdout(
            io.StringIO()
        ), contextlib.redirect_stderr(io.StringIO()):
            byproducts = execute_link(_COMMAND, False, 10, policy)

        self.assertEqual(byproducts["stdout"], "artifact: pkg.tar.gz\n")
        self.assertEqual(byproducts["return-value"], 3)

    def test_execute_link_without_policy_is_unchanged(self):
        """Without a policy raw streams are returned, as before."""
        with contextlib.redirect_stdout(
            io.StringIO()
        ), contextlib.redirect_stderr(io.StringIO()):
            byproducts = execute_link(_COMMAND, True, 10)

        self.assertIn("token: super-secret", byproducts["stdout"])
        self.assertIn("internal-note", byproducts["stderr"])


class TestInTotoRunRetention(unittest.TestCase, TmpDirMixin):
    """Test the recording entry point applies the retention policy."""

    @classmethod
    def setUpClass(cls):
        cls.set_up_test_dir()
        cls.step_name = "retained_step"
        cls.signer = SignerStore.rsa
        cls.key = SignerStore.rsa_pub
        cls.link_path = FILENAME_FORMAT.format(
            step_name=cls.step_name, keyid=cls.key["keyid"]
        )

    @classmethod
    def tearDownClass(cls):
        cls.tear_down_test_dir()

    def tearDown(self):
        with contextlib.suppress(OSError):
            os.remove(self.link_path)

    def test_signed_byproducts_only_contain_allowed_lines(self):
        """Signed metadata excludes raw secrets; digest matches raw output."""
        policy = ByproductRetentionPolicy(
            stdout=["artifact: .*"], stderr=["artifact: .*"]
        )

        with contextlib.redirect_stdout(io.StringIO()) as public_stdout:
            metadata = in_toto_run(
                self.step_name,
                [],
                [],
                _COMMAND,
                signer=self.signer,
                byproduct_policy=policy,
            )

        # Public log only has allowed output.
        self.assertNotIn("super-secret", public_stdout.getvalue())
        self.assertIn("artifact: pkg.tar.gz", public_stdout.getvalue())

        # Dump and reload from disk to attest the persisted record.
        metadata.dump(self.link_path)
        written = Metadata.load(self.link_path)
        written.verify_signature(self.key)

        byproducts = written.get_payload().byproducts
        self.assertNotIn("super-secret", json.dumps(byproducts))
        self.assertNotIn("internal-note", json.dumps(byproducts))
        self.assertEqual(byproducts["stdout"], "artifact: pkg.tar.gz\n")
        self.assertEqual(byproducts["stderr"], "artifact: pkg.tar.gz\n")
        self.assertEqual(byproducts["return-value"], 3)

        # Digests allow checking the record against separately held logs.
        self.assertEqual(
            byproducts["stdout-digest"],
            {"sha256": _sha256(_raw_streams(policy)["stdout"])},
        )
        self.assertEqual(
            byproducts["stderr-digest"],
            {"sha256": _sha256(_raw_streams(policy)["stderr"])},
        )

    def test_policy_implies_stream_recording(self):
        """Passing a policy records streams even with record_streams=False."""
        policy = ByproductRetentionPolicy(stdout=["artifact: .*"])

        with contextlib.redirect_stdout(
            io.StringIO()
        ), contextlib.redirect_stderr(io.StringIO()):
            metadata = in_toto_run(
                self.step_name,
                [],
                [],
                _COMMAND,
                byproduct_policy=policy,
            )

        byproducts = metadata.get_payload().byproducts
        self.assertIn("stdout-digest", byproducts)
        self.assertEqual(byproducts["return-value"], 3)

    def test_normal_exit_keeps_only_allowlisted_byproducts(self):
        """A zero exit status is retained unchanged and contains no secrets."""
        policy = ByproductRetentionPolicy(stdout=["build: ok"])
        command = [
            VersionedPython,
            "-c",
            "print('build: ok'); print('debug: internal');",
        ]

        with contextlib.redirect_stdout(io.StringIO()):
            metadata = in_toto_run(
                self.step_name, [], [], command, byproduct_policy=policy
            )

        byproducts = metadata.get_payload().byproducts
        self.assertEqual(byproducts["return-value"], 0)
        self.assertEqual(byproducts["stdout"], "build: ok\n")
        self.assertEqual(byproducts["stdout-suppressed-lines"], 1)

    def test_policy_from_dict_and_json_file(self):
        """Policy can be loaded from a dict or a JSON file path."""
        policy_data = {"stdout": ["artifact: .*"], "retain": ["return-value"]}
        policy_path = Path("policy.json")
        policy_path.write_text(json.dumps(policy_data), encoding="utf8")

        for policy_arg in (policy_data, str(policy_path)):
            with contextlib.redirect_stdout(
                io.StringIO()
            ), contextlib.redirect_stderr(io.StringIO()):
                metadata = in_toto_run(
                    self.step_name,
                    [],
                    [],
                    _COMMAND,
                    byproduct_policy=policy_arg,
                )

            byproducts = metadata.get_payload().byproducts
            self.assertNotIn("super-secret", json.dumps(byproducts))
            self.assertEqual(byproducts["return-value"], 3)

        policy_path.unlink()

    def test_invalid_policy_argument_is_rejected(self):
        """Unsupported policy argument types fail clearly."""
        with self.assertRaises(ValueError):
            in_toto_run(
                self.step_name,
                [],
                [],
                [VersionedPython, "--version"],
                byproduct_policy=42,
            )


class TestInTotoRecordStopRetention(unittest.TestCase, TmpDirMixin):
    """Test split-step recording applies the retention policy."""

    @classmethod
    def setUpClass(cls):
        cls.set_up_test_dir()
        cls.step_name = "split_step"
        cls.signer = SignerStore.rsa
        cls.key = SignerStore.rsa_pub
        cls.link_path = FILENAME_FORMAT.format(
            step_name=cls.step_name, keyid=cls.key["keyid"]
        )

    @classmethod
    def tearDownClass(cls):
        cls.tear_down_test_dir()

    def tearDown(self):
        with contextlib.suppress(OSError):
            os.remove(self.link_path)

    def test_record_stop_filters_passed_byproducts(self):
        """Caller-supplied byproducts are filtered before signing."""
        policy = ByproductRetentionPolicy(stdout=["artifact: .*"])
        raw_byproducts = {
            "stdout": "artifact: a\nsecret: b\n",
            "stderr": "secret: c\n",
            "return-value": 9,
        }

        in_toto_record_start(self.step_name, [], signer=self.signer)
        in_toto_record_stop(
            self.step_name,
            [],
            signer=self.signer,
            byproducts=raw_byproducts,
            byproduct_policy=policy,
        )

        metadata = Metadata.load(self.link_path)
        metadata.verify_signature(self.key)
        byproducts = metadata.get_payload().byproducts
        self.assertEqual(byproducts["stdout"], "artifact: a\n")
        self.assertEqual(byproducts["stderr"], "")
        self.assertEqual(byproducts["return-value"], 9)
        self.assertNotIn("secret", json.dumps(byproducts))


class TestInTotoRunCLIWithPolicy(unittest.TestCase, TmpDirMixin):
    """Test in-toto-run reads a policy and passes the command exit status."""

    def assert_cli_sys_exit(self, cli_args, status):
        """Invoke in-toto-run CLI and assert its exit status."""
        from in_toto.in_toto_run import main as in_toto_run_main

        with (
            mock.patch.object(sys, "argv", ["in_toto_run.py", *cli_args]),
            self.assertRaises(SystemExit) as raise_ctx,
        ):
            in_toto_run_main()

        self.assertEqual(raise_ctx.exception.code, status)

    @classmethod
    def setUpClass(cls):
        cls.set_up_test_dir()
        cls.step_name = "cli_step"
        cls.rsa_key_path = str(PEMS / "rsa_private_unencrypted.pem")
        cls.key = SignerStore.rsa_pub
        cls.link_path = FILENAME_FORMAT.format(
            step_name=cls.step_name, keyid=cls.key["keyid"]
        )
        cls.policy_path = str(Path("policy.json").resolve())
        Path(cls.policy_path).write_text(
            json.dumps(
                {"stdout": ["artifact: .*"], "stderr": ["artifact: .*"]}
            ),
            encoding="utf8",
        )

    @classmethod
    def tearDownClass(cls):
        cls.tear_down_test_dir()

    def tearDown(self):
        with contextlib.suppress(OSError):
            os.remove(self.link_path)

    def test_cli_records_and_exit_status_is_passed_through(self):
        """CLI writes a signed, filtered link and exits with command status."""
        args = [
            "--step-name",
            self.step_name,
            "--signing-key",
            self.rsa_key_path,
            "--byproduct-policy",
            self.policy_path,
            "--",
            *_COMMAND,
        ]

        real_stdout = sys.stdout
        fake_stdout = io.StringIO()
        try:
            sys.stdout = fake_stdout
            self.assert_cli_sys_exit(args, 3)
        finally:
            sys.stdout = real_stdout

        self.assertNotIn("super-secret", fake_stdout.getvalue())

        metadata = Metadata.load(self.link_path)
        metadata.verify_signature(self.key)
        byproducts = metadata.get_payload().byproducts
        self.assertNotIn("super-secret", json.dumps(byproducts))
        self.assertEqual(byproducts["stdout"], "artifact: pkg.tar.gz\n")
        self.assertEqual(byproducts["return-value"], 3)


def _sha256(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _raw_streams(policy):
    """Run the test command without filtering to get the raw streams."""
    process = subprocess.run(
        _COMMAND, capture_output=True, text=True, check=False
    )
    return {"stdout": process.stdout, "stderr": process.stderr}


if __name__ == "__main__":
    unittest.main()
