import contextlib
import io
import json
import unittest
from pathlib import Path

from ncclient import manager
from ncclient.operations.retrieve import GetReply, GetSchemaReply
from ncclient.operations.rpc import RPCError, RPCReply

from deploy.rehearsal import receipts as receipts_module
from deploy.rehearsal.analysis import summarize_request
from deploy.rehearsal.cli import rehearse
from deploy.rehearsal.profile import load_profile
from deploy.rehearsal.receipts import replay_manifest
from deploy.rehearsal.runner import run_profile
from deploy.rehearsal.session import RecordingSession

REHEARSAL = Path(__file__).resolve().parents[2] / "deploy" / "rehearsal"
V1 = REHEARSAL / "configs" / "adapters-v1.json"
V2 = REHEARSAL / "configs" / "adapters-v2.json"


class TestOfflineRehearsal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = contextlib.ExitStack()
        import tempfile

        cls.output = Path(cls.tmp.enter_context(tempfile.TemporaryDirectory()))
        cls.result = rehearse(V1, V2, cls.output, cls.output / "report.md")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.close()

    def test_rehearsal_never_connects(self):
        self.assertEqual(self.result["network"]["before"]["connection_attempts"], 0)
        self.assertEqual(self.result["network"]["after"]["connection_attempts"], 0)

    def test_operations_are_compared_by_facts_not_names(self):
        rows = {
            (row["sample_id"], row["operation_id"]): row
            for row in self.result["operations"]
        }
        commit = rows[("juniper-mx", "commit-plain")]
        self.assertEqual(commit["before"]["request"]["root"]["local"], "commit")
        self.assertEqual(commit["after"]["request"]["root"]["local"], "commit-configuration")
        self.assertEqual(commit["decision"], "re-approve")

        read = rows[("juniper-mx", "read-get")]
        self.assertEqual(read["before"]["request"], read["after"]["request"])
        self.assertEqual(read["decision"], "keep-old-approval")

    def test_vendor_comment_payload_requires_new_approval(self):
        rows = {
            (row["sample_id"], row["operation_id"]): row
            for row in self.result["operations"]
        }
        comment = rows[("nokia-sros", "sros-commit-comment")]
        self.assertEqual(comment["before"]["request"], None)
        self.assertEqual(comment["after"]["request"]["root"]["local"], "commit")
        self.assertEqual(comment["decision"], "re-approve")

    def test_undeclared_capability_stays_blocked(self):
        rows = {
            (row["sample_id"], row["operation_id"]): row
            for row in self.result["operations"]
        }
        legacy = rows[("nokia-sros-legacy", "sros-md-cli-raw-command")]
        self.assertEqual(legacy["decision"], "blocked")
        self.assertIn("oper-global", legacy["reason"])

        defaults = rows[("alcatel-sr", "read-get-config-defaults")]
        self.assertEqual(defaults["decision"], "blocked")
        self.assertIn(":with-defaults", defaults["reason"])

    def test_default_handler_samples_stay_on_standard_reads(self):
        rows = {
            (row["sample_id"], row["operation_id"]): row
            for row in self.result["operations"]
        }
        read = rows[("cisco-nexus", "read-get-config")]
        self.assertEqual(read["before"]["handler_class"], "DefaultDeviceHandler")
        self.assertEqual(read["after"]["handler_class"], "NexusDeviceHandler")
        self.assertEqual(read["decision"], "keep-old-approval")


class TestRequestSummary(unittest.TestCase):
    def test_with_defaults_is_a_capability_need(self):
        xml = (
            '<nc:rpc xmlns:nc="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="1">'
            '<nc:get-config><nc:source><nc:running/></nc:source>'
            '<nc:with-defaults xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-with-defaults">'
            "report-all</nc:with-defaults></nc:get-config></nc:rpc>"
        )
        summary = summarize_request(xml, ["urn:ietf:params:netconf:capability:candidate:1.0"])
        self.assertIn(":with-defaults", summary["implied_capabilities"])
        self.assertEqual(summary["scope"]["options"]["with-defaults"], "report-all")

    def test_vendor_namespace_is_exposed_for_gap_check(self):
        xml = (
            '<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="1">'
            '<commit><comment xmlns="urn:nokia.com:sros:ns:yang:sr:ietf-netconf-augments">'
            "note</comment></commit></rpc>"
        )
        summary = summarize_request(xml, [])
        self.assertIn(
            "urn:nokia.com:sros:ns:yang:sr:ietf-netconf-augments",
            summary["namespaces"],
        )


class TestReceipts(unittest.TestCase):
    def _profile_and_samples(self):
        run = run_profile(str(V2))
        return load_profile(str(V2)), run["samples"]

    def test_junos_receipt_keeps_original_interpretation(self):
        profile, samples = self._profile_and_samples()
        records = replay_manifest(
            REHEARSAL / "receipts" / "v2-receipts.json", profile, samples
        )
        by_id = {record["receipt_id"]: record for record in records}
        base_ns = by_id["rcpt-v2-junos-get-schema-base-ns"]
        self.assertEqual(base_ns["pinned"]["status"], "parsed")
        self.assertTrue(base_ns["pinned"]["data_present"])
        self.assertGreater(base_ns["pinned"]["data_length"], len("module junos-configuration"))

    def test_sros_receipt_is_only_available_in_v2(self):
        profile, samples = self._profile_and_samples()
        v2_records = replay_manifest(
            REHEARSAL / "receipts" / "v2-receipts.json", profile, samples
        )
        by_id = {record["receipt_id"]: record for record in v2_records}
        self.assertIn("rcpt-v2-sros-md-cli", by_id)
        v1_profile = load_profile(str(V1))
        v1_run = run_profile(str(V1))
        v1_records = replay_manifest(
            REHEARSAL / "receipts" / "v2-receipts.json", v1_profile, v1_run["samples"]
        )
        v1_by_id = {record["receipt_id"]: record for record in v1_records}
        self.assertNotEqual(
            v1_by_id["rcpt-v2-sros-md-cli"]["pinned"]["status"], "parsed"
        )


if __name__ == "__main__":
    unittest.main()
