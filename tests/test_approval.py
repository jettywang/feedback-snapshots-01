# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""
<Program Name>
  test_approval.py

<Purpose>
  Acceptance tests for sub-layout approval evidence.

  A build pipeline is modeled as a parent (root) layout that delegates two
  independent steps ("delegate-a" and "delegate-b") to two small local
  sub-layouts. These tests assert that after a sub-layout has run, the parent
  can determine from the returned summary link *which of the sub-layout's own
  rules* were actually checked, and that the parent only relies on that real
  coverage.

  Scenarios covered:
    * each sub-layout records the rules it passed on its summary link,
    * two sub-layouts producing identical artifacts remain traceable to
      different approval paths,
    * a sub-layout which itself verifies successfully, but never ran a rule the
      parent requires, is rejected with ApprovalInsufficientError (success but
      insufficient evidence).

"""

import copy
import os
import unittest

from in_toto import approval
from in_toto.exceptions import ApprovalInsufficientError
from in_toto.models.layout import Layout, Step, SUBLAYOUT_LINK_DIR_FORMAT
from in_toto.models.link import FILENAME_FORMAT, Link
from in_toto.models.metadata import Metablock
from in_toto.verifylib import in_toto_verify
from tests.common import SignerStore, TmpDirMixin

# Both sub-layouts operate on the very same artifact (same path + hash), so the
# only thing that distinguishes their summaries is the recorded approval path.
ARTIFACT = {"artifact.bin": {"sha256": "ab" * 32}}

# The two rule sets express different checks over the identical artifact.
RULE_CREATE = [["CREATE", "artifact.bin"]]
RULE_ALLOW = [["ALLOW", "artifact.bin"]]


class TestSublayoutApproval(unittest.TestCase, TmpDirMixin):
    """End-to-end acceptance tests for sub-layout approval evidence."""

    @classmethod
    def setUpClass(cls):
        cls.set_up_test_dir()

        # The project owner signs the root layout and (the contents of) the
        # sub-layouts. Two distinct functionaries perform the delegated steps.
        cls.owner = SignerStore.rsa
        cls.owner_pub = SignerStore.rsa_pub
        cls.func_a = SignerStore.ecdsa
        cls.func_a_pub = SignerStore.ecdsa_pub
        cls.func_b = SignerStore.ed25519
        cls.func_b_pub = SignerStore.ed25519_pub

        cls.keyid_a = cls.func_a.public_key.keyid
        cls.keyid_b = cls.func_b.public_key.keyid

        cls.link_dir_a = cls._build_sublayout(
            "delegate-a",
            "sublayout-A",
            cls.func_a,
            cls.func_a_pub,
            RULE_CREATE,
        )
        cls.link_dir_b = cls._build_sublayout(
            "delegate-b",
            "sublayout-B",
            cls.func_b,
            cls.func_b_pub,
            RULE_ALLOW,
        )

        cls._build_parent_layout()

        # Rule ids the parent may demand from either delegated sub-layout.
        cls.require_create = [
            approval.rule_id("build", "products", ["CREATE", "artifact.bin"])
        ]
        cls.require_allow = [
            approval.rule_id("build", "products", ["ALLOW", "artifact.bin"])
        ]

    @classmethod
    def tearDownClass(cls):
        cls.tear_down_test_dir()

    @classmethod
    def _build_sublayout(
        cls, parent_step_name, layout_id, functionary, functionary_pub, rules
    ):
        """Create a one-step sub-layout, its delegated step metadata and the
        subdirectory of functionary links from which it is verified as part of
        the parent."""
        # The sub-layout itself has a single step named "build".
        step = Step(name="build", pubkeys=[functionary.public_key.keyid])
        step.expected_products = rules

        sublayout = Layout(
            steps=[step],
            keys={functionary.public_key.keyid: functionary_pub},
            readme=layout_id,
        )
        sublayout_metadata = Metablock(signed=sublayout)
        # The delegated step metadata is signed by the functionary; its layout
        # contents are verified against the owner key during recursive
        # verification.
        sublayout_metadata.create_signature(functionary)
        sublayout_metadata.dump(
            FILENAME_FORMAT.format(
                step_name=parent_step_name,
                keyid=functionary.public_key.keyid,
            )
        )

        # Functionary links for the sub-layout live in a nested directory named
        # after the parent step and the functionary keyid.
        sub_dir = SUBLAYOUT_LINK_DIR_FORMAT.format(
            name=parent_step_name, keyid=functionary.public_key.keyid
        )
        os.makedirs(sub_dir)

        link = Link(
            name="build",
            command=[],
            materials={},
            products=ARTIFACT,
            byproducts={"return-value": 0},
        )
        link_metadata = Metablock(signed=link)
        link_metadata.create_signature(functionary)
        link_filename = FILENAME_FORMAT.format(
            step_name="build", keyid=functionary.public_key.keyid
        )
        link_metadata.dump(os.path.join(sub_dir, link_filename))

        return sub_dir

    @classmethod
    def _build_parent_layout(cls):
        """Root layout delegating two independent steps to two sub-layouts."""
        step_a = Step(name="delegate-a", pubkeys=[cls.keyid_a])
        step_b = Step(name="delegate-b", pubkeys=[cls.keyid_b])

        parent = Layout(
            steps=[step_a, step_b],
            keys={
                cls.keyid_a: cls.func_a_pub,
                cls.keyid_b: cls.func_b_pub,
            },
            readme="parent-layout",
        )
        cls.parent_metadata = Metablock(signed=parent)
        cls.parent_metadata.create_signature(cls.owner)

    def _verify_parent(self, required=None):
        metadata = copy.deepcopy(self.parent_metadata)
        return in_toto_verify(
            metadata,
            {self.owner_pub["keyid"]: self.owner_pub},
            persist_inspection_links=False,
            required_approval_rules=required,
        )

    def _verify_sublayout(
        self, parent_step_name, functionary_pub, link_dir, summary_name
    ):
        """Verify one sub-layout directly and return its summary link."""
        sub_path = FILENAME_FORMAT.format(
            step_name=parent_step_name, keyid=functionary_pub["keyid"]
        )
        sub_metadata = Metablock.load(sub_path)
        return in_toto_verify(
            sub_metadata,
            {functionary_pub["keyid"]: functionary_pub},
            link_dir_path=link_dir,
            step_name=summary_name,
            persist_inspection_links=False,
        )

    def test_sublayouts_record_their_own_passed_rules(self):
        """Each sub-layout summary exposes the rules it actually checked."""
        summary_a = self._verify_sublayout(
            "delegate-a", self.func_a_pub, self.link_dir_a, "delegate-a"
        )
        summary_b = self._verify_sublayout(
            "delegate-b", self.func_b_pub, self.link_dir_b, "delegate-b"
        )

        record_a = approval.get_approval(summary_a)
        record_b = approval.get_approval(summary_b)

        self.assertIsNotNone(record_a)
        self.assertIsNotNone(record_b)

        self.assertEqual(record_a["layout"], "sublayout-A")
        self.assertEqual(record_b["layout"], "sublayout-B")

        self.assertEqual(
            record_a["rules_passed"],
            ["build:products:CREATE artifact.bin"],
        )
        self.assertEqual(
            record_b["rules_passed"],
            ["build:products:ALLOW artifact.bin"],
        )

    def test_identical_artifacts_keep_distinct_approval_paths(self):
        """Same materials/products, but the approval evidence still differs."""
        summary_a = self._verify_sublayout(
            "delegate-a", self.func_a_pub, self.link_dir_a, "delegate-a"
        )
        summary_b = self._verify_sublayout(
            "delegate-b", self.func_b_pub, self.link_dir_b, "delegate-b"
        )

        # The summary artifacts are identical ...
        self.assertEqual(summary_a.products, summary_b.products)
        self.assertEqual(summary_a.materials, summary_b.materials)

        # ... yet they trace back to different approval paths.
        self.assertNotEqual(
            approval.passed_rules(summary_a), approval.passed_rules(summary_b)
        )

    def test_parent_verifies_without_extra_evidence_requirement(self):
        """Parent verification passes when it imposes no extra coverage."""
        summary = self._verify_parent()
        # The root layout declares no rules itself, so its own approval record
        # exists but lists no checked rules.
        record = approval.get_approval(summary)
        self.assertIsNotNone(record)
        self.assertEqual(record["rules_checked"], [])

    def test_success_but_insufficient_evidence_is_rejected(self):
        """A sub-layout that passed, but lacks a required rule, is rejected.

        Sub-layout B verifies successfully on its own (its ALLOW rule passes),
        but it never ran the CREATE rule the parent requires. The parent must
        reject it based on the child's actual coverage rather than its success.
        """
        # Sanity check: sub-layout B succeeds in isolation.
        summary_b = self._verify_sublayout(
            "delegate-b", self.func_b_pub, self.link_dir_b, "delegate-b"
        )
        self.assertEqual(
            approval.passed_rules(summary_b),
            {"build:products:ALLOW artifact.bin"},
        )

        with self.assertRaises(ApprovalInsufficientError) as ctx:
            self._verify_parent(required=self.require_create)

        message = str(ctx.exception)
        self.assertIn("CREATE", message)
        # The error must point at the sub-layout that lacked the evidence.
        self.assertIn("sublayout-B", message)

    def test_required_evidence_that_is_covered_passes(self):
        """A sub-layout that actually covered a required rule satisfies the
        parent's coverage assertion (positive path)."""
        summary_a = self._verify_sublayout(
            "delegate-a", self.func_a_pub, self.link_dir_a, "delegate-a"
        )
        # Sub-layout A really ran CREATE, so asserting CREATE coverage passes.
        approval.assert_parent_coverage(summary_a, self.require_create)

        # Conversely, asserting ALLOW coverage against A must fail, proving the
        # check reflects actual coverage and not blanket success.
        with self.assertRaises(ApprovalInsufficientError):
            approval.assert_parent_coverage(summary_a, self.require_allow)

    def test_parent_passes_when_every_delegation_covers_requirement(self):
        """Positive end-to-end: both sub-layouts cover the required rule, so a
        parent verification that demands it completes successfully."""
        # Build two independent CREATE-covering sub-layouts under fresh names so
        # they do not collide with the class-level fixtures on disk.
        dir_x = self._build_sublayout(
            "delegate-x",
            "sublayout-X",
            self.func_a,
            self.func_a_pub,
            RULE_CREATE,
        )
        dir_y = self._build_sublayout(
            "delegate-y",
            "sublayout-Y",
            self.func_b,
            self.func_b_pub,
            RULE_CREATE,
        )

        step_x = Step(name="delegate-x", pubkeys=[self.keyid_a])
        step_y = Step(name="delegate-y", pubkeys=[self.keyid_b])
        parent = Layout(
            steps=[step_x, step_y],
            keys={
                self.keyid_a: self.func_a_pub,
                self.keyid_b: self.func_b_pub,
            },
            readme="parent-create-only",
        )
        parent_metadata = Metablock(signed=parent)
        parent_metadata.create_signature(self.owner)

        # Both sub-layouts genuinely ran CREATE: requiring CREATE must pass.
        summary = in_toto_verify(
            copy.deepcopy(parent_metadata),
            {self.owner_pub["keyid"]: self.owner_pub},
            persist_inspection_links=False,
            required_approval_rules=self.require_create,
        )
        self.assertEqual(summary.products, ARTIFACT)
        self.assertTrue(os.path.isdir(dir_x))
        self.assertTrue(os.path.isdir(dir_y))

    def test_approval_is_externally_disclosable_and_serializable(self):
        """The approval record lives in byproducts and round-trips JSON."""
        summary_a = self._verify_sublayout(
            "delegate-a", self.func_a_pub, self.link_dir_a, "delegate-a"
        )
        self.assertIn(approval.APPROVAL_KEY, summary_a.byproducts)

        path = os.path.join(self.test_dir, "summary-a.link")
        Metablock(signed=summary_a).dump(path)
        reloaded = Metablock.load(path).get_payload()

        self.assertEqual(
            approval.get_approval(reloaded)["rules_passed"],
            ["build:products:CREATE artifact.bin"],
        )


class TestApprovalRecordHelpers(unittest.TestCase):
    """Unit tests for the approval record data structure itself."""

    def test_record_and_read_back(self):
        record = approval.new_approval("layout-x")
        approval.record_rule(
            record, "step", "products", ["CREATE", "f"], approval.RESULT_PASS
        )
        approval.record_rule(
            record, "step", "materials", ["DISALLOW", "*"], approval.RESULT_FAIL
        )

        self.assertEqual(record["layout"], "layout-x")
        self.assertEqual(len(record["rules_checked"]), 2)
        self.assertEqual(
            record["rules_passed"], ["step:products:CREATE f"]
        )
        self.assertEqual(
            record["items"]["step"]["products"][0]["rule"], ["CREATE", "f"]
        )
        self.assertEqual(
            record["items"]["step"]["materials"][0]["result"],
            approval.RESULT_FAIL,
        )

    def test_invalid_source_type_and_result_raise(self):
        record = approval.new_approval()
        with self.assertRaises(ValueError):
            approval.record_rule(
                record, "s", "nope", ["ALLOW", "x"], approval.RESULT_PASS
            )
        with self.assertRaises(ValueError):
            approval.record_rule(
                record, "s", "products", ["ALLOW", "x"], "maybe"
            )

    def test_link_without_approval_has_no_coverage(self):
        plain = Link(name="plain", materials={}, products={})
        self.assertIsNone(approval.get_approval(plain))
        self.assertEqual(approval.passed_rules(plain), set())

        # An object without a byproducts attribute must be handled gracefully.
        self.assertIsNone(approval.get_approval(object()))

    def test_attach_then_assert_coverage(self):
        record = approval.new_approval("layout-y")
        approval.record_rule(
            record, "build", "products", ["CREATE", "a"], approval.RESULT_PASS
        )
        link = Link(name="build", materials={}, products={})
        approval.attach_approval(link, record)

        required = [approval.rule_id("build", "products", ["CREATE", "a"])]
        approval.assert_parent_coverage(link, required)

        # Mutating the original record after attach must not change the link.
        record["rules_passed"].append("tampered")
        self.assertNotIn("tampered", approval.get_approval(link)["rules_passed"])

        with self.assertRaises(ApprovalInsufficientError):
            approval.assert_parent_coverage(
                link,
                [approval.rule_id("build", "products", ["DELETE", "a"])],
            )


if __name__ == "__main__":
    unittest.main()