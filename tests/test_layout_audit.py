# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""
<Program Name>
  test_layout_audit.py

<Author>
  in-toto contributors

<Started>
  Nov 30, 2026

<Copyright>
  See LICENSE for licensing information.

<Purpose>
  Test the pre-sign layout audit and the approved/proposed layout preview.
"""

import json
import unittest

import securesystemslib.exceptions

import in_toto.exceptions
from in_toto.in_toto_sign import main as in_toto_sign_main
from in_toto.layout_audit import (
    audit_layout,
    build_layout_previews,
    diff_layouts,
    format_audit,
    format_changes,
)
from in_toto.models.layout import Inspection, Layout, Step
from in_toto.models.metadata import Metablock
from tests import common

KEYID = common.SignerStore.rsa_pub["keyid"]


def _layout(**kwargs):
    """Build a small two-step layout with one inspection and one key."""
    defaults = {
        "steps": [
            Step(
                name="build",
                pubkeys=[KEYID],
                expected_products=[["CREATE", "foo.py"], ["DISALLOW", "*"]],
            ),
            Step(
                name="package",
                pubkeys=[KEYID],
                expected_materials=[
                    ["MATCH", "foo.py", "WITH", "PRODUCTS", "FROM", "build"],
                    ["DISALLOW", "*"],
                ],
                expected_products=[
                    ["CREATE", "foo.tar.gz"],
                    ["DISALLOW", "*"],
                ],
            ),
        ],
        "inspect": [
            Inspection(
                name="check",
                run=["true"],
                expected_materials=[
                    [
                        "MATCH",
                        "foo.tar.gz",
                        "WITH",
                        "PRODUCTS",
                        "FROM",
                        "package",
                    ]
                ],
                expected_products=[
                    ["MATCH", "foo.py", "WITH", "PRODUCTS", "FROM", "build"]
                ],
            )
        ],
        "keys": {KEYID: common.SignerStore.rsa_pub},
        "readme": "two-step layout",
    }
    defaults.update(kwargs)
    return Layout(**defaults)


class TestAuditLayout(unittest.TestCase):
    """Test in_toto.layout_audit.audit_layout."""

    def test_valid_layout_passes_without_mutation(self):
        layout = _layout()
        before = repr(layout)
        audit = audit_layout(layout)

        self.assertTrue(audit.ok)
        self.assertEqual(audit.errors, [])
        self.assertEqual(repr(layout), before)

    def test_removed_step_is_located(self):
        layout = _layout()
        layout.remove_step_by_name("build")

        audit = audit_layout(layout)

        self.assertFalse(audit.ok)
        locations = [issue.location for issue in audit.errors]
        self.assertIn("steps[0].expected_materials[0][5]", locations)
        self.assertIn("inspect[0].expected_products[0][5]", locations)
        self.assertTrue(
            all(issue.code == "unknown-rule-target" for issue in audit.errors)
        )

    def test_removed_functionary_key_is_located(self):
        layout = _layout()
        layout.remove_functionary_key(KEYID)

        audit = audit_layout(layout)

        self.assertFalse(audit.ok)
        self.assertEqual(
            [issue.code for issue in audit.errors],
            ["unknown-functionary-key", "unknown-functionary-key"],
        )
        self.assertEqual(
            [issue.location for issue in audit.errors],
            ["steps[0].pubkeys[0]", "steps[1].pubkeys[0]"],
        )

    def test_step_rule_cannot_target_inspection(self):
        layout = _layout(
            steps=[
                Step(
                    name="build",
                    pubkeys=[KEYID],
                    expected_products=[
                        ["MATCH", "foo.py", "WITH", "PRODUCTS", "FROM", "check"]
                    ],
                )
            ],
            inspect=[Inspection(name="check")],
        )

        audit = audit_layout(layout)

        self.assertFalse(audit.ok)
        self.assertEqual(audit.errors[0].code, "step-rule-targets-inspection")
        self.assertEqual(
            audit.errors[0].location, "steps[0].expected_products[0][5]"
        )

    def test_malformed_rule_is_located(self):
        layout = _layout()
        layout.steps[0].expected_products = [["NOPE"]]

        audit = audit_layout(layout)

        self.assertFalse(audit.ok)
        self.assertEqual(audit.errors[0].code, "malformed-rule")
        self.assertEqual(
            audit.errors[0].location, "steps[0].expected_products[0]"
        )

    def test_unreachable_threshold_is_located(self):
        layout = _layout(
            steps=[Step(name="build", pubkeys=[KEYID], threshold=2)]
        )

        audit = audit_layout(layout)

        self.assertFalse(audit.ok)
        self.assertEqual(audit.errors[0].code, "unreachable-threshold")
        self.assertEqual(audit.errors[0].location, "steps[0].threshold")

    def test_unused_key_and_deferred_target_are_warnings(self):
        other_keyid = common.SignerStore.ecdsa_pub["keyid"]
        layout = _layout(
            keys={
                KEYID: common.SignerStore.rsa_pub,
                other_keyid: common.SignerStore.ecdsa_pub,
            }
        )
        layout.inspect[0].expected_products = [
            ["MATCH", "{ARTIFACT}", "WITH", "PRODUCTS", "FROM", "{STEP}"]
        ]

        audit = audit_layout(layout)

        self.assertTrue(audit.ok)
        codes = [warning.code for warning in audit.warnings]
        self.assertIn("unused-functionary-key", codes)
        self.assertIn("deferred-rule-target", codes)

    def test_old_layout_still_loads(self):
        """A format-valid old layout without references loads unchanged."""
        old_data = {
            "_type": "layout",
            "steps": [
                {
                    "name": "old",
                    "expected_materials": [
                        ["MATCH", "x", "WITH", "PRODUCTS", "FROM", "legacy"]
                    ],
                }
            ],
            "inspect": [],
            "keys": {},
            "expires": "2999-01-01T00:00:00Z",
            "readme": "",
        }

        # Loading remains permissive; only the explicit boundary reports it.
        layout = Layout.read(old_data)
        self.assertEqual(layout.get_step_name_list(), ["old"])
        self.assertFalse(audit_layout(layout).ok)
        with self.assertRaises(in_toto.exceptions.InvalidLayoutError):
            layout.validate_cross_references()

    def test_validate_cross_references_raises_with_locations(self):
        layout = _layout()
        layout.remove_step_by_name("build")

        with self.assertRaises(in_toto.exceptions.InvalidLayoutError) as ctx:
            layout.validate_cross_references()

        self.assertIn("steps[0].expected_materials[0][5]", str(ctx.exception))

    def test_bad_argument(self):
        with self.assertRaises(securesystemslib.exceptions.FormatError):
            audit_layout("not-a-layout")


class TestDiffLayouts(unittest.TestCase):
    """Test in_toto.layout_audit.diff_layouts."""

    def test_removal_and_rule_changes_are_located(self):
        approved = _layout()
        proposed = _layout()
        proposed.remove_step_by_name("build")
        proposed.get_step_by_name("package").expected_materials = [
            ["MATCH", "foo.py", "WITH", "PRODUCTS", "FROM", "package"],
            ["DISALLOW", "*"],
        ]

        changes = diff_layouts(approved, proposed)
        by_kind = {change.kind: change for change in changes}

        self.assertEqual(by_kind["step-removed"].location, "steps[0]")
        self.assertEqual(
            by_kind["rule-changed"].location,
            "steps[0].expected_materials[0]",
        )
        self.assertIn(
            "MATCH foo.py WITH PRODUCTS FROM build",
            by_kind["rule-changed"].message,
        )

    def test_reordering_is_reported_but_not_per_item(self):
        approved = _layout()
        proposed = _layout(
            steps=list(reversed([step for step in approved.steps]))
        )

        changes = diff_layouts(approved, proposed)

        self.assertEqual(
            [change.kind for change in changes], ["steps-reordered"]
        )

    def test_key_and_expiration_changes(self):
        approved = _layout()
        proposed = _layout()
        other = common.SignerStore.ecdsa_pub
        proposed.remove_functionary_key(KEYID)
        proposed.keys[other["keyid"]] = other
        proposed.expires = "2999-01-01T00:00:00Z"
        proposed.readme = "changed"

        kinds = {change.kind for change in diff_layouts(approved, proposed)}

        self.assertIn("functionary-key-removed", kinds)
        self.assertIn("functionary-key-added", kinds)
        self.assertIn("expires-changed", kinds)
        self.assertIn("readme-changed", kinds)

    def test_bad_argument(self):
        with self.assertRaises(securesystemslib.exceptions.FormatError):
            diff_layouts(_layout(), "not-a-layout")


class TestBuildLayoutPreviews(unittest.TestCase):
    """Test in_toto.layout_audit.build_layout_previews and formatting."""

    def test_preview_without_approved_layout(self):
        preview = build_layout_previews(None, _layout())

        self.assertTrue(preview.ok)
        self.assertIsNone(preview.before)
        self.assertIsNone(preview.before_audit)
        self.assertEqual(preview.changes, [])
        payload = preview.to_dict()
        self.assertIsNone(payload["before"])
        self.assertTrue(payload["after"]["audit"]["ok"])

    def test_preview_with_approved_layout(self):
        approved = _layout()
        proposed = _layout()
        proposed.remove_step_by_name("build")

        preview = build_layout_previews(approved, proposed)

        self.assertFalse(preview.ok)
        self.assertEqual(len(preview.changes), 1)
        payload = preview.to_dict()
        self.assertTrue(payload["before"]["audit"]["ok"])
        self.assertFalse(payload["after"]["audit"]["ok"])

    def test_formatters(self):
        approved = _layout()
        proposed = _layout()
        proposed.remove_step_by_name("build")
        preview = build_layout_previews(approved, proposed)

        self.assertIn("BLOCKED", format_audit(preview.after_audit))
        self.assertIn("steps[0]", format_changes(preview.changes))

    def test_bad_arguments(self):
        with self.assertRaises(securesystemslib.exceptions.FormatError):
            build_layout_previews(None, "not-a-layout")
        with self.assertRaises(securesystemslib.exceptions.FormatError):
            build_layout_previews("not-a-layout", _layout())


class TestLayoutAuditCli(common.CliTestCase, common.TmpDirMixin):
    """Test the in-toto-layout audit and preview commands."""

    cli_main_func = staticmethod(
        __import__("in_toto.in_toto_layout", fromlist=["main"]).main
    )

    @classmethod
    def setUpClass(cls):
        cls.set_up_test_dir()

        cls.approved_path = "approved.layout"
        cls.complete_path = "complete.layout"
        cls.partial_path = "partial.layout"

        approved = Metablock(signed=_layout())
        approved.create_signature(common.SignerStore.rsa)
        approved.dump(cls.approved_path)

        # A complete edit: remove the step and retarget every reference.
        complete = Metablock(signed=_layout())
        complete.signed.remove_step_by_name("build")
        complete.signed.get_step_by_name("package").expected_materials = [
            ["MATCH", "foo.py", "WITH", "PRODUCTS", "FROM", "package"],
            ["DISALLOW", "*"],
        ]
        complete.signed.get_inspection_by_name("check").expected_products = [
            ["MATCH", "foo.py", "WITH", "PRODUCTS", "FROM", "package"]
        ]
        complete.dump(cls.complete_path)

        # An incomplete edit: remove the step, leave references behind.
        partial = Metablock(signed=_layout())
        partial.signed.remove_step_by_name("build")
        partial.dump(cls.partial_path)

    @classmethod
    def tearDownClass(cls):
        cls.tear_down_test_dir()

    def test_audit_complete_update(self):
        self.assert_cli_sys_exit(
            [
                "audit",
                self.complete_path,
                "--approved-layout",
                self.approved_path,
            ],
            0,
        )

    def test_audit_incomplete_update(self):
        self.assert_cli_sys_exit(
            [
                "audit",
                self.partial_path,
                "--approved-layout",
                self.approved_path,
            ],
            1,
        )

    def test_preview_writes_two_snapshots(self):
        self.assert_cli_sys_exit(
            [
                "preview",
                self.approved_path,
                self.complete_path,
                "--json",
                "p.json",
            ],
            0,
        )

        with open("p.json", encoding="utf8") as fp:
            data = json.load(fp)

        self.assertTrue(data["ok"])
        self.assertIn("layout", data["before"])
        self.assertIn("layout", data["after"])
        self.assertIn("changes", data)

    def test_bad_metadata(self):
        self.assert_cli_sys_exit(["audit", "does-not-exist"], 2)


class TestInTotoSignLayoutGate(common.CliTestCase, common.TmpDirMixin):
    """Test the pre-sign gate in in-toto-sign."""

    cli_main_func = staticmethod(in_toto_sign_main)

    @classmethod
    def setUpClass(cls):
        cls.set_up_test_dir()

        cls.approved_path = "approved.layout"
        cls.complete_path = "complete.layout"
        cls.partial_path = "partial.layout"
        cls.key_path = str(common.PEMS / "rsa_private_unencrypted.pem")

        Metablock(signed=_layout()).dump(cls.approved_path)

        complete = Metablock(signed=_layout())
        complete.signed.remove_step_by_name("build")
        complete.signed.get_step_by_name("package").expected_materials = [
            ["MATCH", "foo.py", "WITH", "PRODUCTS", "FROM", "package"],
            ["DISALLOW", "*"],
        ]
        complete.signed.get_inspection_by_name("check").expected_products = [
            ["MATCH", "foo.py", "WITH", "PRODUCTS", "FROM", "package"]
        ]
        complete.dump(cls.complete_path)

        partial = Metablock(signed=_layout())
        partial.signed.remove_step_by_name("build")
        partial.dump(cls.partial_path)

    @classmethod
    def tearDownClass(cls):
        cls.tear_down_test_dir()

    def _approved_digest(self):
        with open(self.approved_path, "rb") as fp:
            return fp.read()

    def test_complete_update_signs_out(self):
        approved_before = self._approved_digest()

        self.assert_cli_sys_exit(
            [
                "-f",
                self.complete_path,
                "-k",
                self.key_path,
                "-o",
                "signed.layout",
                "--approved-layout",
                self.approved_path,
                "--preview-json",
                "signed-preview.json",
            ],
            0,
        )

        signed = Metablock.load("signed.layout")
        self.assertEqual(len(signed.signatures), 1)
        self.assertEqual(signed.signed.get_step_name_list(), ["package"])
        self.assertEqual(self._approved_digest(), approved_before)

        with open("signed-preview.json", encoding="utf8") as fp:
            preview = json.load(fp)
        self.assertTrue(preview["ok"])
        self.assertTrue(preview["changes"])

    def test_incomplete_update_is_not_signed(self):
        approved_before = self._approved_digest()

        with open(self.partial_path, "rb") as fp:
            partial_before = fp.read()

        self.assert_cli_sys_exit(
            [
                "-f",
                self.partial_path,
                "-k",
                self.key_path,
                "--approved-layout",
                self.approved_path,
                "--preview-json",
                "partial-preview.json",
            ],
            2,
        )

        # Neither the input nor the approved layout was modified.
        with open(self.partial_path, "rb") as fp:
            self.assertEqual(fp.read(), partial_before)
        self.assertEqual(self._approved_digest(), approved_before)

        with open("partial-preview.json", encoding="utf8") as fp:
            preview = json.load(fp)
        self.assertFalse(preview["ok"])
        self.assertEqual(
            preview["after"]["audit"]["errors"][0]["location"],
            "steps[0].expected_materials[0][5]",
        )

    def test_audit_only_needs_no_signing_key(self):
        self.assert_cli_sys_exit(["-f", self.partial_path, "--audit"], 1)
        self.assert_cli_sys_exit(["-f", self.complete_path, "--audit"], 0)


class TestLegacyLayoutsRemainReadable(common.CliTestCase, common.TmpDirMixin):
    """The strict boundary must not change how existing layouts load."""

    cli_main_func = staticmethod(
        __import__("in_toto.in_toto_layout", fromlist=["main"]).main
    )

    @classmethod
    def setUpClass(cls):
        cls.set_up_test_dir()

    @classmethod
    def tearDownClass(cls):
        cls.tear_down_test_dir()

    def test_demo_layout_loads_and_audits_clean(self):
        metadata = Metablock.load(
            common.PEMS.parent / "demo_files" / "demo.layout.template"
        )
        layout = metadata.get_payload()

        # Loading is unchanged and the shipped demo layout passes the audit.
        self.assertEqual(layout.get_step_name_list(), ["write-code", "package"])
        self.assertTrue(audit_layout(layout).ok)

    def test_layout_with_old_rule_targets_still_loads(self):
        """Per-object validation stays permissive for old layouts."""
        payload = {
            "_type": "layout",
            "steps": [
                {
                    "name": "still-here",
                    "expected_materials": [
                        ["MATCH", "x", "WITH", "PRODUCTS", "FROM", "gone"]
                    ],
                }
            ],
            "inspect": [],
            "keys": {},
            "expires": "2999-01-01T00:00:00Z",
            "readme": "",
        }
        metablock = Metablock.from_dict({"signed": payload, "signatures": []})
        metablock.dump("legacy.layout")

        # The file can be read back without the strict audit.
        self.assertEqual(
            Metablock.load("legacy.layout").signed.get_step_name_list(),
            ["still-here"],
        )

        # Only the explicit boundary rejects it, and it points at the target.
        self.assert_cli_sys_exit(["audit", "legacy.layout"], 1)


if __name__ == "__main__":
    unittest.main()
