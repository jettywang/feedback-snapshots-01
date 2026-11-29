# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""
<Program Name>
  test_attemptlib.py

<Author>
  The in-toto contributors

<Copyright>
  See LICENSE for licensing information.

<Purpose>
  Test attempt-aware link recording, explicit attempt selection and attempt
  history lookup: re-run the same step with the same signing identity in a
  temporary directory, verify locally before and after approving an attempt,
  and look up what each attempt produced.

"""

import os
import unittest

import securesystemslib.exceptions

from in_toto.attemptlib import (
    attempt_filename,
    list_attempt_history,
    load_attempt_selection,
    record_attempt_selection,
    resolve_link_filename,
)
from in_toto.exceptions import LinkNotFoundError
from in_toto.models.link import FILENAME_FORMAT
from in_toto.models.layout import Layout, Step
from in_toto.models.metadata import Metablock
from in_toto.runlib import in_toto_run
from in_toto.verifylib import in_toto_verify, load_links_for_layout
from tests.common import SignerStore, TmpDirMixin


class TestAttemptWorkflow(unittest.TestCase, TmpDirMixin):
    """Re-run a step twice with one signer, select an attempt explicitly,
    and verify before and after the approval."""

    @classmethod
    def setUpClass(cls):
        cls.set_up_test_dir()
        cls.step_name = "build"
        cls.signer = SignerStore.rsa
        cls.pub = SignerStore.rsa_pub
        cls.keyid = cls.pub["keyid"]
        cls.layout_key_dict = {cls.keyid: cls.pub}

    @classmethod
    def tearDownClass(cls):
        cls.tear_down_test_dir()

    def setUp(self):
        layout = Layout(
            keys={self.keyid: self.pub},
            steps=[
                Step(
                    name=self.step_name,
                    pubkeys=[self.keyid],
                    expected_products=[["ALLOW", "foo"]],
                )
            ],
        )
        self.layout = Metablock(signed=layout)
        self.layout.create_signature(self.signer)

    def tearDown(self):
        for filename in os.listdir("."):
            if filename.startswith(f"{self.step_name}.") or filename in (
                "foo",
                "root.layout",
            ):
                os.remove(filename)

    def _run_step(self, content, attempt_id):
        """Record one attempt of the step with given product content."""
        with open("foo", "w", encoding="utf-8") as fp:
            fp.write(content)
        return in_toto_run(
            self.step_name,
            ["foo"],
            ["foo"],
            [],
            signer=self.signer,
            attempt_id=attempt_id,
        )

    def _adopted_products(self):
        """Return the products of the link that verification would adopt."""
        chain_links = load_links_for_layout(self.layout.signed, ".")
        metadata = chain_links[self.step_name][self.keyid]
        return metadata.get_payload().products

    def test_verify_before_and_after_approval(self):
        """Two attempts are kept, verification adopts the selected one."""
        # Record two attempts of the same step with the same signing key
        self._run_step("first-try", "0001")
        first_products = self._adopted_products()

        self._run_step("second-try", "0002")
        second_products = self._adopted_products()

        # Each attempt is preserved next to the traditional link file
        self.assertNotEqual(first_products, second_products)
        for attempt_id in ("0001", "0002"):
            self.assertTrue(
                os.path.exists(
                    attempt_filename(self.step_name, self.keyid, attempt_id)
                )
            )
        self.assertTrue(
            os.path.exists(
                FILENAME_FORMAT.format(
                    step_name=self.step_name, keyid=self.keyid
                )
            )
        )

        # Local acceptance before approval: verification passes against the
        # latest (traditional) link, no selection was recorded
        self.assertIsNone(load_attempt_selection(self.step_name, self.keyid))
        in_toto_verify(self.layout, self.layout_key_dict)
        self.assertDictEqual(self._adopted_products(), second_products)

        # The caller explicitly approves the first attempt for release
        record_attempt_selection(self.step_name, self.keyid, "0001")
        self.assertEqual(
            load_attempt_selection(self.step_name, self.keyid), "0001"
        )

        # Local acceptance after approval: verification passes against the
        # reviewed attempt, not the most recently written link file
        in_toto_verify(self.layout, self.layout_key_dict)
        self.assertDictEqual(self._adopted_products(), first_products)

        # The history lists what each attempt produced and which link was
        # actually adopted
        history = list_attempt_history(self.step_name, self.keyid)
        self.assertEqual(history["step_name"], self.step_name)
        self.assertEqual(history["keyid"], self.keyid)
        self.assertEqual(history["selected_attempt"], "0001")
        self.assertEqual(
            [a["attempt_id"] for a in history["attempts"]], ["0001", "0002"]
        )

        by_id = {a["attempt_id"]: a for a in history["attempts"]}
        self.assertTrue(by_id["0001"]["selected"])
        self.assertFalse(by_id["0002"]["selected"])
        self.assertTrue(by_id["0001"]["available"])
        self.assertDictEqual(by_id["0001"]["link"]["products"], first_products)
        self.assertDictEqual(by_id["0002"]["link"]["products"], second_products)
        self.assertEqual(by_id["0001"]["unknown"], [])

    def test_incomplete_history_marks_unknown(self):
        """Missing archived links are reported with unknown fields."""
        self._run_step("only-try", "0001")

        # Select an attempt whose link file is not (or no longer) archived
        record_attempt_selection(self.step_name, self.keyid, "0002")

        history = list_attempt_history(self.step_name, self.keyid)
        self.assertEqual(history["selected_attempt"], "0002")
        by_id = {a["attempt_id"]: a for a in history["attempts"]}

        # The retained attempt is fully reported
        self.assertTrue(by_id["0001"]["available"])
        self.assertEqual(by_id["0001"]["unknown"], [])

        # The missing attempt explicitly states which information is unknown
        self.assertFalse(by_id["0002"]["available"])
        self.assertIsNone(by_id["0002"]["link"])
        for field in ("materials", "products", "byproducts", "command"):
            self.assertIn(field, by_id["0002"]["unknown"])

        # Release verification fails loudly instead of silently falling back
        # to another link
        with self.assertRaises(LinkNotFoundError):
            in_toto_verify(self.layout, self.layout_key_dict)

    def test_resolve_link_filename(self):
        """Resolution uses the explicit selection or the traditional name."""
        self._run_step("only-try", "0001")

        traditional = FILENAME_FORMAT.format(
            step_name=self.step_name, keyid=self.keyid
        )
        self.assertEqual(
            resolve_link_filename(self.step_name, self.keyid), traditional
        )

        record_attempt_selection(self.step_name, self.keyid, "0001")
        self.assertEqual(
            resolve_link_filename(self.step_name, self.keyid),
            attempt_filename(self.step_name, self.keyid, "0001"),
        )

    def test_invalid_attempt_id_rejected(self):
        """Attempt ids must be non-empty and filename safe."""
        for attempt_id in ("", ".", "..", "a/b", "a\\b"):
            with self.assertRaises(securesystemslib.exceptions.FormatError):
                attempt_filename(self.step_name, self.keyid, attempt_id)
            with self.assertRaises(securesystemslib.exceptions.FormatError):
                record_attempt_selection(self.step_name, self.keyid, attempt_id)

    def test_malformed_selection_rejected(self):
        """A corrupt selection file raises instead of being ignored."""
        self._run_step("only-try", "0001")
        path = record_attempt_selection(self.step_name, self.keyid, "0001")
        with open(path, "w", encoding="utf-8") as fp:
            fp.write('{"_type": "something-else"}')

        with self.assertRaises(securesystemslib.exceptions.FormatError):
            load_attempt_selection(self.step_name, self.keyid)


if __name__ == "__main__":
    unittest.main()
