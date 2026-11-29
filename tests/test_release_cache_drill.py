# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""
<Program Name>
  test_release_cache_drill.py

<Purpose>
  Tests for the offline two-generation release cache deployment drill.
"""

import importlib.util
import json
import os
import unittest
from pathlib import Path

from tests.common import TmpDirMixin

DRILL_PATH = (
    Path(__file__).resolve().parent.parent
    / "examples"
    / "release_cache_drill.py"
)


def load_drill_module():
    """Loads the drill script as a module without importing a package."""
    spec = importlib.util.spec_from_file_location(
        "release_cache_drill", DRILL_PATH
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestReleaseCacheDrill(unittest.TestCase, TmpDirMixin):
    @classmethod
    def setUpClass(cls):
        cls.set_up_test_dir()
        cls.drill = load_drill_module()

    @classmethod
    def tearDownClass(cls):
        cls.tear_down_test_dir()

    def test_drill_records(self):
        out_dir = os.path.join(os.getcwd(), "drill")
        summary = self.drill.run(out_dir)

        # Two distinct layout generations were signed and stored
        self.assertNotEqual(
            summary["generation_1_layout_id"],
            summary["generation_2_layout_id"],
        )
        for name in [
            "layout-generation-1.link-root.layout",
            "layout-generation-2.link-root.layout",
            "index-generation-1.json",
            "index-generation-2.json",
            "audit-generation-2-half.md",
            "audit-generation-2-final.md",
            "drill-summary.json",
        ]:
            self.assertTrue(
                os.path.exists(os.path.join(out_dir, name)),
                f"missing drill record: {name}",
            )

        # Half-finished update: bob's link already flagged, carol not yet here
        half = summary["half_finished"]
        self.assertEqual(len(half["reconfirm"]), 1)
        self.assertEqual(len(half["usable"]), 2)

        # Final: carol's replacement is usable, bob stays stale
        final = summary["final"]
        self.assertEqual(len(final["usable"]), 3)
        self.assertEqual(len(final["reconfirm"]), 1)
        self.assertTrue(final["carol_replacement"].startswith("build."))

        # Historical verification: all generation-1 links remain valid under
        # the layout premises that were approved at the time
        self.assertEqual(len(summary["historical_current_links"]), 3)

    def test_drill_summary_is_json_serializable(self):
        out_dir = os.path.join(os.getcwd(), "drill-json")
        summary = self.drill.run(out_dir)
        json.dumps(summary)


if __name__ == "__main__":
    unittest.main()
