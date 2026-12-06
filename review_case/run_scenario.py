#!/usr/bin/env python
"""Reproduce the FB-58580 acceptance scenario and refresh review_case artifacts.

Runs the two locally registered rule packs against the same material
(legal interpretation vs unrecognized type), adds the genuinely changed second
material, and writes reports, classified comparisons and the acceptance
receipt under ``review_case/``.
"""

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from Registry.ReviewLineage import run_scenario  # noqa: E402


if __name__ == "__main__":
    result = run_scenario(REPO_ROOT, write=True)
    print(json.dumps(result["acceptance"], ensure_ascii=False, indent=2, sort_keys=True))
    print("\nArtifacts written under: %s" % (REPO_ROOT / "review_case"))
