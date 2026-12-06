#!/usr/bin/env python
"""Command-line review entry for versioned registry report lineage.

Thin wrapper around :mod:`Registry.ReviewLineage`, matching the style of the
other scripts in ``samples/``.  Examples::

    python samples/review_lineage.py list-packs
    python samples/review_lineage.py demo
    python samples/review_lineage.py replay --report review_case/reports/report-a-v1-legacy.json
    python samples/review_lineage.py diff --a review_case/reports/report-a-v1-legacy.json \
        --b review_case/reports/report-a-v2-current.json
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from Registry.ReviewLineage import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
