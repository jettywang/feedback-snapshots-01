"""Pytest bootstrap for the W12 WAL-notification service add-on.

The repository root contains the in-tree compiled APSW extension
(``apsw/__init__.<tag>.so``) and the ``w12_wal_service`` package.  Inserting
the root here makes both importable regardless of how pytest is launched
(console script, ``python -m pytest`` or an external grader).  This file only
adjusts ``sys.path`` and defines no fixtures; it does not change the upstream
APSW test runner.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
