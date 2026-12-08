"""Pytest bootstrap: make the workspace root importable.

The APSW build is an in-tree extension (``apsw/__init__.<tag>.so``) and the
task package lives at the repository root.  Adding the root here lets both
the ``apsw`` extension and ``generation_recovery`` be imported regardless of
the pytest launcher used.
"""

import os
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
