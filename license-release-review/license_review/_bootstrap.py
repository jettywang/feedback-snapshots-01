"""Make the in-repo ``packaging`` checkout importable when the prototype is run
with a plain interpreter that has no editable install.

The drill is intended to run against the packaging source tree vendored in this
workspace (the same read path the task is about). When the workspace ``.venv``
python is used, packaging is already installed editable and this is a no-op.
"""

from __future__ import annotations

import sys
from pathlib import Path

PROTOTYPE_DIR = Path(__file__).resolve().parents[1]
WORKSPACE_ROOT = PROTOTYPE_DIR.parent
PACKAGING_SRC = WORKSPACE_ROOT / "src"


def ensure_packaging_on_path() -> None:
    src = str(PACKAGING_SRC)
    if PACKAGING_SRC.is_dir() and src not in sys.path:
        sys.path.insert(0, src)
