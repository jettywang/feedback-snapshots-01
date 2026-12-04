#
# Release-gate duty prototype for FB-20261205-WORK-58481.
#
# This package turns the repository's license-expression parser into a small
# release gate with two deliberately separated evidence stores:
#
#   1. vocabulary judgment  -- is every identifier recognized by the project's
#      registered word list (a license_expression.Licensing symbol set)?
#   2. project authorization -- does the project's gate policy plus an active
#      approval authorize the exact expression combination?
#
# Registering a local identifier in the vocabulary changes only evidence #1;
# it never grants a WITH exception combination. Prior conclusions and old
# approvals are rechecked against the current vocabulary version.
#

import sys as _sys
from pathlib import Path as _Path

__version__ = "1.0.0"

QUESTION_ID = "FB-20261205-WORK-58481"

# Ensure the snapshot's own src/ tree is importable even when the caller uses
# a bare system Python without an editable install (the demo script also sets
# PYTHONPATH, but this keeps `python -m release_gate.cli` self-contained).
_SRC_DIR = _Path(__file__).resolve().parent.parent / "src"
if _SRC_DIR.is_dir() and str(_SRC_DIR) not in _sys.path:
    _sys.path.insert(0, str(_SRC_DIR))
