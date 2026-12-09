"""SS-261208-W20: APSW virtual-table shadow summary with crash-safe recovery.

This package is a self-contained drill (演练) for the failure class described in
the task: an APSW virtual table maintains lightweight aggregates over the real
base table while incremental shadow state is persisted in the same SQLite
database.  A decoupled early publish of shadow/confirmation state lets readers
see an incremented summary after the main transaction rolls back, and the
divergence survives reopen.

The fix implemented here is a *verified logical point* protocol:

* ``rec``                 -- the authoritative base table (实表);
* ``sum_pub``             -- the only shadow rows the healthy virtual table reads,
                             updated atomically with the confirmation pointer;
* ``sum_prop`` /
  ``point_log`` /
  ``rcv_meta``            -- per-point shadow proposals, the monotonic
                             confirmation ledger (确认计数) and published pointer;
* :func:`w20_drill.protocol.RecoveryStore.recover`
                          -- independent-process recovery that verifies a
                             candidate point against the base table and either
                             promotes it or rebuilds the shadow to a new point;
* the drill orchestration in :mod:`w20_drill.drill` stages the outer
  transaction savepoint, one parallel writer and an abnormal exit next to the
  shadow update, then reopens from an independent process and compares the
  base table, the virtual table and the confirmation count.

Run the whole acceptance drill with::

    .venv/bin/python -m w20_drill run-all

See ``w20_drill/README.md`` for the acceptance-criterion mapping.
"""

from __future__ import annotations

import sys
from pathlib import Path

# The editable APSW install in this workspace maps ``apsw`` at the repository
# root via a compiled ``apsw/__init__.*.so`` package.  Child processes are
# normally started with the repository root as cwd, but bootstrapping the path
# here keeps ``python /abs/path/w20_drill/drill.py`` working from anywhere and
# makes the package importable by pytest launched from another directory.
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

QUESTION_ID = "SS-261208-W20"

# Acceptance budgets from the task statement.
P99_OVERHEAD_BUDGET_MS = 15.0
INCREMENTAL_STATE_BUDGET_BYTES = 16 * 1024 * 1024
TARGET_DATABASE_BYTES = 64 * 1024 * 1024

# Dedicated groups used by the drill so every delta is attributable.
BASE_GROUPS = 64
DRILL_GROUP_SAFE = 9001
PARALLEL_GROUP = 9002
LEGACY_GROUP = 9101
