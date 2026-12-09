"""T28 live cutover drill for the generation-aware Kombu producer pool.

The scenario mirrors FB-20261209-SS-T28: several producers are long-borrowed
from the old endpoint generation; after the handover is confirmed the same
pool handle serves new short traffic on the current endpoint without waiting
for the old borrows; old borrowers finish their accepted publishes on the old
broker and their late returns stay in the old generation; the connection peak
stays within the sum of the two generations' configured limits and the
measured publish P99 is below 90 ms.

Run inside the feedback Linux fixture (LAB_OLD_HOST/LAB_NEW_HOST are set)::

    python pool_cutover_lab/drill.py

Local in-process self check (no RabbitMQ needed)::

    python pool_cutover_lab/drill.py --memory
"""

from __future__ import annotations

__all__ = ("drill", "config", "admin", "roles")
