"""
Snapshot-coordinated settlement reporting across an old/new PostgreSQL pair.

Public API:

* :class:`SnapshotCoordinator` -- exports shared snapshots and fences them on
  cutover;
* :class:`SnapshotCredential`, :class:`SnapshotState` -- the portable,
  explicitly-stateful snapshot handle;
* :func:`run_report`, :class:`ShardSpec`, :class:`ReportResult` -- run a
  multi-shard report against a single visible transaction point;
* the error hierarchy in :mod:`snapshot_report.errors`.
"""

from __future__ import annotations

from .coordinator import SnapshotCoordinator, cluster_identity
from .credentials import SnapshotCredential, SnapshotState
from .errors import (
    AuthorityFenced,
    CoordinatorClosed,
    SnapshotAdoptionFailed,
    SnapshotClusterMismatch,
    SnapshotCredentialUnavailable,
    SnapshotReportError,
    SnapshotStale,
)
from .report import ReportResult, ShardResult, ShardSpec, run_report

__all__ = [
    "SnapshotCoordinator",
    "SnapshotCredential",
    "SnapshotState",
    "ShardSpec",
    "ShardResult",
    "ReportResult",
    "run_report",
    "cluster_identity",
    "SnapshotReportError",
    "SnapshotCredentialUnavailable",
    "AuthorityFenced",
    "SnapshotStale",
    "SnapshotClusterMismatch",
    "SnapshotAdoptionFailed",
    "CoordinatorClosed",
]
