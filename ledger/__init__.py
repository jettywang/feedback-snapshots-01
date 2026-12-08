"""Dual-authority settlement ledger with deterministic two-phase recovery.

The service writes settlement flows to two independent PostgreSQL backends
(old cutover side and new cutover side) through SQLAlchemy two-phase
transactions.  Every in-doubt prepared transaction is attributable to a
globally unique batch identity and resolved by :mod:`ledger.recovery` using
the durable coordinator decision journal.
"""

from .identity import (
    GID_NAMESPACE,
    LocalNumberSource,
    RunIdentity,
    Side,
    new_batch_id,
    parse_qualified_gid,
    qualified_gid,
)
from .models import Flow, canonical_payload, payload_digest, ensure_schema
from .backend import LedgerBackend
from .coordinator import (
    BatchOutcome,
    BatchSpec,
    DualBackendCoordinator,
    InDoubtBatch,
    OpenPrepared,
)
from .recovery import RecoveryReport, RecoveryService, recover_all

PreparedSide = OpenPrepared

__all__ = [
    "GID_NAMESPACE",
    "LocalNumberSource",
    "RunIdentity",
    "Side",
    "new_batch_id",
    "parse_qualified_gid",
    "qualified_gid",
    "Flow",
    "canonical_payload",
    "payload_digest",
    "ensure_schema",
    "LedgerBackend",
    "DualBackendCoordinator",
    "BatchOutcome",
    "BatchSpec",
    "InDoubtBatch",
    "OpenPrepared",
    "PreparedSide",
    "RecoveryReport",
    "RecoveryService",
    "recover_all",
]

__version__ = "1.0.0"
