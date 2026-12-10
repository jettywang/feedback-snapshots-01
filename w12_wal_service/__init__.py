"""W12: WAL-notification-safe write service on top of APSW.

The package implements a durable request ledger that keeps the three
independently observable final outcomes of a write request apart:

* ``NOT_COMMITTED``            -- the business transaction never became durable;
* ``COMMITTED_NOTIFY_FAILED``  -- the transaction committed but the WAL hook
                                  notification (the "notification script") failed;
* ``COMMITTED_NOTIFIED``       -- the transaction committed and the WAL hook
                                  notification succeeded.

The WAL hook runs *after* the transaction has been committed inside SQLite
(see ``doWalCallbacks`` in the bundled SQLite amalgamation).  A raising hook
therefore makes ``COMMIT`` surface an exception even though the write is
already durable and visible to other connections.  This service never equates
that exception with a failed write: it reconciles the durable ledger through
an independent reader connection and records the true final state.

Retries carry the same ``request_id``.  The request primary key and the
``wn_entry.request_id`` unique constraint make the business booking idempotent:
a retried or recovered request is never applied twice, while a failed
notification can be redelivered through an idempotent notifier.
"""

from .state import (
    COMMITTED_NOTIFIED,
    COMMITTED_NOTIFY_FAILED,
    NOT_COMMITTED,
    ACCEPTED,
    COMMITTED_PENDING_NOTIFY,
    RequestStatus,
    WriteResult,
    RequestView,
    RecoveryReport,
    NotificationEvent,
    SimulatedInterruption,
)
from .notifiers import (
    Notifier,
    InMemoryNotifier,
    JsonlNotifier,
    CommandNotifier,
    NotificationError,
)
from .service import WriteService, open_service, WalBoundary

__all__ = [
    "WriteService",
    "open_service",
    "WalBoundary",
    "WriteResult",
    "RequestView",
    "RecoveryReport",
    "NotificationEvent",
    "Notifier",
    "InMemoryNotifier",
    "JsonlNotifier",
    "CommandNotifier",
    "NotificationError",
    "RequestStatus",
    "NOT_COMMITTED",
    "COMMITTED_NOTIFY_FAILED",
    "COMMITTED_NOTIFIED",
    "ACCEPTED",
    "COMMITTED_PENDING_NOTIFY",
    "SimulatedInterruption",
]

__version__ = "1.0.0"
