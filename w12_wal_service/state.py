"""Status vocabulary and result objects for the WAL notification service."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any


class RequestStatus(str, Enum):
    """Lifecycle states persisted in ``wn_request.status``.

    The first three are the independent *final* outcomes required by the
    acceptance criteria.  ``ACCEPTED`` and ``COMMITTED_PENDING_NOTIFY`` are
    transient crash windows that :meth:`WriteService.recover` resolves.
    """

    ACCEPTED = "ACCEPTED"
    COMMITTED_PENDING_NOTIFY = "COMMITTED_PENDING_NOTIFY"
    COMMITTED_NOTIFIED = "COMMITTED_NOTIFIED"
    COMMITTED_NOTIFY_FAILED = "COMMITTED_NOTIFY_FAILED"
    NOT_COMMITTED = "NOT_COMMITTED"


#: The three independent final states named in the task.
NOT_COMMITTED = RequestStatus.NOT_COMMITTED.value
COMMITTED_NOTIFY_FAILED = RequestStatus.COMMITTED_NOTIFY_FAILED.value
COMMITTED_NOTIFIED = RequestStatus.COMMITTED_NOTIFIED.value

#: Transient states left behind by a process interrupted mid-request.
ACCEPTED = RequestStatus.ACCEPTED.value
COMMITTED_PENDING_NOTIFY = RequestStatus.COMMITTED_PENDING_NOTIFY.value

TERMINAL_STATES = frozenset(
    {
        RequestStatus.COMMITTED_NOTIFIED.value,
        RequestStatus.COMMITTED_NOTIFY_FAILED.value,
        RequestStatus.NOT_COMMITTED.value,
    }
)

#: Statuses that mean the business mutation is durably committed.
COMMITTED_STATES = frozenset(
    {
        RequestStatus.COMMITTED_PENDING_NOTIFY.value,
        RequestStatus.COMMITTED_NOTIFIED.value,
        RequestStatus.COMMITTED_NOTIFY_FAILED.value,
    }
)

NOTIFY_PENDING = "PENDING"
NOTIFY_DELIVERED = "DELIVERED"
NOTIFY_FAILED = "FAILED"
NOTIFY_SKIPPED = "SKIPPED"


class SimulatedInterruption(RuntimeError):
    """Raised by in-process drill crash hooks to model a killed process.

    The subprocess drill uses ``os._exit`` for a real hard termination; this
    exception lets the pytest suite exercise the same rollback/reconcile path
    inside one process.
    """


@dataclass(frozen=True)
class NotificationEvent:
    """Payload handed to the WAL notification sink.

    ``wal_frames`` is the number of pages in the WAL log reported by the
    ``sqlite3_wal_hook`` callback (APSW exposes it as the third argument).
    """

    request_id: str
    biz_key: str
    amount: int
    dbname: str = "main"
    wal_frames: int = 0
    at: float = 0.0


@dataclass
class WriteResult:
    """Authoritative outcome of one :meth:`WriteService.submit` call."""

    request_id: str
    state: str
    applied: bool
    deduped: bool = False
    recovered: bool = False
    biz_key: str = ""
    amount: int = 0
    balance_after: int | None = None
    notify_state: str = NOTIFY_PENDING
    notify_attempts: int = 0
    notification_error: str | None = None
    wal_frames: int | None = None
    detail: str | None = None

    @property
    def committed(self) -> bool:
        return self.state in COMMITTED_STATES

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RequestView:
    """Full durable view of one request, as returned by :meth:`status`."""

    request_id: str
    biz_key: str
    op: str
    amount: int
    status: str
    created_at: float
    updated_at: float
    committed_at: float | None
    finalized_at: float | None
    wal_frames: int | None
    notify_state: str
    notify_attempts: int
    notify_error: str | None
    notify_delivered_at: float | None
    entry_count: int
    balance_after: int | None = None

    @property
    def final_state(self) -> str:
        """One of the three independent terminal outcome labels."""
        return self.status

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RecoveryReport:
    """What :meth:`WriteService.recover` reconciled after (re)opening."""

    reconciled_committed: list[tuple[str, str]] = field(default_factory=list)
    reconciled_not_committed: list[str] = field(default_factory=list)
    already_terminal: int = 0

    @property
    def total(self) -> int:
        return len(self.reconciled_committed) + len(self.reconciled_not_committed)

    def as_dict(self) -> dict[str, Any]:
        return {
            "reconciled_committed": self.reconciled_committed,
            "reconciled_not_committed": self.reconciled_not_committed,
            "already_terminal": self.already_terminal,
            "total": self.total,
        }
