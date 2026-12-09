"""
Errors raised by the snapshot-coordinated settlement reporting layer.

The hierarchy deliberately distinguishes a *fenced* authority (an explicit,
expected cutover state) from a *stale* or *foreign* snapshot credential, so
that callers can tell "this credential is now unusable by design" apart from
"this credential never belonged to the connection it was used on".
"""

from __future__ import annotations

from psycopg import errors as pg_errors


class SnapshotReportError(pg_errors.OperationalError):
    """Base class for every error raised by this package."""

    __module__ = "snapshot_report"


class CoordinatorClosed(SnapshotReportError):
    """A method was used after the coordinator was closed."""

    __module__ = "snapshot_report"


class SnapshotCredentialUnavailable(SnapshotReportError):
    """
    A snapshot credential is not in a state that can be adopted.

    The :attr:`state` carries the terminal state that makes the credential
    unusable (:data:`~snapshot_report.credentials.SnapshotState.INVALIDATED`
    or :data:`~snapshot_report.credentials.SnapshotState.RELEASED`).
    """

    __module__ = "snapshot_report"

    def __init__(self, message: str, *, state: str):
        super().__init__(message)
        self.state = state


class AuthorityFenced(SnapshotCredentialUnavailable):
    """
    The current authority has been fenced off by a cutover.

    New reports must be issued from the new authority; credentials belonging
    to the fenced authority report the
    :data:`~snapshot_report.credentials.SnapshotState.INVALIDATED` state.
    """

    __module__ = "snapshot_report"


class SnapshotStale(SnapshotCredentialUnavailable):
    """The exporting transaction has ended, so the snapshot no longer exists."""

    __module__ = "snapshot_report"


class SnapshotClusterMismatch(SnapshotReportError):
    """
    A credential was adopted on a different cluster than the one that issued
    it.

    PostgreSQL snapshot ids are only meaningful inside the exporting cluster.
    Two independent servers never share a transaction horizon, so an id from
    the old authority cannot be imported on the new one.
    """

    __module__ = "snapshot_report"


class SnapshotAdoptionFailed(SnapshotReportError):
    """The server rejected ``SET TRANSACTION SNAPSHOT`` for another reason."""

    __module__ = "snapshot_report"
