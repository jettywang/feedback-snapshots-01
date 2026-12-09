"""
Snapshot credentials: the portable, fenced handle to one PostgreSQL snapshot.

A credential records everything a follower session needs to install the exact
same read snapshot that a leader transaction exported:

* the snapshot id returned by ``pg_export_snapshot()``;
* the identity of the exporting cluster (snapshots cannot cross clusters);
* the authority epoch and role that were current when it was issued;
* a lifecycle :class:`SnapshotState`.

The credential never opens a connection itself. It is an immutable record plus
a guarded, monotonically-terminal state field; the coordinator owns the state
transitions and the leader connection that keeps the snapshot alive.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from .errors import SnapshotCredentialUnavailable


class SnapshotState(str, Enum):
    """
    Lifecycle of a snapshot credential.

    States are terminal once they leave :data:`ISSUED`; a credential can never
    become usable again.
    """

    #: The exporting transaction is still open and the snapshot can be adopted.
    ISSUED = "issued"

    #: The report finished and the exporting transaction was released normally.
    RELEASED = "released"

    #: The authority was fenced by a cutover (or the coordinator was closed);
    #: the exporting transaction was rolled back and the snapshot is unusable.
    INVALIDATED = "invalidated"

    #: Adoption on the server failed (foreign/stale snapshot); the credential
    #: must not be retried.
    REJECTED = "rejected"

    @property
    def is_available(self) -> bool:
        """Whether the credential may still be adopted by a follower."""
        return self is SnapshotState.ISSUED


# States that represent a clear, terminal "unavailable" condition.
_UNAVAILABLE_STATES = frozenset(
    {SnapshotState.RELEASED, SnapshotState.INVALIDATED, SnapshotState.REJECTED}
)


@dataclass(frozen=True)
class SnapshotCredential:
    """
    An opaque, serialisable reference to one exported snapshot.

    Treat :attr:`snapshot_id` as an opaque token; it is safe to log but it is
    only meaningful on the cluster identified by :attr:`cluster_identity`.
    """

    #: Unique, stable identifier of the credential (not the PostgreSQL xid).
    credential_id: str
    #: The token returned by ``pg_export_snapshot()``.
    snapshot_id: str
    #: Identity of the exporting cluster, from ``pg_control_system()``.
    cluster_identity: str
    #: Monotonic authority epoch at issue time.
    epoch: int
    #: Authority role at issue time (``"old"`` or ``"new"``).
    role: str
    #: Monotonic id of the authority that issued the credential.
    authority_id: int
    #: Guarded lifecycle state; mutated only by the coordinator.
    state: SnapshotState = field(default=SnapshotState.ISSUED)

    @property
    def available(self) -> bool:
        """Return ``True`` while the snapshot can still be adopted."""
        return self.state.is_available

    def raise_if_unavailable(self) -> None:
        """Raise :class:`SnapshotCredentialUnavailable` if not adoptable."""
        if self.state in _UNAVAILABLE_STATES:
            raise SnapshotCredentialUnavailable(
                f"snapshot credential {self.credential_id} is "
                f"{self.state.value}; it cannot be adopted",
                state=self.state.value,
            )

    def to_dict(self) -> dict[str, Any]:
        """Return a plain ``dict`` representation (e.g. for logging."""
        return {
            "credential_id": self.credential_id,
            "snapshot_id": self.snapshot_id,
            "cluster_identity": self.cluster_identity,
            "epoch": self.epoch,
            "role": self.role,
            "authority_id": self.authority_id,
            "state": self.state.value,
        }
