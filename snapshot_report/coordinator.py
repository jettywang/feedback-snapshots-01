"""
A coordinator that hands out shared, cutover-fenced PostgreSQL snapshots.

The coordinator keeps one long-lived *leader* transaction open per authority.
Issuing a credential opens a repeatable-read transaction on the current
authority and calls ``pg_export_snapshot()``; the leader stays open so that
the snapshot keeps existing. Any number of follower sessions then install the
same snapshot with ``SET TRANSACTION SNAPSHOT`` and therefore read the exact
same version of the database -- the three shards of one settlement report see
one visible transaction point.

Two independent PostgreSQL clusters have independent transaction horizons, so
a snapshot id can never cross from one authority to the other. The coordinator
records each cluster's system identifier and refuses to adopt a credential on
a foreign cluster.

Cutover is an explicit, monotonic fence. After :meth:`cutover` the old
authority's open leader transactions are rolled back and every credential it
issued moves to the
:data:`~snapshot_report.credentials.SnapshotState.INVALIDATED` state with a
clear, catchable error; new credentials are issued only from the new authority.
"""

from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

import psycopg
from psycopg import sql

from .credentials import SnapshotCredential, SnapshotState
from .errors import (
    CoordinatorClosed,
    SnapshotAdoptionFailed,
    SnapshotClusterMismatch,
    SnapshotCredentialUnavailable,
    SnapshotStale,
)

#: Isolation level used for every snapshot leader and follower transaction.
ISOLATION_LEVEL = "REPEATABLE READ"


def _as_kwargs(conninfo: Any) -> dict[str, Any]:
    """Accept a libpq keyword/value string, a URI, or a kwargs mapping."""
    if isinstance(conninfo, Mapping):
        return dict(conninfo)
    if isinstance(conninfo, str):
        return {"conninfo": conninfo}
    raise TypeError(
        "connection info must be a libpq string or a mapping of keyword "
        f"arguments, got {type(conninfo).__name__}"
    )


def cluster_identity(conn: "psycopg.Connection[Any]") -> str:
    """
    Return the durable system identifier of the cluster a connection reaches.

    ``pg_control_system()`` is a built-in since PostgreSQL 9.6 and needs no
    extension; its ``system_identifier`` is generated at ``initdb`` time and is
    therefore different for two independently created servers.
    """
    row = conn.execute("SELECT system_identifier FROM pg_control_system()").fetchone()
    return str(row[0])


@dataclass(frozen=True)
class _Authority:
    authority_id: int
    role: str
    conninfo: dict[str, Any]
    identity: str


class _Lease:
    """
    Everything that keeps one exported snapshot alive.

    The leader connection owns the open repeatable-read transaction whose
    ``pg_export_snapshot()`` produced :attr:`snapshot_id`; closing or rolling
    it back makes the snapshot disappear on the server.
    """

    __slots__ = ("credential_id", "snapshot_id", "leader", "authority_id", "epoch")

    def __init__(
        self,
        credential_id: str,
        snapshot_id: str,
        leader: "psycopg.Connection[Any]",
        authority_id: int,
        epoch: int,
    ) -> None:
        self.credential_id = credential_id
        self.snapshot_id = snapshot_id
        self.leader = leader
        self.authority_id = authority_id
        self.epoch = epoch


class SnapshotCoordinator:
    """
    Issue and fence shared read snapshots across an old/new authority pair.

    Args:
        old_conninfo: connection info for the original authority.
        new_conninfo: connection info for the cutover target authority.
    """

    def __init__(self, old_conninfo: Any, new_conninfo: Any) -> None:
        self._authorities: dict[str, _Authority] = {}
        self._old = _as_kwargs(old_conninfo)
        self._new = _as_kwargs(new_conninfo)
        self._lock = threading.RLock()
        self._leases: dict[str, _Lease] = {}
        self._credentials: dict[str, SnapshotCredential] = {}
        self._current_role = "old"
        self._epoch = 0
        self._closed = False

    # ------------------------------------------------------------------ life

    def __enter__(self) -> "SnapshotCoordinator":
        return self.open()

    def __exit__(self, *exc: object) -> None:
        self.close()

    def open(self) -> "SnapshotCoordinator":
        """Probe both clusters and cache their durable identities."""
        with self._lock:
            if self._closed:
                raise CoordinatorClosed("coordinator is closed")
            if self._authorities:
                return self
            old_identity = self._probe_identity(self._old)
            new_identity = self._probe_identity(self._new)
            if old_identity == new_identity:
                # Two endpoints pointing at the same data directory would make
                # the fence meaningless; refuse rather than mislabel reports.
                raise SnapshotClusterMismatch(
                    "old and new endpoints report the same system identifier "
                    f"{old_identity}; they are not independent clusters"
                )
            self._authorities["old"] = _Authority(0, "old", self._old, old_identity)
            self._authorities["new"] = _Authority(1, "new", self._new, new_identity)
            return self

    @staticmethod
    def _probe_identity(conninfo: dict[str, Any]) -> str:
        with psycopg.connect(**conninfo) as probe:
            return cluster_identity(probe)

    def close(self) -> None:
        """Invalidate every outstanding credential and close all leaders."""
        with self._lock:
            if self._closed:
                return
            for lease in list(self._leases.values()):
                self._terminate_lease(lease, SnapshotState.INVALIDATED)
            self._leases.clear()
            self._closed = True

    @property
    def closed(self) -> bool:
        return self._closed

    # -------------------------------------------------------------- metadata

    @property
    def epoch(self) -> int:
        """Monotonic authority epoch (0 before the first cutover)."""
        return self._epoch

    @property
    def current_role(self) -> str:
        """The role currently accepting new reports (``old`` or ``new``)."""
        return self._current_role

    def authority_identity(self, role: str) -> str:
        """Return the cached cluster identity for an authority role."""
        return self._require_authority(role).identity

    def get_credential(self, credential_id: str) -> SnapshotCredential:
        """Return a previously issued credential by id."""
        with self._lock:
            try:
                return self._credentials[credential_id]
            except KeyError:
                raise KeyError(f"unknown credential {credential_id!r}") from None

    def active_credentials(self) -> Sequence[SnapshotCredential]:
        """Return credentials still in the :data:`SnapshotState.ISSUED` state."""
        with self._lock:
            return [
                credential
                for credential in self._credentials.values()
                if credential.available
            ]

    # ---------------------------------------------------------------- issue

    def issue(self) -> SnapshotCredential:
        """
        Export a fresh snapshot on the current authority.

        The returned credential stays adoptable until it is released, the
        authority is fenced, or the coordinator closes.
        """
        with self._lock:
            self._ensure_open()
            authority = self._require_authority(self._current_role)

            leader = psycopg.connect(**authority.conninfo)
            try:
                leader.execute(
                    f"BEGIN ISOLATION LEVEL {ISOLATION_LEVEL}, READ ONLY"
                )
                snapshot_id = leader.execute(
                    "SELECT pg_export_snapshot()"
                ).fetchone()[0]
            except BaseException:
                leader.close()
                raise

            credential_id = uuid.uuid4().hex
            credential = SnapshotCredential(
                credential_id=credential_id,
                snapshot_id=snapshot_id,
                cluster_identity=authority.identity,
                epoch=self._epoch,
                role=authority.role,
                authority_id=authority.authority_id,
            )
            self._leases[credential_id] = _Lease(
                credential_id, snapshot_id, leader,
                authority.authority_id, self._epoch,
            )
            self._credentials[credential_id] = credential
            return credential

    # ---------------------------------------------------------------- adopt

    def adopt(
        self,
        conn: "psycopg.Connection[Any]",
        credential: SnapshotCredential,
    ) -> None:
        """
        Install ``credential``'s snapshot on an already-open follower ``conn``.

        ``conn`` must not be inside a transaction yet; a fresh repeatable-read
        transaction is opened and the shared snapshot is installed before any
        query runs. Raises a clear error if the credential is unavailable,
        stale, or belongs to another cluster.
        """
        with self._lock:
            self._ensure_open()
            if credential.credential_id not in self._credentials:
                raise SnapshotCredentialUnavailable(
                    f"credential {credential.credential_id} is not managed by "
                    "this coordinator",
                    state=SnapshotState.REJECTED.value,
                )
            credential.raise_if_unavailable()

            live_identity = cluster_identity(conn)
            if live_identity != credential.cluster_identity:
                self._reject(credential)
                raise SnapshotClusterMismatch(
                    "snapshot belongs to cluster "
                    f"{credential.cluster_identity} but the connection reaches "
                    f"{live_identity}; a snapshot cannot cross independent "
                    "PostgreSQL clusters"
                )

            # The snapshot control statements must run outside any implicit
            # transaction that a non-autocommit connection may have opened.
            # An explicit BEGIN still starts a normal transaction even with
            # autocommit enabled, so leaving autocommit on is safe and lets the
            # caller run queries and later COMMIT/ROLLBACK as usual.
            if not conn.autocommit:
                conn.rollback()
                conn.autocommit = True
            try:
                conn.execute(f"BEGIN ISOLATION LEVEL {ISOLATION_LEVEL}, READ ONLY")
                conn.execute(
                    sql.SQL("SET TRANSACTION SNAPSHOT {}").format(
                        sql.Literal(credential.snapshot_id)
                    )
                )
            except psycopg.errors.UndefinedObject as exc:
                # "snapshot ... does not exist": the exporting transaction is
                # gone. Roll the follower back and mark the credential stale.
                conn.rollback()
                self._reject(credential)
                raise SnapshotStale(
                    f"snapshot {credential.snapshot_id} no longer exists; the "
                    "exporting transaction has ended",
                    state=SnapshotState.REJECTED.value,
                ) from exc
            except psycopg.Error as exc:
                conn.rollback()
                self._reject(credential)
                raise SnapshotAdoptionFailed(
                    f"could not install snapshot {credential.snapshot_id}: {exc}"
                ) from exc

    # -------------------------------------------------------------- release

    def release(self, credential: SnapshotCredential) -> None:
        """
        End a report normally: commit/close the leader and free the snapshot.

        Releasing an already-terminal credential is a no-op, so it is safe to
        call from a ``finally`` block. An invalidated credential keeps its
        :data:`SnapshotState.INVALIDATED` state rather than being rewritten.
        """
        with self._lock:
            lease = self._leases.pop(credential.credential_id, None)
            current = self._credentials.get(credential.credential_id)
            if lease is None:
                return
            if current is not None and current.available:
                self._terminate_lease(lease, SnapshotState.RELEASED)
            else:  # already fenced/rejected: just drop the connection.
                self._close_quietly(lease.leader)

    # -------------------------------------------------------------- cutover

    def cutover(self) -> int:
        """
        Fence the current authority and promote the other one.

        All credentials issued by the fenced authority are invalidated and
        their leader transactions are rolled back. Returns the new, strictly
        increasing epoch. Each call swaps the current authority, so calling it
        twice fences the second authority in turn and returns epoch + 2.
        """
        with self._lock:
            self._ensure_open()
            next_role = "new" if self._current_role == "old" else "old"
            fenced_role = self._current_role
            fenced = self._require_authority(fenced_role)

            for credential_id, lease in list(self._leases.items()):
                if lease.authority_id == fenced.authority_id:
                    credential = self._credentials[credential_id]
                    if credential.available:
                        self._terminate_lease(lease, SnapshotState.INVALIDATED)
                    self._leases.pop(credential_id, None)

            self._current_role = next_role
            self._epoch += 1
            return self._epoch

    # ------------------------------------------------------------- internals

    def _ensure_open(self) -> None:
        if self._closed:
            raise CoordinatorClosed("coordinator is closed")
        if not self._authorities:
            raise CoordinatorClosed("coordinator was never opened")

    def _require_authority(self, role: str) -> _Authority:
        try:
            return self._authorities[role]
        except KeyError:
            raise KeyError(
                f"unknown authority role {role!r}; expected 'old' or 'new'"
            ) from None

    def _reject(self, credential: SnapshotCredential) -> None:
        lease = self._leases.pop(credential.credential_id, None)
        if lease is not None:
            self._close_quietly(lease.leader)
        self._set_state(credential, SnapshotState.REJECTED)

    def _terminate_lease(
        self, lease: _Lease, state: SnapshotState
    ) -> None:
        leader = lease.leader
        try:
            leader.rollback()
        finally:
            self._close_quietly(leader)
        credential = self._credentials.get(lease.credential_id)
        if credential is not None:
            self._set_state(credential, state)

    @staticmethod
    def _close_quietly(conn: "psycopg.Connection[Any]") -> None:
        try:
            conn.close()
        except Exception:
            pass

    def _set_state(
        self, credential: SnapshotCredential, state: SnapshotState
    ) -> None:
        # dataclass is frozen, so replace through the registry mapping.
        updated = SnapshotCredential(
            credential_id=credential.credential_id,
            snapshot_id=credential.snapshot_id,
            cluster_identity=credential.cluster_identity,
            epoch=credential.epoch,
            role=credential.role,
            authority_id=credential.authority_id,
            state=state,
        )
        self._credentials[credential.credential_id] = updated


# Re-exported for callers that want a typed entry point into the coordinator.
__all__ = [
    "SnapshotCoordinator",
    "cluster_identity",
    "ISOLATION_LEVEL",
]
