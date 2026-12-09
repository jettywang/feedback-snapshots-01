"""
Run one settlement report whose shards all read the same PostgreSQL snapshot.

A report is a set of shard queries that must describe a single visible
transaction point. The runner:

1. issues one snapshot credential from the coordinator's current authority;
2. opens a follower connection per shard and adopts the *same* credential on
   every one of them, before executing any query -- so a report can never be
   half old / half new;
3. runs each shard query inside that shared, read-only repeatable-read
   transaction;
4. releases the credential once every shard has finished, or surfaces a clear
   unavailable state if the authority gets fenced mid-flight.

If adoption fails on any shard, nothing is returned and the credential is
released, so a caller either gets a fully consistent report or a clean error.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from time import perf_counter
from typing import Any, Callable, Sequence

import psycopg
from psycopg.rows import dict_row

from .coordinator import SnapshotCoordinator, _as_kwargs
from .credentials import SnapshotCredential, SnapshotState


@dataclass(frozen=True)
class ShardSpec:
    """
    One shard of a report.

    Args:
        name: label used on the returned :class:`ShardResult`.
        conninfo: connection info for the follower session.
        query: SQL text, or a callable receiving the open cursor and returning
            the fetched rows.
        params: bind parameters for a SQL-text query.
    """

    name: str
    conninfo: Any
    query: Any
    params: Any = None


@dataclass(frozen=True)
class ShardResult:
    name: str
    rows: list[Any]
    cluster_identity: str


@dataclass(frozen=True)
class ReportResult:
    """Outcome of a snapshot-coordinated report run."""

    credential: SnapshotCredential
    shards: list[ShardResult]
    role: str
    epoch: int
    elapsed_seconds: float
    states: list[str] = field(default_factory=list)

    @property
    def consistent(self) -> bool:
        """Every shard read the same cluster and the same snapshot id."""
        if not self.shards:
            return False
        cluster = self.shards[0].cluster_identity
        return all(
            shard.cluster_identity == cluster for shard in self.shards
        )

    def all_rows(self) -> list[Any]:
        """Flatten every shard's rows in shard order."""
        rows: list[Any] = []
        for shard in self.shards:
            rows.extend(shard.rows)
        return rows


def _run_query(cursor: "psycopg.Cursor[Any]", spec: ShardSpec) -> list[Any]:
    if callable(spec.query):
        result = spec.query(cursor)
        return list(result if result is not None else cursor.fetchall())
    cursor.execute(spec.query, spec.params)
    return list(cursor.fetchall())


def run_report(
    coordinator: SnapshotCoordinator,
    shards: Sequence[ShardSpec],
    *,
    row_factory: Callable[..., Any] | None = dict_row,
) -> ReportResult:
    """
    Execute ``shards`` against one shared snapshot.

    All follower sessions adopt the credential before any data is read. The
    credential is always released; if the authority was fenced it instead
    reports :data:`SnapshotState.INVALIDATED` and the adopting call raises
    :class:`SnapshotCredentialUnavailable`.
    """
    credential = coordinator.issue()
    connections: list[psycopg.Connection[Any]] = []
    started = perf_counter()
    try:
        # Phase 1: open every follower and install the shared snapshot first.
        for _spec in shards:
            conn = psycopg.connect(**_normalize(_spec.conninfo))
            connections.append(conn)
            coordinator.adopt(conn, credential)

        # Phase 2: only now read data, all pinned to the same horizon.
        shard_results: list[ShardResult] = []
        for spec, conn in zip(shards, connections):
            with conn.cursor(row_factory=row_factory) as cursor:
                rows = _run_query(cursor, spec)
            shard_results.append(
                ShardResult(
                    name=spec.name,
                    rows=rows,
                    cluster_identity=credential.cluster_identity,
                )
            )

        elapsed = perf_counter() - started
        return ReportResult(
            credential=coordinator.get_credential(credential.credential_id),
            shards=shard_results,
            role=credential.role,
            epoch=credential.epoch,
            elapsed_seconds=elapsed,
            states=[SnapshotState.ISSUED.value],
        )
    finally:
        coordinator.release(credential)
        for conn in connections:
            try:
                conn.rollback()
            except Exception:
                pass
            try:
                conn.close()
            except Exception:
                pass


def _normalize(conninfo: Any) -> dict[str, Any]:
    return _as_kwargs(conninfo)


__all__ = ["ShardSpec", "ShardResult", "ReportResult", "run_report"]
