"""Batch and transaction identities.

The two PostgreSQL backends number their *local* transactions independently,
so the same local number (for example ``txn-777`` or a per-engine sequence
value ``7``) can exist on both sides at the same time.  A recovery map keyed
by that local number alone would cross the two sides' actions.

This module makes every coordinator identity globally unique and carries the
backend side in the prepared-transaction identifier (GID).  The durable
journal on each backend stores the exact GID used on that side, and recovery
always matches a ``pg_prepared_xacts`` row against that side's journal only.
"""

from __future__ import annotations

import itertools
import os
import secrets
from dataclasses import dataclass
from enum import Enum
from typing import Optional


GID_NAMESPACE = "LG"  # Ledger GID prefix for coordinator-owned transactions


class Side(str, Enum):
    """The two authoritative PostgreSQL exits of the cutover."""

    OLD = "old"
    NEW = "new"

    @property
    def upper(self) -> str:
        return self.value.upper()


@dataclass(frozen=True)
class RunIdentity:
    """Identity of one writer process/container generation."""

    experiment: str
    peer: int
    instance: str
    pid: int

    @classmethod
    def from_env(cls, peer: Optional[int] = None) -> "RunIdentity":
        experiment = os.environ.get("LAB_EXPERIMENT") or (
            "local" + secrets.token_hex(6)
        )
        if peer is None:
            peer = int(os.environ.get("LAB_PEER", "0") or "0")
        return cls(
            experiment=experiment,
            peer=peer,
            instance=secrets.token_hex(4),
            pid=os.getpid(),
        )


class LocalNumberSource:
    """Monotonic per-process local transaction numbers.

    Values produced here are only diagnostic/local components.  They are never
    used as a cross-backend key: each side has its own counter and equal values
    on old and new are expected and harmless because the qualified GID and the
    per-side journal row disambiguate them.
    """

    def __init__(self, start: int = 0) -> None:
        self._counter = itertools.count(start)

    def next(self) -> int:
        return next(self._counter)


def new_batch_id(run: RunIdentity, seq: int) -> str:
    """Return a globally unique, filesystem- and GID-safe batch id.

    Embeds the lab experiment, the writer container/peer and a per-writer
    sequence, plus randomness so fresh process generations (reloads) and
    retries never collide even when local sequence numbers repeat.
    """

    experiment = run.experiment
    if experiment.startswith("fs"):
        experiment = experiment[2:]
    experiment = "".join(ch for ch in experiment if ch.isalnum())[:16] or "exp"
    return (
        f"B{experiment[:12]}-p{run.peer}-s{seq:06d}-{secrets.token_hex(5)}"
    )


def qualified_gid(side: Side | str, batch_id: str) -> str:
    """Build the side-qualified GID used with ``PREPARE TRANSACTION``.

    The side tag means a GID can never be ambiguously attributed to the wrong
    backend even if two batches otherwise share a local number.
    """

    side_value = side.value if isinstance(side, Side) else str(side)
    return f"{GID_NAMESPACE}_{side_value.upper()}_{batch_id}"


def parse_qualified_gid(gid: str) -> Optional[tuple[Side, str]]:
    """Parse a :func:`qualified_gid`; return ``(side, batch_id)`` or ``None``.

    Raw/local GIDs (for example the deliberately colliding ``txn-777`` used
    by the identity drill) are not in the qualified namespace and return
    ``None``; recovery still attributes them through the journal's exact GID.
    """

    prefix_old = f"{GID_NAMESPACE}_OLD_"
    prefix_new = f"{GID_NAMESPACE}_NEW_"
    if gid.startswith(prefix_old):
        return Side.OLD, gid[len(prefix_old) :]
    if gid.startswith(prefix_new):
        return Side.NEW, gid[len(prefix_new) :]
    return None
