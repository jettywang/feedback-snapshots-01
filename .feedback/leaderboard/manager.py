"""Migration orchestration and WAL reconciliation between two Redis stores.

Terminology
-----------
A **generation** is an immutable dataset epoch identified by the key suffix
``gN``. Reads and writes inside one generation always address the same keys, so
the *cutover itself does not create a generation*: it only swaps which physical
store is primary. A new generation is created deliberately when the board is
re-seeded or the schema changes.

Stages
------
1. ``DUAL_WRITE`` - old store is primary (source of truth), new store is the
   trailing replica. Each write commits on old first, then replicates to new;
   any replica gap is drained from the old store's WAL by :meth:`reconcile`.
2. ``CUTOVER`` - allowed only at zero backlog. Primary/replica roles swap
   atomically in the client; the data keys (and therefore every cursor row) are
   unchanged, so an in-flight cursor keeps resolving to the same row.
3. ``LEGACY_READ`` - the old store stays attached for a bounded window so
   pre-cutover sessions finish the epoch. On retirement, a cursor whose
   generation is no longer readable returns :class:`CursorExpired` rather than
   being silently re-interpreted against a different ordering.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from enum import Enum

from .errors import StaleGeneration
from .leaderboard import Leaderboard
from .scripts import REMOVE, UPSERT


class Stage(str, Enum):
    DUAL_WRITE = "dual_write"
    LEGACY_READ = "legacy_read"
    RETIRED = "retired"


@dataclass(frozen=True, slots=True)
class Generation:
    number: int
    promoted_at: int


class CutoverManager:
    """Coordinates one board's migration across two Redis clients."""

    def __init__(
        self,
        old_store,
        new_store,
        board: str,
        secret: bytes,
        generation: int = 1,
        cursor_ttl: int = 3600,
        wal_cap: int = 100_000,
    ) -> None:
        self.old_store = old_store
        self.new_store = new_store
        self.board = board
        self.secret = secret
        self.cursor_ttl = cursor_ttl
        self.wal_cap = wal_cap
        self.generation = generation
        self.stage = Stage.DUAL_WRITE
        self._cutover_at: int | None = None
        self._replay_cursor = "0-0"
        self._next_epoch = 0
        self.leaderboard = self._build_leaderboard(
            primary=old_store, replica=new_store
        )
        # Epoch 0 reads are served by the old store while it is primary.
        self.leaderboard.read_epoch = 0
        self.leaderboard.epoch_stores = {0: old_store}

    def _build_leaderboard(self, primary, replica) -> Leaderboard:
        return Leaderboard(
            primary=primary,
            replica=replica,
            board=self.board,
            secret=self.secret,
            generation=self.generation,
            wal_cap=self.wal_cap,
            cursor_ttl=self.cursor_ttl,
        )

    # -- reconciliation -----------------------------------------------------
    def reconcile(self, max_entries: int = 500) -> int:
        """Replay primary WAL entries onto the replica.

        Returns the number of entries applied. Replay is idempotent: every
        mutation carries an ``op_id`` and each store's ``ops`` hash suppresses
        duplicates, so retrying after a partial failure cannot double-apply.
        """
        lb = self.leaderboard
        replica = lb.replica
        # Reconciliation only applies while dual-writing old -> new. After the
        # cutover the new store is primary and the old store is retained purely
        # for legacy reads, so replaying WAL backwards would double-apply deltas.
        if replica is None or self.stage != Stage.DUAL_WRITE:
            return 0
        wal_key = lb._key(self.generation, "wal")
        entries = lb.primary.xrange(
            wal_key, min=self._replay_cursor, count=max_entries
        )
        applied = 0
        for entry_id, fields in entries:
            self._apply_entry(replica, lb, fields)
            self._replay_cursor = entry_id
            applied += 1
        lb.pending_replays.clear()
        return applied

    def _apply_entry(self, store, lb: Leaderboard, fields: dict) -> None:
        def text(key: str) -> str:
            value = fields.get(key, fields.get(key.encode()))
            return value.decode() if isinstance(value, bytes) else str(value)

        op_id = text("op")
        member_id = text("member")
        delta_text = text("delta")
        join_seq = int(text("seq"))
        keys = list(lb._keys(self.generation))
        if delta_text == "remove":
            store.eval(REMOVE, 7, *keys, member_id, op_id, str(self.wal_cap))
            return
        store.eval(
            UPSERT,
            7,
            *keys,
            member_id,
            delta_text,
            str(join_seq),
            op_id,
            str(self.wal_cap),
        )

    def backlog(self) -> int:
        """Primary WAL entries not yet reflected on the replica."""
        lb = self.leaderboard
        if lb.replica is None or self.stage != Stage.DUAL_WRITE:
            return 0
        primary_len = lb.primary.xlen(lb._key(self.generation, "wal"))
        replica_len = lb.replica.xlen(lb._key(self.generation, "wal"))
        return max(0, primary_len - replica_len)

    # -- cutover ------------------------------------------------------------
    def can_cutover(self) -> bool:
        return self.stage == Stage.DUAL_WRITE and self.backlog() == 0

    def cutover(self) -> Generation:
        """Swap primary/replica roles at zero backlog.

        The dataset keys do not change, so cursors issued before the swap keep
        resolving to the same encoded rows. Raises :class:`StaleGeneration` if
        un-replicated writes remain, protecting the zero-loss guarantee.
        """
        if not self.can_cutover():
            raise StaleGeneration(f"refusing cutover with backlog={self.backlog()}")
        previous = self.leaderboard
        new_epoch = self._next_epoch + 1
        self._next_epoch = new_epoch
        promoted = self._build_leaderboard(
            primary=self.new_store, replica=self.old_store
        )
        # Carry both read routes: fresh reads use the new epoch on the new
        # primary; pre-cutover cursors keep resolving on the old store's epoch.
        promoted.read_epoch = new_epoch
        promoted.epoch_stores = dict(previous.epoch_stores)
        promoted.epoch_stores[new_epoch] = self.new_store
        promoted.readable_generations = set(previous.readable_generations)
        self.leaderboard = promoted
        # A fresh epoch starts with no replay debt; the new primary is already
        # caught up because cutover was gated on a zero backlog.
        self._replay_cursor = "0-0"
        self._cutover_at = int(time.time())
        self.stage = Stage.LEGACY_READ
        return Generation(self.generation, self._cutover_at)

    def legacy_window_open(self, now: int | None = None) -> bool:
        if self._cutover_at is None:
            return False
        now = int(time.time()) if now is None else now
        return now - self._cutover_at < self.cursor_ttl

    def retire_old_store(self) -> None:
        """Detach the old store; legacy cursors then expire explicitly."""
        lb = self.leaderboard
        retired = self._build_leaderboard(primary=lb.primary, replica=None)
        current_epoch = lb.read_epoch
        # Drop every route that pointed at the old store. Only the current
        # epoch on the promoted primary stays readable, so any pre-cutover
        # cursor now fails with CursorExpired instead of a silent reorder.
        retired.read_epoch = current_epoch
        retired.epoch_stores = {current_epoch: lb.primary}
        retired.readable_generations = {self.generation}
        self.leaderboard = retired
        self.stage = Stage.RETIRED
