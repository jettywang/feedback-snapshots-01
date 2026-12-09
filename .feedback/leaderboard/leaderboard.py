"""Cutover-safe leaderboard service backed by one or two Redis stores."""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass

from . import encoding
from .errors import CursorExpired, StoreUnavailable
from .scripts import REMOVE, SET_SCORE, UPSERT
from .tokens import Cursor, decode_cursor, encode_cursor

CURRENT = -1


@dataclass(frozen=True, slots=True)
class Row:
    member_id: str
    score: int
    join_seq: int


@dataclass(frozen=True, slots=True)
class Page:
    rows: tuple[Row, ...]
    next_cursor: str | None
    generation: int


class Leaderboard:
    """A named leaderboard with deterministic ordering and dual-write writes.

    Parameters
    ----------
    primary:
        Store that must acknowledge every write before it is accepted.
    replica:
        Store kept in lock-step during migration, or ``None`` after retirement.
    board:
        Logical leaderboard name; used as the key namespace.
    secret:
        HMAC key authenticating page cursors.
    generation:
        Generation the primary currently owns.
    wal_cap:
        Soft cap on the per-generation change stream length.
    cursor_ttl:
        Lifetime in seconds stamped into every issued cursor.
    """

    def __init__(
        self,
        primary,
        replica,
        board: str,
        secret: bytes,
        generation: int,
        wal_cap: int = 100_000,
        cursor_ttl: int = 3600,
    ) -> None:
        self.primary = primary
        self.replica = replica
        self.board = board
        self.secret = secret
        self.generation = generation
        self.wal_cap = wal_cap
        self.cursor_ttl = cursor_ttl
        # Generations whose backing store is still attached and therefore
        # readable. Removing one makes every cursor for it fail explicitly with
        # CursorExpired instead of being resolved against a different ordering.
        self.readable_generations: set[int] = {generation}
        # Read epochs identify *which physical store* served a cursor, so a
        # pre-cutover token keeps hitting the store it was minted against. When
        # that store is retired its epoch is dropped and the token expires.
        self.read_epoch: int = 0
        self.epoch_stores: dict[int, object] = {0: self.primary}
        self._pending_replays: set[str] = set()
        self._last_replica_error: str | None = None
        self._primary_upsert = self.primary.register_script(UPSERT)
        self._primary_set = self.primary.register_script(SET_SCORE)
        self._primary_remove = self.primary.register_script(REMOVE)
        if replica is not None:
            self._replica_upsert = replica.register_script(UPSERT)
            self._replica_set = replica.register_script(SET_SCORE)
            self._replica_remove = replica.register_script(REMOVE)
        else:
            self._replica_upsert = None
            self._replica_set = None
            self._replica_remove = None

    # -- key layout ---------------------------------------------------------
    def _key(self, generation: int, suffix: str) -> str:
        return f"lb:{{{self.board}}}:g{generation}:{suffix}"

    def _keys(self, generation: int) -> tuple[str, ...]:
        return (
            self._key(generation, "members"),
            self._key(generation, "score"),
            self._key(generation, "enc"),
            self._key(generation, "rank"),
            self._key(generation, "seq"),
            self._key(generation, "wal"),
            self._key(generation, "ops"),
        )

    # -- script invocation --------------------------------------------------
    @staticmethod
    def _run(script, keys: list[str], args: list):
        """Execute a registered Lua script (redis-py handles NOSCRIPT reload)."""
        return script(keys=keys, args=args)

    # -- writes -------------------------------------------------------------
    def add_score(self, member_id: str, delta: int, op_id: str | None = None) -> int:
        """Add ``delta`` (negative allowed); return the resulting score."""
        if not isinstance(delta, int) or isinstance(delta, bool):
            raise TypeError("delta must be an integer")
        op_id = op_id or uuid.uuid4().hex
        reserve_seq = self._reserve_join_seq(member_id)
        keys = list(self._keys(self.generation))
        args = [
            member_id,
            str(delta),
            str(reserve_seq),
            op_id,
            str(self.wal_cap),
        ]
        result = self._commit(
            self._primary_upsert, self._replica_upsert, keys, args, op_id
        )
        return int(result[1])

    def set_score(self, member_id: str, score: int, op_id: str | None = None) -> int:
        """Set an absolute score atomically; return the stored score."""
        encoding._check_score(score)
        op_id = op_id or uuid.uuid4().hex
        reserve_seq = self._reserve_join_seq(member_id)
        keys = list(self._keys(self.generation))
        args = [
            member_id,
            str(score),
            str(reserve_seq),
            op_id,
            str(self.wal_cap),
        ]
        result = self._commit(self._primary_set, self._replica_set, keys, args, op_id)
        return int(result[1])

    def remove(self, member_id: str, op_id: str | None = None) -> None:
        """Delete a member; the next insert reserves a fresh join sequence."""
        op_id = op_id or uuid.uuid4().hex
        keys = list(self._keys(self.generation))
        args = [member_id, op_id, str(self.wal_cap)]
        self._commit(self._primary_remove, self._replica_remove, keys, args, op_id)

    def _reserve_join_seq(self, member_id: str) -> int:
        """Return the join sequence to use, advancing the counter only for a new
        member.

        The check-and-INCR is the one non-atomic step, but it only allocates a
        monotonic number: a redundant INCR for a racing insert wastes a sequence
        value without ever corrupting ordering, because the authoritative
        member->sequence binding and all score math happen inside the Lua script.
        """
        members_key = self._key(self.generation, "members")
        existing_seq = self.primary.hget(members_key, member_id)
        if existing_seq is not None:
            return int(existing_seq)
        return int(self.primary.incr(self._key(self.generation, "seq")))

    def _commit(self, primary_script, replica_script, keys, args, op_id):
        try:
            result = self._run(primary_script, keys, args)
        except Exception as exc:
            raise StoreUnavailable(f"primary write failed: {exc}") from exc

        if self.replica is not None:
            try:
                self._run(replica_script, keys, args)
            except Exception as exc:
                # Primary commit is durable. A replica gap is repaired from the
                # WAL by the reconciler, never by failing the caller's write.
                self._pending_replays.add(op_id)
                self._last_replica_error = repr(exc)
        return result

    # -- reads / pagination -------------------------------------------------
    def read_page(
        self,
        page_size: int,
        cursor_token: str | None = None,
        now: int | None = None,
    ) -> Page:
        """Return one deterministic page plus the cursor for the following page.

        A ``None`` cursor starts at the top. A cursor whose generation is no
        longer readable, whose TTL elapsed, or whose signature is invalid raises
        :class:`CursorExpired` so the client can restart cleanly.
        """
        if page_size <= 0:
            raise ValueError("page_size must be positive")
        now = int(time.time()) if now is None else now

        if cursor_token is None:
            generation = self.generation
            last_member = None
            epoch = self.read_epoch
        else:
            cursor = self._validate_cursor(cursor_token, now)
            generation = cursor.generation
            last_member = cursor.last_member
            epoch = cursor.epoch

        store = self.epoch_stores.get(epoch)
        if store is None or generation not in self.readable_generations:
            raise CursorExpired(generation, self.generation)

        rank_key = self._key(generation, "rank")
        if last_member is None:
            # Fetch one extra row purely to learn whether another page exists.
            encoded = store.zrange(rank_key, 0, page_size)
        else:
            # Strictly after the boundary row: a present boundary is never
            # repeated and a deleted boundary simply disappears.
            encoded = store.zrangebylex(
                rank_key, f"({last_member})", "+", start=0, num=page_size + 1
            )
        has_more = len(encoded) > page_size
        page_rows = encoded[:page_size]
        rows = tuple(
            Row(*encoding.decode_member_fast(value)) for value in page_rows
        )
        next_cursor = None
        if has_more:
            next_cursor = self._issue_cursor(generation, page_rows[-1], now, epoch)
        return Page(rows=rows, next_cursor=next_cursor, generation=generation)

    def _validate_cursor(self, token: str, now: int) -> Cursor:
        try:
            cursor = decode_cursor(token, self.secret)
        except ValueError as exc:
            raise CursorExpired(-1, self.generation) from exc
        if cursor.is_expired(now) or cursor.generation > self.generation:
            raise CursorExpired(cursor.generation, self.generation)
        return cursor

    def _issue_cursor(
        self, generation: int, boundary: str, now: int, epoch: int
    ) -> str:
        return encode_cursor(
            Cursor(
                generation=generation,
                last_member=boundary,
                issued_at=now,
                ttl_seconds=self.cursor_ttl,
                epoch=epoch,
            ),
            self.secret,
        )

    # -- introspection / reconciliation hooks -------------------------------
    def count(self, generation: int = CURRENT) -> int:
        generation = self.generation if generation == CURRENT else generation
        if generation not in self.readable_generations:
            raise CursorExpired(generation, self.generation)
        store = self.epoch_stores[self.read_epoch]
        return store.zcard(self._key(generation, "rank"))

    @property
    def pending_replays(self) -> set[str]:
        return self._pending_replays

    @property
    def last_replica_error(self) -> str | None:
        return self._last_replica_error
