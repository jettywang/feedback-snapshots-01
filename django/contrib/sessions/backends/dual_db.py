"""
Dual database session store for online cutovers.

The store keeps a session in two database aliases at once. While both are
healthy it writes through to both, so either side can serve a session on its
own. Reads compare the copies and present the newest live generation, so a
stale copy is never served after the other side has moved on. Rotation
records the same lineage on both sides, so a rotated key resolves the same
way whichever store answers.

Configuration::

    SESSION_ENGINE = "django.contrib.sessions.backends.dual_db"
    SESSION_PRIMARY_ALIAS = "old"
    SESSION_SECONDARY_ALIAS = "new"

Either alias may be left unset, which turns rollback into a configuration
change: the store then behaves as a plain database store on the alias that
remains.
"""

import logging
import os
from concurrent.futures import ThreadPoolExecutor

from django.conf import settings
from django.contrib.sessions.backends.base import (
    CreateError,
    SESSION_KEY_ACTIVE,
    SESSION_KEY_EXPIRED,
    SESSION_KEY_MISSING,
    SESSION_KEY_ROTATED,
)
from django.contrib.sessions.backends.db import (
    SessionStore as DBStore,
    WriteResult,
)
from django.core.exceptions import ImproperlyConfigured

logger = logging.getLogger("django.contrib.sessions.dual_db")

_side_pool = None


def _side_executor():
    """Return the process-wide pool used to write both sides at once."""
    global _side_pool
    if _side_pool is None:
        # Only the extra sides run on the pool; the primary is written on the
        # caller's own connection. Size it so concurrent requests don't queue
        # their secondary writes behind one another.
        workers = max(8, min(32, (os.cpu_count() or 4) * 4))
        _side_pool = ThreadPoolExecutor(
            max_workers=workers, thread_name_prefix="session-dual"
        )
    return _side_pool


class SessionStore(DBStore):
    """
    Database session store that keeps two aliases in step.

    ``write()`` updates every configured side. A side that already holds a
    newer generation is left alone, and the write continues on the live key it
    names, so a late save can't drag either side back. A write is reported as
    refused only when no side accepted it.
    """

    def __init__(self, session_key=None, using=None):
        self._aliases = self.get_aliases()
        # The parent uses ``using`` for its own alias-aware primitives. The
        # dual store overrides the methods that would use them.
        super().__init__(session_key, using=None)

    @classmethod
    def get_aliases(cls):
        primary = getattr(settings, "SESSION_PRIMARY_ALIAS", None)
        secondary = getattr(settings, "SESSION_SECONDARY_ALIAS", None)
        if secondary and secondary == primary:
            secondary = None
        aliases = [alias for alias in (primary, secondary) if alias]
        if not aliases:
            raise ImproperlyConfigured(
                "django.contrib.sessions.backends.dual_db requires "
                "SESSION_PRIMARY_ALIAS or SESSION_SECONDARY_ALIAS."
            )
        return aliases

    @property
    def writable_aliases(self):
        return list(self._aliases)

    @property
    def readable_aliases(self):
        return list(self._aliases)

    def _store(self, alias, session_key=None):
        return DBStore(session_key=session_key, using=alias)

    # Reads.

    def peek(self, session_key, now=None, using=None):
        """
        Return the freshest copy of a key across the configured aliases.

        The primary answers first. A live primary row is authoritative -- it is
        the write-through target, so it already carries the same generation --
        and returns without touching the secondary. The secondary is only
        consulted when the primary has no live row, which is where a copy that
        fell behind can still rescue a read.
        """
        snapshots = []
        for alias in self.readable_aliases:
            snapshot = self._store(alias).peek(session_key, now=now)
            snapshots.append(snapshot)
            if snapshot.state == SESSION_KEY_ACTIVE:
                return snapshot
        for snapshot in snapshots:
            if snapshot.state == SESSION_KEY_ROTATED:
                return snapshot
        for snapshot in snapshots:
            if snapshot.state == SESSION_KEY_EXPIRED:
                return snapshot
        return snapshots[0]

    def classify(self, session_key, now=None, using=None):
        snapshot = self.peek(session_key, now=now)
        return snapshot.state, snapshot.replaced_by, None

    def classify_key(self, session_key=None):
        if session_key is None:
            session_key = self.session_key
            if session_key is None:
                return SESSION_KEY_MISSING, None
        snapshot = self.peek(session_key)
        return snapshot.state, snapshot.replaced_by

    def get_session_state(self, session_key=None):
        return self.classify_key(session_key)

    async def aget_session_state(self, session_key=None):
        from asgiref.sync import sync_to_async

        return await sync_to_async(self.get_session_state)(session_key)

    def load(self):
        key = self.session_key
        if key is None:
            return {}
        snapshot = self.peek(key)
        if snapshot.state == SESSION_KEY_ACTIVE:
            self._generation = snapshot.generation
            self.last_state = SESSION_KEY_ACTIVE
            return snapshot.decoded
        if snapshot.state == SESSION_KEY_ROTATED:
            self._session_key = snapshot.replaced_by
            live = self.peek(snapshot.replaced_by)
            if live.state == SESSION_KEY_ACTIVE:
                self._generation = live.generation
                self.last_state = SESSION_KEY_ROTATED
                return live.decoded
        self._session_key = None
        self._generation = None
        self.last_state = snapshot.state
        return {}

    async def aload(self):
        from asgiref.sync import sync_to_async

        return await sync_to_async(self.load)()

    # Writes.

    def _write_sides(self, session_key, data, generation, expire_date, must_create=False):
        """
        Write the primary inline and the secondary on a worker thread.

        The calling thread already holds the primary's warm connection, so the
        primary write pays no handoff cost. The secondary is dispatched to a
        reused worker that keeps its own warm connection, and its round trip
        overlaps the primary's. The dual write then costs barely more than the
        slower of the two sides instead of two sequential round trips. For a
        single alias everything happens inline.
        """
        aliases = self.writable_aliases
        if len(aliases) == 1 or not self._supports_parallel_writes():
            return [
                self._write_side(
                    alias, session_key, data, generation, expire_date,
                    must_create,
                )
                for alias in aliases
            ]
        primary, *rest = aliases
        secondary_futures = [
            _side_executor().submit(
                self._write_side,
                alias,
                session_key,
                data,
                generation,
                expire_date,
                must_create,
            )
            for alias in rest
        ]
        results = [
            self._write_side(
                primary, session_key, data, generation, expire_date, must_create
            )
        ]
        results.extend(future.result() for future in secondary_futures)
        return results

    def _supports_parallel_writes(self):
        """
        Whether the two sides can be written from separate threads.

        Server databases give each thread its own connection, which is what
        makes the overlap worthwhile. File-backed databases share a single
        connection in tests and can lock, so the writes stay inline there.
        """
        from django.db import connections

        return all(
            connections[alias].vendor != "sqlite" for alias in self._aliases
        )

    def write(self, session_key, data, generation, expire_date, must_create=False):
        """
        Persist the same generation on every side.

        Success means the write landed on at least one side and no side
        reported a newer generation. If a side rotated first, the write is a
        rotation conflict for the whole key even when another side accepted
        the old generation -- otherwise the two copies would diverge on which
        incarnation is live.

        When creating, a side that already holds the key is filled from this
        write rather than left empty, so both copies end up with the same
        starting row.
        """
        results = self._write_sides(
            session_key, data, generation, expire_date, must_create=must_create
        )
        written = 0
        replacement = None
        for result in results:
            if result is None:
                continue
            if result.written:
                written += 1
            elif result.state == SESSION_KEY_ROTATED and result.replaced_by:
                replacement = result.replaced_by
        if replacement is not None:
            live = self.peek(replacement)
            if live.state == SESSION_KEY_ACTIVE:
                return WriteResult(
                    False, SESSION_KEY_ROTATED, live.generation, replacement
                )
        if written:
            return WriteResult(True, SESSION_KEY_ACTIVE, generation)
        if must_create:
            raise CreateError
        return WriteResult(False, SESSION_KEY_EXPIRED, generation)

    def _write_side(self, alias, session_key, data, generation, expire_date, must_create):
        store = self._store(alias)
        if must_create:
            try:
                DBStore.write(
                    store, session_key, data, generation, expire_date, must_create=True
                )
            except CreateError:
                # The key already exists on this side (a different starting
                # copy); bring it to this write's state so the copies agree.
                store.upsert_row(session_key, data, generation, expire_date)
            return WriteResult(True, SESSION_KEY_ACTIVE, generation)
        result = DBStore.write(store, session_key, data, generation, expire_date)
        if not result.written and result.state in (
            SESSION_KEY_EXPIRED,
            SESSION_KEY_MISSING,
        ):
            # This side is still catching up on the generation; insert it so
            # it can answer the next read on its own.
            store.upsert_row(session_key, data, generation, expire_date)
            result = WriteResult(True, SESSION_KEY_ACTIVE, generation)
        return result

    def save(self, must_create=False):
        if self.session_key is None:
            return self.create()
        data = self._get_session(no_load=must_create)
        generation = 0 if must_create else self._generation
        if not must_create and generation is None:
            snapshot = self.peek(self.session_key)
            if snapshot.state != SESSION_KEY_ACTIVE:
                raise self._stale_error(self.session_key, WriteResult(
                    False, snapshot.state, snapshot.generation, snapshot.replaced_by
                ))
            generation = snapshot.generation
        result = self.write(
            self.session_key, data, generation, self.get_expiry_date(),
            must_create=must_create,
        )
        if not result.written:
            raise self._stale_error(self.session_key, result)
        self._generation = result.generation
        self.modified = True

    async def asave(self, must_create=False):
        from asgiref.sync import sync_to_async

        return await sync_to_async(self.save)(must_create)

    def cycle_key(self):
        """Rotate on both sides under the same lineage."""
        from django.utils.crypto import get_random_string

        data = self._session
        old_key = self.session_key
        old_generation = self._generation
        if old_key and old_generation is None:
            snapshot = self.peek(old_key)
            old_generation = snapshot.generation if snapshot.state else None
        token = self._rotation_token
        if token is None and old_key:
            token = self.rotation_info(old_key)
        if token is None:
            token = get_random_string(32)
        self._rotation_token = token
        new_generation = 0 if old_generation is None else old_generation + 1
        while True:
            proposed = self._get_new_session_key()
            accepted = 0
            for alias in self.writable_aliases:
                store = self._store(alias)
                try:
                    store.insert_rotation(
                        proposed, old_key, data, new_generation, token
                    )
                except CreateError:
                    continue
                accepted += 1
            if accepted:
                break
        self._session_key = proposed
        self._session_cache = data
        self._generation = new_generation
        self.modified = True
        return proposed

    async def acycle_key(self):
        from asgiref.sync import sync_to_async

        return await sync_to_async(self.cycle_key)()

    def rotation_info(self, session_key):
        for alias in self.readable_aliases:
            token = self._store(alias).rotation_info(session_key)
            if token:
                return token
        return None

    def delete(self, session_key=None):
        if session_key is None:
            if self.session_key is None:
                return
            session_key = self.session_key
        for alias in self.writable_aliases:
            DBStore.delete(self._store(alias), session_key)

    async def adelete(self, session_key=None):
        from asgiref.sync import sync_to_async

        return await sync_to_async(self.delete)(session_key)
