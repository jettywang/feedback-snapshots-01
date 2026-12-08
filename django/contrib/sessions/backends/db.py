from dataclasses import dataclass
from functools import cached_property

from asgiref.sync import sync_to_async

from django.contrib.sessions.backends.base import (
    CreateError,
    ExpiredSession,
    RotationConflict,
    SESSION_KEY_ACTIVE,
    SESSION_KEY_EXPIRED,
    SESSION_KEY_MISSING,
    SESSION_KEY_ROTATED,
    SessionBase,
    UpdateError,
)
from django.db import DatabaseError, IntegrityError, router, transaction
from django.utils import timezone
from django.utils.crypto import get_random_string


@dataclass(frozen=True)
class SessionSnapshot:
    """The state one store observes for a single session key."""

    session_key: str
    session_data: str
    expire_date: object
    generation: int
    valid_until: object
    decoded: dict
    state: str
    replaced_by: str = None


@dataclass(frozen=True)
class WriteResult:
    """
    Outcome of a conditional save.

    ``written`` is False when the row no longer held the expected generation.
    ``state`` is the key's state afterwards, and ``replaced_by`` names the
    live key when the write was refused because the key had rotated.
    """

    written: bool
    state: str
    generation: int = None
    replaced_by: str = None


class SessionStore(SessionBase):
    """
    Implement database session store.

    Every key carries a generation. ``cycle_key()`` creates the replacement
    key at the next generation and records the old key as retired instead of
    deleting it outright. Reads can tell a live key from one that was rotated
    away and from one that genuinely expired, and a write carrying a
    superseded generation is refused instead of restoring the state the key
    was rotated away from.

    ``valid_until`` marks when a key's generation stopped being live.
    Ordinary writes clear it; rotation and explicit expiry set it, which is
    what pins a rotated generation out even after its replacement key is
    purged.
    """

    def __init__(self, session_key=None, using=None):
        super().__init__(session_key)
        self._using = using
        # Generation the current key had when this instance last read or
        # wrote it. A save only succeeds while the row still holds it.
        self._generation = None
        # State of the key as last observed by load().
        self.last_state = None
        # Token shared with the key this one rotated from, if any.
        self._rotation_token = None

    @classmethod
    def get_model_class(cls):
        # Avoids a circular import and allows importing SessionStore when
        # django.contrib.sessions is not in INSTALLED_APPS.
        from django.contrib.sessions.models import Session

        return Session

    @classmethod
    def get_retired_model_class(cls):
        from django.contrib.sessions.models import RetiredSession

        model = cls.get_model_class()
        getter = getattr(model, "get_retired_class", None)
        if getter is None:
            return RetiredSession
        try:
            return getter()
        except NotImplementedError:
            # A custom session model without lineage support rotates by
            # deleting the old key, as the base store does.
            return None

    @cached_property
    def model(self):
        return self.get_model_class()

    @cached_property
    def retired_model(self):
        model = self.get_retired_model_class()
        if model is None and self._using:
            from django.contrib.sessions.models import RetiredSession

            model = RetiredSession
        return model

    @property
    def supports_lineage(self):
        """Whether rotation lineage (the retired-key table) is available."""
        return self.get_retired_model_class() is not None

    # Alias-aware primitives. Every read and write goes through these so a
    # store pinned to a database never leaks onto the default one.

    def _manager(self, model, using=None):
        using = using or self._using
        if using:
            return model.objects.using(using)
        return model.objects

    def _write_alias(self, model=None):
        if self._using:
            return self._using
        return router.db_for_write(model or self.model)

    def _read_row(self, session_key, using=None):
        return self._manager(self.model, using).filter(
            session_key=session_key
        ).first()

    def _read_retired(self, session_key, using=None):
        if self.retired_model is None:
            return None
        return self._manager(self.retired_model, using).filter(
            session_key=session_key
        ).first()

    @staticmethod
    def _is_expired(row, now):
        if row.expire_date <= now:
            return True
        return row.valid_until is not None and row.valid_until <= now

    def classify(self, session_key, now=None, using=None):
        """
        Return ``(state, replacement_key, row)`` for ``session_key``.

        Lineage wins over the key's own row: a retired key is rotated while
        following its replacements ends in a live key, and expired once that
        chain ends in nothing live. Only an unrotated row can be live itself,
        and a row whose generation carries a past ``valid_until`` (or whose
        retention window closed) is expired. A key never recorded anywhere is
        missing.

        The common case -- a live key that was never rotated -- costs a single
        row lookup; only a row with a past ``valid_until`` needs the lineage
        lookup that can prove it was rotated rather than expired.
        """
        now = now or timezone.now()
        row = self._read_row(session_key, using)
        if row is not None and not self._is_expired(row, now):
            return SESSION_KEY_ACTIVE, None, row
        replacements = self._follow_replacements(session_key, now, using)
        if replacements is not None:
            return SESSION_KEY_ROTATED, replacements, row
        if row is not None:
            return SESSION_KEY_EXPIRED, None, row
        if self._read_retired(session_key, using) is not None:
            return SESSION_KEY_EXPIRED, None, None
        return SESSION_KEY_MISSING, None, None

    def _follow_replacements(self, session_key, now, using=None):
        """
        Return the live key whose lineage starts at ``session_key``, if any.

        Follows ``replaced_by`` links until a key is reached that has no
        retire record; that key must also still be live. Returns None when the
        chain ends in nothing live or loops.
        """
        seen = {session_key}
        key = session_key
        while True:
            retired = self._read_retired(key, using)
            if retired is None or not retired.replaced_by:
                break
            replacement = retired.replaced_by
            if replacement in seen:
                return None
            seen.add(replacement)
            key = replacement
        if key == session_key:
            return None
        live = self._read_row(key, using)
        if live is None or self._is_expired(live, now):
            return None
        return key

    def peek(self, session_key, now=None, using=None):
        """Return what this store sees for a key without adopting it."""
        state, replacement, row = self.classify(session_key, now, using)
        if row is None:
            return SessionSnapshot(
                session_key=session_key,
                session_data="",
                expire_date=None,
                generation=0,
                valid_until=None,
                decoded={},
                state=state,
                replaced_by=replacement,
            )
        return SessionSnapshot(
            session_key=row.session_key,
            session_data=row.session_data,
            expire_date=row.expire_date,
            generation=row.generation,
            valid_until=row.valid_until,
            decoded=self.decode(row.session_data),
            state=state,
            replaced_by=replacement,
        )

    # Read path.

    def load(self):
        key = self.session_key
        if key is None:
            return {}
        state, replacement, row = self.classify(key)
        if state == SESSION_KEY_ACTIVE:
            self._generation = row.generation
            self.last_state = SESSION_KEY_ACTIVE
            return self.decode(row.session_data)
        if state == SESSION_KEY_ROTATED:
            # Presented an old key; continue on the key that replaced it so
            # the caller sees live progress rather than the stale snapshot.
            self._session_key = replacement
            live = self._read_row(replacement)
            if live is not None:
                self._generation = live.generation
                self.last_state = SESSION_KEY_ROTATED
                return self.decode(live.session_data)
        self._session_key = None
        self._generation = None
        self.last_state = state
        return {}

    async def aload(self):
        return await sync_to_async(self.load)()

    def get_session_state(self, session_key=None):
        """Public read of a key's state: ``(state, replacement_key)``."""
        return self.classify_key(session_key)

    async def aget_session_state(self, session_key=None):
        return await self.aclassify_key(session_key)

    def classify_key(self, session_key=None):
        """Public read of a key's state: ``(state, replacement_key)``."""
        if session_key is None:
            session_key = self.session_key
            if session_key is None:
                return SESSION_KEY_MISSING, None
        state, replacement, _ = self.classify(session_key)
        return state, replacement

    async def aclassify_key(self, session_key=None):
        return await sync_to_async(self.classify_key)(session_key)

    def exists(self, session_key):
        if session_key is None:
            return False
        state, _, _ = self.classify(session_key)
        return state == SESSION_KEY_ACTIVE

    async def aexists(self, session_key):
        return await sync_to_async(self.exists)(session_key)

    # Write path.

    def create(self):
        while True:
            self._session_key = self._get_new_session_key()
            try:
                # Save immediately to ensure we have a unique entry in the
                # database.
                self.save(must_create=True)
            except CreateError:
                # Key wasn't unique. Try again.
                continue
            self.modified = True
            return

    async def acreate(self):
        return await sync_to_async(self.create)()

    def create_model_instance(self, data):
        """
        Return a new instance of the session model object, which represents the
        current session state. Intended to be used for saving the session data
        to the database.
        """
        return self.model(
            session_key=self._get_or_create_session_key(),
            session_data=self.encode(data),
            expire_date=self.get_expiry_date(),
            generation=0,
        )

    async def acreate_model_instance(self, data):
        return await sync_to_async(self.create_model_instance)(data)

    def _insert(self, obj, using):
        try:
            obj.save(force_insert=True, using=using)
        except IntegrityError:
            raise CreateError

    def _conditional_update(self, obj, generation, now, using):
        """
        Write the payload only while the row still holds ``generation`` and
        is still usable. Ordinary concurrent writes to the same generation
        all match; a save from a superseded generation matches nothing.

        Every concrete field the model instance carries (including columns a
        custom session model adds) is written, except the primary key, the
        generation, and ``valid_until``, which stay under rotation control.
        """
        fields = {}
        for field in self.model._meta.concrete_fields:
            if field.primary_key or field.name in ("generation", "valid_until"):
                continue
            fields[field.attname] = getattr(obj, field.attname)
        return (
            self._manager(self.model, using)
            .filter(
                session_key=obj.session_key,
                generation=generation,
                expire_date__gt=now,
                valid_until__isnull=True,
            )
            .update(**fields)
        )

    def _stale_result(self, session_key, using=None):
        state, replacement, row = self.classify(session_key, using=using)
        return WriteResult(
            written=False,
            state=state,
            generation=row.generation if row is not None else None,
            replaced_by=replacement,
        )

    def write(self, session_key, data, generation, expire_date, must_create=False):
        """
        Persist ``data`` for a known key and generation.

        Returns a WriteResult; a refused write names the live state so the
        caller can retry on the replacement or drop the update. ``must_create``
        inserts a fresh row and raises CreateError when the key is taken.
        """
        using = self._write_alias(self.model)
        now = timezone.now()
        # Build the row from the values in hand: neither the key nor the
        # expiry needs looking up again.
        self._session_key = session_key
        self._session_cache = data
        obj = self.create_model_instance(data)
        obj.session_key = session_key
        obj.expire_date = expire_date
        obj.generation = generation
        obj.valid_until = None
        if must_create:
            with transaction.atomic(using=using):
                self._insert(obj, using)
            return WriteResult(True, SESSION_KEY_ACTIVE, generation)
        try:
            with transaction.atomic(using=using):
                matched = self._conditional_update(obj, generation, now, using)
        except DatabaseError:
            raise UpdateError
        if matched:
            return WriteResult(True, SESSION_KEY_ACTIVE, generation)
        return self._stale_result(session_key, using)

    def save(self, must_create=False):
        """
        Save the current session data to the database. If 'must_create' is
        True, raise a database error if the saving operation doesn't create a
        new entry (as opposed to possibly updating an existing entry).
        """
        if self.session_key is None:
            return self.create()
        data = self._get_session(no_load=must_create)
        if must_create:
            result = self.write(
                self.session_key, data, 0, self.get_expiry_date(), must_create=True
            )
            self._generation = 0
        else:
            generation = self._generation
            if generation is None:
                _, _, row = self.classify(self.session_key)
                if row is None:
                    raise self._stale_error(self.session_key)
                generation = row.generation
            result = self.write(
                self.session_key, data, generation, self.get_expiry_date()
            )
            if not result.written:
                raise self._stale_error(self.session_key, result)
            self._generation = result.generation
        self.modified = True

    async def asave(self, must_create=False):
        return await sync_to_async(self.save)(must_create)

    def _stale_error(self, session_key, result=None):
        result = result or self._stale_result(session_key)
        if result.state == SESSION_KEY_ROTATED:
            return RotationConflict(result.replaced_by)
        if result.state == SESSION_KEY_EXPIRED:
            return ExpiredSession(session_key)
        return UpdateError(
            "The session was deleted before the request completed."
        )

    def cycle_key(self):
        """
        Create a new session key at the next generation, keep the current
        data, and record the old key as replaced by the new one.
        """
        data = self._session
        old_key = self.session_key
        old_generation = self._generation
        if old_key and old_generation is None:
            _, _, row = self.classify(old_key)
            old_generation = row.generation if row is not None else None
        token = self._rotation_token
        if token is None and old_key:
            token = self.rotation_info(old_key)
        if token is None:
            token = get_random_string(32)
        self._rotation_token = token
        new_generation = 0 if old_generation is None else old_generation + 1
        using = self._write_alias(self.model)
        now = timezone.now()
        while True:
            proposed = self._get_new_session_key()
            obj = self.model(
                session_key=proposed,
                session_data=self.encode(data),
                expire_date=self.get_expiry_date(),
                generation=new_generation,
            )
            try:
                with transaction.atomic(using=using):
                    self._insert(obj, using)
                    if old_key and old_generation is not None:
                        self._retire(
                            old_key, proposed, old_generation, token, using, now
                        )
            except CreateError:
                continue
            break
        self._session_key = proposed
        self._session_cache = data
        self._generation = new_generation
        self.modified = True
        return proposed

    async def acycle_key(self):
        return await sync_to_async(self.cycle_key)()

    def insert_rotation(self, new_key, old_key, data, generation, token):
        """
        Insert ``new_key`` at ``generation`` and retire ``old_key`` here.

        Shared with the dual store so both sides record the same lineage.
        Raises CreateError when ``new_key`` is already taken.
        """
        using = self._write_alias(self.model)
        now = timezone.now()
        obj = self.model(
            session_key=new_key,
            session_data=self.encode(data),
            expire_date=self.get_expiry_date(),
            generation=generation,
        )
        with transaction.atomic(using=using):
            self._insert(obj, using)
            if old_key:
                previous = self._read_row(old_key, using)
                if previous is not None:
                    self._retire(
                        old_key,
                        new_key,
                        previous.generation,
                        token,
                        using,
                        now,
                    )

    def upsert_row(self, session_key, data, generation, expire_date):
        """
        Insert a copy of a session row this side is missing.

        Used when one side of a dual store is still catching up: the call is
        idempotent, and an existing row with a newer generation is left alone.
        """
        using = self._write_alias(self.model)
        obj = self.model(
            session_key=session_key,
            session_data=self.encode(data),
            expire_date=expire_date,
            generation=generation,
        )
        try:
            with transaction.atomic(using=using):
                self._insert(obj, using)
        except CreateError:
            # Already present; only an older copy would need replacing, and a
            # newer one must never be.
            self._manager(self.model, using).filter(
                session_key=session_key, generation__lt=generation
            ).update(
                session_data=obj.session_data,
                expire_date=expire_date,
                valid_until=None,
            )

    def _retire(self, previous_key, replacement_key, generation, token, using, now):
        previous = self._read_row(previous_key, using)
        if previous is None:
            return
        if self.retired_model is None:
            # A custom session model without lineage support: retirement is a
            # plain delete, as in the base store.
            self._manager(self.model, using).filter(
                session_key=previous_key
            ).delete()
            return
        self._manager(self.retired_model, using).update_or_create(
            session_key=previous_key,
            defaults={
                "generation": generation,
                "replaced_by": replacement_key,
                "rotation_token": token,
                "expire_date": previous.expire_date,
            },
        )
        # Keep the row but stop it being live, so a late save from the old
        # incarnation fails its check instead of resurrecting it.
        self._manager(self.model, using).filter(session_key=previous_key).update(
            valid_until=now
        )

    def rotation_info(self, session_key):
        retired = self._read_retired(session_key)
        if retired is None:
            return None
        return retired.rotation_token or None

    async def arotation_info(self, session_key):
        return await sync_to_async(self.rotation_info)(session_key)

    def delete(self, session_key=None):
        if session_key is None:
            if self.session_key is None:
                return
            session_key = self.session_key
        using = self._write_alias(self.model)
        with transaction.atomic(using=using):
            self._manager(self.model, using).filter(session_key=session_key).delete()
            if self.retired_model is not None:
                self._manager(self.retired_model, using).filter(
                    session_key=session_key
                ).delete()

    async def adelete(self, session_key=None):
        await sync_to_async(self.delete)(session_key)

    def _purge_expired(self, using=None):
        now = timezone.now()
        using = using or self._write_alias(self.model)
        with transaction.atomic(using=using):
            if self.retired_model is not None:
                self._manager(self.retired_model, using).filter(
                    expire_date__lt=now
                ).delete()
            self._manager(self.model, using).filter(expire_date__lt=now).delete()

    @classmethod
    def clear_expired(cls):
        cls()._purge_expired()

    @classmethod
    async def aclear_expired(cls):
        await sync_to_async(cls.clear_expired)()
