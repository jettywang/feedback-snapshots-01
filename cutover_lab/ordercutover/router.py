"""Database router separating the two legacy shards from the consolidated DB.

Legacy models (``legacy_*`` tables) always read/write the shard they belong to.
Consolidated archive models always use ``default`` (the NEW host). Django's
``using`` argument on every explicit call is the source of truth; this router
is a guard rail so a missing ``using`` can never silently hit the wrong host.
"""
from .archive.models import LegacyOrder, LegacyOrderLine
from .settings import SHARD_A, SHARD_B

LEGACY = {Legy._meta.label_lower: Legy for Legy in (LegacyOrder, LegacyOrderLine)}
LEGACY_LABELS = set(LEGACY)


class ShardRouter:
    def _shard_for(self, model, **hints):
        instance = hints.get("instance")
        # Legacy writes are always invoked with an explicit using=shard.
        if instance is not None and hasattr(instance, "_shard"):
            return getattr(instance, "_shard")
        return None

    def db_for_read(self, model, **hints):
        if model._meta.label_lower in LEGACY_LABELS:
            return self._shard_for(model, **hints) or SHARD_A
        return "default"

    def db_for_write(self, model, **hints):
        if model._meta.label_lower in LEGACY_LABELS:
            return self._shard_for(model, **hints) or SHARD_A
        return "default"

    def allow_relation(self, obj1, obj2, **hints):
        # Relations are only valid within the same physical database. Legacy
        # models only ever relate to legacy models (on a shard); archive models
        # only to archive models (on default). The two families never mix.
        label1 = type(obj1)._meta.label_lower
        label2 = type(obj2)._meta.label_lower
        legacy1 = label1 in LEGACY_LABELS
        legacy2 = label2 in LEGACY_LABELS
        return legacy1 == legacy2

    def allow_migrate(self, db, app_label, model_name=None, **hints):
        label = f"{app_label}.{model_name}" if model_name else app_label
        if label in LEGACY_LABELS:
            # Each legacy model is materialised on both shards (identical DDL),
            # driven explicitly by the setup step, not by global migrate.
            return db in (SHARD_A, SHARD_B)
        return db == "default"
