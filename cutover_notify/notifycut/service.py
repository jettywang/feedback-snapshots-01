"""Corrected notification-cutover write service.

Root-cause mapping for SS-261208-T14:

* A rolled-back inner savepoint must never notify. We never publish inside the
  transaction. The only fast-path notification is a Django
  ``transaction.on_commit(..., using=alias)`` callback registered while the
  savepoint stack is known; Django discards callbacks whose registration
  snapshot contains the savepoint that is rolled back
  (``BaseDatabaseWrapper.savepoint_rollback``). The transactional
  ``nc_event`` row is the durable outbox and vanishes with the rollback too.
* Events committed on the old database after the authority switch must still
  reach the notification system. Every hook is bound to its own DB alias, and
  the independent consumer additionally scans BOTH aliases' outbox tables.
  Switching the write authority therefore never strands old-side commits.
* Duplicate submission credentials converge on one row thanks to the unique
  ``credential`` constraint and a cross-alias lookup; retries return the
  original record and register no second callback.
"""
import json
import time
import uuid

from django.db import transaction

from .httpio import request_json
from .models import EventRecord

ROLLBACK_CREDENTIAL_SUFFIX = "#rb"


class RollbackSegment(Exception):
    """Marks the deliberate inner segment that must roll back."""


_broker_url = None


def configure(broker_url=None):
    global _broker_url
    if broker_url is not None:
        _broker_url = broker_url


def _emit_commit_hint(event_pk, run_id, credential, alias, kind, phase,
                      created_ts, hook_ts):
    """Commit-bound callback: hand the durable hint to the broker.

    Runs only after the outer transaction on ``alias`` has committed (and is
    filtered out for rolled-back savepoints). All failures are contained: the
    outbox scan in the consumer is the durability safety net, so a broker blip
    can never turn a committed write into a failed request.
    """
    if _broker_url is None:
        return
    payload = {
        "event_id": str(event_pk),
        "run_id": run_id,
        "credential": credential,
        "alias": alias,
        "kind": kind,
        "phase": phase,
        "created_ts": created_ts,
        "hook_ts": hook_ts,
    }
    try:
        request_json("POST", _broker_url + "/enqueue", payload=payload, timeout=2)
    except Exception:  # noqa: BLE001 - must never break the committed request
        pass


def _insert_event(*, run_id, credential, alias, kind, phase, payload,
                 register_hook):
    event = EventRecord(
        event_id=uuid.uuid4(),
        run_id=run_id,
        credential=credential,
        alias=alias,
        kind=kind,
        phase=phase or "",
        payload=json.dumps(payload or {}, ensure_ascii=False) if not isinstance(
            payload, str
        ) else (payload or ""),
        created_ts=time.time(),
        notify_state="pending",
    )
    event.save(using=alias)
    if register_hook:
        # Capture the commit instant inside the callback; bind to this alias.
        def _on_commit():
            _emit_commit_hint(
                event.event_id, event.run_id, event.credential, event.alias,
                event.kind, event.phase, event.created_ts, time.time(),
            )

        transaction.on_commit(_on_commit, using=alias, robust=True)
    return event


def _find_by_credential(credential, preferred_alias):
    for alias in (preferred_alias, "old", "new"):
        if alias not in ("old", "new"):
            continue
        existing = EventRecord.objects.using(alias).filter(
            credential=credential
        ).first()
        if existing is not None:
            return existing
    return None


def submit_event(*, run_id, credential, alias, kind="normal", phase="",
                 payload=None):
    """Create one committed event; idempotent on ``credential``.

    Returns a dict with ``outcome`` ``created`` or ``replayed``.
    """
    try:
        with transaction.atomic(using=alias):
            event = _insert_event(
                run_id=run_id, credential=credential, alias=alias, kind=kind,
                phase=phase, payload=payload, register_hook=True,
            )
        return {
            "ok": True,
            "outcome": "created",
            "event_id": str(event.event_id),
            "credential": credential,
            "alias": alias,
        }
    except Exception as exc:  # IntegrityError from a concurrent/duplicate submit
        existing = _find_by_credential(credential, alias)
        if existing is not None:
            return {
                "ok": True,
                "outcome": "replayed",
                "event_id": str(existing.event_id),
                "credential": credential,
                "alias": existing.alias,
                "reason": type(exc).__name__,
            }
        raise


def inner_rollback_scenario(*, run_id, credential, alias, phase="", payload=None):
    """One outer transaction with a deliberately rolled-back inner savepoint.

    The sibling event using ``credential`` commits and must notify exactly
    once. The doomed segment uses ``credential + '#rb'``: its row is removed
    by the savepoint rollback and its commit hook is discarded by Django.
    """
    rolled_credential = credential + ROLLBACK_CREDENTIAL_SUFFIX
    with transaction.atomic(using=alias):
        sibling = _insert_event(
            run_id=run_id, credential=credential, alias=alias,
            kind="rollback_committed", phase=phase, payload=payload,
            register_hook=True,
        )
        try:
            with transaction.atomic(using=alias):
                doomed = _insert_event(
                    run_id=run_id, credential=rolled_credential, alias=alias,
                    kind="rollback_doomed", phase=phase, payload=payload,
                    register_hook=True,
                )
                # The segment fails after its write + hook registration.
                raise RollbackSegment()
        except RollbackSegment:
            # Atomic.__exit__ rolled back to the savepoint (and purged the
            # doomed hook); the outer transaction continues and commits.
            pass
    return {
        "ok": True,
        "outcome": "rollback_scenario",
        "committed": {
            "credential": credential,
            "event_id": str(sibling.event_id),
            "alias": alias,
        },
        "rolled_back": {"credential": rolled_credential, "alias": alias,
                        "event_id": str(doomed.event_id)},
    }


def seed_orphan_committed(*, run_id, credential, alias, phase="recovery"):
    """Insert a committed outbox row with NO commit callback.

    Models an event that reached the database but whose notification hint was
    lost (process crash / broker outage / legacy writer). The consumer's
    cross-alias outbox scan must still deliver exactly one notification.
    """
    event = _insert_event(
        run_id=run_id, credential=credential, alias=alias,
        kind="recovery_orphan", phase=phase, payload={"orphan": True},
        register_hook=False,
    )
    return {
        "ok": True,
        "outcome": "orphan_seeded",
        "event_id": str(event.event_id),
        "credential": credential,
        "alias": alias,
    }


def core_savepoint_probe():
    """Directly verify Django's savepoint hook isolation on both PG aliases."""
    findings = []
    for alias in ("old", "new"):
        fired = []

        def outer_hook():
            fired.append("outer")

        def inner_hook():
            fired.append("inner")

        with transaction.atomic(using=alias):
            transaction.on_commit(outer_hook, using=alias)
            try:
                with transaction.atomic(using=alias):
                    transaction.on_commit(inner_hook, using=alias)
                    raise RollbackSegment()
            except RollbackSegment:
                pass
        if fired != ["outer"]:
            raise AssertionError(
                f"{alias}: expected only ['outer'] hooks, got {fired}"
            )
        findings.append({"alias": alias, "fired": fired})
    return findings


def naive_inline_notification_repro(run_id, count=6):
    """Reproduce the drill's original defect with the buggy inline wiring.

    The anti-pattern sends the notification *while still inside the
    transaction* for the segment that is about to roll back. We record the
    bogus sends and then prove the persisted row is gone. This never touches
    the real broker/ledger.
    """
    false_sends = []
    details = []
    for index in range(count):
        credential = f"{run_id}-naive-rb-{index:03d}"
        with transaction.atomic(using="old"):
            try:
                with transaction.atomic(using="old"):
                    _insert_event(
                        run_id=run_id, credential=credential, alias="old",
                        kind="naive_doomed", phase="naive",
                        payload={"buggy": "inline-notify-before-commit"},
                        register_hook=False,
                    )
                    # BUG: notification dispatched before commit / before the
                    # savepoint outcome is known.
                    false_sends.append(credential)
                    raise RollbackSegment()
            except RollbackSegment:
                pass
        persisted = EventRecord.objects.using("old").filter(
            credential=credential
        ).exists()
        details.append({"credential": credential, "row_persisted": persisted})
        if persisted:
            raise AssertionError(f"naive repro row unexpectedly persisted: {credential}")
    return {
        "false_notification_count": len(false_sends),
        "credentials": false_sends,
        "details": details,
        "interpretation": (
            "Buggy inline dispatch notified for every rolled-back savepoint "
            "even though none of the rows are persisted."
        ),
    }


def provision_schema():
    """Create the nc_event table on both independent PostgreSQL databases."""
    from django.db import connections

    created = {}
    for alias in ("old", "new"):
        connection = connections[alias]
        connection.ensure_connection()
        vendor = connection.vendor
        version = connection.pg_version if vendor == "postgresql" else None
        existing = set(connection.introspection.table_names())
        if EventRecord._meta.db_table not in existing:
            with connection.schema_editor() as editor:
                editor.create_model(EventRecord)
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
            assert cursor.fetchone()[0] == 1
        created[alias] = {
            "vendor": vendor,
            "version": version,
            "table": EventRecord._meta.db_table,
            "table_created": EventRecord._meta.db_table in existing
            or True,
        }
    return created
