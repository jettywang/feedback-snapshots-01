"""Registered derived-table lineage and optional access receipts.

Datasette already discovers *schema* derived edges (external-content FTS
tables, shadow tables) in :func:`datasette.utils.sqlite.sqlite_derived_table_dependencies`
and applies a strict one-hop source policy while listing resources.

This module adds the other half of the derived-permission story: an
explicit, versioned **registration** of the real source a Datasette-generated
derived item is approved through.  A registration can be re-pointed to a new
source; every change creates a new relation version and supersedes the previous
one.  Access decisions (receipts) are bound to the relation version they were
issued under, so an old inheritance decision can be checked against the
current registry and reported as stale instead of being reused as permission
information for the new lineage.

Two unknown states are kept distinct:

* ``unregistered`` -- the derived item has no registered derivation at all
  (``DERIVED_RELATION_NOT_REGISTERED``); inheritance cannot be evaluated.
* ``unverifiable`` -- a relation is registered, but its source cannot be
  checked (database/table missing or the permission check failed)
  (``DERIVED_SOURCE_UNVERIFIABLE``).

The derived item's own **direct** ``view-table`` grant is always evaluated
independently of the lineage.  The merged decision allows access when either
the direct grant or the current registered source's permission allows.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from datasette.app import Datasette
    from datasette.resources import TableResource

RECEIPT_SCHEMA = "datasette-derived-access-receipt/1"

RELATION_CURRENT = "current"
RELATION_SUPERSEDED = "superseded"

LINEAGE_CURRENT = "registered"
LINEAGE_UNREGISTERED = "unregistered"
LINEAGE_NOT_CONFIGURED = "registry_not_configured"
LINEAGE_UNVERIFIABLE = "unverifiable"

CODE_RELATION_CURRENT = "DERIVED_RELATION_CURRENT"
CODE_RELATION_NOT_REGISTERED = "DERIVED_RELATION_NOT_REGISTERED"
CODE_REGISTRY_NOT_CONFIGURED = "DERIVED_LINEAGE_REGISTRY_NOT_CONFIGURED"
CODE_SOURCE_DATABASE_MISSING = "DERIVED_SOURCE_DATABASE_MISSING"
CODE_SOURCE_TABLE_MISSING = "DERIVED_SOURCE_TABLE_MISSING"
CODE_SOURCE_CHECK_FAILED = "DERIVED_SOURCE_CHECK_FAILED"
CODE_SOURCE_NESTED_DERIVED = "DERIVED_SOURCE_IS_SCHEMA_DERIVED"

BASIS_DIRECT = "direct"
BASIS_INHERITED = "inherited"
BASIS_BOTH = "direct+inherited"
BASIS_NONE = "none"

_SQLITE_IDENTIFIER_CASE = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def fold_identifier(name: str | None) -> str | None:
    """ASCII-fold a SQLite identifier the way SQLite NOCASE does."""
    if name is None:
        return None
    return name.translate(_SQLITE_IDENTIFIER_CASE)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:16]}"


def relation_id_for(derived_parent: str, derived_child: str) -> str:
    digest = hashlib.sha1(f"{derived_parent}\x00{fold_identifier(derived_child)}".encode("utf-8")).hexdigest()[:12]
    return f"rel_{digest}"


@dataclass(frozen=True)
class RelationVersion:
    """One immutable version of a derived-item -> source registration."""

    relation_id: str
    derived_parent: str
    derived_child: str
    source_parent: str
    source_child: str
    version: int
    status: str
    registered_at: str
    registered_by: str | None
    note: str | None
    superseded_at: str | None = None
    superseded_by_version: int | None = None

    def target(self) -> dict[str, str]:
        return {"database": self.derived_parent, "table": self.derived_child}

    def source(self) -> dict[str, str]:
        return {"database": self.source_parent, "table": self.source_child}

    def snapshot(self) -> dict[str, Any]:
        return {
            "relation_id": self.relation_id,
            "version": self.version,
            "status": self.status,
            "derived": self.target(),
            "source": self.source(),
            "registered_at": self.registered_at,
            "registered_by": self.registered_by,
            "note": self.note,
            "superseded_at": self.superseded_at,
            "superseded_by_version": self.superseded_by_version,
        }


_REGISTRY_SCHEMA = """
CREATE TABLE IF NOT EXISTS derived_relations (
    relation_id TEXT NOT NULL,
    derived_parent TEXT NOT NULL,
    derived_child TEXT NOT NULL,
    source_parent TEXT NOT NULL,
    source_child TEXT NOT NULL,
    version INTEGER NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('current', 'superseded')),
    registered_at TEXT NOT NULL,
    registered_by TEXT,
    note TEXT,
    superseded_at TEXT,
    superseded_by_version INTEGER,
    PRIMARY KEY (relation_id, version)
);
CREATE INDEX IF NOT EXISTS idx_derived_relations_target
    ON derived_relations (derived_parent, derived_child);
CREATE TABLE IF NOT EXISTS derived_lineage_events (
    event_id TEXT PRIMARY KEY,
    at TEXT NOT NULL,
    event_type TEXT NOT NULL,
    relation_id TEXT NOT NULL,
    derived_parent TEXT NOT NULL,
    derived_child TEXT NOT NULL,
    version INTEGER NOT NULL,
    source_parent TEXT NOT NULL,
    source_child TEXT NOT NULL,
    previous_source_parent TEXT,
    previous_source_child TEXT,
    actor TEXT,
    note TEXT
);
"""


class DerivedLineageRegistry:
    """Versioned registry of registered derived-table source relationships.

    The registry is a small SQLite database so a scenario can mutate the *real*
    registered source and reopen the same file later to verify saved decisions.
    Pass ``path=None`` for an in-memory registry (tests).
    """

    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else None
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self.path) if self.path is not None else ":memory:",
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(_REGISTRY_SCHEMA)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _row_to_version(self, row: sqlite3.Row) -> RelationVersion:
        return RelationVersion(
            relation_id=row["relation_id"],
            derived_parent=row["derived_parent"],
            derived_child=row["derived_child"],
            source_parent=row["source_parent"],
            source_child=row["source_child"],
            version=row["version"],
            status=row["status"],
            registered_at=row["registered_at"],
            registered_by=row["registered_by"],
            note=row["note"],
            superseded_at=row["superseded_at"],
            superseded_by_version=row["superseded_by_version"],
        )

    def current_for(self, derived_parent: str, derived_child: str) -> RelationVersion | None:
        """Return the current relation version for a derived item, if registered."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM derived_relations
                WHERE derived_parent = ?
                  AND derived_child = ? COLLATE NOCASE
                  AND status = 'current'
                ORDER BY version DESC
                LIMIT 1
                """,
                (derived_parent, derived_child),
            ).fetchall()
        if not rows:
            return None
        return self._row_to_version(rows[0])

    def get_version(self, relation_id: str, version: int) -> RelationVersion | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM derived_relations WHERE relation_id = ? AND version = ?",
                (relation_id, version),
            ).fetchone()
        return self._row_to_version(row) if row else None

    def history_for(self, derived_parent: str, derived_child: str) -> list[RelationVersion]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM derived_relations
                WHERE derived_parent = ? AND derived_child = ? COLLATE NOCASE
                ORDER BY version ASC
                """,
                (derived_parent, derived_child),
            ).fetchall()
        return [self._row_to_version(row) for row in rows]

    def all_relations(self) -> list[RelationVersion]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM derived_relations ORDER BY registered_at, relation_id, version").fetchall()
        return [self._row_to_version(row) for row in rows]

    def events(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM derived_lineage_events ORDER BY at, rowid").fetchall()
        return [dict(row) for row in rows]

    def register_relation(
        self,
        *,
        derived: tuple[str, str],
        source: tuple[str, str],
        actor: str | dict | None = None,
        note: str | None = None,
        at: str | None = None,
    ) -> RelationVersion:
        """Register a derivation, or re-point the source of an existing item.

        Re-registering the same source is idempotent and returns the current
        version.  A different source creates the next version and marks the
        previous current version superseded at the same timestamp.
        """
        derived_parent, derived_child = derived
        source_parent, source_child = source
        now = at or utc_now_iso()
        actor_id = actor.get("id") if isinstance(actor, dict) else actor
        rid = relation_id_for(derived_parent, derived_child)

        with self._lock:
            current = self.current_for(derived_parent, derived_child)
            if current is not None and (current.source_parent == source_parent and fold_identifier(current.source_child) == fold_identifier(source_child)):
                return current

            previous_source = None
            next_version = 1
            event_type = "registered"
            if current is not None:
                next_version = current.version + 1
                event_type = "source_changed"
                previous_source = (
                    current.source_parent,
                    current.source_child,
                )
                self._conn.execute(
                    """
                    UPDATE derived_relations
                       SET status = ?, superseded_at = ?,
                           superseded_by_version = ?
                     WHERE relation_id = ? AND version = ?
                    """,
                    (
                        RELATION_SUPERSEDED,
                        now,
                        next_version,
                        current.relation_id,
                        current.version,
                    ),
                )

            self._conn.execute(
                """
                INSERT INTO derived_relations (
                    relation_id, derived_parent, derived_child,
                    source_parent, source_child, version, status,
                    registered_at, registered_by, note
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rid,
                    derived_parent,
                    derived_child,
                    source_parent,
                    source_child,
                    next_version,
                    RELATION_CURRENT,
                    now,
                    actor_id,
                    note,
                ),
            )
            self._conn.execute(
                """
                INSERT INTO derived_lineage_events (
                    event_id, at, event_type, relation_id,
                    derived_parent, derived_child, version,
                    source_parent, source_child,
                    previous_source_parent, previous_source_child,
                    actor, note
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    new_id("evt"),
                    now,
                    event_type,
                    rid,
                    derived_parent,
                    derived_child,
                    next_version,
                    source_parent,
                    source_child,
                    previous_source[0] if previous_source else None,
                    previous_source[1] if previous_source else None,
                    actor_id,
                    note,
                ),
            )
            self._conn.commit()

        created = self.get_version(rid, next_version)
        assert created is not None
        return created

    # Convenience aliases matching the task vocabulary.
    def register_source(self, *args, **kwargs) -> RelationVersion:
        return self.register_relation(*args, **kwargs)

    def change_source(self, *args, **kwargs) -> RelationVersion:
        kwargs.setdefault("note", "Registered source re-pointed")
        return self.register_relation(*args, **kwargs)

    def export_dict(self) -> dict[str, Any]:
        return {
            "schema": "datasette-derived-lineage-registry/1",
            "backend": "sqlite",
            "path": str(self.path) if self.path is not None else ":memory:",
            "relations": [version.snapshot() for version in self.all_relations()],
            "events": self.events(),
        }

    def verify_saved_receipt(self, receipt: dict[str, Any]) -> dict[str, Any]:
        """Check a saved decision/receipt against the current registry.

        Returns a freshness record.  A receipt issued under an old relation
        version is ``stale``/``superseded`` once that version was replaced;
        the exact ``superseded_at`` timestamp is when the old inheritance
        decision stopped being valid for the current lineage.
        """
        target = receipt.get("target") or {}
        lineage = receipt.get("lineage_path") or {}
        snapshot = lineage.get("relation")
        if not snapshot:
            return {
                "valid": False,
                "state": "no_relation_snapshot",
                "message": ("Saved decision contains no registered relation snapshot; " "it cannot be revalidated against the lineage registry."),
            }

        derived_parent = target.get("database") or snapshot.get("derived", {}).get("database")
        derived_child = target.get("table") or snapshot.get("derived", {}).get("table")
        current = self.current_for(derived_parent, derived_child)

        if current is None:
            return {
                "valid": False,
                "state": "registration_missing",
                "relation_id": snapshot.get("relation_id"),
                "version": snapshot.get("version"),
                "message": (
                    f"No current registration exists for {derived_parent}/{derived_child}; "
                    "the saved inheritance decision no longer corresponds to a registered lineage."
                ),
            }

        same_version = current.relation_id == snapshot.get("relation_id") and current.version == snapshot.get("version")
        if same_version:
            return {
                "valid": True,
                "state": RELATION_CURRENT,
                "relation_id": current.relation_id,
                "version": current.version,
                "superseded_at": None,
                "message": "Saved decision matches the current registered relation version.",
            }

        old = self.get_version(snapshot.get("relation_id"), snapshot.get("version")) if snapshot.get("relation_id") is not None else None
        superseded_at = old.superseded_at if old else None
        return {
            "valid": False,
            "state": RELATION_SUPERSEDED,
            "relation_id": snapshot.get("relation_id"),
            "old_version": snapshot.get("version"),
            "current_relation_id": current.relation_id,
            "current_version": current.version,
            "superseded_at": superseded_at,
            "superseded_by_version": old.superseded_by_version if old else current.version,
            "old_source": snapshot.get("source"),
            "current_source": current.source(),
            "message": (
                f"Old inheritance decision was bound to {snapshot.get('relation_id')} "
                f"v{snapshot.get('version')} (source "
                f"{(snapshot.get('source') or {}).get('database')}/"
                f"{(snapshot.get('source') or {}).get('table')}). That relation version "
                f"was superseded at {superseded_at or 'the source-change registration'} "
                f"by v{current.version} (source {current.source_parent}/{current.source_child}). "
                "The old inheritance decision expired at that change and must not be "
                "reused as permission information for the current lineage; re-query to "
                "obtain a current receipt. The derived item's own direct grant is not bound "
                "to the relation version and remains independently checkable."
            ),
        }


def _actor_summary(actor: dict | None) -> dict[str, Any]:
    if not isinstance(actor, dict):
        return {"id": None, "roles": []}
    roles = actor.get("roles")
    if isinstance(roles, str):
        roles = [roles]
    elif not isinstance(roles, list):
        role = actor.get("role")
        roles = [role] if role else []
    return {"id": actor.get("id"), "roles": [r for r in roles if r]}


def _compact_rules(explanation: dict[str, Any]) -> list[dict[str, Any]]:
    rules = []
    for rule in explanation.get("matched_rules", []):
        if not rule.get("decisive"):
            continue
        rules.append(
            {
                "source": rule.get("source"),
                "scope": rule.get("scope"),
                "effect": rule.get("effect"),
                "reason": rule.get("reason"),
            }
        )
    return rules


async def _path_verdict(
    datasette: "Datasette",
    *,
    actor: dict | None,
    resource: "TableResource",
) -> dict[str, Any]:
    """Evaluate one table resource's own view-table rules with reasons.

    The boolean comes straight from the raw permission-rule engine
    (``check_permissions_for_actions``), not from ``Datasette.allowed()``:
    the enforcement path may already have merged registered-lineage
    inheritance and cached that merged verdict for the request, whereas a
    receipt must report the direct and inherited paths independently.
    """
    from datasette.utils.actions_sql import (
        check_permissions_for_actions,
        explain_permission_for_resource,
    )

    verdicts = await check_permissions_for_actions(
        datasette=datasette,
        actor=actor,
        actions=["view-table"],
        parent=resource.parent,
        child=resource.child,
    )
    explanation = await explain_permission_for_resource(
        datasette=datasette,
        actor=actor,
        action="view-table",
        parent=resource.parent,
        child=resource.child,
    )
    return {
        "allowed": bool(verdicts["view-table"]),
        "winning_scope": explanation.get("winning_scope"),
        "decisive_rules": _compact_rules(explanation),
    }


async def evaluate_lineage_path(
    datasette: "Datasette",
    *,
    actor: dict | None,
    target: "TableResource",
    registry: DerivedLineageRegistry | None,
    relation: RelationVersion | None = None,
) -> dict[str, Any]:
    """Evaluate the inheritance half of a derived access decision."""
    if registry is None:
        return {
            "status": LINEAGE_NOT_CONFIGURED,
            "code": CODE_REGISTRY_NOT_CONFIGURED,
            "message": ("No derived-lineage registry is configured for this Datasette instance; " "registered-source inheritance was not evaluated."),
            "relation": None,
            "source_check": None,
            "inherited_allowed": False,
        }

    if relation is None:
        relation = registry.current_for(target.parent, target.child)
    if relation is None:
        return {
            "status": LINEAGE_UNREGISTERED,
            "code": CODE_RELATION_NOT_REGISTERED,
            "message": (
                f"No registered derivation relationship for {target.parent}/{target.child}. "
                "This is distinct from an unverifiable source: inheritance has no declared "
                "edge to follow, so only the item's direct permission can approve access."
            ),
            "relation": None,
            "source_check": None,
            "inherited_allowed": False,
        }

    relation_snapshot = relation.snapshot()
    source_db_name = relation.source_parent
    source_table = relation.source_child

    source_db = datasette.databases.get(source_db_name)
    if source_db is None:
        return {
            "status": LINEAGE_UNVERIFIABLE,
            "code": CODE_SOURCE_DATABASE_MISSING,
            "message": (
                f"Registered source database {source_db_name!r} is not attached; the source "
                "permission cannot be checked. This is a source-verification failure, not a "
                "missing derivation registration."
            ),
            "relation": relation_snapshot,
            "source_check": {
                "verifiable": False,
                "reason": CODE_SOURCE_DATABASE_MISSING,
                "database": source_db_name,
                "table": source_table,
            },
            "inherited_allowed": False,
        }

    try:
        source_exists = await source_db.table_exists(source_table)
    except Exception as exc:  # noqa: BLE001 - verification must fail closed, not 500
        return {
            "status": LINEAGE_UNVERIFIABLE,
            "code": CODE_SOURCE_CHECK_FAILED,
            "message": (f"Checking registered source {source_db_name}/{source_table} failed: " f"{type(exc).__name__}: {exc}"),
            "relation": relation_snapshot,
            "source_check": {
                "verifiable": False,
                "reason": CODE_SOURCE_CHECK_FAILED,
                "database": source_db_name,
                "table": source_table,
                "error": f"{type(exc).__name__}: {exc}",
            },
            "inherited_allowed": False,
        }

    if not source_exists:
        return {
            "status": LINEAGE_UNVERIFIABLE,
            "code": CODE_SOURCE_TABLE_MISSING,
            "message": (
                f"Registered source table {source_db_name}/{source_table} no longer exists "
                "in the catalog; the source permission cannot be verified. The registration "
                "itself is present and versioned."
            ),
            "relation": relation_snapshot,
            "source_check": {
                "verifiable": False,
                "reason": CODE_SOURCE_TABLE_MISSING,
                "database": source_db_name,
                "table": source_table,
                "exists": False,
            },
            "inherited_allowed": False,
        }

    from datasette.resources import TableResource

    source_detail = await _path_verdict(
        datasette,
        actor=actor,
        resource=TableResource(source_db_name, source_table),
    )

    schema_derived = False
    try:
        dependencies = await source_db.derived_table_dependencies()
        schema_derived = any(fold_identifier(table) == fold_identifier(source_table) for table in dependencies)
    except Exception:  # noqa: BLE001 - a discovery error must not fake a plain source
        schema_derived = True

    source_check = {
        "verifiable": True,
        "exists": True,
        "database": source_db_name,
        "table": source_table,
        "allowed": source_detail["allowed"],
        "winning_scope": source_detail["winning_scope"],
        "decisive_rules": source_detail["decisive_rules"],
        "source_is_schema_derived": schema_derived,
    }
    message = (
        f"Current registered source {source_db_name}/{source_table} is verifiable and "
        f"{'allows' if source_detail['allowed'] else 'denies'} the actor view-table."
    )
    if schema_derived:
        message += " The source is itself schema-derived; the receipt reports its own grant and " "does not recursively follow another hop."

    return {
        "status": LINEAGE_CURRENT,
        "code": CODE_SOURCE_NESTED_DERIVED if schema_derived else CODE_RELATION_CURRENT,
        "message": message,
        "relation": relation_snapshot,
        "source_check": source_check,
        "inherited_allowed": bool(source_detail["allowed"]),
    }


async def build_derived_access_receipt(
    datasette: "Datasette",
    *,
    actor: dict | None,
    target: "TableResource",
    registry: DerivedLineageRegistry | None = None,
    query_sql: str | None = None,
    query_params: dict[str, Any] | None = None,
    issued_at: str | None = None,
) -> dict[str, Any]:
    """Build the optional association receipt for one derived-table access.

    The receipt evaluates the direct grant and the current registered-source
    inheritance independently and merges them with an OR rule.  It is a plain
    JSON-serializable dict intended to be returned alongside query results or
    saved as a decision artifact.
    """
    from datasette.resources import TableResource

    if not isinstance(target, TableResource):
        target = TableResource(target.parent, target.child)

    issued = issued_at or utc_now_iso()
    query_block = None
    if query_sql is not None:
        query_block = {
            "sql": query_sql,
            "params": query_params or {},
            "sha256": hashlib.sha256(query_sql.encode("utf-8")).hexdigest(),
        }

    direct = await _path_verdict(datasette, actor=actor, resource=target)
    lineage = await evaluate_lineage_path(
        datasette,
        actor=actor,
        target=target,
        registry=registry,
    )

    direct_allowed = bool(direct["allowed"])
    inherited_allowed = bool(lineage["inherited_allowed"])
    allowed = direct_allowed or inherited_allowed
    if direct_allowed and inherited_allowed:
        basis = BASIS_BOTH
    elif direct_allowed:
        basis = BASIS_DIRECT
    elif inherited_allowed:
        basis = BASIS_INHERITED
    else:
        basis = BASIS_NONE

    return {
        "receipt_schema": RECEIPT_SCHEMA,
        "receipt_id": new_id("rcp"),
        "issued_at": issued,
        "actor": _actor_summary(actor),
        "target": {"database": target.parent, "table": target.child},
        "query": query_block,
        "registry": {
            "configured": registry is not None,
            "backend": "sqlite" if registry is not None else None,
            "path": str(registry.path) if registry is not None and registry.path else (":memory:" if registry is not None else None),
        },
        "direct_path": {
            "evaluated": True,
            "allowed": direct_allowed,
            "description": ("Direct view-table permission rules attached to the derived item itself " "(configuration or permission_resources_sql plugins)."),
            "winning_scope": direct["winning_scope"],
            "decisive_rules": direct["decisive_rules"],
        },
        "lineage_path": lineage,
        "decision": {
            "allowed": allowed,
            "result": "allow" if allowed else "deny",
            "basis": basis,
        },
        "policy": {
            "merge": (
                "Access is approved when the actor has a direct view-table grant on the "
                "derived item OR the actor can view the source named by the current "
                "registered relation."
            ),
            "staleness": (
                "Inheritance is bound to the relation version snapshot in this receipt. "
                "When the registered source changes, the previous version is superseded at "
                "the change timestamp and decisions built on it expire as lineage evidence; "
                "they must be re-issued against the current relation. Direct grants are "
                "independent of relation versions and keep their own verdict."
            ),
            "unknown_states": (
                f"{CODE_RELATION_NOT_REGISTERED} (no registration) and "
                f"{CODE_SOURCE_DATABASE_MISSING}/{CODE_SOURCE_TABLE_MISSING}/"
                f"{CODE_SOURCE_CHECK_FAILED} (registered but source not verifiable) are "
                "reported separately and both fail closed for the inheritance path."
            ),
        },
    }


def receipt_to_json(receipt: dict[str, Any], *, indent: int = 2) -> str:
    return json.dumps(receipt, ensure_ascii=False, indent=indent, default=str)


__all__ = [
    "RECEIPT_SCHEMA",
    "DerivedLineageRegistry",
    "RelationVersion",
    "build_derived_access_receipt",
    "evaluate_lineage_path",
    "receipt_to_json",
    "relation_id_for",
    "fold_identifier",
]
