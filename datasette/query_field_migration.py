"""
Per-query migration routine for saved-query output field rules.

Some saved queries are internal and some are exported and shared. When the
field rules change, each saved query has to be upgraded on its own identity:

* the identity is the stored-query key ``(database_name, name)``, never the
  human-facing title (several existing queries can share one display name);
* the real source of every output column is observed through SQLite's
  authorizer (``datasette.utils.sql_analysis`` and a read trace), not inferred
  from the output alias (two queries can expose the same column name while
  reading different tables and columns);
* every candidate validation, enablement and rollback records the exact output
  that was authorized at that moment - output columns, their declared and
  observed source fields, and a SHA-256 fingerprint of the exported bytes.

The routine is deliberately staged:

1. :func:`validate_candidate` checks a candidate SQL plus its field-rule
   contract against one exact query identity and returns a bound report.
2. :func:`enable_candidate` snapshots the currently authorized version, updates
   only that ``(database, name)`` row and records the newly authorized output.
3. :func:`rollback_query` restores the previous snapshot for that identity and
   verifies the restored export matches the earlier authorized output.

A side ledger lives in Datasette's internal database (``qfm_*`` tables), so the
whole sequence is auditable with ordinary SQLite tooling.

The :func:`run_local_migration_scenario` helper seeds the acceptance story from
the task: two local queries expose a same-named ``contact`` column sourced from
different tables, only the partner-facing query is upgraded, and the internal
query's actually-read columns are traced around both changes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from datasette.utils import InvalidSql, validate_sql_select
from datasette.utils.sqlite import sqlite3

FOLD_TABLE = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")

LEDGER_VERSION_TABLE = "qfm_query_versions"
LEDGER_EVENT_TABLE = "qfm_migration_events"
LEDGER_READ_TABLE = "qfm_read_evidence"

LEDGER_DDL = (
    f"""
    CREATE TABLE IF NOT EXISTS {LEDGER_VERSION_TABLE} (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        query_database TEXT NOT NULL,
        query_name TEXT NOT NULL,
        version INTEGER NOT NULL,
        phase TEXT NOT NULL,
        sql TEXT NOT NULL,
        title TEXT,
        rules_json TEXT NOT NULL DEFAULT '[]',
        manifest_json TEXT NOT NULL DEFAULT '{{}}',
        output_sha256 TEXT,
        output_path TEXT,
        actor TEXT,
        note TEXT,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        UNIQUE(query_database, query_name, version)
    )
    """,
    f"""
    CREATE TABLE IF NOT EXISTS {LEDGER_EVENT_TABLE} (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        query_database TEXT,
        query_name TEXT,
        action TEXT NOT NULL,
        status TEXT NOT NULL,
        detail_json TEXT NOT NULL DEFAULT '{{}}',
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
    """,
    f"""
    CREATE TABLE IF NOT EXISTS {LEDGER_READ_TABLE} (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        query_database TEXT NOT NULL,
        query_name TEXT NOT NULL,
        stage TEXT NOT NULL,
        change_ref TEXT,
        output_columns_json TEXT NOT NULL DEFAULT '[]',
        read_columns_json TEXT NOT NULL DEFAULT '[]',
        row_count INTEGER,
        export_sha256 TEXT,
        output_path TEXT,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
    """,
)

# ---------------------------------------------------------------------------
# Domain objects
# ---------------------------------------------------------------------------


class QueryMigrationError(Exception):
    """Base class for migration routine failures."""


class CandidateRejected(QueryMigrationError):
    def __init__(self, issues: list[str], report: "CandidateReport | None" = None):
        self.issues = issues
        self.report = report
        super().__init__("Candidate rejected: " + "; ".join(issues))


class ScenarioAssertionError(QueryMigrationError):
    pass


def fold_identifier(value: str) -> str:
    """Fold ASCII identifiers the way SQLite folds unquoted identifiers."""
    return value.translate(FOLD_TABLE)


@dataclass(frozen=True)
class SourceField:
    """A real ``(database, table, column)`` source field read by a query."""

    database: str
    table: str
    column: str

    def folded_key(self) -> tuple[str, str, str]:
        return (
            fold_identifier(self.database or ""),
            fold_identifier(self.table or ""),
            fold_identifier(self.column or ""),
        )

    def to_dict(self) -> dict[str, str]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "SourceField":
        return cls(
            database=str(data["database"]),
            table=str(data["table"]),
            column=str(data["column"]),
        )


@dataclass(frozen=True)
class OutputFieldRule:
    """The authorized binding of one output column to one real source field."""

    output: str
    source: SourceField
    scope: str = "external"  # "external" (export/share) or "internal"
    classification: str = "public"  # "public", "internal" or "restricted"
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["source"] = self.source.to_dict()
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "OutputFieldRule":
        return cls(
            output=str(data["output"]),
            source=SourceField.from_dict(data["source"]),
            scope=str(data.get("scope", "external")),
            classification=str(data.get("classification", "public")),
            note=str(data.get("note", "")),
        )


@dataclass
class MigrationCandidate:
    """A proposed new field-rule version for exactly one query identity."""

    database: str
    name: str
    sql: str
    fields: list[OutputFieldRule]
    actor: str = "local-migration"
    reason: str = ""
    forbidden_sources: list[SourceField] = field(default_factory=list)
    candidate_id: str | None = None

    @property
    def key(self) -> tuple[str, str]:
        return (self.database, self.name)

    def to_dict(self) -> dict[str, Any]:
        return {
            "database": self.database,
            "name": self.name,
            "sql": self.sql,
            "fields": [rule.to_dict() for rule in self.fields],
            "actor": self.actor,
            "reason": self.reason,
            "forbidden_sources": [
                source.to_dict() for source in self.forbidden_sources
            ],
            "candidate_id": self.candidate_id,
        }


@dataclass(frozen=True)
class ExportArtifact:
    path: str
    url: str
    status: int
    content_type: str
    sha256: str
    byte_count: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ReadTrace:
    output_columns: tuple[str, ...]
    read_fields: tuple[SourceField, ...]
    row_count: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "output_columns": list(self.output_columns),
            "read_fields": [field.to_dict() for field in self.read_fields],
            "row_count": self.row_count,
        }


@dataclass
class CandidateReport:
    ok: bool
    identity: dict[str, Any]
    candidate: dict[str, Any]
    output_columns: list[str]
    observed_sources: list[dict[str, str]]
    bindings: list[dict[str, Any]]
    forbidden_hits: list[dict[str, str]]
    shared_display_names: list[dict[str, str]]
    issues: list[str]
    validated_at: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# ---------------------------------------------------------------------------
# Ledger
# ---------------------------------------------------------------------------


async def ensure_ledger(ds: Any) -> None:
    internal_db = ds.get_internal_database()
    for ddl in LEDGER_DDL:
        await internal_db.execute_write(ddl)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)


async def record_event(
    ds: Any,
    action: str,
    status: str,
    detail: dict[str, Any],
    *,
    query_database: str | None = None,
    query_name: str | None = None,
) -> int:
    await ensure_ledger(ds)
    internal_db = ds.get_internal_database()
    await internal_db.execute_write(
        f"""
        INSERT INTO {LEDGER_EVENT_TABLE}
            (query_database, query_name, action, status, detail_json)
        VALUES (?, ?, ?, ?, ?)
        """,
        [query_database, query_name, action, status, _dumps(detail)],
    )
    row = (await internal_db.execute("SELECT last_insert_rowid() AS id")).first()
    return int(row["id"])


async def next_version(ds: Any, database: str, name: str) -> int:
    await ensure_ledger(ds)
    row = (
        await ds.get_internal_database().execute(
            f"""
            SELECT COALESCE(MAX(version), 0) + 1 AS next_version
            FROM {LEDGER_VERSION_TABLE}
            WHERE query_database = ? AND query_name = ?
            """,
            [database, name],
        )
    ).first()
    return int(row["next_version"])


async def record_version(
    ds: Any,
    *,
    database: str,
    name: str,
    phase: str,
    sql: str,
    rules: list[OutputFieldRule],
    manifest: dict[str, Any],
    actor: str,
    title: str | None = None,
    output_sha256: str | None = None,
    output_path: str | None = None,
    note: str = "",
    version: int | None = None,
) -> int:
    await ensure_ledger(ds)
    if version is None:
        version = await next_version(ds, database, name)
    await ds.get_internal_database().execute_write(
        f"""
        INSERT INTO {LEDGER_VERSION_TABLE}
            (query_database, query_name, version, phase, sql, title,
             rules_json, manifest_json, output_sha256, output_path, actor, note)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        [
            database,
            name,
            version,
            phase,
            sql,
            title,
            _dumps([rule.to_dict() for rule in rules]),
            _dumps(manifest),
            output_sha256,
            output_path,
            actor,
            note,
        ],
    )
    return version


def _version_row_to_dict(row: Any) -> dict[str, Any]:
    return {
        "id": row["id"],
        "query_database": row["query_database"],
        "query_name": row["query_name"],
        "version": row["version"],
        "phase": row["phase"],
        "sql": row["sql"],
        "title": row["title"],
        "rules": json.loads(row["rules_json"] or "[]"),
        "manifest": json.loads(row["manifest_json"] or "{}"),
        "output_sha256": row["output_sha256"],
        "output_path": row["output_path"],
        "actor": row["actor"],
        "note": row["note"],
        "created_at": row["created_at"],
    }


async def list_versions(ds: Any, database: str, name: str) -> list[dict[str, Any]]:
    await ensure_ledger(ds)
    rows = (
        await ds.get_internal_database().execute(
            f"""
            SELECT * FROM {LEDGER_VERSION_TABLE}
            WHERE query_database = ? AND query_name = ?
            ORDER BY version ASC
            """,
            [database, name],
        )
    ).rows
    return [_version_row_to_dict(row) for row in rows]


async def latest_version(
    ds: Any, database: str, name: str, *, phase: str | None = None
) -> dict[str, Any] | None:
    versions = await list_versions(ds, database, name)
    if phase is None:
        return versions[-1] if versions else None
    matching = [version for version in versions if version["phase"] == phase]
    return matching[-1] if matching else None


async def record_read_evidence(
    ds: Any,
    *,
    database: str,
    name: str,
    stage: str,
    trace: ReadTrace,
    change_ref: str | None = None,
    artifact: ExportArtifact | None = None,
) -> None:
    await ensure_ledger(ds)
    await ds.get_internal_database().execute_write(
        f"""
        INSERT INTO {LEDGER_READ_TABLE}
            (query_database, query_name, stage, change_ref,
             output_columns_json, read_columns_json, row_count,
             export_sha256, output_path)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        [
            database,
            name,
            stage,
            change_ref,
            _dumps(list(trace.output_columns)),
            _dumps([field.to_dict() for field in trace.read_fields]),
            trace.row_count,
            artifact.sha256 if artifact else None,
            artifact.path if artifact else None,
        ],
    )


# ---------------------------------------------------------------------------
# Observation: real source fields and actual execution reads
# ---------------------------------------------------------------------------


async def observed_source_fields(
    ds: Any, database: str, sql: str
) -> list[dict[str, str]]:
    """Return the real ``(database, table, column)`` reads SQLite compiles for SQL."""
    db = ds.get_database(database)
    analysis = await db.analyze_sql(sql, {})
    observed: dict[tuple[str, str, str], SourceField] = {}
    for operation in analysis.operations:
        if (
            operation.operation == "read"
            and operation.target_type == "table"
            and operation.table
            and operation.columns
        ):
            for column in operation.columns:
                source = SourceField(
                    database=operation.database or database,
                    table=operation.table,
                    column=column,
                )
                observed[source.folded_key()] = source
    return [
        source.to_dict()
        for source in sorted(
            observed.values(),
            key=lambda item: (
                item.database.lower(),
                item.table.lower(),
                item.column.lower(),
            ),
        )
    ]


async def probe_result_columns(ds: Any, database: str, sql: str) -> list[str]:
    """Return the result column names without fetching rows."""
    db = ds.get_database(database)

    def probe(conn: sqlite3.Connection) -> list[str]:
        cursor = conn.execute(sql)
        return [description[0] for description in (cursor.description or [])]

    return await db.execute_isolated_fn(probe)


async def trace_query_reads(
    ds: Any, database: str, sql: str, *, params: dict[str, Any] | None = None
) -> ReadTrace:
    """
    Execute the query with a SQLite authorizer and record the columns it really
    reads while running. This is the execution-time counterpart of
    :func:`observed_source_fields` (which compiles ``EXPLAIN``).
    """
    db = ds.get_database(database)
    parameters = params or {}

    def trace(conn: sqlite3.Connection) -> ReadTrace:
        reads: dict[tuple[str, str, str], SourceField] = {}

        def authorizer(
            action: int,
            arg1: str | None,
            arg2: str | None,
            sqlite_schema: str | None,
            source: str | None,
        ) -> int:
            if action == sqlite3.SQLITE_READ and arg1 is not None and arg2 is not None:
                schema_name = (
                    database
                    if sqlite_schema in (None, "main")
                    else (sqlite_schema or "")
                )
                field = SourceField(database=schema_name, table=arg1, column=arg2)
                reads[field.folded_key()] = field
            return sqlite3.SQLITE_OK

        try:
            conn.set_authorizer(authorizer)
            cursor = conn.execute(sql, parameters)
            output_columns = tuple(
                description[0] for description in (cursor.description or [])
            )
            rows = cursor.fetchall()
        finally:
            conn.set_authorizer(None)

        ordered = tuple(sorted(reads.values(), key=lambda item: item.folded_key()))
        return ReadTrace(
            output_columns=output_columns,
            read_fields=ordered,
            row_count=len(rows),
        )

    return await db.execute_isolated_fn(trace)


# ---------------------------------------------------------------------------
# Real outbound export through Datasette's HTTP/ASGI export path
# ---------------------------------------------------------------------------


async def export_query_csv(
    ds: Any,
    database: str,
    name: str,
    out_path: str | Path,
    *,
    actor: dict[str, Any] | None = None,
) -> ExportArtifact:
    """
    Fetch ``/<database>/<query>.csv`` through the in-process ASGI client (the
    same view and CSV renderer a real download uses) and write the bytes to
    ``out_path``. Returns a fingerprint of the actual outbound file.
    """
    url = f"/{database}/{name}.csv"
    request_kwargs: dict[str, Any] = {}
    if actor is not None:
        request_kwargs["actor"] = actor
    response = await ds.client.get(url, **request_kwargs)
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(response.content)
    return ExportArtifact(
        path=str(out_path),
        url=url,
        status=response.status_code,
        content_type=response.headers.get("content-type", ""),
        sha256=hashlib.sha256(response.content).hexdigest(),
        byte_count=len(response.content),
    )


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_csv_table(path: str | Path) -> tuple[list[str], list[list[str]]]:
    """Read a CSV export the way a partner spreadsheet would see it."""
    with open(path, "r", encoding="utf-8-sig", newline="") as handle:
        reader = csv_reader(handle)
        rows = list(reader)
    if not rows:
        return [], []
    return rows[0], rows[1:]


def csv_reader(handle: Any) -> Any:
    import csv

    return csv.reader(handle)


# ---------------------------------------------------------------------------
# Identity resolution (display names are not identities)
# ---------------------------------------------------------------------------


async def get_query_identity(ds: Any, database: str, name: str) -> dict[str, Any]:
    query = await ds.get_query(database, name)
    if query is None:
        raise QueryMigrationError(f"Stored query not found: {database}/{name}")
    return {
        "database": query.database,
        "name": query.name,
        "title": query.title,
        "sql_sha256": hashlib.sha256(query.sql.encode("utf-8")).hexdigest(),
        "is_private": query.is_private,
        "source": query.source,
    }


async def queries_with_display_title(ds: Any, title: str) -> list[dict[str, str]]:
    """List every query record sharing a human-facing display title."""
    rows = (
        await ds.get_internal_database().execute(
            """
            SELECT database_name, name, title
            FROM queries
            WHERE title IS NOT NULL AND title = ?
            ORDER BY database_name, name
            """,
            [title],
        )
    ).rows
    return [
        {"database": row["database_name"], "name": row["name"], "title": row["title"]}
        for row in rows
    ]


# ---------------------------------------------------------------------------
# Stage 1: candidate validation
# ---------------------------------------------------------------------------


def _binding_for_rule(
    rule: OutputFieldRule,
    output_columns: list[str],
    observed_keys: set[tuple[str, str, str]],
) -> dict[str, Any]:
    output_present = any(
        fold_identifier(column) == fold_identifier(rule.output)
        for column in output_columns
    )
    source_observed = rule.source.folded_key() in observed_keys
    classification_ok = True
    issue = None
    if rule.scope == "external" and rule.classification not in {"public"}:
        classification_ok = False
        issue = (
            f"external output {rule.output!r} is bound to "
            f"{rule.source.database}.{rule.source.table}.{rule.source.column} "
            f"classified {rule.classification!r}; external rules require 'public'"
        )
    matched = output_present and source_observed and classification_ok
    return {
        "output": rule.output,
        "scope": rule.scope,
        "classification": rule.classification,
        "declared_source": rule.source.to_dict(),
        "output_column_present": output_present,
        "source_observed_in_sql": source_observed,
        "classification_allowed_for_scope": classification_ok,
        "matched": matched,
        "issue": issue,
    }


async def validate_candidate(
    ds: Any, candidate: MigrationCandidate, *, record: bool = True
) -> CandidateReport:
    """
    Validate a migration candidate against its exact query identity.

    Checks that the candidate is a read-only SELECT, that every declared output
    column exists, that every declared real source field is actually read by the
    candidate SQL, that external outputs only bind public-classified sources,
    and that none of the retired/forbidden source fields are read.
    """
    identity = await get_query_identity(ds, candidate.database, candidate.name)
    issues: list[str] = []

    try:
        validate_sql_select(candidate.sql)
    except InvalidSql as exc:
        issues.append(f"candidate SQL is not a read-only SELECT: {exc}")

    output_columns: list[str] = []
    observed_sources: list[dict[str, str]] = []
    if not issues:
        try:
            output_columns = await probe_result_columns(
                ds, candidate.database, candidate.sql
            )
            observed_sources = await observed_source_fields(
                ds, candidate.database, candidate.sql
            )
        except sqlite3.DatabaseError as exc:
            issues.append(f"candidate SQL could not be analyzed: {exc}")

    observed_keys = {
        SourceField.from_dict(item).folded_key() for item in observed_sources
    }
    bindings = [
        _binding_for_rule(rule, output_columns, observed_keys)
        for rule in candidate.fields
    ]
    for binding in bindings:
        if not binding["output_column_present"]:
            issues.append(
                f"output column {binding['output']!r} is not produced by the candidate SQL"
            )
        if not binding["source_observed_in_sql"]:
            source = binding["declared_source"]
            issues.append(
                f"declared source {source['database']}.{source['table']}."
                f"{source['column']} for output {binding['output']!r} is not read "
                "by the candidate SQL"
            )
        if binding["issue"]:
            issues.append(binding["issue"])

    forbidden_hits: list[dict[str, str]] = []
    for forbidden in candidate.forbidden_sources:
        if forbidden.folded_key() in observed_keys:
            forbidden_hits.append(forbidden.to_dict())
            issues.append(
                f"candidate still reads retired/forbidden source "
                f"{forbidden.database}.{forbidden.table}.{forbidden.column}"
            )

    shared_display_names: list[dict[str, str]] = []
    if identity["title"]:
        shared_display_names = await queries_with_display_title(ds, identity["title"])
        same_title_other_identity = [
            item
            for item in shared_display_names
            if (item["database"], item["name"]) != candidate.key
        ]
        if same_title_other_identity:
            # Information only: the candidate is keyed by the exact identity, so
            # the shared title never selects the migration target.
            pass

    report = CandidateReport(
        ok=not issues,
        identity=identity,
        candidate=candidate.to_dict(),
        output_columns=output_columns,
        observed_sources=observed_sources,
        bindings=bindings,
        forbidden_hits=forbidden_hits,
        shared_display_names=shared_display_names,
        issues=issues,
        validated_at=_now_iso(),
    )

    if record:
        await record_event(
            ds,
            action="validate-candidate",
            status="ok" if report.ok else "rejected",
            detail=report.to_dict(),
            query_database=candidate.database,
            query_name=candidate.name,
        )
    return report


# ---------------------------------------------------------------------------
# Stage 2: enable (per exact identity)
# ---------------------------------------------------------------------------


def _manifest_for_version(
    *,
    identity: dict[str, Any],
    sql: str,
    rules: list[OutputFieldRule],
    output_columns: list[str],
    observed_sources: list[dict[str, str]],
    artifact: ExportArtifact | None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    manifest: dict[str, Any] = {
        "identity": identity,
        "sql": sql,
        "output_columns": output_columns,
        "rules": [rule.to_dict() for rule in rules],
        "observed_sources": observed_sources,
        "output": artifact.to_dict() if artifact else None,
        "authorized_at": _now_iso(),
    }
    if extra:
        manifest.update(extra)
    return manifest


async def snapshot_current_version(
    ds: Any,
    *,
    database: str,
    name: str,
    phase: str,
    rules: list[OutputFieldRule],
    actor: str,
    output_path: str | Path | None = None,
    note: str = "",
) -> int:
    """
    Record the currently stored query as an immutable authorized version.

    Used to pin the pre-upgrade (baseline) output before enabling a candidate.
    """
    identity = await get_query_identity(ds, database, name)
    query = await ds.get_query(database, name)
    assert query is not None
    output_columns = await probe_result_columns(ds, database, query.sql)
    observed_sources = await observed_source_fields(ds, database, query.sql)
    artifact = None
    if output_path is not None and Path(output_path).exists():
        artifact = ExportArtifact(
            path=str(output_path),
            url=f"/{database}/{name}.csv",
            status=200,
            content_type="text/csv",
            sha256=sha256_file(output_path),
            byte_count=Path(output_path).stat().st_size,
        )
    manifest = _manifest_for_version(
        identity=identity,
        sql=query.sql,
        rules=rules,
        output_columns=output_columns,
        observed_sources=observed_sources,
        artifact=artifact,
    )
    version = await record_version(
        ds,
        database=database,
        name=name,
        phase=phase,
        sql=query.sql,
        title=query.title,
        rules=rules,
        manifest=manifest,
        actor=actor,
        output_sha256=artifact.sha256 if artifact else None,
        output_path=artifact.path if artifact else None,
        note=note,
    )
    await record_event(
        ds,
        action=f"snapshot-{phase}",
        status="ok",
        detail={"version": version, "manifest": manifest},
        query_database=database,
        query_name=name,
    )
    return version


async def enable_candidate(
    ds: Any,
    candidate: MigrationCandidate,
    *,
    report: CandidateReport | None = None,
    export_path: str | Path | None = None,
    actor: str | None = None,
) -> dict[str, Any]:
    """
    Validate (unless a report is supplied), update the one matching stored query
    and record the enabled version with the real exported output fingerprint.
    """
    report = report or await validate_candidate(ds, candidate)
    if not report.ok:
        raise CandidateRejected(report.issues, report)

    actor_name = actor or candidate.actor
    database, name = candidate.key
    before = await get_query_identity(ds, database, name)

    baseline = await latest_version(ds, database, name, phase="baseline")
    baseline_version = baseline["version"] if baseline else None

    await ds.update_query(database, name, sql=candidate.sql)
    after_query = await ds.get_query(database, name)
    assert after_query is not None

    artifact = None
    if export_path is not None:
        artifact = await export_query_csv(
            ds, database, name, export_path, actor={"id": actor_name}
        )
        if artifact.status != 200:
            raise QueryMigrationError(
                f"Export of upgraded query {database}/{name} failed with HTTP "
                f"{artifact.status}: {Path(artifact.path).read_text()[:500]}"
            )

    output_columns = await probe_result_columns(ds, database, candidate.sql)
    observed_sources = await observed_source_fields(ds, database, candidate.sql)
    identity = await get_query_identity(ds, database, name)
    manifest = _manifest_for_version(
        identity=identity,
        sql=candidate.sql,
        rules=candidate.fields,
        output_columns=output_columns,
        observed_sources=observed_sources,
        artifact=artifact,
        extra={
            "candidate_id": candidate.candidate_id,
            "reason": candidate.reason,
            "based_on_baseline_version": baseline_version,
            "previous_sql_sha256": before["sql_sha256"],
        },
    )
    version = await record_version(
        ds,
        database=database,
        name=name,
        phase="enabled",
        sql=candidate.sql,
        title=after_query.title,
        rules=candidate.fields,
        manifest=manifest,
        actor=actor_name,
        output_sha256=artifact.sha256 if artifact else None,
        output_path=artifact.path if artifact else None,
        note=candidate.reason,
    )
    event_id = await record_event(
        ds,
        action="enable",
        status="ok",
        detail={
            "version": version,
            "baseline_version": baseline_version,
            "candidate": candidate.to_dict(),
            "report": report.to_dict(),
            "artifact": artifact.to_dict() if artifact else None,
        },
        query_database=database,
        query_name=name,
    )
    return {
        "query": identity,
        "baseline_version": baseline_version,
        "enabled_version": version,
        "event_id": event_id,
        "artifact": artifact.to_dict() if artifact else None,
        "manifest": manifest,
    }


# ---------------------------------------------------------------------------
# Stage 3: rollback to the previously authorized public version
# ---------------------------------------------------------------------------


async def rollback_query(
    ds: Any,
    database: str,
    name: str,
    *,
    export_path: str | Path | None = None,
    actor: str = "local-migration",
) -> dict[str, Any]:
    """
    Restore the latest ``baseline`` snapshot for this exact query identity and
    verify the newly exported file is byte-identical (or at least fingerprint
    equal) to the output authorized in that baseline snapshot.
    """
    baseline = await latest_version(ds, database, name, phase="baseline")
    if baseline is None:
        raise QueryMigrationError(
            f"No baseline snapshot to roll back to for {database}/{name}"
        )

    await ds.update_query(database, name, sql=baseline["sql"], title=baseline["title"])
    restored = await ds.get_query(database, name)
    assert restored is not None

    artifact = None
    if export_path is not None:
        artifact = await export_query_csv(
            ds, database, name, export_path, actor={"id": actor}
        )
        if artifact.status != 200:
            raise QueryMigrationError(
                f"Export of rolled-back query {database}/{name} failed with HTTP "
                f"{artifact.status}"
            )

    output_columns = await probe_result_columns(ds, database, baseline["sql"])
    observed_sources = await observed_source_fields(ds, database, baseline["sql"])
    identity = await get_query_identity(ds, database, name)

    baseline_manifest = baseline["manifest"] or {}
    baseline_sha = baseline.get("output_sha256") or baseline_manifest.get(
        "output", {}
    ).get("sha256")
    output_matches_baseline = bool(
        artifact and baseline_sha and artifact.sha256 == baseline_sha
    )
    sources_match_baseline = (
        baseline_manifest.get("observed_sources") == observed_sources
    )

    rules = [OutputFieldRule.from_dict(rule) for rule in baseline["rules"]]
    manifest = _manifest_for_version(
        identity=identity,
        sql=baseline["sql"],
        rules=rules,
        output_columns=output_columns,
        observed_sources=observed_sources,
        artifact=artifact,
        extra={
            "restored_baseline_version": baseline["version"],
            "output_matches_baseline": output_matches_baseline,
            "sources_match_baseline": sources_match_baseline,
        },
    )
    version = await record_version(
        ds,
        database=database,
        name=name,
        phase="rollback",
        sql=baseline["sql"],
        title=baseline["title"],
        rules=rules,
        manifest=manifest,
        actor=actor,
        output_sha256=artifact.sha256 if artifact else None,
        output_path=artifact.path if artifact else None,
        note=f"rollback to baseline version {baseline['version']}",
    )
    await record_event(
        ds,
        action="rollback",
        status="ok" if output_matches_baseline else "verified-with-mismatch",
        detail={
            "version": version,
            "restored_baseline_version": baseline["version"],
            "output_matches_baseline": output_matches_baseline,
            "sources_match_baseline": sources_match_baseline,
            "artifact": artifact.to_dict() if artifact else None,
        },
        query_database=database,
        query_name=name,
    )
    return {
        "query": identity,
        "restored_baseline_version": baseline["version"],
        "rollback_version": version,
        "output_matches_baseline": output_matches_baseline,
        "sources_match_baseline": sources_match_baseline,
        "artifact": artifact.to_dict() if artifact else None,
        "manifest": manifest,
    }


async def trace_query_stage(
    ds: Any,
    database: str,
    name: str,
    stage: str,
    *,
    export_path: str | Path | None = None,
    actor: dict[str, Any] | None = None,
    change_ref: str | None = None,
) -> dict[str, Any]:
    """Trace the actually-read columns of a stored query at one change stage."""
    query = await ds.get_query(database, name)
    if query is None:
        raise QueryMigrationError(f"Stored query not found: {database}/{name}")
    trace = await trace_query_reads(ds, database, query.sql)
    artifact = None
    if export_path is not None:
        artifact = await export_query_csv(ds, database, name, export_path, actor=actor)
    await record_read_evidence(
        ds,
        database=database,
        name=name,
        stage=stage,
        trace=trace,
        change_ref=change_ref,
        artifact=artifact,
    )
    return {
        "stage": stage,
        "trace": trace.to_dict(),
        "artifact": artifact.to_dict() if artifact else None,
    }


# ---------------------------------------------------------------------------
# Local acceptance scenario
#
# Story (matches the task's acceptance evidence):
# * three existing saved queries share one display title, serving legacy calls,
#   internal audit and outbound distribution;
# * two of them expose a same-named output column ``contact`` but read different
#   real source fields (partner_contacts vs internal_staff);
# * only the partner-facing query is upgraded to the new public field rule;
# * the acceptance inspects the real outbound CSV files, the rolled-back public
#   export, and the columns the internal query actually reads after each of the
#   two changes (enable and rollback).
# ---------------------------------------------------------------------------

DEMO_DATABASE = "crm"
SHARED_DISPLAY_TITLE = "客户联系清单"
PARTNER_QUERY = "partner-contact-export"
INTERNAL_QUERY = "internal-audit-contact"
LEGACY_QUERY = "legacy-call-contact"

PARTNER_BASELINE_SQL = (
    "SELECT id, partner_name AS contact_name, private_email AS contact "
    "FROM partner_contacts ORDER BY id"
)
PARTNER_UPGRADED_SQL = (
    "SELECT id, partner_name AS contact_name, public_email AS contact "
    "FROM partner_contacts ORDER BY id"
)
INTERNAL_SQL = (
    "SELECT id, staff_name, work_email AS contact " "FROM internal_staff ORDER BY id"
)
LEGACY_SQL = (
    "SELECT id, legacy_label, contact_phone AS contact "
    "FROM legacy_directory ORDER BY id"
)

PARTNER_BASELINE_RULES = [
    OutputFieldRule(
        "id", SourceField(DEMO_DATABASE, "partner_contacts", "id"), "external", "public"
    ),
    OutputFieldRule(
        "contact_name",
        SourceField(DEMO_DATABASE, "partner_contacts", "partner_name"),
        "external",
        "public",
    ),
    OutputFieldRule(
        "contact",
        SourceField(DEMO_DATABASE, "partner_contacts", "private_email"),
        "external",
        "restricted",
        note="调整前旧字段规则获准的外发源字段",
    ),
]
PARTNER_UPGRADED_RULES = [
    OutputFieldRule(
        "id", SourceField(DEMO_DATABASE, "partner_contacts", "id"), "external", "public"
    ),
    OutputFieldRule(
        "contact_name",
        SourceField(DEMO_DATABASE, "partner_contacts", "partner_name"),
        "external",
        "public",
    ),
    OutputFieldRule(
        "contact",
        SourceField(DEMO_DATABASE, "partner_contacts", "public_email"),
        "external",
        "public",
        note="新公开列策略：合作方 contact 改由已批准的公开联系字段提供",
    ),
]
INTERNAL_RULES = [
    OutputFieldRule(
        "id", SourceField(DEMO_DATABASE, "internal_staff", "id"), "internal", "internal"
    ),
    OutputFieldRule(
        "staff_name",
        SourceField(DEMO_DATABASE, "internal_staff", "staff_name"),
        "internal",
        "internal",
    ),
    OutputFieldRule(
        "contact",
        SourceField(DEMO_DATABASE, "internal_staff", "work_email"),
        "internal",
        "internal",
        note="内网内审查询始终读取自有工作邮箱源字段",
    ),
]
LEGACY_RULES = [
    OutputFieldRule(
        "id",
        SourceField(DEMO_DATABASE, "legacy_directory", "id"),
        "internal",
        "internal",
    ),
    OutputFieldRule(
        "legacy_label",
        SourceField(DEMO_DATABASE, "legacy_directory", "legacy_label"),
        "internal",
        "internal",
    ),
    OutputFieldRule(
        "contact",
        SourceField(DEMO_DATABASE, "legacy_directory", "contact_phone"),
        "internal",
        "internal",
        note="旧调用查询的既有来源，本次迁移不涉及",
    ),
]

_SEED_SQL = """
CREATE TABLE partner_contacts (
    id INTEGER PRIMARY KEY,
    partner_name TEXT NOT NULL,
    public_email TEXT NOT NULL,
    private_email TEXT NOT NULL
);
INSERT INTO partner_contacts (id, partner_name, public_email, private_email) VALUES
    (1, 'Acme 合作方', 'acme.public@partner.example', 'acme.confidential@partner.example'),
    (2, 'Beta 合作方', 'beta.public@partner.example', 'beta.confidential@partner.example');

CREATE TABLE internal_staff (
    id INTEGER PRIMARY KEY,
    staff_name TEXT NOT NULL,
    work_email TEXT NOT NULL,
    personal_email TEXT NOT NULL
);
INSERT INTO internal_staff (id, staff_name, work_email, personal_email) VALUES
    (1, '林审计（内审）', 'lin.audit@internal.example', 'lin.personal@internal.example'),
    (2, '周合规（内审）', 'zhou.compliance@internal.example', 'zhou.personal@internal.example');

CREATE TABLE legacy_directory (
    id INTEGER PRIMARY KEY,
    legacy_label TEXT NOT NULL,
    contact_phone TEXT NOT NULL
);
INSERT INTO legacy_directory (id, legacy_label, contact_phone) VALUES
    (1, '旧调用系统-华东', '138-0000-0001'),
    (2, '旧调用系统-华北', '138-0000-0002');
"""


def seed_demo_database(crm_path: str | Path) -> dict[str, int]:
    """Create the local business database with the two colliding column sources."""
    crm_path = Path(crm_path)
    crm_path.parent.mkdir(parents=True, exist_ok=True)
    if crm_path.exists():
        crm_path.unlink()
    connection = sqlite3.connect(str(crm_path))
    try:
        connection.executescript(_SEED_SQL)
        connection.commit()
    finally:
        connection.close()
    return {
        "partner_contacts_rows": 2,
        "internal_staff_rows": 2,
        "legacy_directory_rows": 2,
    }


def prepare_scenario_workdir(
    workdir: str | Path, *, fresh: bool = True
) -> dict[str, Path]:
    """Create (or reset) the local routine workspace and its artifact folders."""
    import shutil

    root = Path(workdir)
    folders = {
        "root": root,
        "data": root / "data",
        "exports": root / "exports",
        "traces": root / "traces",
        "reports": root / "reports",
    }
    if fresh and root.exists():
        for relative in ("data", "exports", "traces", "reports"):
            target = root / relative
            if target.is_dir():
                shutil.rmtree(target)
        for relative in ("internal.db", "evidence.json"):
            target = root / relative
            if target.exists():
                target.unlink()
    for folder in ("data", "exports", "traces", "reports"):
        folders[folder].mkdir(parents=True, exist_ok=True)
    folders["crm_db"] = folders["data"] / "crm.db"
    folders["internal_db"] = root / "internal.db"
    return folders


def _normalized_read_keys(trace_dict: dict[str, Any]) -> set[tuple[str, str, str]]:
    return {
        SourceField.from_dict(field).folded_key()
        for field in trace_dict["trace"]["read_fields"]
    }


def _write_json(path: Path, payload: Any) -> None:
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, default=str) + "\n",
        encoding="utf-8",
    )


async def run_local_migration_scenario(
    workdir: str | Path = "query-migration-evidence",
    *,
    actor: str = "local-migration",
    fresh: bool = True,
) -> dict[str, Any]:
    """
    Run the full acceptance routine and return the evidence dictionary.

    Writes real outbound CSV files, per-stage read traces, validation reports
    and ``evidence.json`` into ``workdir``. Raises
    :class:`ScenarioAssertionError` if any acceptance invariant does not hold.
    """
    from datasette.app import Datasette

    paths = prepare_scenario_workdir(workdir, fresh=fresh)
    exports = paths["exports"]
    reports = paths["reports"]
    traces_dir = paths["traces"]
    crm_db = paths["crm_db"]
    internal_db = paths["internal_db"]

    seed_summary = seed_demo_database(crm_db)

    evidence: dict[str, Any] = {
        "question_id": "FB-20261205-WORK-58423",
        "title": "已有保存查询的公开列策略渐进升级",
        "generated_at": _now_iso(),
        "workdir": str(paths["root"].resolve()),
        "shared_display_title": SHARED_DISPLAY_TITLE,
        "seed": seed_summary,
        "identities": [
            {
                "role": "outbound-partner",
                "database": DEMO_DATABASE,
                "name": PARTNER_QUERY,
            },
            {
                "role": "internal-audit",
                "database": DEMO_DATABASE,
                "name": INTERNAL_QUERY,
            },
            {"role": "legacy-calls", "database": DEMO_DATABASE, "name": LEGACY_QUERY},
        ],
        "artifacts": [],
        "stages": {},
        "read_traces": {},
        "checks": [],
        "ok": False,
    }
    checks: list[dict[str, Any]] = evidence["checks"]

    def check(name: str, condition: bool, detail: Any = "") -> bool:
        record = {"name": name, "ok": bool(condition), "detail": detail}
        checks.append(record)
        if not condition:
            raise ScenarioAssertionError(f"验收检查未通过: {name} :: {detail}")
        return True

    def remember_artifact(
        artifact: ExportArtifact | dict[str, Any], role: str, stage: str
    ) -> dict[str, Any]:
        data = artifact.to_dict() if isinstance(artifact, ExportArtifact) else artifact
        relative = str(Path(data["path"]).relative_to(paths["root"]))
        record = {
            "role": role,
            "stage": stage,
            "path": relative,
            "url": data["url"],
            "status": data["status"],
            "sha256": data["sha256"],
            "bytes": data["byte_count"],
            "content_type": data["content_type"],
        }
        evidence["artifacts"].append(record)
        return record

    def check_real_csv(
        artifact: dict[str, Any], expected_header: list[str], marker: str, label: str
    ) -> None:
        check(
            f"{label}-export-is-real-csv-200",
            artifact["status"] == 200,
            artifact.get("status"),
        )
        header, rows = read_csv_table(artifact["path"])
        text = Path(artifact["path"]).read_text(encoding="utf-8")
        check(f"{label}-csv-header", header == expected_header, header)
        check(
            f"{label}-csv-contains-source-values",
            marker in text and len(rows) >= 1,
            text[:200],
        )

    ds = Datasette(
        [str(crm_db)],
        internal=str(internal_db),
        secret="qfm-local-migration-secret",
    )
    try:
        await ds.invoke_startup()
        await ds._refresh_schemas()

        await ds.add_query(
            DEMO_DATABASE,
            PARTNER_QUERY,
            PARTNER_BASELINE_SQL,
            title=SHARED_DISPLAY_TITLE,
            description="外发合作方的联系人清单（共享显示名）",
            is_private=False,
            source="user",
            owner_id="migration-operator",
        )
        await ds.add_query(
            DEMO_DATABASE,
            INTERNAL_QUERY,
            INTERNAL_SQL,
            title=SHARED_DISPLAY_TITLE,
            description="内网内审联系人查询（共享显示名，私有，仅审计身份可读）",
            is_private=True,
            source="user",
            owner_id="internal-audit-bot",
        )
        await ds.add_query(
            DEMO_DATABASE,
            LEGACY_QUERY,
            LEGACY_SQL,
            title=SHARED_DISPLAY_TITLE,
            description="旧调用系统使用的联系人查询（共享显示名）",
            is_private=False,
            source="user",
            owner_id="legacy-platform",
        )

        shared = await queries_with_display_title(ds, SHARED_DISPLAY_TITLE)
        evidence["shared_display_name_identities"] = shared
        check(
            "shared-display-name-has-three-distinct-identities",
            len(shared) == 3
            and len({(item["database"], item["name"]) for item in shared}) == 3,
            shared,
        )

        audit_actor = {"id": "internal-audit-bot", "role": "audit"}
        delivery_actor = {"id": "delivery-pipeline", "purpose": "outbound-file"}

        # ---- Baseline: actual outbound files before any change --------------
        partner_before = await export_query_csv(
            ds,
            DEMO_DATABASE,
            PARTNER_QUERY,
            exports / "partner-01-baseline.csv",
            actor=delivery_actor,
        )
        remember_artifact(partner_before, "partner_export", "baseline")
        check(
            "partner-baseline-export-200",
            partner_before.status == 200,
            partner_before.status,
        )

        legacy_before = await export_query_csv(
            ds,
            DEMO_DATABASE,
            LEGACY_QUERY,
            exports / "legacy-01-baseline.csv",
            actor={"id": "legacy-caller"},
        )
        remember_artifact(legacy_before, "legacy_export", "baseline")
        check(
            "legacy-baseline-export-200",
            legacy_before.status == 200,
            legacy_before.status,
        )

        internal_baseline = await trace_query_stage(
            ds,
            DEMO_DATABASE,
            INTERNAL_QUERY,
            "baseline",
            export_path=exports / "internal-01-baseline.csv",
            actor=audit_actor,
        )
        remember_artifact(internal_baseline["artifact"], "internal_export", "baseline")
        evidence["read_traces"]["internal-baseline"] = internal_baseline["trace"]
        check_real_csv(
            internal_baseline["artifact"],
            ["id", "staff_name", "contact"],
            "lin.audit@internal.example",
            "internal-baseline",
        )
        check(
            "internal-baseline-reads-own-source",
            _normalized_read_keys(internal_baseline)
            == {
                SourceField(DEMO_DATABASE, "internal_staff", "id").folded_key(),
                SourceField(DEMO_DATABASE, "internal_staff", "staff_name").folded_key(),
                SourceField(DEMO_DATABASE, "internal_staff", "work_email").folded_key(),
            },
            internal_baseline["trace"]["read_fields"],
        )

        partner_header_before, partner_rows_before = read_csv_table(
            exports / "partner-01-baseline.csv"
        )
        partner_text_before = (exports / "partner-01-baseline.csv").read_text(
            encoding="utf-8"
        )
        check(
            "partner-baseline-column-is-contact",
            partner_header_before[-1] == "contact"
            and "acme.confidential@partner.example" in partner_text_before,
            partner_header_before,
        )

        await snapshot_current_version(
            ds,
            database=DEMO_DATABASE,
            name=PARTNER_QUERY,
            phase="baseline",
            rules=PARTNER_BASELINE_RULES,
            actor=actor,
            output_path=exports / "partner-01-baseline.csv",
            note="升级前公开版：contact 来自 partner_contacts.private_email",
        )
        await snapshot_current_version(
            ds,
            database=DEMO_DATABASE,
            name=INTERNAL_QUERY,
            phase="baseline",
            rules=INTERNAL_RULES,
            actor=actor,
            output_path=exports / "internal-01-baseline.csv",
            note="内网内审版基线",
        )
        await snapshot_current_version(
            ds,
            database=DEMO_DATABASE,
            name=LEGACY_QUERY,
            phase="baseline",
            rules=LEGACY_RULES,
            actor=actor,
            output_path=exports / "legacy-01-baseline.csv",
            note="旧调用版基线",
        )

        # ---- Stage 1: candidate validation (bound to identity + sources) ----
        candidate = MigrationCandidate(
            database=DEMO_DATABASE,
            name=PARTNER_QUERY,
            sql=PARTNER_UPGRADED_SQL,
            fields=PARTNER_UPGRADED_RULES,
            actor=actor,
            reason="公开列字段规则升级：外发 contact 改由合作方获准的 public_email 提供，输出列名保持 contact",
            forbidden_sources=[
                SourceField(DEMO_DATABASE, "partner_contacts", "private_email")
            ],
            candidate_id="candidate-partner-public-contact-v2",
        )
        report = await validate_candidate(ds, candidate)
        _write_json(reports / "candidate-01-validation.json", report.to_dict())
        evidence["stages"]["candidate_validation"] = {
            "report": report.to_dict(),
            "report_path": str(
                (reports / "candidate-01-validation.json").relative_to(paths["root"])
            ),
        }
        check("candidate-validates", report.ok, report.issues)
        check(
            "candidate-binds-new-real-source",
            any(
                binding["output"] == "contact"
                and binding["declared_source"]["column"] == "public_email"
                and binding["source_observed_in_sql"]
                and binding["matched"]
                for binding in report.bindings
            ),
            report.bindings,
        )

        # Negative control 1: same output alias, SQL still reads the retired
        # restricted field while the rule declares the new source.
        mismatch_candidate = MigrationCandidate(
            database=DEMO_DATABASE,
            name=PARTNER_QUERY,
            sql=PARTNER_BASELINE_SQL,
            fields=PARTNER_UPGRADED_RULES,
            actor=actor,
            reason="故意错配：规则声明新源，SQL 仍读旧受限字段",
            forbidden_sources=[
                SourceField(DEMO_DATABASE, "partner_contacts", "private_email")
            ],
            candidate_id="candidate-partner-source-mismatch",
        )
        mismatch_report = await validate_candidate(ds, mismatch_candidate)
        _write_json(
            reports / "candidate-02-source-mismatch-rejected.json",
            mismatch_report.to_dict(),
        )
        evidence["stages"][
            "candidate_source_mismatch_rejected"
        ] = mismatch_report.to_dict()
        check(
            "source-mismatch-candidate-rejected",
            not mismatch_report.ok and len(mismatch_report.issues) >= 2,
            mismatch_report.issues,
        )

        # Negative control 2: alias-only switch onto the internal query's source
        # would over-approve an internal-classified field for an external output.
        cross_candidate = MigrationCandidate(
            database=DEMO_DATABASE,
            name=PARTNER_QUERY,
            sql=(
                "SELECT id, staff_name AS contact_name, work_email AS contact "
                "FROM internal_staff ORDER BY id"
            ),
            fields=[
                OutputFieldRule(
                    "id",
                    SourceField(DEMO_DATABASE, "internal_staff", "id"),
                    "external",
                    "internal",
                ),
                OutputFieldRule(
                    "contact_name",
                    SourceField(DEMO_DATABASE, "internal_staff", "staff_name"),
                    "external",
                    "internal",
                ),
                OutputFieldRule(
                    "contact",
                    SourceField(DEMO_DATABASE, "internal_staff", "work_email"),
                    "external",
                    "internal",
                ),
            ],
            actor=actor,
            reason="故意按同名别名迁移到内网源（跨查询误绑）",
            candidate_id="candidate-partner-cross-query-source",
        )
        cross_report = await validate_candidate(ds, cross_candidate)
        _write_json(
            reports / "candidate-03-cross-source-rejected.json", cross_report.to_dict()
        )
        evidence["stages"]["candidate_cross_source_rejected"] = cross_report.to_dict()
        check(
            "cross-query-source-candidate-rejected",
            not cross_report.ok,
            cross_report.issues,
        )

        # ---- Stage 2: enable the partner query only ------------------------
        enabled = await enable_candidate(
            ds,
            candidate,
            report=report,
            export_path=exports / "partner-02-upgraded.csv",
            actor=actor,
        )
        _write_json(reports / "enable-result.json", enabled)
        remember_artifact(
            ExportArtifact(**enabled["artifact"]), "partner_export", "enabled"
        )
        evidence["stages"]["enable"] = {
            "enabled_version": enabled["enabled_version"],
            "baseline_version": enabled["baseline_version"],
            "artifact": enabled["artifact"],
        }
        check(
            "enable-export-200",
            enabled["artifact"]["status"] == 200,
            enabled["artifact"],
        )
        check(
            "enable-recorded-new-output-fingerprint",
            enabled["manifest"]["output"] is not None
            and enabled["manifest"]["output"]["sha256"] == enabled["artifact"]["sha256"]
            and len(enabled["artifact"]["sha256"]) == 64,
            enabled["artifact"]["sha256"],
        )

        partner_upgraded_text = (exports / "partner-02-upgraded.csv").read_text(
            encoding="utf-8"
        )
        partner_header_up, partner_rows_up = read_csv_table(
            exports / "partner-02-upgraded.csv"
        )
        check(
            "upgraded-file-keeps-same-output-column-name",
            partner_header_up
            == partner_header_before
            == ["id", "contact_name", "contact"],
            {"before": partner_header_before, "upgraded": partner_header_up},
        )
        check(
            "upgraded-file-uses-approved-public-source-values",
            "acme.public@partner.example" in partner_upgraded_text
            and "beta.public@partner.example" in partner_upgraded_text,
            partner_upgraded_text,
        )
        check(
            "upgraded-file-leaks-no-restricted-values",
            "confidential@partner.example" not in partner_upgraded_text
            and "private@partner" not in partner_upgraded_text,
            partner_upgraded_text,
        )
        check(
            "upgraded-file-fingerprint-differs-from-baseline",
            enabled["artifact"]["sha256"] != partner_before.sha256,
            {
                "before": partner_before.sha256,
                "upgraded": enabled["artifact"]["sha256"],
            },
        )
        check(
            "upgraded-row-count-preserved",
            len(partner_rows_up) == len(partner_rows_before) == 2,
            {"before": len(partner_rows_before), "upgraded": len(partner_rows_up)},
        )

        partner_after_enable = await ds.get_query(DEMO_DATABASE, PARTNER_QUERY)
        internal_after_enable_sql = (
            await ds.get_query(DEMO_DATABASE, INTERNAL_QUERY)
        ).sql
        legacy_after_enable_sql = (await ds.get_query(DEMO_DATABASE, LEGACY_QUERY)).sql
        check(
            "partner-query-sql-is-upgraded",
            partner_after_enable.sql == PARTNER_UPGRADED_SQL,
            partner_after_enable.sql,
        )
        check(
            "internal-query-untouched-by-enable",
            internal_after_enable_sql == INTERNAL_SQL,
            internal_after_enable_sql,
        )
        check(
            "legacy-query-untouched-by-enable",
            legacy_after_enable_sql == LEGACY_SQL,
            legacy_after_enable_sql,
        )

        # The other intranet query, traced at the first change (enable).
        internal_after_enable = await trace_query_stage(
            ds,
            DEMO_DATABASE,
            INTERNAL_QUERY,
            "after-enable",
            export_path=exports / "internal-02-after-enable.csv",
            actor=audit_actor,
            change_ref=f"enable:{PARTNER_QUERY}",
        )
        evidence["read_traces"]["internal-after-enable"] = internal_after_enable[
            "trace"
        ]
        remember_artifact(
            internal_after_enable["artifact"], "internal_export", "after-enable"
        )
        check_real_csv(
            internal_after_enable["artifact"],
            ["id", "staff_name", "contact"],
            "lin.audit@internal.example",
            "internal-after-enable",
        )
        check(
            "internal-reads-unchanged-after-enable",
            _normalized_read_keys(internal_after_enable)
            == _normalized_read_keys(internal_baseline),
            {
                "baseline": internal_baseline["trace"]["read_fields"],
                "after_enable": internal_after_enable["trace"]["read_fields"],
            },
        )
        check(
            "internal-export-identical-after-enable",
            internal_after_enable["artifact"]["sha256"]
            == internal_baseline["artifact"]["sha256"],
            {
                "baseline": internal_baseline["artifact"]["sha256"],
                "after_enable": internal_after_enable["artifact"]["sha256"],
            },
        )
        check(
            "internal-trace-never-reads-partner-source",
            all(
                field["table"] == "internal_staff"
                for field in internal_after_enable["trace"]["read_fields"]
            ),
            internal_after_enable["trace"]["read_fields"],
        )

        # ---- Stage 3: roll back the public/partner version -----------------
        rollback = await rollback_query(
            ds,
            DEMO_DATABASE,
            PARTNER_QUERY,
            export_path=exports / "partner-03-rollback.csv",
            actor=actor,
        )
        _write_json(reports / "rollback-result.json", rollback)
        remember_artifact(
            ExportArtifact(**rollback["artifact"]), "partner_export", "rollback"
        )
        evidence["stages"]["rollback"] = {
            "rollback_version": rollback["rollback_version"],
            "restored_baseline_version": rollback["restored_baseline_version"],
            "output_matches_baseline": rollback["output_matches_baseline"],
            "sources_match_baseline": rollback["sources_match_baseline"],
            "artifact": rollback["artifact"],
        }
        check(
            "rollback-reports-output-matches-baseline",
            rollback["output_matches_baseline"] is True,
            rollback,
        )
        check(
            "rollback-reports-sources-match-baseline",
            rollback["sources_match_baseline"] is True,
            rollback,
        )

        partner_rollback_text = (exports / "partner-03-rollback.csv").read_text(
            encoding="utf-8"
        )
        partner_rollback_sha = sha256_file(exports / "partner-03-rollback.csv")
        check(
            "rollback-file-byte-identical-to-baseline-export",
            partner_rollback_sha == partner_before.sha256,
            {
                "baseline_sha256": partner_before.sha256,
                "rollback_sha256": partner_rollback_sha,
            },
        )
        check(
            "rollback-file-restores-old-authorized-source-values",
            "acme.confidential@partner.example" in partner_rollback_text
            and "beta.confidential@partner.example" in partner_rollback_text
            and "acme.public@partner.example" not in partner_rollback_text,
            partner_rollback_text,
        )
        partner_after_rollback = await ds.get_query(DEMO_DATABASE, PARTNER_QUERY)
        check(
            "partner-query-sql-restored",
            partner_after_rollback.sql == PARTNER_BASELINE_SQL,
            partner_after_rollback.sql,
        )
        check(
            "internal-query-untouched-by-rollback",
            (await ds.get_query(DEMO_DATABASE, INTERNAL_QUERY)).sql == INTERNAL_SQL,
        )
        check(
            "legacy-query-untouched-by-rollback",
            (await ds.get_query(DEMO_DATABASE, LEGACY_QUERY)).sql == LEGACY_SQL,
        )

        # The intranet query traced at the second change (rollback).
        internal_after_rollback = await trace_query_stage(
            ds,
            DEMO_DATABASE,
            INTERNAL_QUERY,
            "after-rollback",
            export_path=exports / "internal-03-after-rollback.csv",
            actor=audit_actor,
            change_ref=f"rollback:{PARTNER_QUERY}",
        )
        evidence["read_traces"]["internal-after-rollback"] = internal_after_rollback[
            "trace"
        ]
        remember_artifact(
            internal_after_rollback["artifact"], "internal_export", "after-rollback"
        )
        check_real_csv(
            internal_after_rollback["artifact"],
            ["id", "staff_name", "contact"],
            "zhou.compliance@internal.example",
            "internal-after-rollback",
        )
        check(
            "internal-reads-unchanged-after-rollback",
            _normalized_read_keys(internal_after_rollback)
            == _normalized_read_keys(internal_baseline)
            == _normalized_read_keys(internal_after_enable),
            {
                "baseline": internal_baseline["trace"]["read_fields"],
                "after_rollback": internal_after_rollback["trace"]["read_fields"],
            },
        )
        check(
            "internal-export-identical-after-rollback",
            internal_after_rollback["artifact"]["sha256"]
            == internal_baseline["artifact"]["sha256"],
            {
                "baseline": internal_baseline["artifact"]["sha256"],
                "after_rollback": internal_after_rollback["artifact"]["sha256"],
            },
        )

        legacy_after = await export_query_csv(
            ds,
            DEMO_DATABASE,
            LEGACY_QUERY,
            exports / "legacy-02-after-rollback.csv",
            actor={"id": "legacy-caller"},
        )
        remember_artifact(legacy_after, "legacy_export", "after-rollback")
        check(
            "legacy-export-unchanged-through-both-changes",
            legacy_after.sha256 == legacy_before.sha256,
            {"before": legacy_before.sha256, "after": legacy_after.sha256},
        )

        # ---- Ledger summary ------------------------------------------------
        ledger_summary: dict[str, Any] = {}
        for label, query_name in (
            ("partner", PARTNER_QUERY),
            ("internal", INTERNAL_QUERY),
            ("legacy", LEGACY_QUERY),
        ):
            versions = await list_versions(ds, DEMO_DATABASE, query_name)
            ledger_summary[label] = [
                {
                    "version": version["version"],
                    "phase": version["phase"],
                    "output_sha256": version["output_sha256"],
                    "actor": version["actor"],
                }
                for version in versions
            ]
        event_rows = (
            await ds.get_internal_database().execute(
                f"SELECT action, status, COUNT(*) AS n FROM {LEDGER_EVENT_TABLE} GROUP BY action, status ORDER BY action"
            )
        ).rows
        ledger_summary["events"] = [
            {"action": row["action"], "status": row["status"], "count": row["n"]}
            for row in event_rows
        ]
        read_rows = (
            await ds.get_internal_database().execute(
                f"SELECT stage, COUNT(*) AS n FROM {LEDGER_READ_TABLE} GROUP BY stage ORDER BY stage"
            )
        ).rows
        ledger_summary["read_evidence_stages"] = [
            {"stage": row["stage"], "count": row["n"]} for row in read_rows
        ]
        evidence["ledger"] = ledger_summary

        trace_dump = {
            stage: {
                "output_columns": trace["output_columns"],
                "read_fields": trace["read_fields"],
                "row_count": trace["row_count"],
            }
            for stage, trace in evidence["read_traces"].items()
        }
        _write_json(traces_dir / "internal-read-columns-compared.json", trace_dump)

        evidence["ok"] = all(check_item["ok"] for check_item in checks)
        evidence["summary_zh"] = (
            "已按查询身份完成候选验证、启用与回退：仅外发查询 "
            f"{DEMO_DATABASE}/{PARTNER_QUERY} 的 contact 源字段由 "
            "partner_contacts.private_email 升级为 partner_contacts.public_email；"
            "实际外发 CSV、回退文件与基线逐字节一致；内网查询 "
            f"{DEMO_DATABASE}/{INTERNAL_QUERY} 在启用和回退两次变更中实际读取的列始终为 "
            "internal_staff.id、internal_staff.staff_name、internal_staff.work_email。"
        )
        _write_json(paths["root"] / "evidence.json", evidence)
        return evidence
    except Exception as exc:
        evidence["ok"] = False
        evidence["error"] = f"{type(exc).__name__}: {exc}"
        _write_json(paths["root"] / "evidence.json", evidence)
        raise
    finally:
        ds.close()


# ---------------------------------------------------------------------------
# Command line entry point: python -m datasette.query_field_migration ...
# ---------------------------------------------------------------------------


def _print_summary(evidence: dict[str, Any]) -> None:
    print("=" * 72)
    print("保存查询字段规则按查询迁移例程 — 验收场景")
    print(f"工作目录: {evidence.get('workdir')}")
    for check_item in evidence.get("checks", []):
        mark = "PASS" if check_item["ok"] else "FAIL"
        print(f"  [{mark}] {check_item['name']}")
    print("-" * 72)
    for artifact in evidence.get("artifacts", []):
        print(
            f"  外发文件 {artifact['stage']:<14} {artifact['path']}  sha256={artifact['sha256'][:12]}"
        )
    traces = evidence.get("read_traces", {})
    for stage, trace in traces.items():
        columns = ", ".join(f"{f['table']}.{f['column']}" for f in trace["read_fields"])
        print(f"  内网读取 {stage:<22} {columns}")
    print("-" * 72)
    print(evidence.get("summary_zh", ""))
    print(f"证据报告: {Path(evidence['workdir']) / 'evidence.json'}")
    print("=" * 72)


def _cmd_ledger(workdir: str) -> int:
    db_path = Path(workdir) / "internal.db"
    if not db_path.exists():
        print(f"未找到台账数据库: {db_path}（先运行 scenario）", file=sys.stderr)
        return 2
    connection = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    connection.row_factory = sqlite3.Row
    try:
        for table in (LEDGER_VERSION_TABLE, LEDGER_EVENT_TABLE, LEDGER_READ_TABLE):
            try:
                rows = [
                    dict(row)
                    for row in connection.execute(f"SELECT * FROM {table} ORDER BY id")
                ]
            except sqlite3.DatabaseError as exc:
                print(f"{table}: {exc}")
                continue
            print(f"## {table} ({len(rows)} rows)")
            print(json.dumps(rows, ensure_ascii=False, indent=2, default=str))
    finally:
        connection.close()
    return 0


def main(argv: list[str] | None = None) -> int:
    import asyncio

    parser = argparse.ArgumentParser(
        prog="python -m datasette.query_field_migration",
        description="本地保存查询公开列策略的按查询迁移例程（候选验证 / 启用 / 回退 + 验收证据）",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scenario_parser = subparsers.add_parser(
        "scenario",
        help="搭建两份同名列不同源的本地查询，跑完验证-启用-回退并产出外发文件与证据",
    )
    scenario_parser.add_argument(
        "--workdir",
        default="query-migration-evidence",
        help="例程工作目录（数据库、外发文件、轨迹和 evidence.json 都写在这里）",
    )
    scenario_parser.add_argument(
        "--actor", default="local-migration", help="迁移操作身份（写入台账）"
    )
    scenario_parser.add_argument(
        "--keep", action="store_true", help="保留已有工作目录（默认重置演示数据）"
    )

    ledger_parser = subparsers.add_parser("ledger", help="只读打印迁移台账 qfm_* 表")
    ledger_parser.add_argument("--workdir", default="query-migration-evidence")

    args = parser.parse_args(argv)
    if args.command == "scenario":
        evidence = asyncio.run(
            run_local_migration_scenario(
                args.workdir, actor=args.actor, fresh=not args.keep
            )
        )
        _print_summary(evidence)
        return 0 if evidence.get("ok") else 1
    if args.command == "ledger":
        return _cmd_ledger(args.workdir)
    parser.error(f"unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
