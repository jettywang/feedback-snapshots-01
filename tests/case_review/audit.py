"""Audit which rows a SQLite unique index actually constrains.

Everything here is read-only with respect to the reviewed database. The
enforcement probes issue real, fully parameterized ``INSERT`` statements, but
each one runs inside a ``SAVEPOINT`` that is always rolled back, so no row is
ever persisted. Evidence is taken from the database's own metadata
(``PRAGMA index_list`` / ``index_xinfo`` and ``sqlite_master``) and from the
live constraint response, not from guessing what an insert *would* do.

The library's brief :attr:`Table.indexes` interface is left untouched; this
module adds the fuller evidence view on top of the same public API.
"""

from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass, field
from typing import Any

from sqlite_utils import Database
from sqlite_utils.db import Table, quote_identifier

# PRAGMA index_xinfo uses cid=-2 for an expression key and cid=-1 for the
# implicit rowid entry (key=0). Neither is a real table column.
EXPRESSION_CID = -2

_TOKEN_RE = re.compile(
    r"""
      \s*(?:
        (?P<identifier>"(?:[^"]|"")*"|`[^`]*`|\[[^\]]*\])
      | (?P<string>'(?:[^']|'')*')
      | (?P<paren>[()])
      | (?P<comma>,)
      | (?P<word>[^\s(),'"`\[\]]+)
      )
    """,
    re.VERBOSE,
)


def _qi(name: str) -> str:
    """Quote a SQL identifier (table/column name), never a string value."""
    return quote_identifier(name)


@dataclass(frozen=True)
class UniqueKeyPart:
    """One entry in a unique index key.

    ``expression`` is the exact SQL text of the key entry. ``column`` is the
    table column when the entry is a plain column reference, otherwise ``None``
    (an expression such as ``lower(tax_id)``). ``referenced_columns`` lists
    every table column the entry reads, so a reviewer can see which attached
    fields feed an expression even when none of them is itself the key.
    """

    seqno: int
    expression: str
    column: str | None
    descending: bool
    collation: str | None
    referenced_columns: tuple[str, ...] = ()

    @property
    def is_expression(self) -> bool:
        return self.column is None


@dataclass(frozen=True)
class DuplicateProbe:
    """The result of actually trying to insert a colliding row.

    ``rejected`` is observed from SQLite's response, not inferred: ``True``
    means the database raised ``IntegrityError`` and the text is retained in
    ``error``. Every probe is rolled back, so the row never persists. A skipped
    probe (no safe value available) keeps ``rejected=False`` and explains why in
    ``sql`` as a SQL comment.
    """

    label: str
    sql: str
    rejected: bool
    error: str | None
    source_row_pk: Any
    parameters: tuple[Any, ...] = ()
    rolled_back: bool = True


@dataclass(frozen=True)
class IndexEvidence:
    """Complete, independently checkable evidence for one unique index."""

    table: str
    name: str
    origin: str
    unique: bool
    partial: bool
    create_sql: str
    key_parts: tuple[UniqueKeyPart, ...]
    where_clause: str | None
    in_scope_count: int | None
    in_scope_rows: tuple[dict[str, Any], ...] = ()
    out_of_scope_count: int | None = None
    out_of_scope_rows: tuple[dict[str, Any], ...] = ()
    probes: tuple[DuplicateProbe, ...] = ()
    pragma_index_list: dict[str, Any] = field(default_factory=dict)
    pragma_index_xinfo: tuple[dict[str, Any], ...] = ()

    @property
    def key_columns(self) -> tuple[str, ...]:
        """Plain columns that are key entries, in index order."""
        return tuple(part.column for part in self.key_parts if part.column is not None)

    @property
    def referenced_columns(self) -> tuple[str, ...]:
        """Every table column participating in the key, including inside expressions."""
        seen: list[str] = []
        for part in self.key_parts:
            for column in part.referenced_columns:
                if column not in seen:
                    seen.append(column)
        return tuple(seen)


def _tokenize(sql: str) -> list[str]:
    tokens: list[str] = []
    pos = 0
    while pos < len(sql):
        match = _TOKEN_RE.match(sql, pos)
        if match is None:
            raise ValueError(f"Cannot tokenize CREATE INDEX statement at: {sql[pos:]!r}")
        tokens.append(match.group(match.lastgroup))
        pos = match.end()
    return tokens


def _unquote_identifier(token: str) -> str:
    if token.startswith('"'):
        return token[1:-1].replace('""', '"')
    if token.startswith("`"):
        return token[1:-1]
    if token.startswith("["):
        return token[1:-1]
    return token


def _split_top_level(tokens: list[str]) -> list[list[str]]:
    """Split a token list on commas that sit at parenthesis depth zero."""
    groups: list[list[str]] = [[]]
    depth = 0
    for token in tokens:
        if token == "(":
            depth += 1
            groups[-1].append(token)
        elif token == ")":
            depth -= 1
            groups[-1].append(token)
        elif token == "," and depth == 0:
            groups.append([])
        else:
            groups[-1].append(token)
    return [group for group in groups if group]


def parse_create_index(create_sql: str) -> tuple[str, list[str], str | None]:
    """Parse ``CREATE [UNIQUE] INDEX ... ON tbl(keys) [WHERE expr]``.

    Returns the table name, the raw SQL text of each key entry and the
    unparsed WHERE clause (``None`` for a non-partial index). The tokenizer
    tracks parenthesis depth so a comma or ``WHERE`` nested inside an
    expression such as ``lower(coalesce(a, b))`` is never mistaken for the
    clause boundary.
    """
    tokens = _tokenize(create_sql)
    upper = [token.upper() for token in tokens]
    try:
        on_pos = upper.index("ON")
    except ValueError as exc:
        raise ValueError("Not a CREATE INDEX statement: missing ON clause") from exc

    table_name = _unquote_identifier(tokens[on_pos + 1])
    depth = 0
    key_start = key_end = None
    where_pos = None
    for index in range(on_pos + 2, len(tokens)):
        token = tokens[index]
        if token == "(":
            if depth == 0 and key_start is None:
                key_start = index + 1
            depth += 1
        elif token == ")":
            depth -= 1
            if depth == 0 and key_end is None:
                key_end = index
        elif upper[index] == "WHERE" and depth == 0:
            where_pos = index
            break
    if key_start is None or key_end is None:
        raise ValueError("Cannot locate indexed column list in CREATE INDEX statement")

    key_groups = _split_top_level(tokens[key_start:key_end])
    key_entries = [" ".join(group).strip() for group in key_groups]
    where_clause = None
    if where_pos is not None:
        where_text = " ".join(tokens[where_pos + 1 :]).strip()
        where_clause = _normalize_expression(where_text) or None
    return table_name, key_entries, where_clause


def _normalize_expression(expression: str) -> str:
    """Collapse whitespace with parenthesis-aware spacing.

    Keeps function calls compact (``lower(tax_id)``) while separating ordinary
    terms (``a DESC``), so the stored expression stays valid, readable SQL.
    """
    tokens = _tokenize(expression)
    text = ""
    for token in tokens:
        if not text:
            text = token
        elif token == "(" or text.endswith("("):
            text += token
        elif token in (")", ","):
            text += token
        else:
            text += f" {token}"
    return text


def _extract_columns(expression: str, table_columns: tuple[str, ...]) -> tuple[str, ...]:
    """Return the real table columns referenced by a key expression or predicate."""
    referenced: list[str] = []
    for token in _tokenize(expression):
        if token.startswith(('"', "`", "[")):
            name = _unquote_identifier(token)
        else:
            name = token
        if name in table_columns and name not in referenced:
            referenced.append(name)
    return tuple(referenced)


def _is_plain_column(expression: str) -> bool:
    tokens = _tokenize(expression)
    if len(tokens) != 1:
        return False
    token = tokens[0]
    return not token.startswith(("'", "(", ")", ","))


def _index_list_rows(db: Database, table: str) -> list[dict[str, Any]]:
    return list(db.execute_returning_dicts(f"PRAGMA index_list({_qi(table)})"))


def _xinfo_rows(db: Database, index_name: str) -> list[dict[str, Any]]:
    return list(db.execute_returning_dicts(f"PRAGMA index_xinfo({_qi(index_name)})"))


def _build_key_parts(
    key_entries: list[str],
    xinfo: list[dict[str, Any]],
    table_columns: tuple[str, ...],
) -> tuple[UniqueKeyPart, ...]:
    key_xinfo = [row for row in xinfo if row["key"] == 1]
    parts: list[UniqueKeyPart] = []
    for seqno, (expression, info) in enumerate(zip(key_entries, key_xinfo)):
        is_expression = info["cid"] == EXPRESSION_CID or not _is_plain_column(expression)
        column = None if is_expression else _unquote_identifier(expression)
        parts.append(
            UniqueKeyPart(
                seqno=seqno,
                expression=_normalize_expression(expression),
                column=column,
                descending=bool(info["desc"]),
                collation=info["coll"],
                referenced_columns=_extract_columns(expression, table_columns),
            )
        )
    return tuple(parts)


def _table_columns(table: Table) -> tuple[str, ...]:
    return tuple(column.name for column in table.columns)


def _run_rolled_back_insert(db: Database, sql: str, params: list[Any]) -> tuple[bool, str | None]:
    """Execute an INSERT inside a SAVEPOINT and always roll it back."""
    savepoint = "case_review_probe"
    db.execute(f"SAVEPOINT {savepoint}")
    rejected = False
    error: str | None = None
    try:
        db.execute(sql, params)
    except sqlite3.IntegrityError as exc:
        rejected = True
        error = str(exc)
    finally:
        db.execute(f"ROLLBACK TO SAVEPOINT {savepoint}")
        db.execute(f"RELEASE SAVEPOINT {savepoint}")
    return rejected, error


def _column_profile(db: Database, table: str) -> dict[str, dict[str, Any]]:
    """NOT NULL / default / declared type metadata, keyed by column name."""
    return {
        row["name"]: dict(row)
        for row in db.execute_returning_dicts(f"PRAGMA table_info({_qi(table)})")
    }


def _fresh_pk_value(db: Database, table: str, column: str) -> Any:
    """A primary-key value guaranteed not to collide with an existing row."""
    stored_type = db.execute(
        f"SELECT typeof({_qi(column)}) FROM {_qi(table)} "
        f"WHERE {_qi(column)} IS NOT NULL LIMIT 1"
    ).fetchone()
    if stored_type is not None and stored_type[0] == "integer":
        return db.execute(
            f"SELECT COALESCE(MAX({_qi(column)}), 0) + 1 FROM {_qi(table)}"
        ).fetchone()[0]
    maximum = db.execute(f"SELECT MAX({_qi(column)}) FROM {_qi(table)}").fetchone()[0]
    return f"{maximum}-probe" if maximum is not None else "probe"


def _neutral_value(profile: dict[str, Any], probe_tag: str) -> Any:
    """A value for a column unrelated to the index under review.

    NULL is preferred because it never collides with a UNIQUE index; when the
    column is NOT NULL without a default, a typed placeholder is supplied so
    the probe is rejected (if at all) by the target index rather than NOT NULL.
    """
    if not profile["notnull"] or profile["dflt_value"] is not None:
        return None
    declared = (profile["type"] or "").upper()
    if any(token in declared for token in ("INT", "REAL", "FLOA", "DOUB", "NUM", "DEC")):
        return -9223372036854775807
    return f"__case_review_{probe_tag}__"


def _build_probe_values(
    db: Database,
    table: str,
    base_row: dict[str, Any],
    pk_columns: tuple[str, ...],
    preserve: set[str],
    predicate_overrides: dict[str, Any] | None,
    profiles: dict[str, dict[str, Any]],
    probe_tag: str,
) -> tuple[list[str], list[Any]]:
    """Assemble an INSERT column/value list that isolates one unique index.

    Columns in ``preserve`` keep the source row's values - exactly the target
    index's key inputs (plus predicate columns unless overridden). Every other
    column gets a neutral value that cannot collide with a different unique
    index or violate NOT NULL. Primary keys always get a fresh value.
    """
    predicate_overrides = predicate_overrides or {}
    columns = list(base_row.keys())
    values: list[Any] = []
    for column in columns:
        if column in pk_columns:
            values.append(_fresh_pk_value(db, table, column))
        elif column in predicate_overrides:
            values.append(predicate_overrides[column])
        elif column in preserve:
            values.append(base_row[column])
        else:
            values.append(_neutral_value(profiles[column], probe_tag))
    return columns, values


def _insert_values_probe(
    db: Database,
    table: str,
    label: str,
    columns: list[str],
    values: list[Any],
    base_row: dict[str, Any],
    pk_columns: tuple[str, ...],
) -> DuplicateProbe:
    sql = (
        f"INSERT INTO {_qi(table)} ("
        + ", ".join(_qi(column) for column in columns)
        + ") VALUES ("
        + ", ".join("?" for _ in columns)
        + ")"
    )
    rejected, error = _run_rolled_back_insert(db, sql, values)
    source_pk = tuple(base_row[column] for column in pk_columns) if pk_columns else None
    return DuplicateProbe(
        label=label,
        sql=" ".join(sql.split()),
        rejected=rejected,
        error=error,
        source_row_pk=source_pk,
        parameters=tuple(values),
    )


def _probe_within_scope(
    db: Database,
    table: str,
    base_row: dict[str, Any],
    pk_columns: tuple[str, ...],
    key_inputs: tuple[str, ...],
    where_clause: str | None,
    table_columns: tuple[str, ...],
    profiles: dict[str, dict[str, Any]],
) -> DuplicateProbe:
    """Insert a row that collides on every key entry of the target index.

    The indexed key inputs are copied from the source row, so expression keys
    such as ``lower(tax_id)`` collide automatically. Predicate columns of a
    partial index are preserved too, so the row still satisfies the WHERE
    filter and is entered into the index. Unrelated columns get neutral values,
    ensuring any observed ``IntegrityError`` names this index.
    """
    preserve = set(key_inputs)
    if where_clause:
        preserve.update(_extract_columns(where_clause, table_columns))
    columns, values = _build_probe_values(
        db, table, base_row, pk_columns, preserve, None, profiles, "in_scope"
    )
    return _insert_values_probe(
        db, table, "duplicate key within index scope",
        columns, values, base_row, pk_columns,
    )


_UNPROBABLE = object()


def _out_of_scope_overrides(
    db: Database,
    table: str,
    where_clause: str,
    predicate_columns: set[str],
    profiles: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Pick, for each predicate column, a value the WHERE clause cannot match.

    A real value already present in an out-of-scope row is preferred, since it
    is NOT NULL-safe. Otherwise NULL is used when allowed; a NOT NULL column
    with neither an existing value nor a default yields ``_UNPROBABLE``.
    """
    existing_rows = db.execute_returning_dicts(
        f"SELECT * FROM {_qi(table)} WHERE NOT ({where_clause}) LIMIT 1"
    )
    existing = existing_rows[0] if existing_rows else {}
    overrides: dict[str, Any] = {}
    for column in sorted(predicate_columns):
        if existing.get(column) is not None:
            overrides[column] = existing[column]
        elif not profiles[column]["notnull"] or profiles[column]["dflt_value"] is not None:
            overrides[column] = None
        else:
            overrides[column] = _UNPROBABLE
    return overrides


def _probe_out_of_scope(
    db: Database,
    table: str,
    base_row: dict[str, Any],
    pk_columns: tuple[str, ...],
    key_inputs: tuple[str, ...],
    where_clause: str,
    table_columns: tuple[str, ...],
    profiles: dict[str, dict[str, Any]],
) -> DuplicateProbe | None:
    """Insert a colliding row that the partial-index WHERE excludes.

    The indexed key inputs are copied so the row would collide *if it were
    indexed*, while predicate columns take values already shown to fail the
    filter (NULL when safe), keeping the row out of the partial index.
    Acceptance proves the index leaves such rows unconstrained.
    """
    predicate_columns = set(_extract_columns(where_clause, table_columns))
    overrides = _out_of_scope_overrides(
        db, table, where_clause, predicate_columns, profiles
    )
    if _UNPROBABLE in overrides.values():
        blocked = sorted(
            column for column, value in overrides.items() if value is _UNPROBABLE
        )
        return DuplicateProbe(
            label="duplicate key outside partial-index WHERE",
            sql=(
                f"-- skipped: NOT NULL predicate column(s) {blocked} have no "
                "existing out-of-scope value or default to reuse"
            ),
            rejected=False,
            error=None,
            source_row_pk=tuple(base_row[column] for column in pk_columns)
            if pk_columns
            else None,
        )

    columns, values = _build_probe_values(
        db,
        table,
        base_row,
        pk_columns,
        set(key_inputs),
        overrides,
        profiles,
        "out_scope",
    )
    return _insert_values_probe(
        db,
        table,
        "duplicate key outside partial-index WHERE (predicate value fails filter)",
        columns,
        values,
        base_row,
        pk_columns,
    )


def _sample_rows(db: Database, table: str, where_sql: str | None, limit: int) -> list[dict[str, Any]]:
    sql = f"SELECT * FROM {_qi(table)}"
    if where_sql:
        sql += f" WHERE {where_sql}"
    sql += f" LIMIT {int(limit)}"
    return list(db.execute_returning_dicts(sql))


def collect_index_evidence(
    db: Database,
    table: str,
    *,
    only_unique: bool = True,
    sample_limit: int = 5,
    run_probes: bool = True,
) -> list[IndexEvidence]:
    """Collect full evidence for every index on ``table``.

    The evidence combines three independent sources:

    1. ``PRAGMA index_list`` - uniqueness, origin and partial flags.
    2. ``PRAGMA index_xinfo`` plus the parsed ``sqlite_master`` CREATE text -
       the exact key columns/expressions, ordering, collation and WHERE clause.
    3. Live, rollback-only INSERT probes - whether a colliding row is actually
       rejected, including a row the partial-index predicate excludes.
    """
    table_obj = db.table(table)
    columns = _table_columns(table_obj)
    pk_columns = tuple(table_obj.pks)
    profiles = _column_profile(db, table)
    evidence_list: list[IndexEvidence] = []

    for meta in _index_list_rows(db, table):
        if only_unique and not meta["unique"]:
            continue
        index_name = meta["name"]
        create_rows = db.execute_returning_dicts(
            "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = :name",
            {"name": index_name},
        )
        create_sql = create_rows[0]["sql"] or "" if create_rows else ""
        if create_sql:
            _, key_entries, where_clause = parse_create_index(create_sql)
            xinfo = _xinfo_rows(db, index_name)
            key_parts = _build_key_parts(key_entries, xinfo, columns)
        else:
            # Auto-created indexes (origin='u') have no CREATE statement; xinfo
            # still exposes their columns, but expressions cannot appear there.
            where_clause = None
            xinfo = _xinfo_rows(db, index_name)
            key_parts = tuple(
                UniqueKeyPart(
                    seqno=row["seqno"],
                    expression=row["name"] or f"<cid {row['cid']}>",
                    column=row["name"],
                    descending=bool(row["desc"]),
                    collation=row["coll"],
                    referenced_columns=(row["name"],) if row["name"] else (),
                )
                for row in xinfo
                if row["key"] == 1
            )

        in_scope_count: int | None = None
        in_scope_rows: tuple[dict[str, Any], ...] = ()
        out_of_scope_count = None
        out_of_scope_rows: tuple[dict[str, Any], ...] = ()
        if where_clause:
            in_scope_count = db.execute(
                f"SELECT COUNT(*) FROM {_qi(table)} WHERE {where_clause}"
            ).fetchone()[0]
            in_scope_rows = tuple(_sample_rows(db, table, where_clause, sample_limit))
            negated = f"NOT ({where_clause})"
            out_of_scope_count = db.execute(
                f"SELECT COUNT(*) FROM {_qi(table)} WHERE {negated}"
            ).fetchone()[0]
            out_of_scope_rows = tuple(_sample_rows(db, table, negated, sample_limit))

        probes: list[DuplicateProbe] = []
        if run_probes:
            sample = _sample_rows(db, table, where_clause, 1)
            if sample:
                base_row = sample[0]
                probes.append(
                    _probe_within_scope(
                        db,
                        table,
                        base_row,
                        pk_columns,
                        tuple(
                            column
                            for part in key_parts
                            for column in part.referenced_columns
                        ),
                        where_clause,
                        columns,
                        profiles,
                    )
                )
                if where_clause:
                    out_of_scope_probe = _probe_out_of_scope(
                        db,
                        table,
                        base_row,
                        pk_columns,
                        tuple(
                            column
                            for part in key_parts
                            for column in part.referenced_columns
                        ),
                        where_clause,
                        columns,
                        profiles,
                    )
                    if out_of_scope_probe is not None:
                        probes.append(out_of_scope_probe)

        evidence_list.append(
            IndexEvidence(
                table=table,
                name=index_name,
                origin=meta["origin"],
                unique=bool(meta["unique"]),
                partial=bool(meta["partial"]),
                create_sql=create_sql,
                key_parts=key_parts,
                where_clause=where_clause,
                in_scope_count=in_scope_count,
                in_scope_rows=in_scope_rows,
                out_of_scope_count=out_of_scope_count,
                out_of_scope_rows=out_of_scope_rows,
                probes=tuple(probes),
                pragma_index_list=dict(meta),
                pragma_index_xinfo=tuple(dict(row) for row in xinfo),
            )
        )
    return evidence_list


def render_brief(db: Database, table: str) -> str:
    """One-line-per-index summary, mirroring the existing brief display.

    This keeps the old level of detail (name, unique flag and the column list
    reported by :attr:`Table.indexes`); the full report adds the evidence.
    """
    lines = [f"[brief] indexes on {_qi(table)}"]
    for index in db.table(table).indexes:
        kind = "UNIQUE" if index.unique else "index"
        scope = " PARTIAL" if index.partial else ""
        lines.append(
            f"- {index.name}: {kind}{scope} columns={list(index.columns)} "
            f"origin={index.origin}"
        )
    return "\n".join(lines)


def _format_rows(rows: tuple[dict[str, Any], ...]) -> list[str]:
    if not rows:
        return ["    (none)"]
    return [f"    {dict(row)}" for row in rows]


def render_full_report(evidence: list[IndexEvidence]) -> str:
    """Human-readable evidence report an auditor can re-check independently."""
    out: list[str] = []
    for item in evidence:
        out.append("=" * 72)
        out.append(f"INDEX {item.name}  on table {item.table}")
        out.append("-" * 72)
        out.append(f"CREATE statement (sqlite_master): {item.create_sql}")
        out.append(
            "PRAGMA index_list: "
            f"unique={int(item.unique)} origin={item.origin} "
            f"partial={int(item.partial)}"
        )
        out.append("Participating key entries (PRAGMA index_xinfo + parsed SQL):")
        for part in item.key_parts:
            kind = "expression" if part.is_expression else "column"
            direction = " DESC" if part.descending else ""
            refs = (
                f" reads columns {list(part.referenced_columns)}"
                if part.is_expression
                else ""
            )
            out.append(
                f"  #{part.seqno} [{kind}] {part.expression}{direction} "
                f"collation={part.collation}{refs}"
            )
        attached = sorted(set(item.referenced_columns) - set(item.key_columns))
        out.append(f"Plain key columns: {list(item.key_columns)}")
        out.append(
            "Attached fields feeding expressions but not themselves key "
            f"columns: {attached}"
        )
        if item.partial:
            out.append(f"Partial-index WHERE clause: {item.where_clause}")
            out.append(
                f"Rows in scope: {item.in_scope_count}; outside scope: "
                f"{item.out_of_scope_count}"
            )
            out.append("Sample in-scope rows:")
            out.extend(_format_rows(item.in_scope_rows))
            out.append("Sample out-of-scope rows (need other evidence):")
            out.extend(_format_rows(item.out_of_scope_rows))
        else:
            out.append("Scope: whole table (no WHERE clause); every row is constrained.")
        out.append(
            "Enforcement probes (each rolled back; result observed, not guessed):"
        )
        for probe in item.probes:
            verdict = "REJECTED (IntegrityError)" if probe.rejected else "ALLOWED"
            out.append(f"  [{probe.label}] -> {verdict}")
            out.append(f"    source row pk={probe.source_row_pk}")
            out.append(f"    sql: {probe.sql}")
            if probe.parameters:
                out.append(f"    bound parameters: {list(probe.parameters)}")
            if probe.error:
                out.append(f"    error: {probe.error}")
    return "\n".join(out)


SAMPLE_SCHEMA = """
CREATE TABLE case_records (
    id INTEGER PRIMARY KEY,
    biz_no TEXT NOT NULL,
    tax_id TEXT,
    region TEXT,
    status TEXT,
    party_name TEXT
);
CREATE UNIQUE INDEX u_biz_no_active
    ON case_records(biz_no)
    WHERE status = 'active';
CREATE UNIQUE INDEX u_expr_tax_region
    ON case_records(lower(tax_id), region);
CREATE INDEX idx_status ON case_records(status);
"""

SAMPLE_ROWS = [
    # Two rows share biz_no B-001, but only the active one is in partial scope.
    (1, "B-001", "TA-100", "CN-SH", "active", "Alpha Trading"),
    (2, "B-001", "TA-200", "CN-BJ", "closed", "Alpha Trading (closed branch)"),
    # Same lower(tax_id) as row 1 but a different region: distinct expression key.
    (3, "B-002", "ta-100", "CN-BJ", "active", "Beta Goods"),
    (4, "B-003", None, "CN-GD", "active", "Gamma Ltd (no tax id)"),
    (5, "B-004", "TA-900", "CN-SH", "void", "Delta (voided, outside partial scope)"),
]

_SAMPLE_COLUMNS = ("id", "biz_no", "tax_id", "region", "status", "party_name")


def build_sample_database(db: Database) -> Database:
    """Create a legal, normal database with one partial and one expression
    unique index plus ordinary sample rows, used for demonstration and tests."""
    db.executescript(SAMPLE_SCHEMA)
    db.table("case_records").insert_all(
        [dict(zip(_SAMPLE_COLUMNS, row)) for row in SAMPLE_ROWS]
    )
    return db


__all__ = [
    "DuplicateProbe",
    "IndexEvidence",
    "UniqueKeyPart",
    "build_sample_database",
    "collect_index_evidence",
    "parse_create_index",
    "render_brief",
    "render_full_report",
]
