"""Audience-scoped summaries of the SQLite tables an actor can view.

Both the statistics on the homepage/database pages and the table viewers
decide what a request is allowed to see through ``allowed_resources()``.
This module keeps that decision in one place for row-count totals too: the
tables and columns that participate in a summary are exactly the
``view-table`` resources the final audience is allowed to open, so a table
that is only visible to administrators can never contribute to a public
total.

Everything here is read-only. Counts go through the database's shared
``table_counts()`` cache (immutable databases and ``--inspect`` data serve
cached numbers, mutable databases run a capped live ``COUNT(*)``), and
every entry records where its number came from, so a summary can explain
which tables and which cache entries produced each total.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field

from datasette.database import QueryInterrupted
from datasette.resources import TableResource
from datasette.utils import escape_sqlite

# Per-table time budget for the live view-count fallback, matching the
# homepage catalog counts.
COUNT_TIME_LIMIT_MS = 15

# Where a table's row count came from.
SOURCE_CACHE = "cache"
SOURCE_LIVE = "live"
SOURCE_UNAVAILABLE = "unavailable"


@dataclass
class TableSummary:
    """One table's contribution to a summary."""

    database: str
    table: str
    private: bool
    count: int | None
    truncated: bool
    source: str
    columns: list[str] = field(default_factory=list)

    @property
    def resource(self) -> TableResource:
        return TableResource(self.database, self.table)


@dataclass
class DatabaseSummary:
    """Per-database rollup, containing only tables the audience can view."""

    name: str
    private: bool
    tables: list[TableSummary] = field(default_factory=list)

    @property
    def row_total(self) -> int | None:
        return _sum_counts(self.tables)

    @property
    def sources(self) -> list[dict]:
        return [_source_entry(table) for table in self.tables]


@dataclass
class Summary:
    """The full audience-scoped summary for one actor."""

    actor: dict | None
    databases: list[DatabaseSummary] = field(default_factory=list)

    @property
    def tables(self) -> list[TableSummary]:
        return [table for database in self.databases for table in database.tables]

    @property
    def row_total(self) -> int | None:
        return _sum_counts(self.tables)

    @property
    def sources(self) -> list[dict]:
        return [_source_entry(table) for table in self.tables]

    def table(self, database: str, table: str) -> TableSummary | None:
        for entry in self.tables:
            if entry.database == database and entry.table == table:
                return entry
        return None


def _sum_counts(tables: list[TableSummary]) -> int | None:
    # A total is only reported when every participating table has a number;
    # a table whose count timed out is recorded as unavailable rather than
    # silently treated as zero.
    if any(table.count is None for table in tables):
        return None
    return sum(table.count for table in tables)


def _source_entry(table: TableSummary) -> dict:
    return {
        "database": table.database,
        "table": table.table,
        "count": table.count,
        "truncated": table.truncated,
        "source": table.source,
        "private": table.private,
        "columns": list(table.columns),
    }


async def visible_table_resources(datasette, actor, *, database: str | None = None):
    """Every view-table resource this audience may open, across all pages.

    This is the single scope check shared by the statistics code and the
    table viewers: callers get the same ordered, permission-filtered
    resources that ``allowed_resources()`` serves to the database and
    homepage pages.
    """
    page = await datasette.allowed_resources(
        "view-table",
        actor,
        parent=database,
        include_is_private=True,
        limit=1000,
    )
    resources = list(page.resources)
    async for resource in page.all():
        if resource not in resources:
            resources.append(resource)
    return resources


async def _live_count(datasette, db, table_name: str):
    """Capped, read-only COUNT(*) fallback for views and cache misses."""
    try:
        count = (
            await db.execute(
                "select count(*) from (select * from {} limit {})".format(
                    escape_sqlite(table_name), db.count_limit + 1
                ),
                custom_time_limit=datasette.capped_time_limit_ms(COUNT_TIME_LIMIT_MS),
            )
        ).rows[0][0]
    except (QueryInterrupted, sqlite3.OperationalError, sqlite3.DatabaseError):
        return None, False
    if count > db.count_limit:
        return db.count_limit, True
    return count, False


async def _hidden_table_names(datasette, database_name: str, table_names) -> set:
    if not table_names:
        return set()
    internal = datasette.get_internal_database()
    placeholders = ", ".join(f":t{i}" for i in range(len(table_names)))
    params = {"database": database_name}
    params.update({f"t{i}": name for i, name in enumerate(table_names)})
    rows = (
        await internal.execute(
            f"""
            SELECT table_name FROM catalog_tables
            WHERE database_name = :database
              AND COALESCE(hidden, 0) = 1
              AND table_name IN ({placeholders})
            """,
            params,
        )
    ).rows
    return {row["table_name"] for row in rows}


async def build_summary(datasette, actor, *, database: str | None = None) -> Summary:
    """Build the complete SQLite summary visible to one audience.

    Only tables the actor's ``view-table`` permission rules allow are read,
    and only their columns are listed. The database is not modified: counts
    come from the shared table-count cache or read-only ``COUNT(*)``
    queries run inside ``table_counts()``.
    """
    resources = await visible_table_resources(datasette, actor, database=database)

    grouped: dict[str, list] = {}
    for resource in resources:
        grouped.setdefault(resource.parent, []).append(resource)

    summaries: list[DatabaseSummary] = []
    for database_name in [name for name in datasette.databases if name in grouped]:
        db = datasette.databases[database_name]
        allowed = grouped[database_name]
        hidden = await _hidden_table_names(
            datasette, database_name, [resource.child for resource in allowed]
        )

        # One shared, audience-independent count cache per database. The
        # audience's scope decides which entries are read out of it, so a
        # later public request reuses counts computed for an administrator
        # but only ever sees entries for tables it is allowed to view.
        cached_before = db.cached_table_counts if not db.is_mutable else None
        all_counts = await db.table_counts(100)
        cached_after = db.cached_table_counts if not db.is_mutable else None

        table_summaries: list[TableSummary] = []
        for resource in allowed:
            table_name = resource.child
            if table_name in hidden:
                # FTS shadow tables and other hidden internals are not
                # listed by the viewers, so they do not join the totals.
                continue
            count = all_counts.get(table_name)
            if count is not None and (
                cached_before is not None
                or (cached_after is not None and table_name in cached_after)
            ):
                # Served from the shared cache, either one that existed
                # before this summary or the immutable-database cache that
                # table_counts() fills on its first call.
                source = SOURCE_CACHE
                truncated = False
            elif count is not None:
                # A physical table counted live by table_counts().
                source = SOURCE_LIVE
                truncated = count == db.count_limit + 1
                if truncated:
                    count = db.count_limit
            else:
                # table_counts() only covers physical tables, so views (and
                # any count that timed out) get a direct read-only fallback.
                count, truncated = await _live_count(datasette, db, table_name)
                source = SOURCE_LIVE if count is not None else SOURCE_UNAVAILABLE
            try:
                columns = await db.table_columns(table_name)
            except sqlite3.DatabaseError:
                columns = []
            table_summaries.append(
                TableSummary(
                    database=database_name,
                    table=table_name,
                    private=bool(resource.private),
                    count=count,
                    truncated=truncated,
                    source=source,
                    columns=columns,
                )
            )

        database_private = bool(table_summaries) and all(
            table.private for table in table_summaries
        )
        summaries.append(
            DatabaseSummary(
                name=database_name,
                private=database_private,
                tables=table_summaries,
            )
        )

    return Summary(actor=actor, databases=summaries)


def summary_as_dict(summary: Summary) -> dict:
    """JSON-serializable form, including the source of every count."""
    return {
        "actor": summary.actor,
        "row_total": summary.row_total,
        "sources": summary.sources,
        "databases": [
            {
                "name": database.name,
                "private": database.private,
                "row_total": database.row_total,
                "tables": [_source_entry(table) for table in database.tables],
            }
            for database in summary.databases
        ],
    }
