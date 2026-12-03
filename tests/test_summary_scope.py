"""
Audience-scoped SQLite summaries.

The statistics and the table viewers must apply the same data-scope check:
a summary totals only the tables (and reports only the columns) the final
audience is allowed to view, while reusing the shared per-database
table-count cache without leaking any number from a restricted table into a
public total. Building a summary never writes to the database.
"""

import os
import sqlite3

import pytest_asyncio

from datasette import hookimpl
from datasette.app import Datasette
from datasette.permissions import PermissionSQL
from datasette.resources import TableResource
from datasette.summary import (
    SOURCE_CACHE,
    SOURCE_LIVE,
    build_summary,
    visible_table_resources,
)

ADMIN = {"id": "admin", "role": "admin"}
PARTNER = {"id": "partner", "role": "partner"}
PUBLIC = None


class AdminOnlySecret:
    """Everything is public except data.secret, which needs the admin role."""

    @hookimpl
    def permission_resources_sql(self, datasette, actor, action):
        if action != "view-table":
            return None
        if actor and actor.get("role") == "admin":
            return None
        return PermissionSQL(
            sql=(
                "SELECT 'data' AS parent, 'secret' AS child, 0 AS allow, "
                "'admin only' AS reason"
            )
        )


def _register(ds):
    plugin = AdminOnlySecret()
    ds.pm.register(plugin, name="test-admin-only-secret")
    return plugin


def _build_database(path):
    con = sqlite3.connect(path)
    try:
        con.executescript(
            """
            create table public_notes (id integer primary key, label text);
            insert into public_notes values (1, 'a'), (2, 'b'), (3, 'c');
            create table secret (id integer primary key);
            insert into secret values (1), (2), (3), (4), (5);
            """
        )
    finally:
        con.close()


@pytest_asyncio.fixture
async def immutable_ds(tmp_path):
    path = tmp_path / "data.db"
    _build_database(str(path))
    ds = Datasette(immutables=[str(path)])
    plugin = _register(ds)
    await ds.invoke_startup()
    try:
        yield ds, str(path)
    finally:
        ds.pm.unregister(plugin, name="test-admin-only-secret")
        ds.close()


@pytest_asyncio.fixture
async def memory_ds():
    ds = Datasette(memory=True)
    plugin = _register(ds)
    await ds.invoke_startup()
    db = ds.add_memory_database("data")
    await db.execute_write_script(
        """
        create table public_notes (id integer primary key, label text);
        insert into public_notes values (1, 'a'), (2, 'b'), (3, 'c');
        create table secret (id integer primary key);
        insert into secret values (1), (2), (3), (4), (5);
        """
    )
    await ds._refresh_schemas()
    try:
        yield ds
    finally:
        ds.pm.unregister(plugin, name="test-admin-only-secret")
        ds.close()


async def test_full_summary_contains_every_visible_table(immutable_ds):
    ds, _ = immutable_ds
    summary = await build_summary(ds, ADMIN)

    assert {table.table for table in summary.tables} == {"public_notes", "secret"}
    assert summary.row_total == 8
    by_name = {table.table: table for table in summary.tables}
    assert by_name["public_notes"].count == 3
    assert by_name["secret"].count == 5
    assert by_name["secret"].private is True
    assert by_name["public_notes"].private is False
    # Columns are reported for tables the audience can actually open.
    assert by_name["public_notes"].columns == ["id", "label"]
    assert by_name["secret"].columns == ["id"]


async def test_summary_uses_same_scope_as_table_viewer(immutable_ds):
    ds, _ = immutable_ds
    for actor in (ADMIN, PARTNER, PUBLIC):
        scope = await visible_table_resources(ds, actor, database="data")
        scope_names = {resource.child for resource in scope}
        summary = await build_summary(ds, actor, database="data")
        summary_names = {table.table for table in summary.tables}
        assert scope_names == summary_names

    # Direct permission checks agree with the summary scope.
    assert await ds.allowed(
        action="view-table",
        resource=TableResource("data", "secret"),
        actor=PARTNER,
    ) is False
    assert await ds.allowed(
        action="view-table",
        resource=TableResource("data", "public_notes"),
        actor=PUBLIC,
    ) is True


async def test_partner_and_public_summaries_exclude_admin_table(immutable_ds):
    ds, _ = immutable_ds
    # Full summary first, as an administrator would open the page.
    admin_summary = await build_summary(ds, ADMIN)
    assert admin_summary.row_total == 8

    for actor in (PARTNER, PUBLIC):
        summary = await build_summary(ds, actor)
        assert [table.table for table in summary.tables] == ["public_notes"]
        assert summary.row_total == 3
        assert summary.table("data", "secret") is None
        database_summary = summary.databases[0]
        assert database_summary.row_total == 3


async def test_sources_record_what_each_total_used(immutable_ds):
    ds, _ = immutable_ds
    admin_summary = await build_summary(ds, ADMIN)
    assert {(s["database"], s["table"]): s["source"] for s in admin_summary.sources} == {
        ("data", "public_notes"): SOURCE_CACHE,
        ("data", "secret"): SOURCE_CACHE,
    }

    partner_summary = await build_summary(ds, PARTNER)
    assert partner_summary.sources == [
        {
            "database": "data",
            "table": "public_notes",
            "count": 3,
            "truncated": False,
            "source": SOURCE_CACHE,
            "private": False,
            "columns": ["id", "label"],
        }
    ]


async def test_public_total_reused_from_backend_cache_without_secret(immutable_ds):
    ds, _ = immutable_ds
    db = ds.get_database("data")

    # Administrator's full summary fills the shared backend count cache.
    await build_summary(ds, ADMIN)
    assert db.cached_table_counts == {"public_notes": 3, "secret": 5}

    # The public summary must reuse that cache but project only the
    # table the public audience can view.
    public_summary = await build_summary(ds, PUBLIC)
    assert public_summary.row_total == 3
    entry = public_summary.table("data", "public_notes")
    assert entry.source == SOURCE_CACHE
    assert entry.count == 3
    assert public_summary.table("data", "secret") is None


async def test_summary_is_read_only(immutable_ds):
    ds, path = immutable_ds

    def snapshot():
        stat = os.stat(path)
        return stat.st_size, stat.st_mtime_ns

    before = snapshot()
    await build_summary(ds, ADMIN)
    await build_summary(ds, PARTNER)
    await build_summary(ds, PUBLIC)
    after = snapshot()
    assert before == after
    # The underlying rows are untouched as well.
    con = sqlite3.connect(path)
    try:
        assert con.execute("select count(*) from secret").fetchone()[0] == 5
        assert con.execute("select count(*) from public_notes").fetchone()[0] == 3
    finally:
        con.close()


async def test_mutable_database_uses_live_counts(memory_ds):
    ds = memory_ds
    db = ds.get_database("data")
    assert db.cached_table_counts is None

    summary = await build_summary(ds, PUBLIC)
    entry = summary.table("data", "public_notes")
    assert entry.count == 3
    assert entry.source == SOURCE_LIVE
    assert summary.row_total == 3
    # Mutable databases never populate the immutable-style count cache.
    assert db.cached_table_counts is None


async def test_truncated_counts_are_marked(memory_ds):
    ds = memory_ds
    db = ds.get_database("data")
    db.count_limit = 2

    summary = await build_summary(ds, ADMIN)
    by_name = {table.table: table for table in summary.tables}
    assert by_name["public_notes"].count == 2
    assert by_name["public_notes"].truncated is True
    assert by_name["secret"].count == 2
    assert by_name["secret"].truncated is True


async def test_summary_endpoint_scopes_by_request_actor(immutable_ds):
    ds, _ = immutable_ds

    admin_response = await ds.client.get("/-/summary.json", actor=ADMIN)
    assert admin_response.status_code == 200
    admin_payload = admin_response.json()["summary"]
    assert admin_payload["row_total"] == 8
    assert {entry["table"] for entry in admin_payload["sources"]} == {
        "public_notes",
        "secret",
    }

    partner_response = await ds.client.get("/-/summary.json", actor=PARTNER)
    partner_payload = partner_response.json()["summary"]
    assert partner_payload["row_total"] == 3
    assert [entry["table"] for entry in partner_payload["sources"]] == [
        "public_notes"
    ]

    # The public audience reuses the cache filled by earlier requests but
    # still cannot derive any number for the admin-only table.
    public_response = await ds.client.get("/-/summary.json")
    assert public_response.status_code == 200
    public_payload = public_response.json()["summary"]
    assert public_payload["row_total"] == 3
    assert public_payload["sources"] == partner_payload["sources"]
    assert all(entry["source"] == SOURCE_CACHE for entry in public_payload["sources"])


async def test_summary_endpoint_database_filter(immutable_ds):
    ds, _ = immutable_ds
    response = await ds.client.get(
        "/-/summary.json?database=data", actor=PARTNER
    )
    payload = response.json()["summary"]
    assert [database["name"] for database in payload["databases"]] == ["data"]
    assert payload["row_total"] == 3


async def test_unavailable_count_drops_the_total_not_the_table(memory_ds):
    ds = memory_ds
    db = ds.get_database("data")

    real_execute = db.execute

    async def broken_execute(sql, *args, **kwargs):
        if "count(*)" in sql.lower():
            raise sqlite3.OperationalError("simulated count failure")
        return await real_execute(sql, *args, **kwargs)

    db.execute = broken_execute
    summary = await build_summary(ds, PUBLIC)

    entry = summary.table("data", "public_notes")
    assert entry.count is None
    assert entry.source == "unavailable"
    # The table is still listed, but the total refuses to guess at zero.
    assert summary.row_total is None


async def test_summary_aggregates_across_permission_pages():
    ds = Datasette(memory=True)
    await ds.invoke_startup()
    try:
        db = ds.add_memory_database("big")
        for index in range(1005):
            await db.execute_write(f"create table t_{index:04d} (id integer)")
        await ds._refresh_schemas()

        resources = await visible_table_resources(ds, None, database="big")
        assert len(resources) == 1005

        summary = await build_summary(ds, None, database="big")
        assert len(summary.tables) == 1005
        assert summary.row_total == 0
    finally:
        ds.close()


class ThreeTierPolicy:
    """open_t is public, partner_only needs the partner role, admin_only admin."""

    @hookimpl
    def permission_resources_sql(self, datasette, actor, action):
        if action != "view-table":
            return None
        role = (actor or {}).get("role")
        if role == "admin":
            return None
        if role == "partner":
            return PermissionSQL(
                sql=(
                    "SELECT 'data' AS parent, 'admin_only' AS child, 0 AS allow, "
                    "'admin only' AS reason"
                )
            )
        return PermissionSQL(
            sql=(
                "SELECT 'data' AS parent, 'partner_only' AS child, 0 AS allow, "
                "'partner only' AS reason "
                "UNION ALL "
                "SELECT 'data' AS parent, 'admin_only' AS child, 0 AS allow, "
                "'admin only' AS reason"
            )
        )


async def test_partial_detail_audience_gets_its_own_total():
    ds = Datasette(memory=True)
    plugin = ThreeTierPolicy()
    ds.pm.register(plugin, name="three-tier")
    await ds.invoke_startup()
    try:
        db = ds.add_memory_database("data")
        await db.execute_write_script(
            """
            create table open_t (id integer);
            insert into open_t values (1), (2);
            create table partner_only (id integer);
            insert into partner_only values (1), (2), (3);
            create table admin_only (id integer);
            insert into admin_only values (1), (2), (3), (4), (5);
            """
        )
        await ds._refresh_schemas()

        admin_summary = await build_summary(ds, ADMIN)
        assert admin_summary.row_total == 10
        assert {t.table for t in admin_summary.tables} == {
            "open_t",
            "partner_only",
            "admin_only",
        }

        partner_summary = await build_summary(ds, PARTNER)
        assert partner_summary.row_total == 5
        assert {t.table for t in partner_summary.tables} == {
            "open_t",
            "partner_only",
        }

        public_summary = await build_summary(ds, PUBLIC)
        assert public_summary.row_total == 2
        assert {t.table for t in public_summary.tables} == {"open_t"}
    finally:
        ds.pm.unregister(plugin, name="three-tier")
        ds.close()
