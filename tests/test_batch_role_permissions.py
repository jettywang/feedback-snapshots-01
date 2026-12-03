"""
Regression tests for batch role permission checks.

The application adds two role permissions: "read-detail" and "export".
These tests keep a set of real calls covering:

- the same table name stored in two databases, with independent rules
- a derived table generated from a source table, which must follow that
  source table's real parent database and permission
- explicit role grants, explicit child denies and Datasette's defaults
- batch checks compared against isolated single-action checks
- request order, including a shared request cache, so an earlier action's
  grant cannot change a later action's verdict

Expected values are derived independently from the business allowlist in
ROLE_GRANTS and DENIES, not copied from the API under test.
"""

import pytest
import pytest_asyncio

from datasette import hookimpl
from datasette.app import Datasette
from datasette.permissions import Action, PermissionSQL, _permission_check_cache
from datasette.resources import TableResource

READ_DETAIL = "read-detail"
EXPORT = "export"

TABLES = ("records", "records_fts", "records_nested_fts")
DATABASES = ("alpha", "beta")

# Business rules: which roles are granted which actions. "global" grants
# apply to every database; "parents" grants apply only to the named parent.
ROLE_GRANTS = {
    "reader": {"global": {READ_DETAIL}, "parents": {}},
    "exporter": {"global": {EXPORT}, "parents": {}},
    "both": {"global": {READ_DETAIL, EXPORT}, "parents": {}},
    "operator": {
        "global": set(),
        "parents": {"alpha": {READ_DETAIL}, "beta": {EXPORT}},
    },
    "plain": {"global": set(), "parents": {}},
}

# Exact (actor id, action, database, table) denials. A child deny beats a
# global allow, and a view-table deny on a source table also denies the
# derived table that reads from it.
DENIES = {
    ("reader", READ_DETAIL, "beta", "records"),
    ("reader", READ_DETAIL, "beta", "records_fts"),
    ("exporter", EXPORT, "beta", "records_fts"),
    ("exporter", "view-table", "alpha", "records"),
    ("both", "view-table", "alpha", "records"),
}

ACTORS = [
    {"id": "reader", "roles": ["reader"]},
    {"id": "exporter", "roles": ["exporter"]},
    {"id": "both", "roles": ["reader", "exporter"]},
    {"id": "operator", "roles": ["operator"]},
    {"id": "plain", "roles": []},
    None,
]


def expected(actor, action, database, table):
    """Derive the business expected verdict, independently of Datasette."""
    actor_id = actor["id"] if actor else None

    if action == "view-table":
        # A table generated from a source table is only as visible as that
        # source table in the same database. A source that is itself derived
        # is denied.
        if table == "records_nested_fts":
            return False
        if table == "records_fts":
            return expected(actor, "view-table", database, "records")
        return (actor_id, "view-table", database, table) not in DENIES

    if action not in (READ_DETAIL, EXPORT):
        return False

    grants = ROLE_GRANTS.get(actor_id)
    if grants is None:
        return False
    granted = action in grants["global"] or action in grants["parents"].get(
        database, set()
    )
    if not granted:
        return False
    if (actor_id, action, database, table) in DENIES:
        return False
    # Both actions also require the real table, or its immediate source.
    return expected(actor, "view-table", database, table)


def expected_for(actor, resource, actions):
    return {
        action: expected(actor, action, resource.parent, resource.child)
        for action in actions
    }


class RolePermissionPlugin:
    @hookimpl
    def register_actions(self, datasette):
        return [
            Action(
                name=READ_DETAIL,
                description="Read table detail",
                resource_class=TableResource,
                also_requires="view-table",
            ),
            Action(
                name=EXPORT,
                description="Export table data",
                resource_class=TableResource,
                also_requires="view-table",
            ),
        ]

    @hookimpl
    def permission_resources_sql(self, datasette, actor, action):
        actor_id = actor.get("id") if actor else None
        rules = []

        grants = ROLE_GRANTS.get(actor_id) or {}
        if action in (grants.get("global") or set()):
            rules.append(PermissionSQL.allow(f"{actor_id} has {action}"))
        for database, database_grants in (grants.get("parents") or {}).items():
            if action in database_grants:
                rules.append(
                    PermissionSQL(
                        sql=(
                            "SELECT :parent AS parent, NULL AS child, "
                            "1 AS allow, :reason AS reason"
                        ),
                        params={
                            "parent": database,
                            "reason": f"{actor_id} has {action} on {database}",
                        },
                    )
                )

        for deny_actor, deny_action, database, table in DENIES:
            if deny_actor == actor_id and deny_action == action:
                rules.append(
                    PermissionSQL(
                        sql=(
                            "SELECT :parent AS parent, :child AS child, "
                            "0 AS allow, :reason AS reason"
                        ),
                        params={
                            "parent": database,
                            "child": table,
                            "reason": f"{actor_id} denied {action} on "
                            f"{database}/{table}",
                        },
                    )
                )

        return rules


@pytest_asyncio.fixture
async def role_ds():
    ds = Datasette(memory=True)
    ds.pm.register(RolePermissionPlugin(), name="batch-role-permissions")
    await ds.invoke_startup()
    try:
        for database in DATABASES:
            db = ds.add_memory_database(database, name=database)
            await db.execute_write(
                "CREATE TABLE records (id INTEGER PRIMARY KEY, body TEXT)"
            )
            await db.execute_write(
                "CREATE VIRTUAL TABLE records_fts USING fts5("
                "body, content='records', content_rowid='id')"
            )
            await db.execute_write(
                "CREATE VIRTUAL TABLE records_nested_fts USING fts5("
                "body, content='records_fts')"
            )
        await ds._refresh_schemas()
        yield ds
    finally:
        ds.pm.unregister(name="batch-role-permissions")
        ds.close()


async def isolated_single(ds, action, resource, actor):
    """Run a single check with a fresh request cache."""
    token = _permission_check_cache.set({})
    try:
        return await ds.allowed(action=action, resource=resource, actor=actor)
    finally:
        _permission_check_cache.reset(token)


@pytest.mark.parametrize("action_order", ([READ_DETAIL, EXPORT], [EXPORT, READ_DETAIL]))
async def test_batch_matches_independent_expected_for_each_action(
    role_ds, action_order
):
    """Batch results equal business expectations and isolated single calls."""
    for actor in ACTORS:
        for database in DATABASES:
            for table in TABLES:
                resource = TableResource(database, table)
                expected_verdicts = expected_for(actor, resource, action_order)
                batch = await role_ds.allowed_many(
                    actions=action_order, resource=resource, actor=actor
                )
                assert (
                    batch == expected_verdicts
                ), f"batch mismatch for {actor} {resource} {action_order}"
                for action in action_order:
                    assert (
                        await isolated_single(role_ds, action, resource, actor)
                        == expected_verdicts[action]
                    ), f"single mismatch for {actor} {resource} {action}"


async def test_same_named_tables_in_two_databases_use_their_own_parent(role_ds):
    """alpha/records and beta/records keep independent role grants."""
    resource_alpha = TableResource("alpha", "records")
    resource_beta = TableResource("beta", "records")

    for actor in ACTORS:
        batch_alpha = await role_ds.allowed_many(
            actions=[READ_DETAIL, EXPORT],
            resource=resource_alpha,
            actor=actor,
        )
        batch_beta = await role_ds.allowed_many(
            actions=[READ_DETAIL, EXPORT],
            resource=resource_beta,
            actor=actor,
        )
        assert batch_alpha == expected_for(actor, resource_alpha, [READ_DETAIL, EXPORT])
        assert batch_beta == expected_for(actor, resource_beta, [READ_DETAIL, EXPORT])

    # The operator's grants are database-scoped, so read-detail on alpha
    # must not appear on the same-named table in beta, and export is the
    # mirror image.
    operator_alpha = await role_ds.allowed_many(
        actions=[READ_DETAIL, EXPORT],
        resource=resource_alpha,
        actor={"id": "operator"},
    )
    operator_beta = await role_ds.allowed_many(
        actions=[READ_DETAIL, EXPORT],
        resource=resource_beta,
        actor={"id": "operator"},
    )
    assert operator_alpha == {READ_DETAIL: True, EXPORT: False}
    assert operator_beta == {READ_DETAIL: False, EXPORT: True}


async def test_derived_table_follows_its_real_source_in_the_same_database(role_ds):
    """Derived records inherit the source table's parent database and rules."""
    for actor in ACTORS:
        for database in DATABASES:
            source = TableResource(database, "records")
            derived = TableResource(database, "records_fts")
            nested = TableResource(database, "records_nested_fts")

            source_verdicts = await role_ds.allowed_many(
                actions=[READ_DETAIL, EXPORT, "view-table"],
                resource=source,
                actor=actor,
            )
            derived_verdicts = await role_ds.allowed_many(
                actions=[READ_DETAIL, EXPORT, "view-table"],
                resource=derived,
                actor=actor,
            )
            nested_verdicts = await role_ds.allowed_many(
                actions=[READ_DETAIL, EXPORT, "view-table"],
                resource=nested,
                actor=actor,
            )

            assert source_verdicts == expected_for(
                actor, source, [READ_DETAIL, EXPORT, "view-table"]
            )
            assert derived_verdicts == expected_for(
                actor, derived, [READ_DETAIL, EXPORT, "view-table"]
            )
            assert nested_verdicts == expected_for(
                actor, nested, [READ_DETAIL, EXPORT, "view-table"]
            )

            # Let a batch grant the source first. That grant only applies to
            # the source in its own database, so the derived table must still
            # follow its own source verdict rather than the cached sibling.
            token = _permission_check_cache.set({})
            try:
                await role_ds.allowed_many(
                    actions=[READ_DETAIL, EXPORT, "view-table"],
                    resource=source,
                    actor=actor,
                )
                after_source_grant = await role_ds.allowed_many(
                    actions=[READ_DETAIL, EXPORT, "view-table"],
                    resource=derived,
                    actor=actor,
                )
            finally:
                _permission_check_cache.reset(token)
            assert after_source_grant == derived_verdicts


async def test_default_decision_stays_independent_of_explicit_role_grants(role_ds):
    """Plain and anonymous actors get Datasette defaults, not role grants."""
    for actor in (None, {"id": "plain", "roles": []}):
        for database in DATABASES:
            for table in TABLES:
                resource = TableResource(database, table)
                batch = await role_ds.allowed_many(
                    actions=[READ_DETAIL, EXPORT, "view-table"],
                    resource=resource,
                    actor=actor,
                )
                assert batch == expected_for(
                    actor, resource, [READ_DETAIL, EXPORT, "view-table"]
                )
                # view-table is a default-allow action for non-derived tables.
                # The two custom actions have no explicit rule and default to
                # deny, regardless of the defaults for the parent resource.
                if table == "records":
                    assert batch["view-table"] is True
                assert batch[READ_DETAIL] is False
                assert batch[EXPORT] is False


async def test_action_request_order_does_not_change_the_other_action(role_ds):
    """A prior grant in the shared request cache cannot leak across actions."""
    for actor in ACTORS:
        for database in DATABASES:
            for table in TABLES:
                resource = TableResource(database, table)
                verdicts = expected_for(
                    actor, resource, [READ_DETAIL, EXPORT, "view-table"]
                )
                for first_action, second_action in (
                    (READ_DETAIL, EXPORT),
                    (EXPORT, READ_DETAIL),
                ):
                    token = _permission_check_cache.set({})
                    try:
                        first_batch = await role_ds.allowed_many(
                            actions=[first_action],
                            resource=resource,
                            actor=actor,
                        )
                        second_batch = await role_ds.allowed_many(
                            actions=[second_action],
                            resource=resource,
                            actor=actor,
                        )
                    finally:
                        _permission_check_cache.reset(token)

                    assert first_batch == {first_action: verdicts[first_action]}
                    assert second_batch == {second_action: verdicts[second_action]}

                    # Reversing the request order must keep the same two
                    # independent observations.
                    token = _permission_check_cache.set({})
                    try:
                        reversed_first = await role_ds.allowed_many(
                            actions=[second_action],
                            resource=resource,
                            actor=actor,
                        )
                        reversed_second = await role_ds.allowed_many(
                            actions=[first_action],
                            resource=resource,
                            actor=actor,
                        )
                    finally:
                        _permission_check_cache.reset(token)
                    assert reversed_first == {second_action: verdicts[second_action]}
                    assert reversed_second == {first_action: verdicts[first_action]}


async def test_batch_uses_one_internal_query_and_reports_each_action(role_ds):
    """The real batch call resolves both actions in one internal SQL query."""
    internal_db = role_ds.get_internal_database()
    calls = []
    original_execute = internal_db.execute

    async def counting_execute(sql, params=None, **kwargs):
        result = await original_execute(sql, params, **kwargs)
        calls.append((sql, params, list(result.rows)))
        return result

    internal_db.execute = counting_execute
    try:
        token = _permission_check_cache.set({})
        try:
            results = await role_ds.allowed_many(
                actions=[READ_DETAIL, EXPORT],
                resource=TableResource("alpha", "records"),
                actor={"id": "operator"},
            )
        finally:
            _permission_check_cache.reset(token)
    finally:
        internal_db.execute = original_execute

    # The operator has read-detail on alpha but not export. view-table is a
    # default-allow action, so only export is denied.
    assert results == {READ_DETAIL: True, EXPORT: False}
    # Both actions and the also_requires dependency were resolved in one
    # internal query, and each action kept its own row.
    assert len(calls) == 1
    sql, params, rows = calls[0]
    assert "_rules AS" in sql
    by_index = {row["action_idx"]: bool(row["is_allowed"]) for row in rows}
    # The batch expands read-detail, then its view-table dependency, then
    # export. Each observed row keeps its own action's verdict.
    assert by_index == {0: True, 1: True, 2: False}


async def test_allowed_resources_agrees_with_per_resource_checks(role_ds):
    """Listing tables for the role actions agrees with per-resource checks."""
    known_tables = {(database, table) for database in DATABASES for table in TABLES}
    for action in (READ_DETAIL, EXPORT):
        for actor in ACTORS:
            token = _permission_check_cache.set({})
            try:
                page = await role_ds.allowed_resources(action, actor, limit=1000)
            finally:
                _permission_check_cache.reset(token)
            listed = {
                (resource.parent, resource.child)
                for resource in page.resources
                if (resource.parent, resource.child) in known_tables
            }
            checked = {
                (database, table)
                for database in DATABASES
                for table in TABLES
                if await isolated_single(
                    role_ds, action, TableResource(database, table), actor
                )
            }
            assert listed == checked, f"{action} {actor}: {listed} != {checked}"
