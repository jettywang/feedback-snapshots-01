"""
Tests for registered derived-table lineage and optional association receipts.

The scenario mirrors FB-20261204-WORK-58422: two local derived items use
different source permissions; one item's real registered source is changed;
saved decisions for the original relation and the current statement are
revalidated against the versioned registry.  Direct grants stay usable
independently of lineage state.
"""

import json

import pytest

from datasette import hookimpl
from datasette.app import Datasette
from datasette.derived_lineage import (
    CODE_RELATION_NOT_REGISTERED,
    CODE_SOURCE_TABLE_MISSING,
    DerivedLineageRegistry,
)
from datasette.permissions import PermissionSQL
from datasette.resources import TableResource

DB = "lineage_demo"
ONCALL = {"id": "oncall"}

# (database, table, allow, reason) rules for the on-call actor.  The global
# deny at the end makes the scenario explicitly default-deny for view-table.
ACL_RULES = [
    (DB, "src_orders", 1, "R-SRC-ORDERS: oncall may verify source src_orders"),
    (DB, "src_restricted", 0, "R-SRC-RESTRICTED-DENY: oncall may not read src_restricted"),
    (
        DB,
        "daily_revenue_rollup",
        1,
        "R-DIRECT-ROLLUP: explicit direct view-table grant on derived rollup",
    ),
    (
        DB,
        "unregistered_metrics",
        1,
        "R-DIRECT-UNREG: explicit direct grant on an unregistered derived item",
    ),
]

DDL = [
    "CREATE TABLE src_orders (id INTEGER PRIMARY KEY, day TEXT, amount INTEGER)",
    "INSERT INTO src_orders VALUES (1, '2026-12-01', 100), (2, '2026-12-02', 200)",
    "CREATE TABLE src_restricted (id INTEGER PRIMARY KEY, secret TEXT)",
    "INSERT INTO src_restricted VALUES (1, 'top-secret-settlement')",
    "CREATE TABLE daily_revenue (id INTEGER PRIMARY KEY, day TEXT, order_count INTEGER, revenue INTEGER)",
    "INSERT INTO daily_revenue VALUES (1, '2026-12-01', 1, 100), (2, '2026-12-02', 1, 200)",
    "CREATE TABLE daily_revenue_rollup (id INTEGER PRIMARY KEY, month TEXT, orders INTEGER, revenue INTEGER)",
    "INSERT INTO daily_revenue_rollup VALUES (1, '2026-12', 2, 300)",
    "CREATE TABLE ghost_metrics (id INTEGER PRIMARY KEY, value INTEGER)",
    "INSERT INTO ghost_metrics VALUES (1, 42)",
    "CREATE TABLE unregistered_metrics (id INTEGER PRIMARY KEY, value INTEGER)",
    "INSERT INTO unregistered_metrics VALUES (1, 7)",
]


class ScenarioAclPlugin:
    """Actor from a header plus the deterministic scenario ACL."""

    @hookimpl
    def actor_from_request(self, request):
        return {"id": request.headers.get("x-scenario-actor", "oncall")}

    @hookimpl
    def permission_resources_sql(self, datasette, actor, action):
        if not isinstance(actor, dict) or actor.get("id") != "oncall":
            return None
        if action != "view-table":
            # The HTTP query endpoint needs execute-sql/view-database; the
            # table receipt tests only exercise view-table semantics.
            return PermissionSQL.allow("scenario: non-table actions allowed")

        selects = []
        params = {}
        for index, (parent, child, allow, reason) in enumerate(ACL_RULES):
            selects.append(f"SELECT :p{index} AS parent, :c{index} AS child, " f":a{index} AS allow, :r{index} AS reason")
            params.update(
                {
                    f"p{index}": parent,
                    f"c{index}": child,
                    f"a{index}": allow,
                    f"r{index}": reason,
                }
            )
        selects.append("SELECT NULL AS parent, NULL AS child, 0 AS allow, " "'R-DEFAULT-DENY: no matching explicit grant'")
        return PermissionSQL(
            sql=" UNION ALL ".join(selects),
            params=params,
            source="scenario_acl",
        )


@pytest.fixture
async def scenario(tmp_path):
    ds = Datasette(memory=True, default_deny=True)
    plugin = ScenarioAclPlugin()
    ds.pm.register(plugin, name="scenario_acl_receipt_test")
    db = ds.add_memory_database(DB)
    for statement in DDL:
        await db.execute_write(statement)
    await ds.invoke_startup()
    await ds._refresh_schemas()

    registry = DerivedLineageRegistry(path=tmp_path / "lineage.db")
    ds.set_derived_lineage_registry(registry)

    # Original (phase 1) registered relationships:
    #   daily_revenue        -> src_orders      (actor allowed on source)
    #   daily_revenue_rollup -> src_restricted  (actor denied on source;
    #                                            the item has a direct grant)
    #   ghost_metrics        -> src_ghost_missing (source never created)
    registry.register_relation(
        derived=(DB, "daily_revenue"),
        source=(DB, "src_orders"),
        actor="scenario-setup",
        note="original relation: daily revenue from orders",
        at="2026-12-04T01:00:00+00:00",
    )
    rollup_v1 = registry.register_relation(
        derived=(DB, "daily_revenue_rollup"),
        source=(DB, "src_restricted"),
        actor="scenario-setup",
        note="original relation: rollup from restricted settlements",
        at="2026-12-04T01:05:00+00:00",
    )
    registry.register_relation(
        derived=(DB, "ghost_metrics"),
        source=(DB, "src_ghost_missing"),
        actor="scenario-setup",
        note="registered but source table was dropped",
        at="2026-12-04T01:10:00+00:00",
    )

    yield {
        "ds": ds,
        "db": db,
        "registry": registry,
        "rollup_v1": rollup_v1,
        "tmp_path": tmp_path,
    }

    registry.close()
    ds.pm.unregister(name="scenario_acl_receipt_test")
    ds.close()


async def test_registry_source_change_versions_and_supersedes(scenario):
    registry = scenario["registry"]
    old = scenario["rollup_v1"]

    new = registry.change_source(
        derived=(DB, "daily_revenue_rollup"),
        source=(DB, "src_orders"),
        actor="oncall-ops",
        note="re-pointed after ETL rebuild from orders",
        at="2026-12-04T02:00:00+00:00",
    )

    assert new.version == old.version + 1
    assert new.source_child == "src_orders"
    old_row = registry.get_version(old.relation_id, old.version)
    assert old_row.status == "superseded"
    assert old_row.superseded_at == "2026-12-04T02:00:00+00:00"
    assert old_row.superseded_by_version == new.version

    events = registry.events()
    assert [event["event_type"] for event in events] == [
        "registered",
        "registered",
        "registered",
        "source_changed",
    ]
    change_event = events[-1]
    assert change_event["previous_source_child"] == "src_restricted"
    assert change_event["source_child"] == "src_orders"

    # Re-registering the same source is idempotent.
    again = registry.register_relation(
        derived=(DB, "daily_revenue_rollup"),
        source=(DB, "src_orders"),
    )
    assert again.version == new.version


async def test_two_derived_items_have_different_approval_paths(scenario):
    ds = scenario["ds"]

    revenue = await ds.derived_access_receipt(
        actor=ONCALL,
        resource=TableResource(DB, "daily_revenue"),
        query_sql="SELECT day, revenue FROM daily_revenue ORDER BY day",
    )
    assert revenue["decision"]["allowed"] is True
    assert revenue["decision"]["basis"] == "inherited"
    assert revenue["direct_path"]["allowed"] is False
    assert revenue["lineage_path"]["code"] == "DERIVED_RELATION_CURRENT"
    assert revenue["lineage_path"]["inherited_allowed"] is True
    source_check = revenue["lineage_path"]["source_check"]
    assert source_check["allowed"] is True
    assert any(rule["effect"] == "allow" and "src_orders" in (rule["reason"] or "") for rule in source_check["decisive_rules"])

    rollup = await ds.derived_access_receipt(
        actor=ONCALL,
        resource=TableResource(DB, "daily_revenue_rollup"),
        query_sql="SELECT month, revenue FROM daily_revenue_rollup",
    )
    assert rollup["decision"]["allowed"] is True
    # Original registration points at the restricted source: inheritance fails,
    # but the item's own direct grant keeps the access usable.
    assert rollup["decision"]["basis"] == "direct"
    assert rollup["direct_path"]["allowed"] is True
    assert rollup["lineage_path"]["inherited_allowed"] is False
    assert rollup["lineage_path"]["source_check"]["allowed"] is False
    assert any(rule["effect"] == "deny" and "src_restricted" in (rule["reason"] or "") for rule in rollup["lineage_path"]["source_check"]["decisive_rules"])
    assert any(rule["effect"] == "allow" and "R-DIRECT-ROLLUP" in (rule["reason"] or "") for rule in rollup["direct_path"]["decisive_rules"])

    # The real permission entry point merges the registered inheritance, so
    # the inheritance-only item passes the actual table gate.
    assert await ds.allowed(action="view-table", resource=TableResource(DB, "daily_revenue"), actor=ONCALL) is True
    assert (
        await ds.allowed(
            action="view-table",
            resource=TableResource(DB, "daily_revenue_rollup"),
            actor=ONCALL,
        )
        is True
    )

    # And the actual queries return their derived rows through the real DB.
    rows = (await ds.execute(DB, "SELECT day, revenue FROM daily_revenue ORDER BY day")).rows
    assert [tuple(row) for row in rows] == [
        ("2026-12-01", 100),
        ("2026-12-02", 200),
    ]


async def test_source_change_saves_original_and_current_decisions_and_old_expires(scenario, tmp_path):
    ds = scenario["ds"]
    registry = scenario["registry"]

    original = await ds.derived_access_receipt(
        actor=ONCALL,
        resource=TableResource(DB, "daily_revenue_rollup"),
        query_sql="SELECT month, orders, revenue FROM daily_revenue_rollup",
        issued_at="2026-12-04T01:06:00+00:00",
    )
    original_path = tmp_path / "decision-original-relation.json"
    original_path.write_text(json.dumps(original, ensure_ascii=False, indent=2))

    # The ETL switches the rollup to the orders source and the registration is
    # changed to its real new source.
    await scenario["db"].execute_write("DROP TABLE daily_revenue_rollup")
    await scenario["db"].execute_write(
        "CREATE TABLE daily_revenue_rollup AS "
        "SELECT substr(day, 1, 7) AS month, SUM(order_count) AS orders, "
        "SUM(revenue) AS revenue FROM daily_revenue GROUP BY month"
    )
    changed_at = "2026-12-04T02:00:00+00:00"
    registry.change_source(
        derived=(DB, "daily_revenue_rollup"),
        source=(DB, "src_orders"),
        actor="oncall-ops",
        note="rollup rebuilt from src_orders; old inheritance decision retired",
        at=changed_at,
    )

    current = await ds.derived_access_receipt(
        actor=ONCALL,
        resource=TableResource(DB, "daily_revenue_rollup"),
        query_sql="SELECT month, orders, revenue FROM daily_revenue_rollup",
        issued_at="2026-12-04T02:05:00+00:00",
    )
    current_path = tmp_path / "decision-current-statement.json"
    current_path.write_text(json.dumps(current, ensure_ascii=False, indent=2))

    assert current["lineage_path"]["relation"]["version"] == 2
    assert current["lineage_path"]["relation"]["source"]["table"] == "src_orders"
    assert current["decision"]["basis"] == "direct+inherited"
    assert current["decision"]["allowed"] is True

    # Reload the SAVED original decision and revalidate against the live
    # registry (as a reviewer/on-call would when reopening the artifact).
    saved_original = json.loads(original_path.read_text())
    freshness = registry.verify_saved_receipt(saved_original)
    assert freshness["valid"] is False
    assert freshness["state"] == "superseded"
    assert freshness["superseded_at"] == changed_at
    assert freshness["current_version"] == 2
    assert freshness["old_source"]["table"] == "src_restricted"
    assert freshness["current_source"]["table"] == "src_orders"
    assert "expired" in freshness["message"]

    saved_current = json.loads(current_path.read_text())
    assert registry.verify_saved_receipt(saved_current)["state"] == "current"

    # The direct grant is independent of the relation version and still
    # resolves to allow after the source re-point.
    from datasette.utils.actions_sql import check_permissions_for_actions

    direct_verdict = await check_permissions_for_actions(
        datasette=ds,
        actor=ONCALL,
        actions=["view-table"],
        parent=DB,
        child="daily_revenue_rollup",
    )
    assert direct_verdict["view-table"] is True

    # The rebuilt derived table is queryable and now reflects the new source.
    rows = (await ds.execute(DB, "SELECT month, orders, revenue FROM daily_revenue_rollup")).rows
    assert [tuple(row) for row in rows] == [("2026-12", 2, 300)]


async def test_unverifiable_source_and_unregistered_relation_are_separate(scenario):
    ds = scenario["ds"]
    registry = scenario["registry"]

    ghost = await ds.derived_access_receipt(
        actor=ONCALL,
        resource=TableResource(DB, "ghost_metrics"),
        query_sql="SELECT * FROM ghost_metrics",
    )
    assert ghost["lineage_path"]["status"] == "unverifiable"
    assert ghost["lineage_path"]["code"] == CODE_SOURCE_TABLE_MISSING
    assert ghost["lineage_path"]["source_check"]["verifiable"] is False
    assert ghost["decision"]["allowed"] is False
    assert ghost["decision"]["basis"] == "none"

    # A registration pointing at an unattached database is a different
    # verification failure from a missing table in an attached database.
    registry.register_relation(
        derived=(DB, "orphan_db_item"),
        source=("other_warehouse", "some_source"),
        at="2026-12-04T01:15:00+00:00",
    )
    await scenario["db"].execute_write("CREATE TABLE orphan_db_item (id INTEGER PRIMARY KEY)")
    orphan = await ds.derived_access_receipt(
        actor=ONCALL,
        resource=TableResource(DB, "orphan_db_item"),
    )
    assert orphan["lineage_path"]["code"] == "DERIVED_SOURCE_DATABASE_MISSING"
    assert orphan["decision"]["allowed"] is False

    unregistered = await ds.derived_access_receipt(
        actor=ONCALL,
        resource=TableResource(DB, "unregistered_metrics"),
        query_sql="SELECT * FROM unregistered_metrics",
    )
    assert unregistered["lineage_path"]["status"] == "unregistered"
    assert unregistered["lineage_path"]["code"] == CODE_RELATION_NOT_REGISTERED
    assert unregistered["lineage_path"]["relation"] is None
    # The direct grant keeps a usable allow decision even with no lineage.
    assert unregistered["decision"]["allowed"] is True
    assert unregistered["decision"]["basis"] == "direct"

    # Every receipt is plain JSON serializable for artifact storage.
    json.dumps(ghost)
    json.dumps(unregistered)


async def test_receipt_endpoint_and_optional_table_query_receipt(scenario):
    ds = scenario["ds"]
    headers = {"X-Scenario-Actor": "oncall"}

    response = await ds.client.get(
        "/-/derived-receipt.json",
        params={"database": DB, "table": "daily_revenue"},
        headers=headers,
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["ok"] is True
    assert payload["receipt"]["target"] == {"database": DB, "table": "daily_revenue"}

    missing = await ds.client.get("/-/derived-receipt.json", params={"database": DB}, headers=headers)
    assert missing.status_code == 400

    # Opt-in receipt on the real table JSON query, inheritance-only item.
    response = await ds.client.get(f"/{DB}/daily_revenue.json", params={"receipt": "1"}, headers=headers)
    assert response.status_code == 200
    body = response.json()
    assert body["ok"] is True
    assert body["rows"]
    assert body["derived_receipt"]["decision"]["basis"] == "inherited"

    # Without the flag the response is unchanged (no receipt key).
    response = await ds.client.get(f"/{DB}/daily_revenue.json", headers=headers)
    assert response.status_code == 200
    assert "derived_receipt" not in response.json()

    # Direct-grant item still returns its receipt over the real table query.
    response = await ds.client.get(f"/{DB}/daily_revenue_rollup.json", params={"receipt": "1"}, headers=headers)
    assert response.status_code == 200
    assert response.json()["derived_receipt"]["decision"]["basis"] == "direct"

    # A denied target stays 403 on the table endpoint even with receipt=1;
    # the standalone receipt endpoint still explains the deny.
    denied = await ds.client.get(f"/{DB}/ghost_metrics.json", params={"receipt": "1"}, headers=headers)
    assert denied.status_code == 403
    receipt_response = await ds.client.get(
        "/-/derived-receipt.json",
        params={"database": DB, "table": "ghost_metrics"},
        headers=headers,
    )
    assert receipt_response.status_code == 200
    assert receipt_response.json()["receipt"]["decision"]["result"] == "deny"

    # Arbitrary SQL query endpoint aggregates receipts for referenced derived
    # tables when receipt=1.
    query_response = await ds.client.get(
        f"/{DB}/-/query.json",
        params={"sql": "SELECT * FROM daily_revenue_rollup", "receipt": "1"},
        headers=headers,
    )
    assert query_response.status_code == 200
    query_body = query_response.json()
    assert len(query_body["derived_receipts"]) == 1
    assert query_body["derived_receipt"]["target"]["table"] == "daily_revenue_rollup"


async def test_without_registry_the_layer_is_inert():
    ds = Datasette(memory=True, default_deny=True)
    plugin = ScenarioAclPlugin()
    ds.pm.register(plugin, name="scenario_acl_no_registry")
    db = ds.add_memory_database(DB)
    await db.execute_write("CREATE TABLE daily_revenue (id INTEGER PRIMARY KEY)")
    await ds.invoke_startup()
    await ds._refresh_schemas()
    try:
        assert ds.get_derived_lineage_registry() is None
        assert await ds._registered_lineage_inheritance(ONCALL, TableResource(DB, "daily_revenue")) is None
        # No registry merge: the scenario global deny leaves the item denied.
        assert (
            await ds.allowed(
                action="view-table",
                resource=TableResource(DB, "daily_revenue"),
                actor=ONCALL,
            )
            is False
        )
        receipt = await ds.derived_access_receipt(actor=ONCALL, resource=TableResource(DB, "daily_revenue"))
        assert receipt["lineage_path"]["status"] == "registry_not_configured"
        assert receipt["decision"]["allowed"] is False
    finally:
        ds.pm.unregister(name="scenario_acl_no_registry")
        ds.close()
