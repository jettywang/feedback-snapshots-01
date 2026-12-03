#!/usr/bin/env python3
"""
FB-20261204-WORK-58422 acceptance scenario.

Two local Datasette-derived items sit on the same local SQLite database with
different source permissions for the on-call actor:

  * daily_revenue        <- registered source src_orders     (oncall ALLOWED)
                           no direct grant -> approval by current-source
                           inheritance (receipt basis "inherited").
  * daily_revenue_rollup <- original registered source src_restricted
                           (oncall DENIED), but the item itself has an explicit
                           direct view-table grant -> approval by direct
                           permission (basis "direct").

The script then performs the required source change for the second item:
the rollup is rebuilt from src_orders and the versioned registry re-points
its real registered source to src_orders (relation v1 -> v2).  It re-queries
the actual statements through the real Datasette entry points and saves:

  * decisions/01-original/...   decisions made under the original relation,
  * decisions/02-current/...    decisions for the current statement/relation,
  * decisions/03-verification/  revalidation of the SAVED old decisions against
                                the live registry (old inheritance decision is
                                superseded at the source-change timestamp),
  * http/                       real ASGI HTTP responses carrying receipts,
  * lineage/                    the file-backed registry + exported history,
  * SUMMARY.md / FINDINGS.md    the on-call narrative and direct-grant rules.

Run:  .venv/bin/python scripts/derived_source_receipt_scenario.py
Optional: DERIVED_RECEIPT_EVIDENCE=/path/to/dir
"""

from __future__ import annotations

import asyncio
import json
import os
import sqlite3
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from datasette import hookimpl
from datasette.resources import TableResource

REPO_ROOT = Path(__file__).resolve().parents[1]
EVIDENCE_ROOT = Path(
    os.environ.get(
        "DERIVED_RECEIPT_EVIDENCE",
        str(REPO_ROOT / "evidence" / "FB-20261204-WORK-58422"),
    )
)

ACTOR_ID = "oncall"
ACTOR = {"id": ACTOR_ID}
SCENARIO_ID = "FB-20261204-WORK-58422"

DB_FILE = EVIDENCE_ROOT / "data" / "lineage_demo.db"
REGISTRY_FILE = EVIDENCE_ROOT / "lineage" / "derived_lineage.db"

DIRS = {
    "data": EVIDENCE_ROOT / "data",
    "lineage": EVIDENCE_ROOT / "lineage",
    "original": EVIDENCE_ROOT / "decisions" / "01-original",
    "current": EVIDENCE_ROOT / "decisions" / "02-current",
    "verification": EVIDENCE_ROOT / "decisions" / "03-verification",
    "http": EVIDENCE_ROOT / "http",
}

# --- Scenario identity -------------------------------------------------------

ITEM_A = "daily_revenue"  # inheritance-only item
SOURCE_A = "src_orders"  # source the on-call may verify
ITEM_B = "daily_revenue_rollup"  # direct-grant item, source is re-pointed
SOURCE_B_OLD = "src_restricted"  # original source: oncall denied
SOURCE_B_NEW = "src_orders"  # new registered source after the ETL switch
ITEM_GHOST = "ghost_metrics"  # registered, source table missing
SOURCE_GHOST = "src_ghost_missing"
ITEM_UNREG = "unregistered_metrics"  # no registration, but direct grant

SQL_A = "SELECT day, order_count, revenue FROM daily_revenue " "ORDER BY day"
SQL_B_ORIGINAL = "SELECT month, settlements, settled_total FROM daily_revenue_rollup " "ORDER BY month"
SQL_B_CURRENT = "SELECT month, orders, revenue FROM daily_revenue_rollup ORDER BY month"
SQL_GHOST = "SELECT id, value FROM ghost_metrics ORDER BY id"
SQL_UNREG = "SELECT id, value FROM unregistered_metrics ORDER BY id"


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2, default=str))


def rel(path: Path) -> str:
    try:
        return str(path.relative_to(REPO_ROOT))
    except ValueError:
        return str(path)


# --- Local database with genuinely derived tables ---------------------------


def build_local_database() -> None:
    for directory in DIRS.values():
        directory.mkdir(parents=True, exist_ok=True)
    if DB_FILE.exists():
        DB_FILE.unlink()
    for suffix in ("-wal", "-shm"):
        sidecar = DB_FILE.with_name(DB_FILE.name + suffix)
        if sidecar.exists():
            sidecar.unlink()

    conn = sqlite3.connect(str(DB_FILE))
    try:
        conn.executescript(
            """
            CREATE TABLE src_orders (
                id INTEGER PRIMARY KEY,
                order_no TEXT NOT NULL,
                day TEXT NOT NULL,
                amount INTEGER NOT NULL
            );
            INSERT INTO src_orders (id, order_no, day, amount) VALUES
                (1, 'ORD-1001', '2026-12-01', 100),
                (2, 'ORD-1002', '2026-12-01', 50),
                (3, 'ORD-1003', '2026-12-02', 200);

            CREATE TABLE src_restricted (
                id INTEGER PRIMARY KEY,
                settlement_ref TEXT NOT NULL,
                day TEXT NOT NULL,
                amount INTEGER NOT NULL,
                note TEXT NOT NULL
            );
            INSERT INTO src_restricted (id, settlement_ref, day, amount, note) VALUES
                (1, 'STL-9001', '2026-11-30', 700, 'restricted settlement batch'),
                (2, 'STL-9002', '2026-12-01', 300, 'restricted settlement batch');

            -- Derived item A: daily revenue aggregation of the approved source.
            CREATE TABLE daily_revenue AS
            SELECT day,
                   COUNT(*) AS order_count,
                   SUM(amount) AS revenue
              FROM src_orders
             GROUP BY day;

            -- Derived item B, phase 1: monthly rollup of the RESTRICTED source.
            CREATE TABLE daily_revenue_rollup AS
            SELECT substr(day, 1, 7) AS month,
                   COUNT(*) AS settlements,
                   SUM(amount) AS settled_total
              FROM src_restricted
             GROUP BY substr(day, 1, 7);

            -- Edge item: registered to a source that will not exist.
            CREATE TABLE ghost_metrics (
                id INTEGER PRIMARY KEY,
                value INTEGER NOT NULL
            );
            INSERT INTO ghost_metrics (id, value) VALUES (1, 42), (2, 43);

            -- Edge item: a real derived-looking table with NO registration.
            CREATE TABLE unregistered_metrics (
                id INTEGER PRIMARY KEY,
                value INTEGER NOT NULL
            );
            INSERT INTO unregistered_metrics (id, value) VALUES (1, 7);
            """
        )
        conn.commit()
    finally:
        conn.close()


# --- Datasette ACL plugin (real permission_resources_sql rules) --------------


class ScenarioAclPlugin:
    """Deterministic RBAC rules for the on-call actor + header actor."""

    def __init__(self, database_name: str):
        self.database_name = database_name

    @hookimpl
    def actor_from_request(self, request):
        return {"id": request.headers.get("x-scenario-actor", ACTOR_ID)}

    @hookimpl
    def permission_resources_sql(self, datasette, actor, action):
        from datasette.permissions import PermissionSQL

        if not isinstance(actor, dict) or actor.get("id") != ACTOR_ID:
            return None
        if action != "view-table":
            # The HTTP query endpoint also needs execute-sql/view-database;
            # the scenario's authorization story is about view-table.
            return PermissionSQL.allow(f"R-NON-TABLE: {ACTOR_ID} may use non-table actions in the scenario")

        db = self.database_name
        rules = [
            (db, SOURCE_A, 1, "R-SRC-ORDERS-ALLOW: oncall may verify the approved source table " f"{db}/{SOURCE_A}"),
            (db, SOURCE_B_OLD, 0, "R-SRC-RESTRICTED-DENY: oncall has no view permission on the " f"original restricted source {db}/{SOURCE_B_OLD}"),
            (db, ITEM_B, 1, f"R-DIRECT-ROLLUP-ALLOW: derived item {db}/{ITEM_B} holds an " "explicit direct view-table grant for oncall"),
            (db, ITEM_UNREG, 1, f"R-DIRECT-UNREG-ALLOW: unregistered derived item {db}/{ITEM_UNREG} " "holds an explicit direct view-table grant for oncall"),
        ]
        selects: list[str] = []
        params: dict[str, Any] = {}
        for index, (parent, child, allow, reason) in enumerate(rules):
            selects.append(f"SELECT :p{index} AS parent, :c{index} AS child, " f":a{index} AS allow, :r{index} AS reason")
            params.update(
                {
                    f"p{index}": parent,
                    f"c{index}": child,
                    f"a{index}": allow,
                    f"r{index}": reason,
                }
            )
        # Explicit fallback deny so the scenario is a closed RBAC world.
        selects.append("SELECT NULL AS parent, NULL AS child, 0 AS allow, " "'R-DEFAULT-DENY: no explicit view-table grant for this resource' AS reason")
        return PermissionSQL(
            sql=" UNION ALL ".join(selects),
            params=params,
            source="scenario_acl_58422",
        )


# --- Helpers -----------------------------------------------------------------


async def run_statement(ds, db_name: str, sql: str) -> dict[str, Any]:
    result = await ds.execute(db_name, sql)
    columns = list(result.columns.names)
    rows = [dict(zip(columns, row)) for row in result.rows]
    return {"sql": sql, "columns": columns, "row_count": len(rows), "rows": rows}


async def build_and_save_decision(
    ds,
    registry,
    *,
    phase: str,
    label: str,
    table: str,
    sql: str,
    artifact_path: Path,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    execution = await run_statement(ds, ds_databases_name(ds), sql)
    receipt = await ds.derived_access_receipt(
        actor=ACTOR,
        resource=TableResource(ds_databases_name(ds), table),
        query_sql=sql,
        registry=registry,
    )
    gate = await ds.allowed(
        action="view-table",
        resource=TableResource(ds_databases_name(ds), table),
        actor=ACTOR,
    )
    artifact = {
        "artifact": "datasette-derived-access-decision",
        "scenario_id": SCENARIO_ID,
        "phase": phase,
        "label": label,
        "saved_at": now_iso(),
        "actor": ACTOR,
        "gate_allows_via_real_permission_entry": bool(gate),
        "gate_matches_receipt_decision": bool(gate) == receipt["decision"]["allowed"],
        "receipt": receipt,
        "query_execution": execution,
        **(extra or {}),
    }
    write_json(artifact_path, artifact)
    return artifact


def ds_databases_name(ds) -> str:
    return getattr(ds, "_scenario_db_name")


async def save_http_response(path: Path, response: Any, *, note: str) -> dict:
    try:
        body = response.json()
    except Exception:  # noqa: BLE001
        body = {"raw_text": response.text[:2000]}
    payload = {
        "saved_at": now_iso(),
        "note": note,
        "status_code": response.status_code,
        "http_response": body,
    }
    write_json(path, payload)
    return payload


# --- Main scenario ------------------------------------------------------------


async def main() -> int:
    for directory in DIRS.values():
        directory.mkdir(parents=True, exist_ok=True)
    if REGISTRY_FILE.exists():
        REGISTRY_FILE.unlink()

    checks: list[dict[str, Any]] = []

    def check(name: str, condition: bool, detail: str = "") -> None:
        checks.append({"name": name, "ok": bool(condition), "detail": detail})
        print(f"[{'PASS' if condition else 'FAIL'}] {name} {detail}")

    print(f"Evidence directory: {EVIDENCE_ROOT}")
    build_local_database()
    print(f"Local database built: {DB_FILE}")

    from datasette.app import Datasette
    from datasette.derived_lineage import DerivedLineageRegistry
    from datasette.utils.actions_sql import check_permissions_for_actions

    ds = Datasette(files=[str(DB_FILE)], default_deny=True)
    db_name = next(name for name, database in ds.databases.items() if getattr(database, "path", None) and Path(database.path).resolve() == DB_FILE.resolve())
    ds._scenario_db_name = db_name
    plugin = ScenarioAclPlugin(db_name)
    ds.pm.register(plugin, name="scenario_acl_58422")
    await ds.invoke_startup()
    await ds._refresh_schemas()

    registry = DerivedLineageRegistry(path=REGISTRY_FILE)
    ds.set_derived_lineage_registry(registry)

    headers = {"X-Scenario-Actor": ACTOR_ID}
    started_at = now_iso()
    try:
        # ---- Phase 1: original registered relationships -------------------
        registry.register_relation(
            derived=(db_name, ITEM_A),
            source=(db_name, SOURCE_A),
            actor=ACTOR_ID,
            note="Original registration: daily_revenue derives from src_orders",
        )
        rollup_v1 = registry.register_relation(
            derived=(db_name, ITEM_B),
            source=(db_name, SOURCE_B_OLD),
            actor=ACTOR_ID,
            note="Original registration: rollup derives from restricted src_restricted",
        )
        registry.register_relation(
            derived=(db_name, ITEM_GHOST),
            source=(db_name, SOURCE_GHOST),
            actor=ACTOR_ID,
            note="Registered source table was never created / later removed",
        )
        # ITEM_UNREG intentionally has no registry row.

        a_orig = await build_and_save_decision(
            ds,
            registry,
            phase="01-original-relation",
            label="A: daily_revenue under original relation -> src_orders",
            table=ITEM_A,
            sql=SQL_A,
            artifact_path=DIRS["original"] / "decision-daily_revenue-original.json",
        )
        b_orig = await build_and_save_decision(
            ds,
            registry,
            phase="01-original-relation",
            label="B: daily_revenue_rollup under ORIGINAL relation -> src_restricted",
            table=ITEM_B,
            sql=SQL_B_ORIGINAL,
            artifact_path=DIRS["original"] / "decision-daily_revenue_rollup-original-relation-v1.json",
        )
        ghost_orig = await build_and_save_decision(
            ds,
            registry,
            phase="01-original-relation",
            label="Edge: ghost_metrics registered to a missing source",
            table=ITEM_GHOST,
            sql=SQL_GHOST,
            artifact_path=DIRS["original"] / "decision-ghost_metrics-source-unverifiable.json",
        )
        unreg_orig = await build_and_save_decision(
            ds,
            registry,
            phase="01-original-relation",
            label="Edge: unregistered_metrics with a direct grant",
            table=ITEM_UNREG,
            sql=SQL_UNREG,
            artifact_path=DIRS["original"] / "decision-unregistered_metrics-direct-only.json",
        )

        check(
            "A original: allow via inherited src_orders",
            a_orig["receipt"]["decision"]["allowed"]
            and a_orig["receipt"]["decision"]["basis"] == "inherited"
            and a_orig["receipt"]["direct_path"]["allowed"] is False
            and a_orig["receipt"]["lineage_path"]["inherited_allowed"] is True,
            f"basis={a_orig['receipt']['decision']['basis']}",
        )
        check(
            "B original v1: direct grant keeps access despite denied source",
            b_orig["receipt"]["decision"]["allowed"]
            and b_orig["receipt"]["decision"]["basis"] == "direct"
            and b_orig["receipt"]["direct_path"]["allowed"] is True
            and b_orig["receipt"]["lineage_path"]["inherited_allowed"] is False
            and b_orig["receipt"]["lineage_path"]["relation"]["version"] == 1,
            f"basis={b_orig['receipt']['decision']['basis']} version=1",
        )
        check(
            "Ghost: source unverifiable (missing table) and denied",
            ghost_orig["receipt"]["lineage_path"]["code"] == "DERIVED_SOURCE_TABLE_MISSING" and ghost_orig["receipt"]["decision"]["allowed"] is False,
            ghost_orig["receipt"]["lineage_path"]["code"],
        )
        check(
            "Unregistered: distinct code, direct grant still allows",
            unreg_orig["receipt"]["lineage_path"]["code"] == "DERIVED_RELATION_NOT_REGISTERED" and unreg_orig["receipt"]["decision"]["basis"] == "direct",
            unreg_orig["receipt"]["lineage_path"]["code"],
        )
        check(
            "All saved gates match receipt decisions",
            all(artifact["gate_matches_receipt_decision"] for artifact in (a_orig, b_orig, ghost_orig, unreg_orig)),
        )

        # Real HTTP evidence for phase 1.
        http_a = await ds.client.get(f"/{db_name}/{ITEM_A}.json", params={"receipt": "1"}, headers=headers)
        await save_http_response(
            DIRS["http"] / "table-json-daily_revenue-original.json",
            http_a,
            note="GET table JSON with ?receipt=1 for inheritance-only item A",
        )
        check(
            "HTTP A table JSON 200 with receipt + rows",
            http_a.status_code == 200
            and http_a.json().get("derived_receipt", {}).get("decision", {}).get("basis") == "inherited"
            and len(http_a.json().get("rows", [])) == 2,
            f"status={http_a.status_code}",
        )

        http_b1 = await ds.client.get(f"/{db_name}/{ITEM_B}.json", params={"receipt": "1"}, headers=headers)
        await save_http_response(
            DIRS["http"] / "table-json-rollup-original-v1.json",
            http_b1,
            note="GET rollup table JSON with receipt under original source v1",
        )
        check(
            "HTTP B v1 table JSON 200 basis=direct",
            http_b1.status_code == 200 and http_b1.json()["derived_receipt"]["decision"]["basis"] == "direct",
            f"status={http_b1.status_code}",
        )

        http_receipt_b1 = await ds.client.get(
            "/-/derived-receipt.json",
            params={"database": db_name, "table": ITEM_B, "sql": SQL_B_ORIGINAL},
            headers=headers,
        )
        await save_http_response(
            DIRS["http"] / "receipt-endpoint-rollup-original-v1.json",
            http_receipt_b1,
            note="Standalone receipt endpoint for B under original relation",
        )
        check("HTTP receipt endpoint B v1 200", http_receipt_b1.status_code == 200)

        http_ghost = await ds.client.get(f"/{db_name}/{ITEM_GHOST}.json", params={"receipt": "1"}, headers=headers)
        await save_http_response(
            DIRS["http"] / "table-json-ghost-denied-403.json",
            http_ghost,
            note="Denied table stays 403 even with ?receipt=1",
        )
        check("HTTP ghost table JSON 403 (fail closed)", http_ghost.status_code == 403, f"status={http_ghost.status_code}")

        # Bundle the phase-1 decisions under the prompt's vocabulary.
        write_json(
            EVIDENCE_ROOT / "decisions-original-relation.json",
            {
                "scenario_id": SCENARIO_ID,
                "phase": "original-relation",
                "saved_at": now_iso(),
                "decisions": [
                    {
                        "item": ITEM_A,
                        "artifact": rel(DIRS["original"] / "decision-daily_revenue-original.json"),
                        "receipt": a_orig["receipt"],
                    },
                    {
                        "item": ITEM_B,
                        "artifact": rel(DIRS["original"] / "decision-daily_revenue_rollup-original-relation-v1.json"),
                        "receipt": b_orig["receipt"],
                    },
                    {
                        "item": ITEM_GHOST,
                        "artifact": rel(DIRS["original"] / "decision-ghost_metrics-source-unverifiable.json"),
                        "receipt": ghost_orig["receipt"],
                    },
                    {
                        "item": ITEM_UNREG,
                        "artifact": rel(DIRS["original"] / "decision-unregistered_metrics-direct-only.json"),
                        "receipt": unreg_orig["receipt"],
                    },
                ],
            },
        )

        # ---- Phase 2: change B's REAL registered source and re-query -------
        # The ETL rebuilds the rollup from the orders-derived daily table.
        source_change_at = now_iso()
        write_conn = sqlite3.connect(str(DB_FILE))
        try:
            write_conn.executescript(
                """
                DROP TABLE IF EXISTS daily_revenue_rollup;
                CREATE TABLE daily_revenue_rollup AS
                SELECT substr(day, 1, 7) AS month,
                       SUM(order_count) AS orders,
                       SUM(revenue) AS revenue
                  FROM daily_revenue
                 GROUP BY substr(day, 1, 7);
                """
            )
            write_conn.commit()
        finally:
            write_conn.close()
        await ds._refresh_schemas()

        rollup_v2 = registry.change_source(
            derived=(db_name, ITEM_B),
            source=(db_name, SOURCE_B_NEW),
            actor=ACTOR_ID,
            note=(
                "Real registered source changed after ETL rebuild: "
                f"{SOURCE_B_OLD} -> {SOURCE_B_NEW}; old v1 inheritance "
                "decision superseded and expired at this registration change."
            ),
            at=source_change_at,
        )
        check(
            "Registry: B relation version 2 supersedes v1",
            rollup_v2.version == 2
            and rollup_v2.source_child == SOURCE_B_NEW
            and registry.get_version(rollup_v1.relation_id, 1).status == "superseded"
            and registry.get_version(rollup_v1.relation_id, 1).superseded_at == source_change_at,
            f"superseded_at={source_change_at}",
        )

        b_current = await build_and_save_decision(
            ds,
            registry,
            phase="02-current-statement",
            label="B: daily_revenue_rollup re-queried under CURRENT relation v2 -> src_orders",
            table=ITEM_B,
            sql=SQL_B_CURRENT,
            artifact_path=DIRS["current"] / "decision-daily_revenue_rollup-current-statement-v2.json",
            extra={"source_change_at": source_change_at},
        )
        a_current = await build_and_save_decision(
            ds,
            registry,
            phase="02-current-statement",
            label="A: daily_revenue re-queried, original relation unchanged (control)",
            table=ITEM_A,
            sql=SQL_A,
            artifact_path=DIRS["current"] / "decision-daily_revenue-current-unchanged.json",
        )

        check(
            "B current v2: inheritance now allows and direct grant still allows",
            b_current["receipt"]["decision"]["allowed"]
            and b_current["receipt"]["decision"]["basis"] == "direct+inherited"
            and b_current["receipt"]["lineage_path"]["relation"]["version"] == 2
            and b_current["receipt"]["lineage_path"]["relation"]["source"]["table"] == SOURCE_B_NEW
            and b_current["receipt"]["direct_path"]["allowed"] is True
            and b_current["receipt"]["lineage_path"]["inherited_allowed"] is True,
            f"basis={b_current['receipt']['decision']['basis']}",
        )
        check(
            "B rebuilt query returns orders-source aggregates",
            b_current["query_execution"]["rows"] == [{"month": "2026-12", "orders": 3, "revenue": 350}],
            str(b_current["query_execution"]["rows"]),
        )
        check(
            "A control: still inherited allow on unchanged v1 relation",
            a_current["receipt"]["decision"]["basis"] == "inherited" and a_current["receipt"]["lineage_path"]["relation"]["version"] == 1,
        )

        http_b2 = await ds.client.get(f"/{db_name}/{ITEM_B}.json", params={"receipt": "1"}, headers=headers)
        await save_http_response(
            DIRS["http"] / "table-json-rollup-current-v2.json",
            http_b2,
            note="GET rebuilt rollup table JSON with receipt under current source v2",
        )
        check(
            "HTTP B v2 table JSON 200 basis=direct+inherited",
            http_b2.status_code == 200 and http_b2.json()["derived_receipt"]["decision"]["basis"] == "direct+inherited",
            f"status={http_b2.status_code}",
        )

        http_receipt_b2 = await ds.client.get(
            "/-/derived-receipt.json",
            params={"database": db_name, "table": ITEM_B, "sql": SQL_B_CURRENT},
            headers=headers,
        )
        await save_http_response(
            DIRS["http"] / "receipt-endpoint-rollup-current-v2.json",
            http_receipt_b2,
            note="Standalone receipt endpoint for B under current relation v2",
        )
        check("HTTP receipt endpoint B v2 200", http_receipt_b2.status_code == 200)

        http_query = await ds.client.get(
            f"/{db_name}/-/query.json",
            params={"sql": SQL_B_CURRENT, "receipt": "1"},
            headers=headers,
        )
        await save_http_response(
            DIRS["http"] / "query-json-rollup-with-receipts.json",
            http_query,
            note="Arbitrary SQL query JSON with ?receipt=1 aggregates lineage receipts",
        )
        query_body = http_query.json() if http_query.status_code == 200 else {}
        check(
            "HTTP query endpoint returns one derived receipt",
            http_query.status_code == 200
            and len(query_body.get("derived_receipts", [])) == 1
            and query_body["derived_receipts"][0]["target"]["table"] == ITEM_B,
            f"status={http_query.status_code}",
        )

        write_json(
            EVIDENCE_ROOT / "decisions-current-statement.json",
            {
                "scenario_id": SCENARIO_ID,
                "phase": "current-statement",
                "saved_at": now_iso(),
                "source_change_at": source_change_at,
                "decisions": [
                    {
                        "item": ITEM_B,
                        "artifact": rel(DIRS["current"] / "decision-daily_revenue_rollup-current-statement-v2.json"),
                        "receipt": b_current["receipt"],
                    },
                    {
                        "item": ITEM_A,
                        "artifact": rel(DIRS["current"] / "decision-daily_revenue-current-unchanged.json"),
                        "receipt": a_current["receipt"],
                    },
                ],
            },
        )

        # ---- Phase 3: revalidate the SAVED old decisions -------------------
        verification_records = []
        old_b_path = DIRS["original"] / ("decision-daily_revenue_rollup-original-relation-v1.json")
        old_a_path = DIRS["original"] / "decision-daily_revenue-original.json"
        for path, table, expected_state in (
            (old_b_path, ITEM_B, "superseded"),
            (old_a_path, ITEM_A, "current"),
        ):
            saved = json.loads(path.read_text())
            freshness = registry.verify_saved_receipt(saved["receipt"])
            direct_now = await check_permissions_for_actions(
                datasette=ds,
                actor=ACTOR,
                actions=["view-table"],
                parent=db_name,
                child=table,
            )
            verification_records.append(
                {
                    "saved_artifact": rel(path),
                    "target": f"{db_name}/{table}",
                    "saved_relation": saved["receipt"]["lineage_path"]["relation"],
                    "freshness_against_current_registry": freshness,
                    "live_direct_view_table_verdict": bool(direct_now["view-table"]),
                    "expected_state": expected_state,
                    "matches_expectation": freshness["state"] == expected_state,
                }
            )
            check(
                f"Revalidate saved decision {table}: {expected_state}",
                freshness["state"] == expected_state,
                f"state={freshness['state']}",
            )

        old_b_verification = verification_records[0]
        check(
            "Old B inheritance decision expired exactly at source-change stamp",
            old_b_verification["freshness_against_current_registry"]["superseded_at"] == source_change_at,
        )
        check(
            "B direct grant still independently valid after re-point",
            old_b_verification["live_direct_view_table_verdict"] is True,
        )

        verification_payload = {
            "scenario_id": SCENARIO_ID,
            "generated_at": now_iso(),
            "invalidation_rule": (
                "A decision receipt is bound to its relation_id+version. When "
                "register_relation changes the source, the previous version is "
                "marked superseded with superseded_at; saved receipts from that "
                "version are stale lineage evidence from that timestamp onward "
                "and must not authorize the new lineage. The item's direct "
                "grant is not version-bound and is re-checked independently."
            ),
            "records": verification_records,
        }
        write_json(
            DIRS["verification"] / "old-decisions-vs-current-registry.json",
            verification_payload,
        )
        write_json(EVIDENCE_ROOT / "lineage" / "registry-history.json", registry.export_dict())

        # ---- Manifest + narrative ------------------------------------------
        git_sha = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        ).stdout.strip()
        manifest = {
            "scenario_id": SCENARIO_ID,
            "started_at": started_at,
            "finished_at": now_iso(),
            "python": sys.version.split()[0],
            "platform": sys.platform,
            "git_head": git_sha,
            "command": " ".join(sys.argv),
            "evidence_root": str(EVIDENCE_ROOT),
            "database": str(DB_FILE),
            "registry": str(REGISTRY_FILE),
            "checks": checks,
            "all_checks_passed": all(check["ok"] for check in checks),
            "artifact_index": {
                "original_decisions": [rel(p) for p in sorted(DIRS["original"].glob("*.json"))],
                "current_decisions": [rel(p) for p in sorted(DIRS["current"].glob("*.json"))],
                "verification": [rel(p) for p in sorted(DIRS["verification"].glob("*.json"))],
                "http_evidence": [rel(p) for p in sorted(DIRS["http"].glob("*.json"))],
                "lineage": [rel(p) for p in sorted(DIRS["lineage"].glob("*.json"))],
                "bundles": [
                    rel(EVIDENCE_ROOT / "decisions-original-relation.json"),
                    rel(EVIDENCE_ROOT / "decisions-current-statement.json"),
                ],
            },
        }
        write_json(EVIDENCE_ROOT / "run-manifest.json", manifest)
        write_narrative(EVIDENCE_ROOT, source_change_at, rollup_v1, rollup_v2, checks)

        passed = sum(1 for check in checks if check["ok"])
        print(f"\n{passed}/{len(checks)} scenario checks passed")
        print(f"Artifacts: {EVIDENCE_ROOT}")
        return 0 if manifest["all_checks_passed"] else 1
    finally:
        registry.close()
        ds.pm.unregister(name="scenario_acl_58422")
        ds.close()


def write_narrative(root: Path, change_at: str, v1, v2, checks: list[dict]) -> None:
    (root / "README.md").write_text(
        f"""# FB-20261204-WORK-58422 派生表关联回执 · 验收证据

本目录由 `scripts/derived_source_receipt_scenario.py` 生成，可用仓库虚拟环境重跑：

```sh
.venv/bin/python scripts/derived_source_receipt_scenario.py
```

## 场景

- 本地库 `data/lineage_demo.db`（SQLite 文件库）含源表 `src_orders`（值班角色
  `oncall` 有 `view-table` 许可）与 `src_restricted`（`oncall` 被显式拒绝）。
- 两个名称相近的本地派生项：
  - `lineage_demo/daily_revenue`：由 `src_orders` 每日聚合生成；登记来源
    v1 即 `src_orders`；**无直接许可**，靠当前登记源继承批准。
  - `lineage_demo/daily_revenue_rollup`：初版由受限源 `src_restricted` 月度
    聚合生成，登记关系 v1 指向 `src_restricted`（继承被拒），但该派生项**另有
    显式直接许可** `R-DIRECT-ROLLUP-ALLOW`。
- 另有两个分离状态样例：`ghost_metrics` 登记到不存在的源
  `src_ghost_missing`（来源不可核对）；`unregistered_metrics` 完全没有登记
  派生关系但有直接许可。

## 换源与旧决议失效

- 在 `{change_at}`，rollup 的 ETL 改为从 `daily_revenue`（源自 `src_orders`）
  重建，注册表把 `daily_revenue_rollup` 的真实登记来源从
  `src_restricted` 重指为 `src_orders`，生成关系 **v2**；v1 被标记
  `superseded`，`superseded_at={change_at}`。
- `decisions/01-original/` 保存原关系下的决定（B 的 v1 回执 basis=`direct`，
  继承路径为 deny）；`decisions/02-current/` 保存现用语句在 v2 下的决定
  （basis=`direct+inherited`）。
- `decisions/03-verification/old-decisions-vs-current-registry.json` 把保存的
  旧回执重新对照当前注册表：B 的旧决定状态为 `superseded`，其继承结论自
  `{change_at}` 起失效，不能充作新血缘的权限依据；A 的未变更关系仍为
  `current`。B 的直接许可不绑定关系版本，换源后 live 复核仍为 allow。

## 产物索引

- `decisions-original-relation.json` / `decisions-current-statement.json`：
  题面要求的“原关系决定”与“现用语句决定”汇总。
- `decisions/01-original/*.json`、`decisions/02-current/*.json`：每份决定含
  完整回执（直接路径、继承路径、规则理由、语句 sha256、实际查询结果）。
- `http/*.json`：经过真实 ASGI 栈的 `?receipt=1` 表查询、`/-/derived-receipt`
  端点与 `/-/query.json?receipt=1` 回执响应。
- `lineage/derived_lineage.db`：版本化登记注册表；`lineage/registry-history.json`
  为其导出。
- `run-manifest.json`：检查清单、git 头、环境与全部产物路径。
- `FINDINGS.md`：直接许可仍可用的情形结论。

## 检查结果

{chr(10).join(f"- [{'x' if c['ok'] else ' '}] {c['name']} {c['detail']}" for c in checks)}
""",
        encoding="utf-8",
    )

    (root / "FINDINGS.md").write_text(
        """# 结论：换源后什么情况下仍可用直接许可

回执把一次派生表访问拆成两条独立判定，最终 `decision.allowed =
direct_path.allowed OR lineage_path.inherited_allowed`，`basis` 标明生效路径。

1. **派生项自身持有针对当前身份的显式 `view-table` 直接规则时，直接许可始终可用。**
   规则来自 Datasette 真实权限入口（`permission_resources_sql` 插件 / 配置），
   与登记来源是哪张表、来源是否可核对无关。实证：
   `daily_revenue_rollup` 在 v1 指向被拒源 `src_restricted` 时，回执
   `basis=direct`、真实表查询 HTTP 200 并返回数据；`unregistered_metrics`
   在完全没有派生登记时同样靠直接许可放行。

2. **换源只使旧的“继承决议”失效，不触碰直接许可。** 注册表每次改源都新增
   关系版本并把旧版本置为 `superseded`（带 `superseded_at`）。保存的 v1
   回执经 `registry.verify_saved_receipt()` 复核为 `superseded`：旧继承结论
   （当时源 `src_restricted` 被拒）自换源登记时刻起不能再用于新血缘；必须
   对当前 v2 重新查询取得新回执。换源后 B 的 v2 回执为
   `basis=direct+inherited`，而直接规则的 live 复核仍为 allow，可独立复核。

3. **“来源不可核对”与“未登记派生关系”是两种必须分开的状态，继承路径都
   fail-closed，但直接判断保留。**
   - `DERIVED_RELATION_NOT_REGISTERED`：派生项在注册表中没有当前关系
     （`ghost` 之外的 `unregistered_metrics` 属此）；没有可跟随的登记边。
   - `DERIVED_SOURCE_DATABASE_MISSING` / `DERIVED_SOURCE_TABLE_MISSING` /
     `DERIVED_SOURCE_CHECK_FAILED`：关系存在，但登记源所在库未挂载、表已
     删除或权限核对出错（`ghost_metrics` 属 `SOURCE_TABLE_MISSING`）。
   两种状态下若没有直接许可，最终决定为 deny（`ghost_metrics` 的表查询
   HTTP 403）；若另有直接许可，仍按第 1 条放行并在回执中分别说明。

4. **相近名称/同名不是授权依据。** 资源身份按 Datasette 的
   `database/table`（表名 ASCII NOCASE）+ 注册表 `relation_id/version`
   确定；`daily_revenue` 与 `daily_revenue_rollup` 是两个独立资源、两条
   不同源关系，回执不会互相借用结论。

5. **可选回执的使用方式**
   - 表数据查询：`GET /<db>/<table>.json?receipt=1`（也接受
     `?_receipt=1`），响应在正常行数据之外增加 `derived_receipt`；不传
     参时响应与旧版完全一致。
   - 任意 SQL 查询：`GET /<db>/-/query.json?sql=...&receipt=1`，对语句
     实际读取且已登记的派生表返回 `derived_receipts`。
   - 值班工具端点：`GET /-/derived-receipt.json?database=<db>&table=<table>[&sql=<stmt>]`，
     只按当前请求身份出回执，不接受 actor 参数。
   - 编程入口：`await datasette.derived_access_receipt(actor=...,
     resource=TableResource(...), query_sql=...)`；注册表用
     `DerivedLineageRegistry(path=...)` 并
     `datasette.set_derived_lineage_registry(registry)` 挂载。挂载后真实
     `datasette.allowed(view-table, ...)` 闸门也按“直接许可 OR 当前源继承”
     合并；不挂载注册表时该层完全惰性，既有行为不变。
""",
        encoding="utf-8",
    )


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
