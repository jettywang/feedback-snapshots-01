"""
Acceptance tests for the managed daily report maintenance flow.

A stored write query (the existing write entry point) reads one registered
input table and writes an approved report table. Two fictional duty officers
exercise the real entry point: "duty-lead" holds full permissions, while
"duty-writer" is granted write permissions only. The tests compare, for each
request, the authorization outcome, the rows actually committed and the
handling status when the request exits before the read - only the fully
approved daily flow may save a new report.
"""

import pytest
import pytest_asyncio

from datasette.resources import TableResource

from .fixtures import make_ds

REPORT_WRITE_PERMISSIONS = {action: {"id": ["duty-lead", "duty-writer"]} for action in ("insert-row", "update-row", "delete-row")}

EXPECTED_REPORT_ROWS = [
    {"day": "2026-12-03", "total": 10},
    {"day": "2026-12-04", "total": 15},
]


@pytest_asyncio.fixture
async def report_maintenance_client():
    ds = await make_ds(
        extra_databases={
            # Two plain input tables from different sources
            "ops": """
                create table daily_input (day text, total integer);
                insert into daily_input (day, total)
                values ('2026-12-03', 10), ('2026-12-04', 15);
                create table daily_report (day text, total integer);
                create table report_notes (note text);
            """,
            "feeds": """
                create table field_input (day text, total integer);
                insert into field_input (day, total) values ('2026-12-04', 99);
            """,
        },
        config={
            "databases": {
                "ops": {
                    "permissions": {"execute-write-sql": {"id": ["duty-lead", "duty-writer"]}},
                    "tables": {
                        # Only the fully-approved officer may read the
                        # registered input table
                        "daily_input": {"allow": {"id": "duty-lead"}},
                        "daily_report": {"permissions": REPORT_WRITE_PERMISSIONS},
                        "report_notes": {"permissions": REPORT_WRITE_PERMISSIONS},
                    },
                    "queries": {
                        "refresh_daily_report": {
                            "sql": ("insert into daily_report (day, total) " "select day, total from daily_input"),
                            "write": True,
                            # Managed query: object permissions are checked
                            # on every request
                            "is_trusted": False,
                        },
                        # Single-table write control: no read involved
                        "append_report_note": {
                            "sql": "insert into report_notes (note) values (:note)",
                            "write": True,
                            "is_trusted": False,
                        },
                    },
                }
            }
        },
    )
    return ds.client


def duty_cookies(client, actor_id):
    return {"ds_actor": client.actor_cookie({"id": actor_id})}


async def report_rows(client):
    response = await client.get("/ops/daily_report.json?_shape=array")
    assert response.status_code == 200
    return [{"day": row["day"], "total": row["total"]} for row in response.json()]


@pytest.mark.parametrize(
    "actor_id,expected_status,expected_rows",
    (
        ("duty-lead", 200, EXPECTED_REPORT_ROWS),
        ("duty-writer", 403, []),
    ),
)
async def test_refresh_daily_report_authorization_and_committed_rows(report_maintenance_client, actor_id, expected_status, expected_rows):
    response = await report_maintenance_client.post(
        "/ops/refresh_daily_report",
        data={},
        headers={"Accept": "application/json"},
        cookies=duty_cookies(report_maintenance_client, actor_id),
    )
    assert response.status_code == expected_status
    body = response.json()
    if expected_status == 200:
        assert body["ok"] is True
        assert body["message"] == "Query executed, 2 rows affected"
    else:
        assert body["ok"] is False
        assert body["status"] == 403
        # Rejected on the read object, before any row is written
        assert "need view-table on ops/daily_input" in body["error"]
    # State visible after the transaction has finished
    assert await report_rows(report_maintenance_client) == expected_rows


async def test_refresh_daily_report_checks_the_table_actually_read(
    report_maintenance_client,
):
    ds = report_maintenance_client.ds
    writer = {"id": "duty-writer"}
    # The write-only officer may read the input table from the other source...
    assert await ds.allowed(
        action="view-table",
        resource=TableResource(database="feeds", table="field_input"),
        actor=writer,
    )
    # ...and holds every write permission on the approved report table...
    for action in ("insert-row", "update-row", "delete-row"):
        assert await ds.allowed(
            action=action,
            resource=TableResource(database="ops", table="daily_report"),
            actor=writer,
        )
    # ...but may not read the registered input table the query actually reads
    assert not await ds.allowed(
        action="view-table",
        resource=TableResource(database="ops", table="daily_input"),
        actor=writer,
    )
    response = await report_maintenance_client.post(
        "/ops/refresh_daily_report",
        data={},
        headers={"Accept": "application/json"},
        cookies=duty_cookies(report_maintenance_client, "duty-writer"),
    )
    # The request exits before reading: 403 naming the read object,
    # and nothing is committed
    assert response.status_code == 403
    body = response.json()
    assert body["ok"] is False
    assert "need view-table on ops/daily_input" in body["error"]
    assert await report_rows(report_maintenance_client) == []


@pytest.mark.parametrize("actor_id", ("duty-lead", "duty-writer"))
async def test_append_report_note_single_table_write_control(report_maintenance_client, actor_id):
    # Both officers can run the single-table write control, so the daily
    # flow rejection above is specifically the read permission gate
    response = await report_maintenance_client.post(
        "/ops/append_report_note",
        data={"note": "checked by {}".format(actor_id)},
        headers={"Accept": "application/json"},
        cookies=duty_cookies(report_maintenance_client, actor_id),
    )
    assert response.status_code == 200
    assert response.json()["ok"] is True
    rows = (await report_maintenance_client.get("/ops/report_notes.json?_shape=array")).json()
    assert rows == [{"rowid": 1, "note": "checked by {}".format(actor_id)}]


async def test_only_fully_approved_daily_flow_saves_report(report_maintenance_client):
    # Write-only officer is turned away before the read, nothing is saved
    denied = await report_maintenance_client.post(
        "/ops/refresh_daily_report",
        data={},
        headers={"Accept": "application/json"},
        cookies=duty_cookies(report_maintenance_client, "duty-writer"),
    )
    assert denied.status_code == 403
    assert await report_rows(report_maintenance_client) == []
    # The fully-approved officer runs the same daily flow and it persists
    approved = await report_maintenance_client.post(
        "/ops/refresh_daily_report",
        data={},
        headers={"Accept": "application/json"},
        cookies=duty_cookies(report_maintenance_client, "duty-lead"),
    )
    assert approved.status_code == 200
    assert approved.json()["ok"] is True
    assert await report_rows(report_maintenance_client) == EXPECTED_REPORT_ROWS
