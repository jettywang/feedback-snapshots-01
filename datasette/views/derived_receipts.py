"""JSON view for optional derived-table association receipts.

``GET /-/derived-receipt.json?database=<db>&table=<table>[&sql=<statement>]``
returns the same receipt object that ``Datasette.derived_access_receipt()``
builds, evaluated for the requesting actor.  The endpoint never accepts an
actor parameter: the receipt always describes the current request actor.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from datasette.resources import TableResource
from datasette.utils.asgi import Response

if TYPE_CHECKING:
    from datasette.app import Datasette
    from datasette.utils.asgi import Request


async def derived_receipt_view(request: "Request", datasette: "Datasette"):
    database = request.args.get("database")
    table = request.args.get("table")
    if not database or not table:
        return Response.json(
            {
                "ok": False,
                "error": ("Both 'database' and 'table' query parameters are required " "to build a derived-table association receipt."),
            },
            status=400,
        )

    registry = datasette.get_derived_lineage_registry()
    receipt = await datasette.derived_access_receipt(
        actor=request.actor,
        resource=TableResource(database, table),
        query_sql=request.args.get("sql") or None,
        registry=registry,
    )
    return Response.json({"ok": True, "receipt": receipt})
