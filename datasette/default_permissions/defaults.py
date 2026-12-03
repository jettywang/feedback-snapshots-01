"""
Default permission settings for Datasette.

Provides default allow rules for standard view/execute actions.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from datasette.app import Datasette

from datasette import hookimpl
from datasette.permissions import PermissionSQL

# Actions that are allowed by default (unless --default-deny is used)
DEFAULT_ALLOW_ACTIONS = frozenset(
    {
        "view-instance",
        "view-database",
        "view-database-download",
        "view-table",
        "view-query",
        "execute-sql",
    }
)


@hookimpl(specname="permission_resources_sql")
async def default_allow_sql_check(
    datasette: Datasette,
    actor: dict | None,
    action: str,
) -> PermissionSQL | None:
    """
    Enforce the default_allow_sql setting.

    When default_allow_sql is false (the default), execute-sql is denied
    unless explicitly allowed by config or other rules.
    """
    if action == "execute-sql" and not datasette.setting("default_allow_sql"):
        return PermissionSQL.deny(reason="default_allow_sql is false")

    return None


@hookimpl(specname="permission_resources_sql")
async def default_action_permissions_sql(
    datasette: Datasette,
    actor: dict | None,
    action: str,
) -> PermissionSQL | None:
    """
    Provide default allow rules for standard view/execute actions.

    These defaults are skipped when datasette is started with --default-deny.
    The restriction_sql mechanism (from actor_restrictions_sql) will still
    filter these results if the actor has restrictions.
    """
    if datasette.default_deny:
        return None

    if action in DEFAULT_ALLOW_ACTIONS:
        reason = f"default allow for {action}".replace("'", "''")
        return PermissionSQL.allow(reason=reason)

    return None


@hookimpl(specname="permission_resources_sql")
async def default_discovery_permissions_sql(
    datasette: Datasette,
    actor: dict | None,
    action: str,
) -> PermissionSQL | None:
    """
    Default catalog discovery policy for ``discover-table``.

    Discovery (whether a table or view shows up in the homepage catalog, name
    search and the paginated resource list) is a separate grant from
    ``view-table`` direct access. When no explicit ``discover-table`` rules
    are configured this hook contributes a global allow, so ordinary catalogs
    keep their historical behavior: the ``discover-table`` action also
    requires ``view-table`` (see ``Action.also_requires``), which is what
    enforces the actual access decision.

    Unlike the other built-in view defaults this is not suppressed by
    ``--default-deny``: under default-deny the required ``view-table``
    decision already denies everything that was not explicitly granted, so
    the discovery switch only needs to allow resources through when an
    operator has not narrowed discovery separately. Explicit
    ``permissions: {discover-table: ...}`` rules at root, database or table
    scope override this default through the normal cascade.
    """
    if action == "discover-table":
        return PermissionSQL.allow(
            reason=(
                "default discovery for discover-table; catalog visibility "
                "follows the view-table access decision unless an explicit "
                "discover-table rule narrows it"
            )
        )

    return None


@hookimpl(specname="permission_resources_sql")
async def default_query_permissions_sql(
    datasette: Datasette,
    actor: dict | None,
    action: str,
) -> PermissionSQL | None:
    actor_id = actor.get("id") if isinstance(actor, dict) else None

    if action not in {"view-query", "update-query", "delete-query"}:
        return None

    params = {"query_owner_id": actor_id}
    rule_sqls = []
    if actor_id is not None:
        if action in {"update-query", "delete-query"}:
            # Query owner can update/delete query
            rule_sqls.append("""
            SELECT database_name AS parent, name AS child, 1 AS allow,
              'query owner' AS reason
            FROM queries
            WHERE source = 'user'
              AND owner_id = :query_owner_id
            """)
        else:
            # Query owner can view-query
            rule_sqls.append("""
            SELECT database_name AS parent, name AS child, 1 AS allow,
              'query owner' AS reason
            FROM queries
            WHERE owner_id = :query_owner_id
            """)

    # restriction_sql enforces private queries ONLY visible/mutable by owner
    return PermissionSQL(
        sql="\nUNION ALL\n".join(rule_sqls) if rule_sqls else None,
        restriction_sql="""
        SELECT database_name AS parent, name AS child
        FROM queries
        WHERE is_private = 0
           OR owner_id = :query_owner_id
        """,
        params=params,
    )
