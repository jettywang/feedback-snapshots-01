"""
Tests for the auditable permission cache contract and Cookie/token request
audits.

The cache key must pin both the request identity and the restriction scope
that identity supplied. Two requests for the same actor ID with different
accepted restrictions must never share an entry, while ordinary cookie
actors and unrestricted program tokens keep working.
"""

import time

import pytest

from datasette.app import Datasette
from datasette.permissions import (
    PermissionCacheKey,
    _permission_check_cache,
    actor_cache_key,
    credential_kind,
    restriction_fingerprint,
    restriction_scope,
)
from datasette.resources import TableResource


@pytest.fixture
def ds():
    ds = Datasette()
    ds.root_enabled = True
    return ds


async def _setup(ds):
    await ds.invoke_startup()
    db = ds.add_memory_database("data")
    await db.execute_write("create table t (id integer primary key)")
    await db.execute_write("insert into t values (1)")
    await ds._refresh_schemas()
    return db


def _cookie(ds, actor):
    return {"ds_actor": ds.client.actor_cookie(actor)}


def _token(ds, actor_id, restrictions):
    return "dstok_{}".format(
        ds.sign(
            {"a": actor_id, "t": int(time.time()), "_r": restrictions},
            namespace="token",
        )
    )


# ----------------------------------------------------------------------
# Cache key contract
# ----------------------------------------------------------------------


def test_cache_key_pins_identity_and_scope():
    actor = {"id": "root", "token": "dstok", "_r": {"r": {"data": {"t": ["vt"]}}}}
    key = PermissionCacheKey(
        actor_key=actor_cache_key(actor),
        action="view-table",
        parent="data",
        child="t",
        restriction_fingerprint=restriction_fingerprint(actor),
        scope=restriction_scope(actor),
    )
    assert key.actor_key != actor_cache_key({"id": "root"})
    assert key.scope == "resource:data/t=vt"
    # The historical positional tuple layout is preserved for old callers
    assert key[0] == key.actor_key
    assert key[1] == "view-table"
    assert key[2] == "data"
    assert key[3] == "t"
    assert key.as_dict()["scope"] == "resource:data/t=vt"


@pytest.mark.parametrize(
    "restrictions,expected",
    (
        (None, "unrestricted"),
        ({}, "empty"),
        ({"a": ["vi"]}, "all:vi"),
        ({"d": {"data": ["vt"]}}, "database:data=vt"),
        (
            {"r": {"data": {"t": ["vt"]}}},
            "resource:data/t=vt",
        ),
    ),
)
def test_restriction_scope_description(restrictions, expected):
    actor = {"id": "root"}
    if restrictions is not None:
        actor["_r"] = restrictions
    assert restriction_scope(actor) == expected
    assert restriction_scope(None) == "anonymous"


def test_restriction_fingerprint_distinguishes_restrictions():
    a = {"id": "root", "_r": {"r": {"data": {"t": ["vt"]}}}}
    b = {"id": "root", "_r": {"r": {"data": {"t": ["ir"]}}}}
    assert restriction_fingerprint(a) != restriction_fingerprint(b)
    assert restriction_fingerprint({"id": "root"}) is None


# ----------------------------------------------------------------------
# Cache phase and scope recorded per check
# ----------------------------------------------------------------------


async def test_checks_record_cache_phase_and_identity_scope(ds):
    await _setup(ds)
    token = _token(ds, "root", {"r": {"data": {"t": ["vt"]}}})
    # Two checks in a single request: the table page resolves view-table for
    # the actor and for anonymous, then the precompute seeds later hits.
    response = await ds.client.get(
        "/data/t.json", headers={"Authorization": f"Bearer {token}"}
    )
    assert response.status_code == 200
    audit = ds._request_audits[-1]
    assert audit.credential == "token"
    assert audit.status == 200
    assert audit.identity_scope == "resource:data/t=vt"
    assert audit.actor_id == "root"
    assert audit.token == "dstok"
    for check in audit.checks:
        assert check.request_id == audit.request_id
        assert check.cache_phase in ("fresh", "hit", "bypass")
        assert check.identity_scope in ("resource:data/t=vt", "anonymous")


async def test_cache_hits_are_distinguished_from_fresh_checks(ds):
    await _setup(ds)

    class CountingPlugin:
        def __init__(self):
            self.calls = 0

        def __call__(self):
            return None

    from datasette import hookimpl

    class Plugin:
        @hookimpl
        def permission_resources_sql(self, datasette, actor, action):
            return None

    await ds.invoke_startup()
    actor = {"id": "root"}
    token = _permission_check_cache.set({})
    try:
        first = await ds.allowed_many(
            actions=["view-table"],
            resource=TableResource("data", "t"),
            actor=actor,
        )
        assert first == {"view-table": True}
        assert [check.cache_phase for check in ds._permission_checks] == ["fresh"]
        second = await ds.allowed_many(
            actions=["view-table"],
            resource=TableResource("data", "t"),
            actor=actor,
        )
        assert second == {"view-table": True}
        # The second check was served from the cache and records that
        assert ds._permission_checks[-1].cache_phase == "hit"
    finally:
        _permission_check_cache.reset(token)


# ----------------------------------------------------------------------
# Same actor, different restriction scopes never share cache entries
# ----------------------------------------------------------------------


async def test_same_actor_different_scopes_do_not_reuse_cache(ds):
    await _setup(ds)
    view_token = _token(ds, "root", {"r": {"data": {"t": ["vt"]}}})
    insert_token = _token(ds, "root", {"r": {"data": {"t": ["ir"]}}})

    # The view token may read but not write; the insert token may not read.
    view_response = await ds.client.get(
        "/data/t.json", headers={"Authorization": f"Bearer {view_token}"}
    )
    assert view_response.status_code == 200
    read_denied = await ds.client.get(
        "/data/t.json", headers={"Authorization": f"Bearer {insert_token}"}
    )
    assert read_denied.status_code == 403

    # Reversed order must still reach the same answer for each credential,
    # proving the earlier grant was not reused for the later restriction.
    read_denied_again = await ds.client.get(
        "/data/t.json", headers={"Authorization": f"Bearer {insert_token}"}
    )
    assert read_denied_again.status_code == 403
    view_allowed_again = await ds.client.get(
        "/data/t.json", headers={"Authorization": f"Bearer {view_token}"}
    )
    assert view_allowed_again.status_code == 200

    token_audits = [
        audit
        for audit in ds._request_audits
        if audit.credential == "token" and audit.status is not None
    ]
    assert [audit.identity_scope for audit in token_audits] == [
        "resource:data/t=vt",
        "resource:data/t=ir",
        "resource:data/t=ir",
        "resource:data/t=vt",
    ]


# ----------------------------------------------------------------------
# Cookie and token requests side by side in the audit
# ----------------------------------------------------------------------


async def test_cookie_and_token_requests_recorded_side_by_side(ds):
    await _setup(ds)
    cookie = _cookie(ds, {"id": "root"})
    token = _token(ds, "root", {"r": {"data": {"t": ["vt"]}}})

    for _ in range(2):
        assert (
            await ds.client.get("/data/t.json", cookies=cookie)
        ).status_code == 200
        assert (
            await ds.client.get(
                "/data/t.json", headers={"Authorization": f"Bearer {token}"}
            )
        ).status_code == 200

    response = await ds.client.get(
        "/-/permissions.json?credential=cookie", cookies=cookie
    )
    assert response.status_code == 200
    cookie_audits = response.json()["request_audits"]
    assert [audit["credential"] for audit in cookie_audits] == ["cookie", "cookie"]
    for audit in cookie_audits:
        assert audit["status"] == 200
        assert audit["actor_id"] == "root"
        assert audit["identity_scope"] == "unrestricted"
        assert audit["token"] is None
        assert audit["cache_phases"]["bypass"] == 0

    response = await ds.client.get(
        "/-/permissions.json?credential=token", cookies=cookie
    )
    token_audits = response.json()["request_audits"]
    assert [audit["credential"] for audit in token_audits] == ["token", "token"]
    for audit in token_audits:
        assert audit["status"] == 200
        assert audit["identity_scope"] == "resource:data/t=vt"
        assert audit["token"] == "dstok"
        # Anonymous checks (used for the private flag) have no restriction
        # fingerprint, but every check for the token identity does.
        fingerprints = {
            check["restriction_fingerprint"]
            for check in audit["checks"]
            if check["actor"] is not None
        }
        assert None not in fingerprints


async def test_audit_json_requires_permissions_debug(ds):
    await _setup(ds)
    assert (await ds.client.get("/-/permissions.json")).status_code == 403


async def test_unrestricted_token_still_works(ds):
    await _setup(ds)
    token = "dstok_{}".format(
        ds.sign({"a": "root", "t": int(time.time())}, namespace="token")
    )
    response = await ds.client.get(
        "/data/t.json", headers={"Authorization": f"Bearer {token}"}
    )
    assert response.status_code == 200
    audit = ds._request_audits[-1]
    assert audit.credential == "token"
    assert audit.identity_scope == "unrestricted"
    assert audit.status == 200


# ----------------------------------------------------------------------
# Credential classification
# ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "headers,expected",
    (
        ({}, "anonymous"),
        ({"cookie": "ds_actor=abc"}, "cookie"),
        ({"authorization": "Bearer abc"}, "token"),
        ({"cookie": "ds_actor=abc", "authorization": "Bearer abc"}, "cookie+token"),
        ({"authorization": "Basic abc"}, "other-authorization"),
        (
            {"cookie": "ds_actor=abc", "authorization": "Basic abc"},
            "cookie+other-authorization",
        ),
    ),
)
def test_credential_kind(headers, expected):
    assert credential_kind(headers) == expected


async def test_audit_records_base_url_stripped_path_and_404():
    ds = Datasette(config={"base_url": "/prefix"})
    ds.root_enabled = True
    await ds.invoke_startup()
    db = ds.add_memory_database("data")
    await db.execute_write("create table t (id integer primary key)")
    await ds._refresh_schemas()
    cookie = _cookie(ds, {"id": "root"})
    # datasette.client adds the base_url prefix, and the audit records the
    # stripped route path the router actually resolved.
    response = await ds.client.get("/data/t.json", cookies=cookie)
    assert response.status_code == 200
    audit = ds._request_audits[-1]
    assert audit.path == "/data/t.json"
    assert audit.status == 200

    response = await ds.client.get("/no-such-page", cookies=cookie)
    assert response.status_code == 404
    audit = ds._request_audits[-1]
    assert audit.path == "/no-such-page"
    assert audit.status == 404


async def test_reissued_token_with_same_scope_is_not_reused(ds):
    await _setup(ds)
    first = _token(ds, "root", {"r": {"data": {"t": ["vt"]}}})
    second = _token(ds, "root", {"r": {"data": {"t": ["vt"]}}})
    # Two separately issued tokens for the same scope are different
    # identities, so neither request may inherit the other's cached result.
    for token in (first, second):
        response = await ds.client.get(
            "/data/t.json", headers={"Authorization": f"Bearer {token}"}
        )
        assert response.status_code == 200
    audits = list(ds._request_audits)[-2:]
    assert all(audit.identity_scope == "resource:data/t=vt" for audit in audits)
    assert all(
        check.cache_phase == "fresh" for audit in audits for check in audit.checks
    )
    expected = restriction_fingerprint(
        {"id": "root", "_r": {"r": {"data": {"t": ["vt"]}}}}
    )
    assert {
        check.restriction_fingerprint
        for audit in audits
        for check in audit.checks
        if check.actor is not None
    } == {expected}


async def test_skip_permissions_records_bypass_phase(ds):
    await _setup(ds)
    from datasette.permissions import SkipPermissions

    with SkipPermissions():
        response = await ds.client.get("/data/t.json")
    assert response.status_code == 200
    audit = ds._request_audits[-1]
    assert all(check.cache_phase == "bypass" for check in audit.checks)
    assert audit.cache_phases()["bypass"] == len(audit.checks)
