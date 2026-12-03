"""
Catalog discovery is a separate permission from direct table access.

The acceptance scenario behind these tests: several archives are shared with
collaborators who already hold the direct URL. Those tables must keep opening
under the original ``view-table`` rules, but they must not appear in the
shared homepage catalog, name search, entry totals or the cursor-paginated
resource list unless the actor also has the ``discover-table`` grant.

The homepage, name search and the keyset cursor all resolve through the same
``discover-table`` criterion (``Datasette.allowed_resources_sql``). When no
explicit discovery rules exist the default discovery policy allows
everything and ``discover-table`` also requires ``view-table``, so ordinary
directories keep their previous behavior without extra configuration.
"""

import uuid

from datasette.app import Datasette
from datasette.resources import TableResource
from datasette.utils.actions_sql import explain_permission_for_resource


def _config():
    return {
        # The debugger identity can read the winning rule reasons through
        # the /-/allowed resource list and /-/check explanation.
        "permissions": {"permissions-debug": {"id": "debugger"}},
        "databases": {
            "archives": {
                "tables": {
                    # Link-only archive: link_collaborator has direct access,
                    # but discovery is switched off for every identity.
                    "link_archive": {
                        "permissions": {
                            "view-table": {"id": "link_collaborator"},
                            "discover-table": False,
                        }
                    },
                    # Catalog archive: catalog_reader holds both the access
                    # and the discovery approval; other identities do not.
                    "catalog_archive": {
                        "permissions": {
                            "view-table": {"id": "catalog_reader"},
                            "discover-table": {"id": "catalog_reader"},
                        }
                    },
                }
            }
        },
    }


ACTORS = {
    "anonymous": None,
    "link_collaborator": {"id": "link_collaborator"},
    "catalog_reader": {"id": "catalog_reader"},
    "ordinary": {"id": "ordinary"},
    "debugger": {"id": "debugger"},
}


async def _make_datasette(config=None):
    ds = Datasette(config=config if config is not None else _config())
    db = ds.add_memory_database(f"discovery_{uuid.uuid4().hex}", name="archives")
    await db.execute_write(
        "create table shared_directory (id integer primary key, title text)"
    )
    await db.execute_write(
        "create table link_archive (id integer primary key, case_no text)"
    )
    await db.execute_write(
        "create table catalog_archive (id integer primary key, doc text)"
    )
    await db.execute_write(
        "insert into shared_directory (title) values ('shared directory index')"
    )
    await db.execute_write("insert into link_archive (case_no) values ('CF-1')")
    await db.execute_write("insert into catalog_archive (doc) values ('PA-1')")
    await ds.invoke_startup()
    await ds._refresh_schemas()
    return ds


async def _home_snapshot(ds, actor, q=""):
    path = "/.json" + (f"?q={q}" if q else "")
    response = await ds.client.get(path, actor=actor)
    assert response.status_code == 200
    data = response.json()
    names = [f"{item['database']}/{item['name']}" for item in data["items"]]
    return {
        "status": response.status_code,
        "total": data["total"],
        "names": names,
        "private": {item["name"]: item["private"] for item in data["items"]},
    }


async def _jump_labels(ds, actor, q):
    response = await ds.client.get("/-/jump.json", params={"q": q}, actor=actor)
    assert response.status_code == 200
    return [match["name"] for match in response.json()["matches"]]


async def _cursor_children(ds, actor, *, parent="archives", limit=2):
    """Walk the keyset cursor like PaginatedResources.all() does."""
    page = await ds.allowed_resources(
        "discover-table", actor, parent=parent, limit=limit
    )
    children = [resource.child for resource in page.resources]
    page_count = 1
    while page.next:
        page_count += 1
        page = await ds.allowed_resources(
            "discover-table",
            actor,
            parent=parent,
            limit=limit,
            next=page.next,
        )
        children.extend(resource.child for resource in page.resources)
    return children, page_count


async def _direct_status(ds, actor, table, *, html=False):
    path = f"/archives/{table}" if html else f"/archives/{table}.json"
    response = await ds.client.get(path, actor=actor)
    return response.status_code, response


async def test_discover_table_action_is_registered_as_child_action():
    ds = Datasette()
    await ds.invoke_startup()
    try:
        action = ds.actions["discover-table"]
        assert action.resource_class is TableResource
        assert action.also_requires == "view-table"
        assert action.takes_parent and action.takes_child
        # The abbreviation must not collide with an existing action code
        # used by token restriction lists.
        abbreviations = [
            existing.abbr for existing in ds.actions.values() if existing.abbr
        ]
        assert abbreviations.count(action.abbr) == 1
    finally:
        ds.close()


async def test_ordinary_directory_needs_no_discovery_config():
    ds = Datasette()
    await ds.invoke_startup()
    db = ds.add_memory_database(f"plain_{uuid.uuid4().hex}", name="plain")
    await db.execute_write("create table widgets (id integer primary key)")
    await db.execute_write("create table gadgets (id integer primary key)")
    await ds._refresh_schemas()
    try:
        for actor in (None, {"id": "anybody"}):
            view_page = await ds.allowed_resources(
                "view-table", actor, parent="plain", limit=100
            )
            discovery_page = await ds.allowed_resources(
                "discover-table", actor, parent="plain", limit=100
            )
            assert {resource.child for resource in view_page.resources} == {
                "widgets",
                "gadgets",
            }
            # With no discovery rules the new criterion tracks access.
            assert {resource.child for resource in discovery_page.resources} == {
                "widgets",
                "gadgets",
            }
            home = await _home_snapshot(ds, actor)
            assert "plain/widgets" in home["names"]
            assert "plain/gadgets" in home["names"]
    finally:
        ds.close()


async def test_classic_allow_blocks_still_drive_discovery():
    config = {
        "databases": {
            "content": {
                "tables": {
                    "articles": {"allow": {"id": "editor"}},
                    "comments": {"allow": True},
                }
            }
        }
    }
    ds = Datasette(config=config)
    await ds.invoke_startup()
    db = ds.add_memory_database(f"content_{uuid.uuid4().hex}", name="content")
    await db.execute_write("create table articles (id integer primary key)")
    await db.execute_write("create table comments (id integer primary key)")
    await ds._refresh_schemas()
    try:
        anonymous = await _home_snapshot(ds, None)
        assert "content/comments" in anonymous["names"]
        assert "content/articles" not in anonymous["names"]
        assert not any(
            "articles" in label for label in await _jump_labels(ds, None, "articles")
        )

        editor = {"id": "editor"}
        editor_home = await _home_snapshot(ds, editor)
        assert "content/articles" in editor_home["names"]
        assert any(
            "content: articles" == label
            for label in await _jump_labels(ds, editor, "articles")
        )
        editor_response = await ds.client.get("/content/articles.json", actor=editor)
        assert editor_response.status_code == 200
        anonymous_response = await ds.client.get("/content/articles.json", actor=None)
        assert anonymous_response.status_code == 403
    finally:
        ds.close()


async def test_link_only_archive_is_openable_by_url_but_undiscoverable():
    ds = await _make_datasette()
    try:
        collaborator = ACTORS["link_collaborator"]

        # Direct access keeps following the original view-table approval.
        status, response = await _direct_status(ds, collaborator, "link_archive")
        assert status == 200
        assert "CF-1" in response.text
        status, html_response = await _direct_status(
            ds, collaborator, "link_archive", html=True
        )
        assert status == 200
        for actor in (
            ACTORS["anonymous"],
            ACTORS["catalog_reader"],
            ACTORS["ordinary"],
        ):
            status, _ = await _direct_status(ds, actor, "link_archive")
            assert status == 403

        # The two decisions are independent for the same identity.
        assert await ds.allowed(
            action="view-table",
            resource=TableResource("archives", "link_archive"),
            actor=collaborator,
        )
        assert not await ds.allowed(
            action="discover-table",
            resource=TableResource("archives", "link_archive"),
            actor=collaborator,
        )
        assert not await ds.allowed(
            action="discover-table",
            resource=TableResource("archives", "link_archive"),
            actor=None,
        )

        # Homepage list, search, totals and the cursor set never contain it
        # for any local identity.
        for actor in ACTORS.values():
            home = await _home_snapshot(ds, actor)
            assert "archives/link_archive" not in home["names"]
            assert home["total"] == len(home["names"])
            search = await _home_snapshot(ds, actor, q="link_archive")
            assert search["total"] == 0
            assert "archives/link_archive" not in search["names"]
            labels = await _jump_labels(ds, actor, "link_archive")
            assert not any("link_archive" in label for label in labels)
            children, _ = await _cursor_children(ds, actor)
            assert "link_archive" not in children

        # The HTML catalog for the collaborator does not link the archive,
        # even though the direct page renders for them.
        home_page = await ds.client.get("/", actor=collaborator)
        assert 'href="/archives/link_archive"' not in home_page.text
        assert 'href="/archives/shared_directory"' in home_page.text
    finally:
        ds.close()


async def test_same_table_two_identities_totals_match_discovery():
    """Side-by-side results for one table under the two local identities."""
    ds = await _make_datasette()
    evidence = {}
    try:
        for label, actor in (
            ("catalog_reader", ACTORS["catalog_reader"]),
            ("link_collaborator", ACTORS["link_collaborator"]),
        ):
            home = await _home_snapshot(ds, actor)
            search = await _home_snapshot(ds, actor, q="catalog")
            jump = await _jump_labels(ds, actor, "catalog_archive")
            cursor, page_count = await _cursor_children(ds, actor, limit=1)
            direct_json, _ = await _direct_status(ds, actor, "catalog_archive")
            direct_html, _ = await _direct_status(
                ds, actor, "catalog_archive", html=True
            )
            evidence[label] = {
                "home_total": home["total"],
                "home_names": home["names"],
                "search_total": search["total"],
                "jump_matches": jump,
                "cursor_children": cursor,
                "cursor_pages": page_count,
                "direct_json_status": direct_json,
                "direct_html_status": direct_html,
                "target_listed": "archives/catalog_archive" in home["names"],
                "target_in_cursor": "catalog_archive" in cursor,
            }

        reader = evidence["catalog_reader"]
        collaborator = evidence["link_collaborator"]

        # The catalog identity discovers the table in the list and search,
        # pages through it via the cursor and clicks straight through.
        assert reader["target_listed"] is True
        assert reader["home_total"] == 2
        assert reader["search_total"] == 1
        assert any("catalog_archive" in label for label in reader["jump_matches"])
        assert reader["target_in_cursor"] is True
        assert reader["direct_json_status"] == 200
        assert reader["direct_html_status"] == 200

        # The link collaborator has neither the discovery nor the access
        # approval for this table, so every count and page set excludes it.
        assert collaborator["target_listed"] is False
        assert collaborator["home_total"] == 1
        assert collaborator["search_total"] == 0
        assert not any(
            "catalog_archive" in label for label in collaborator["jump_matches"]
        )
        assert collaborator["target_in_cursor"] is False
        assert collaborator["direct_json_status"] == 403
        assert collaborator["direct_html_status"] == 403

        # The returned entry totals differ by exactly the one table whose
        # discovery approval the catalog identity holds.
        assert reader["home_total"] - collaborator["home_total"] == 1

        print("\nSide-by-side results for archives/catalog_archive:")
        for label, snapshot in evidence.items():
            print(f"  {label}: {snapshot}")
    finally:
        ds.close()


async def test_cursor_pages_share_discovery_predicate_across_tokens():
    config = _config()
    config["databases"]["archives"]["tables"]["hidden_archive"] = {
        "permissions": {"discover-table": False}
    }
    ds = await _make_datasette(config=config)
    try:
        await ds.databases["archives"].execute_write(
            "create table hidden_archive (id integer primary key)"
        )
        for index in range(6):
            await ds.databases["archives"].execute_write(
                f"create table page_table_{index:02d} (id integer primary key)"
            )
        await ds._refresh_schemas()

        actor = {"id": "catalog_reader"}
        # catalog_reader discovers catalog_archive, shared_directory and the
        # six default page tables; link_archive and hidden_archive carry
        # explicit discovery denials.
        first = await ds.allowed_resources(
            "discover-table", actor, parent="archives", limit=2
        )
        assert len(first.resources) == 2
        assert first.next is not None
        second = await ds.allowed_resources(
            "discover-table", actor, parent="archives", limit=2, next=first.next
        )
        assert len(second.resources) == 2
        assert second.next is not None
        children, _ = await _cursor_children(ds, actor, limit=2)
        assert "hidden_archive" not in children
        assert "link_archive" not in children
        assert "catalog_archive" in children
        assert "shared_directory" in children
        for index in range(6):
            assert f"page_table_{index:02d}" in children
        # Keyset order is stable across token pages.
        assert children == sorted(children)
        assert len(children) == 8

        # The homepage total for the same database agrees with the cursor set.
        home = await _home_snapshot(ds, actor)
        archive_names = [
            name.split("/", 1)[1]
            for name in home["names"]
            if name.startswith("archives/")
        ]
        assert sorted(children) == sorted(archive_names)
        assert home["total"] == len(children)
    finally:
        ds.close()


async def test_discovery_decision_explains_the_winning_approval():
    ds = await _make_datasette()
    try:
        explanation = await explain_permission_for_resource(
            datasette=ds,
            actor=ACTORS["link_collaborator"],
            action="discover-table",
            parent="archives",
            child="link_archive",
        )
        assert explanation["allowed"] is False
        assert explanation["winning_scope"] == "resource"
        decisive_denies = [
            rule
            for rule in explanation["matched_rules"]
            if rule["decisive"] and rule["effect"] == "deny"
        ]
        assert len(decisive_denies) == 1
        assert "discover-table on archives/link_archive" in decisive_denies[0]["reason"]
        assert any(
            required["action"] == "view-table" and required["allowed"]
            for required in explanation["required_actions"]
        )

        allowed_explanation = await explain_permission_for_resource(
            datasette=ds,
            actor=ACTORS["catalog_reader"],
            action="discover-table",
            parent="archives",
            child="catalog_archive",
        )
        assert allowed_explanation["allowed"] is True
        assert allowed_explanation["winning_scope"] == "resource"
        assert any(
            rule["decisive"]
            and rule["effect"] == "allow"
            and "discover-table on archives/catalog_archive" in rule["reason"]
            for rule in allowed_explanation["matched_rules"]
        )

        # The resource list endpoint surfaces the same winning rule reasons
        # to actors with the permission-debug approval.
        response = await ds.client.get(
            "/-/allowed.json",
            params={"action": "discover-table", "parent": "archives"},
            actor=ACTORS["debugger"],
        )
        assert response.status_code == 200
        payload = response.json()
        assert payload["action"] == "discover-table"
        by_resource = {item["resource"]: item for item in payload["items"]}
        assert "/archives/shared_directory" in by_resource
        reasons = by_resource["/archives/shared_directory"].get("reason")
        assert isinstance(reasons, list) and reasons
        assert any("discovery" in reason for reason in reasons)
        # The explicitly narrowed archives are absent from the debug list
        # for the debugger identity too.
        assert "/archives/link_archive" not in by_resource
        assert "/archives/catalog_archive" not in by_resource
    finally:
        ds.close()


async def test_discovery_identity_uses_sqlite_case_folding():
    config = {
        "databases": {
            "data": {
                "tables": {
                    "Archive": {"permissions": {"discover-table": {"id": "reader"}}}
                }
            }
        }
    }
    ds = Datasette(config=config)
    await ds.invoke_startup()
    db = ds.add_memory_database(f"case_{uuid.uuid4().hex}", name="data")
    await db.execute_write("create table ARCHIVE (id integer primary key)")
    await ds._refresh_schemas()
    try:
        reader = {"id": "reader"}
        assert await ds.allowed(
            action="discover-table",
            resource=TableResource("data", "archive"),
            actor=reader,
        )
        assert await ds.allowed(
            action="discover-table",
            resource=TableResource("data", "ARCHIVE"),
            actor=reader,
        )
        assert not await ds.allowed(
            action="discover-table",
            resource=TableResource("data", "Archive"),
            actor={"id": "other"},
        )
        page = await ds.allowed_resources(
            "discover-table", reader, parent="data", include_reasons=True
        )
        resources = [resource async for resource in page.all()]
        assert [resource.child for resource in resources] == ["ARCHIVE"]
        assert resources[0].reasons
    finally:
        ds.close()
