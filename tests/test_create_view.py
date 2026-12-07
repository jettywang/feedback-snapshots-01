import pytest

from sqlite_utils.db import ViewReleaseError
from sqlite_utils.utils import OperationalError


def test_create_view(fresh_db):
    fresh_db.create_view("bar", "select 1 + 1")
    rows = fresh_db.execute("select * from bar").fetchall()
    assert [(2,)] == rows


def test_create_view_error(fresh_db):
    fresh_db.create_view("bar", "select 1 + 1")
    with pytest.raises(OperationalError):
        fresh_db.create_view("bar", "select 1 + 2")


def test_create_view_only_arrow_one_param(fresh_db):
    with pytest.raises(ValueError):
        fresh_db.create_view("bar", "select 1 + 2", ignore=True, replace=True)


def test_create_view_ignore(fresh_db):
    fresh_db.create_view("bar", "select 1 + 1").create_view(
        "bar", "select 1 + 2", ignore=True
    )
    rows = fresh_db.execute("select * from bar").fetchall()
    assert [(2,)] == rows


def test_create_view_replace(fresh_db):
    fresh_db.create_view("bar", "select 1 + 1").create_view(
        "bar", "select 1 + 2", replace=True
    )
    rows = fresh_db.execute("select * from bar").fetchall()
    assert [(3,)] == rows


def test_create_view_replace_with_same_does_nothing(fresh_db):
    fresh_db.create_view("bar", "select 1 + 1")
    initial_version = fresh_db.execute("PRAGMA schema_version").fetchone()[0]
    fresh_db.create_view("bar", "select 1 + 1", replace=True)
    after_version = fresh_db.execute("PRAGMA schema_version").fetchone()[0]
    assert after_version == initial_version


def _security_fixture(db):
    db.executescript("""
        create table current_security(id integer primary key, name text, level text);
        create table next_security(id integer primary key, name text, level text, note text);
        insert into current_security values (1, 'alpha', 'high'), (2, 'beta', 'low');
        insert into next_security values (1, 'alpha', 'high', 'pending'), (2, 'beta', 'low', 'pending');
    """)
    db.create_view("security_fields", "select id, name, level from current_security")


def test_preview_view_keeps_live_definition(fresh_db):
    _security_fixture(fresh_db)
    result = fresh_db.preview_view(
        "security_fields",
        "select id, name, level, note from next_security",
        project_columns=["id", "name", "level"],
    )
    assert result.action == "preview"
    # Preview reads from the candidate source but exposes the original columns
    assert result.preview.columns == ("id", "name", "level")
    assert result.preview.sources == ("next_security",)
    assert result.previous.sources == ("current_security",)
    rows = {row["name"]: row for row in result.preview_rows}
    assert rows == {
        "alpha": {"id": 1, "name": "alpha", "level": "high"},
        "beta": {"id": 2, "name": "beta", "level": "low"},
    }
    # The live view and its results are untouched
    assert fresh_db.view("security_fields").schema == (
        'CREATE VIEW "security_fields" AS select id, name, level from current_security'
    )
    assert list(fresh_db.view("security_fields").rows) == [
        {"id": 1, "name": "alpha", "level": "high"},
        {"id": 2, "name": "beta", "level": "low"},
    ]
    # The temporary preview view is not left behind
    assert "security_fields_preview" not in fresh_db.view_names()


def test_preview_view_projection_changes_data_source_only(fresh_db):
    _security_fixture(fresh_db)
    result = fresh_db.preview_view(
        "security_fields",
        "select id, name, level, note from next_security",
        project_columns=["id", "name", "level"],
    )
    full = fresh_db.preview_view(
        "security_fields", "select id, name, level, note from next_security"
    )
    # Narrowing the preview is not the same candidate as exposing the note
    assert result.preview.sources == ("next_security",)
    assert full.preview.columns == ("id", "name", "level", "note")
    assert [row["name"] for row in full.preview_rows] == ["alpha", "beta"]


def test_release_view_requires_matching_preview(fresh_db):
    _security_fixture(fresh_db)
    with pytest.raises(ViewReleaseError) as excinfo:
        fresh_db.release_view(
            "security_fields",
            "select id, name, level, note from next_security",
            project_columns=["id", "name", "level"],
        )
    assert "preview_view" in str(excinfo.value)
    assert (
        fresh_db.view("security_fields").schema
        == 'CREATE VIEW "security_fields" AS select id, name, level from current_security'
    )


def test_release_view_ignores_preview_of_other_definition(fresh_db):
    _security_fixture(fresh_db)
    fresh_db.preview_view(
        "security_fields",
        "select id, name, level, note from next_security",
        project_columns=["id", "name", "level"],
    )
    # Same source, but the preview exposed the added column - not the same review
    with pytest.raises(ViewReleaseError):
        fresh_db.release_view(
            "security_fields",
            "select id, name, level, note from next_security",
        )


def test_interrupted_release_records_registered_but_keeps_old(fresh_db):
    _security_fixture(fresh_db)
    fresh_db.preview_view(
        "security_fields",
        "select id, name, level, note from next_security",
        project_columns=["id", "name", "level"],
    )
    result = fresh_db.release_view(
        "security_fields",
        "select id, name, level, note from next_security",
        project_columns=["id", "name", "level"],
        interrupt=True,
    )
    assert result.action == "interrupted-release"
    # The open transaction had registered the new definition and reported its rows
    assert result.registered.columns == ("id", "name", "level", "note")
    assert result.registered.sources == ("next_security",)
    assert {row["name"]: row["note"] for row in result.registered_rows} == {
        "alpha": "pending",
        "beta": "pending",
    }
    # The rollback restored the old definition, source and values
    assert result.visible.sql == result.previous.sql
    assert result.visible.sources == ("current_security",)
    assert result.visible_rows == result.previous_rows
    assert result.schema_version_after == result.schema_version_before
    assert fresh_db.view("security_fields").sources == ("current_security",)


def test_release_view_switches_definition_and_source(fresh_db):
    _security_fixture(fresh_db)
    fresh_db.preview_view(
        "security_fields",
        "select id, name, level, note from next_security",
        project_columns=["id", "name", "level"],
    )
    result = fresh_db.release_view(
        "security_fields",
        "select id, name, level, note from next_security",
        project_columns=["id", "name", "level"],
    )
    assert result.action == "release"
    assert result.registered == result.visible
    assert result.visible.sources == ("next_security",)
    assert {row["name"]: row["note"] for row in result.visible_rows} == {
        "alpha": "pending",
        "beta": "pending",
    }
    live = fresh_db.view("security_fields")
    assert live.sources == ("next_security",)
    assert live.schema == result.visible.sql
    assert live.columns_dict.keys() == {"id", "name", "level", "note"}
    assert result.schema_version_after > result.schema_version_before


def test_release_view_readback_matches_sqlite_master(fresh_db):
    _security_fixture(fresh_db)
    fresh_db.preview_view("security_fields", "select id, name from next_security")
    result = fresh_db.release_view("security_fields", "select id, name from next_security")
    stored = fresh_db.execute(
        "select sql from sqlite_master where type = 'view' and name = 'security_fields'"
    ).fetchone()[0]
    assert result.visible.sql == stored
    assert result.registered.sql == stored
    assert result.visible.columns == ("id", "name")
    assert result.visible.sources == ("next_security",)


def test_release_view_without_preview_allowed_when_opted_out(fresh_db):
    _security_fixture(fresh_db)
    result = fresh_db.release_view(
        "security_fields",
        "select id, name, level, note from next_security",
        require_preview=False,
    )
    assert result.visible.sources == ("next_security",)
    assert result.visible.columns == ("id", "name", "level", "note")


def test_view_sources_follows_nested_views(fresh_db):
    fresh_db.executescript("""
        create table base(id integer primary key, name text);
        create table joined(id integer primary key, note text);
        create view inner_view as select id, name from base;
        create view outer_view as
            select inner_view.id, inner_view.name, joined.note
            from inner_view join joined on inner_view.id = joined.id;
    """)
    assert fresh_db.view("inner_view").sources == ("base",)
    assert fresh_db.view("outer_view").sources == ("base", "joined")


def test_preview_rejects_compound_candidate(fresh_db):
    _security_fixture(fresh_db)
    with pytest.raises(ViewReleaseError):
        fresh_db.preview_view(
            "security_fields",
            "select id, name from next_security; drop view security_fields",
        )


def test_preview_rejects_non_select_candidate(fresh_db):
    _security_fixture(fresh_db)
    with pytest.raises(ViewReleaseError):
        fresh_db.preview_view(
            "security_fields", "drop view security_fields"
        )


def test_preview_does_not_clobber_existing_preview_named_view(fresh_db):
    _security_fixture(fresh_db)
    fresh_db.create_view("security_fields_preview", "select 1 as sentinel")
    result = fresh_db.preview_view(
        "security_fields", "select id, name, level from next_security"
    )
    assert result.preview.name != "security_fields_preview"
    # The unrelated view survives and keeps its own definition
    assert fresh_db.view("security_fields_preview").schema == (
        'CREATE VIEW "security_fields_preview" AS select 1 as sentinel'
    )
    assert fresh_db.view_names() == ["security_fields", "security_fields_preview"]


def test_candidate_accepts_full_create_view_statement(fresh_db):
    _security_fixture(fresh_db)
    candidate = 'CREATE VIEW "security_fields" AS select id, name from next_security'
    fresh_db.preview_view("security_fields", candidate)
    result = fresh_db.release_view("security_fields", candidate)
    assert result.visible.columns == ("id", "name")
    assert result.visible.sources == ("next_security",)


def test_view_release_three_timepoints(fresh_db):
    """Old still queryable, candidate not live, new live - each read from SQLite."""
    fresh_db.executescript("""
        create table approved_source(id integer primary key, name text, level text);
        create table pending_source(id integer primary key, name text, level text, note text);
        insert into approved_source values (1, 'alpha', 'high'), (2, 'beta', 'low');
        insert into pending_source values (1, 'alpha', 'high', 'review'), (2, 'beta', 'low', 'review');
        create view oncall_security as select id, name, level from approved_source;
    """)
    candidate_sql = "select id, name, level, note from pending_source"
    old_columns = ("id", "name", "level")

    def live_state():
        view = fresh_db.view("oncall_security")
        stored = fresh_db.execute(
            "select sql from sqlite_master where type = 'view' and name = 'oncall_security'"
        ).fetchone()[0]
        return tuple(c.name for c in view.columns), view.sources, stored, list(view.rows)

    # Time point 1: preview - old definition is still what on-call queries run
    preview = fresh_db.preview_view(
        "oncall_security", candidate_sql, project_columns=old_columns
    )
    assert preview.preview.columns == old_columns
    assert preview.preview.sources == ("pending_source",)
    assert preview.preview_rows == (
        {"id": 1, "name": "alpha", "level": "high"},
        {"id": 2, "name": "beta", "level": "low"},
    )
    assert live_state() == (
        old_columns,
        ("approved_source",),
        'CREATE VIEW oncall_security as select id, name, level from approved_source',
        [
            {"id": 1, "name": "alpha", "level": "high"},
            {"id": 2, "name": "beta", "level": "low"},
        ],
    )
    assert "oncall_security_roundtrip" not in fresh_db.view_names()
    assert fresh_db.view_names() == ["oncall_security"]

    # Time point 2: the switch is interrupted - registered version is discarded
    interrupted = fresh_db.release_view(
        "oncall_security",
        candidate_sql,
        project_columns=old_columns,
        interrupt=True,
    )
    assert interrupted.action == "interrupted-release"
    assert interrupted.registered.sources == ("pending_source",)
    assert interrupted.registered_rows[0]["note"] == "review"
    assert live_state() == (
        old_columns,
        ("approved_source",),
        'CREATE VIEW oncall_security as select id, name, level from approved_source',
        [
            {"id": 1, "name": "alpha", "level": "high"},
            {"id": 2, "name": "beta", "level": "low"},
        ],
    )
    # The preview survives the interruption and can be approved again
    assert "oncall_security" in fresh_db._view_previews

    # Time point 3: the switch completes - new source, added column now public
    released = fresh_db.release_view(
        "oncall_security", candidate_sql, project_columns=old_columns
    )
    assert released.registered.sql == released.visible.sql
    assert live_state() == (
        ("id", "name", "level", "note"),
        ("pending_source",),
        'CREATE VIEW "oncall_security" AS select id, name, level, note from pending_source',
        [
            {"id": 1, "name": "alpha", "level": "high", "note": "review"},
            {"id": 2, "name": "beta", "level": "low", "note": "review"},
        ],
    )


def test_preview_does_not_expose_added_column_when_projected(fresh_db):
    """Reviewer sees old columns; the candidate source's extra column stays hidden."""
    _security_fixture(fresh_db)
    result = fresh_db.preview_view(
        "security_fields",
        "select id, name, level, note from next_security",
        project_columns=["id", "name", "level"],
    )
    assert set(result.preview_rows[0]) == {"id", "name", "level"}
    assert "note" not in result.preview_rows[0]
    # Read from SQLite's own view metadata, not from the SQL string
    assert result.preview.columns == ("id", "name", "level")


def test_aborted_preview_is_not_released(fresh_db):
    """A failed preview must not leave an approvable definition behind."""
    _security_fixture(fresh_db)
    with pytest.raises(OperationalError):
        fresh_db.preview_view(
            "security_fields", "select id, name from missing_table"
        )
    assert "security_fields" not in fresh_db._view_previews
    assert fresh_db.view_names() == ["security_fields"]


def test_release_refuses_source_swapped_since_preview(fresh_db):
    """Same SQL text, same preview SQL, but a different table is now read."""
    fresh_db.executescript("""
        create table approved_source(id integer primary key, name text, level text);
        create table swapped_source(id integer primary key, name text, level text);
        create table live_source(id integer primary key, name text, level text);
        insert into approved_source values (1, 'alpha', 'high');
        insert into swapped_source values (1, 'alpha', 'high');
        create view approval_source as select id, name, level from approved_source;
        create view oncall_security as select id, name, level from live_source;
    """)
    candidate_sql = "select id, name, level from approval_source"
    preview = fresh_db.preview_view("oncall_security", candidate_sql)
    assert preview.preview.sources == ("approved_source",)

    # Repoint the intermediate view without changing the candidate SQL text
    fresh_db.execute("drop view approval_source")
    fresh_db.execute(
        "create view approval_source as select id, name, level from swapped_source"
    )
    with pytest.raises(ViewReleaseError) as excinfo:
        fresh_db.release_view("oncall_security", candidate_sql)
    assert "approved preview" in str(excinfo.value)
    # The refused release rolled back - the live view is untouched
    assert fresh_db.view("oncall_security").sources == ("live_source",)
    assert sorted(fresh_db.view_names()) == ["approval_source", "oncall_security"]


def test_interrupt_skips_source_validation_and_reports_registered(fresh_db):
    """An interrupted rehearsal is evidence only; it must not commit new sources."""
    fresh_db.executescript("""
        create table approved_source(id integer primary key, name text);
        create table swapped_source(id integer primary key, name text);
        create table live_source(id integer primary key, name text);
        insert into approved_source values (1, 'alpha');
        insert into swapped_source values (1, 'alpha');
        create view approval_source as select id, name from approved_source;
        create view oncall_security as select id, name from live_source;
    """)
    candidate_sql = "select id, name from approval_source"
    fresh_db.preview_view("oncall_security", candidate_sql)
    fresh_db.execute("drop view approval_source")
    fresh_db.execute(
        "create view approval_source as select id, name from swapped_source"
    )
    result = fresh_db.release_view("oncall_security", candidate_sql, interrupt=True)
    assert result.registered.sources == ("swapped_source",)
    assert result.visible.sources == ("live_source",)
    assert fresh_db.view("oncall_security").sources == ("live_source",)
