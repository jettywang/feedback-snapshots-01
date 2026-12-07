"""Tests for the case-review unique-index audit helpers.

The audit intentionally lives under ``tests/case_review`` so it never changes
the shipped sqlite-utils package; these tests exercise it through the same
public API an auditor would use.
"""

import pytest

from sqlite_utils import Database

from tests.case_review import (
    build_sample_database,
    collect_index_evidence,
    render_brief,
    render_full_report,
)
from tests.case_review.audit import (
    DuplicateProbe,
    IndexEvidence,
    UniqueKeyPart,
    _normalize_expression,
    parse_create_index,
)


@pytest.fixture
def reviewed_db():
    return build_sample_database(Database(memory=True))


def _evidence_by_name(db):
    return {item.name: item for item in collect_index_evidence(db, "case_records")}


def test_sample_database_is_legal_and_loads(reviewed_db):
    table = reviewed_db.table("case_records")
    assert table.count == 5
    # Two real unique indexes plus one ordinary index, all user-created.
    names = {index.name for index in table.indexes}
    assert names == {"u_biz_no_active", "u_expr_tax_region", "idx_status"}


def test_parse_create_index_plain_composite_and_partial():
    table_name, keys, where = parse_create_index(
        'CREATE UNIQUE INDEX ix ON "my table"(a, b DESC) WHERE a IS NOT NULL'
    )
    assert table_name == "my table"
    assert keys == ["a", "b DESC"]
    assert where == "a IS NOT NULL"


def test_parse_create_index_keeps_nested_commas_and_where():
    table_name, keys, where = parse_create_index(
        "CREATE INDEX ix ON t(lower(coalesce(a, b)), c) WHERE coalesce(a, '') <> 'x,y'"
    )
    assert table_name == "t"
    # The comma inside lower(coalesce(a, b)) must not split the key entry.
    assert [_normalize_expression(key) for key in keys] == [
        "lower(coalesce(a, b))",
        "c",
    ]
    assert where == "coalesce(a, '') <> 'x,y'"


def test_parse_create_index_non_partial_has_no_where():
    _, _, where = parse_create_index("CREATE INDEX ix ON t(a)")
    assert where is None


def test_only_unique_indexes_are_collected(reviewed_db):
    evidence = collect_index_evidence(reviewed_db, "case_records")
    assert {item.name for item in evidence} == {
        "u_biz_no_active",
        "u_expr_tax_region",
    }
    all_indexes = collect_index_evidence(
        reviewed_db, "case_records", only_unique=False
    )
    assert {item.name for item in all_indexes} == {
        "u_biz_no_active",
        "u_expr_tax_region",
        "idx_status",
    }


def test_expression_index_exposes_actual_expression_and_inputs(reviewed_db):
    item = _evidence_by_name(reviewed_db)["u_expr_tax_region"]
    assert isinstance(item, IndexEvidence)
    assert item.unique is True
    assert item.partial is False
    assert item.where_clause is None
    assert item.key_parts == (
        UniqueKeyPart(
            seqno=0,
            expression="lower(tax_id)",
            column=None,
            descending=False,
            collation="BINARY",
            referenced_columns=("tax_id",),
        ),
        UniqueKeyPart(
            seqno=1,
            expression="region",
            column="region",
            descending=False,
            collation="BINARY",
            referenced_columns=("region",),
        ),
    )
    # The brief interface hides the expression (None); the evidence layer does not.
    assert item.key_columns == ("region",)
    assert item.referenced_columns == ("tax_id", "region")


def test_partial_index_records_where_clause_and_scope_counts(reviewed_db):
    item = _evidence_by_name(reviewed_db)["u_biz_no_active"]
    assert item.partial is True
    assert item.where_clause == "status = 'active'"
    assert item.in_scope_count == 3
    assert item.out_of_scope_count == 2
    in_scope_statuses = {row["status"] for row in item.in_scope_rows}
    assert in_scope_statuses == {"active"}
    out_statuses = {row["status"] for row in item.out_of_scope_rows}
    assert out_statuses == {"closed", "void"}


def test_pragma_metadata_is_retained_for_independent_check(reviewed_db):
    for item in collect_index_evidence(reviewed_db, "case_records"):
        assert item.pragma_index_list["unique"] == 1
        assert item.create_sql.upper().startswith("CREATE UNIQUE INDEX")
        # Every key entry has a matching xinfo row carrying key=1.
        xinfo_keys = [row for row in item.pragma_index_xinfo if row["key"] == 1]
        assert len(xinfo_keys) == len(item.key_parts)


def test_within_scope_duplicate_is_actually_rejected(reviewed_db):
    for item in collect_index_evidence(reviewed_db, "case_records"):
        within = next(
            probe for probe in item.probes if probe.label == "duplicate key within index scope"
        )
        assert isinstance(within, DuplicateProbe)
        assert within.rejected is True
        assert within.error is not None
        assert item.name in within.error or "biz_no" in within.error


def test_expression_collision_depends_on_the_expression_not_raw_value(reviewed_db):
    # Rows 1 ('TA-100') and 3 ('ta-100') share lower(tax_id) but differ by
    # region, so both coexist; forcing the same (lower(tax_id), region) pair is
    # what the audit proves is rejected.
    rows = reviewed_db.execute_returning_dicts(
        "SELECT id, tax_id, region FROM case_records ORDER BY id"
    )
    assert rows[0]["tax_id"] == "TA-100"
    assert rows[2]["tax_id"] == "ta-100"
    item = _evidence_by_name(reviewed_db)["u_expr_tax_region"]
    probe = item.probes[0]
    assert probe.rejected is True
    assert "u_expr_tax_region" in probe.error


def test_out_of_scope_duplicate_is_allowed_and_rolls_back(reviewed_db):
    item = _evidence_by_name(reviewed_db)["u_biz_no_active"]
    out_of_scope = next(
        probe
        for probe in item.probes
        if probe.label.startswith("duplicate key outside partial-index WHERE")
    )
    assert out_of_scope.rejected is False
    assert out_of_scope.error is None
    # The probe keeps the colliding biz_no but makes status fail the filter.
    bound = dict(
        zip(
            ("id", "biz_no", "tax_id", "region", "status", "party_name"),
            out_of_scope.parameters,
        )
    )
    assert bound["biz_no"] == "B-001"
    assert bound["status"] != "active"


def test_probes_never_persist_rows(reviewed_db):
    before = reviewed_db.execute_returning_dicts(
        "SELECT * FROM case_records ORDER BY id"
    )
    collect_index_evidence(reviewed_db, "case_records")
    after = reviewed_db.execute_returning_dicts(
        "SELECT * FROM case_records ORDER BY id"
    )
    assert before == after
    assert reviewed_db.table("case_records").count == 5


def test_rolled_back_probe_leaves_no_dangling_savepoint(reviewed_db):
    collect_index_evidence(reviewed_db, "case_records")
    # A new SAVEPOINT/RELEASE must work cleanly, proving none was left open.
    reviewed_db.execute("SAVEPOINT post_audit")
    reviewed_db.execute("RELEASE SAVEPOINT post_audit")


def test_brief_interface_is_unchanged_and_still_shows_columns(reviewed_db):
    text = render_brief(reviewed_db, "case_records")
    assert "u_biz_no_active: UNIQUE PARTIAL columns=['biz_no']" in text
    # Expression index still reports None in the brief view, as upstream does.
    assert "u_expr_tax_region: UNIQUE columns=[None, 'region']" in text


def test_full_report_contains_evidence_and_sample_rows(reviewed_db):
    evidence = collect_index_evidence(reviewed_db, "case_records")
    report = render_full_report(evidence)
    assert "lower(tax_id)" in report
    assert "WHERE clause: status = 'active'" in report
    assert "Rows in scope: 3; outside scope: 2" in report
    assert "REJECTED (IntegrityError)" in report
    assert "ALLOWED" in report
    assert "bound parameters:" in report


def test_audit_runs_against_on_disk_database(tmp_path):
    path = tmp_path / "review.db"
    db = build_sample_database(Database(path))
    db.close()

    reopened = Database(path)
    before = reopened.table("case_records").count
    evidence = collect_index_evidence(reopened, "case_records")
    assert reopened.table("case_records").count == before
    assert {item.name for item in evidence} == {
        "u_biz_no_active",
        "u_expr_tax_region",
    }
    reopened.close()


def test_ordinary_non_unique_index_does_not_appear_in_unique_evidence(reviewed_db):
    # The ordinary index is still visible through the unchanged brief interface
    # but excluded from the unique-index evidence until only_unique=False.
    brief = render_brief(reviewed_db, "case_records")
    assert "idx_status: index columns=['status']" in brief
    unique_names = {
        item.name
        for item in collect_index_evidence(reviewed_db, "case_records")
    }
    assert "idx_status" not in unique_names
    all_names = {
        item.name
        for item in collect_index_evidence(
            reviewed_db, "case_records", only_unique=False
        )
    }
    assert "idx_status" in all_names


def test_descending_and_collation_are_captured():
    db = Database(memory=True)
    db.executescript(
        """
        CREATE TABLE t (a TEXT, b TEXT);
        CREATE UNIQUE INDEX ix ON t(a DESC, b COLLATE NOCASE);
        """
    )
    item = collect_index_evidence(db, "t")[0]
    assert item.key_parts[0].descending is True
    assert item.key_parts[0].expression == "a DESC"
    assert item.key_parts[1].collation == "NOCASE"


def test_quoted_identifier_with_double_quote_is_handled():
    db = Database(memory=True)
    db['we"ird'].insert({"id": 1, 'co"l': "x"}, pk="id")
    db['we"ird'].create_index(['co"l'], unique=True)
    evidence = collect_index_evidence(db, 'we"ird')
    assert evidence[0].key_columns == ('co"l',)
    assert evidence[0].probes[0].rejected is True


def test_empty_table_keeps_metadata_but_runs_no_probes():
    db = Database(memory=True)
    db.executescript(
        "CREATE TABLE empty (a TEXT, b TEXT); "
        "CREATE UNIQUE INDEX ix ON empty(a) WHERE b IS NULL;"
    )
    item = collect_index_evidence(db, "empty")[0]
    assert item.partial is True
    assert item.where_clause == "b IS NULL"
    assert item.probes == ()
    assert item.in_scope_count == 0


def test_not_null_predicate_without_out_of_scope_row_skips_probe():
    db = Database(memory=True)
    db.executescript(
        """
        CREATE TABLE strict_t (id INTEGER PRIMARY KEY, code TEXT, kind TEXT NOT NULL);
        CREATE UNIQUE INDEX ux ON strict_t(code) WHERE kind = 'open';
        INSERT INTO strict_t VALUES (1, 'C1', 'open');
        """
    )
    item = collect_index_evidence(db, "strict_t")[0]
    labels = [probe.label for probe in item.probes]
    assert "duplicate key within index scope" in labels
    skipped = next(
        probe
        for probe in item.probes
        if probe.label == "duplicate key outside partial-index WHERE"
    )
    assert skipped.rejected is False
    assert skipped.sql.startswith("-- skipped")
    assert "kind" in skipped.sql
    # The skipped probe must not leave a row behind.
    assert db.table("strict_t").count == 1


def test_partial_index_reuses_existing_out_of_scope_value():
    db = Database(memory=True)
    db.executescript(
        """
        CREATE TABLE orders (id INTEGER PRIMARY KEY, code TEXT NOT NULL, kind TEXT NOT NULL);
        CREATE UNIQUE INDEX u_code_open ON orders(code) WHERE kind = 'open';
        INSERT INTO orders VALUES (1, 'C1', 'open'), (2, 'C1', 'closed');
        """
    )
    item = collect_index_evidence(db, "orders")[0]
    out_of_scope = next(
        probe
        for probe in item.probes
        if probe.label.startswith("duplicate key outside partial-index WHERE")
    )
    assert out_of_scope.rejected is False
    bound = dict(zip(("id", "code", "kind"), out_of_scope.parameters))
    # Reuses the real out-of-scope value rather than inventing one.
    assert bound == {"id": 3, "code": "C1", "kind": "closed"}
    assert db.table("orders").count == 2
