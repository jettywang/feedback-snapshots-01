import json
import sqlite3

import pytest

from sqlite_utils import Database


def _entries_since(db, start):
    return db.audit.entries[start:]


def test_audit_is_off_by_default():
    assert Database(memory=True).audit is None
    # Tracing keeps working untouched when auditing is not enabled
    collected = []
    db = Database(
        memory=True,
        recursive_triggers=False,
        tracer=lambda sql, params: collected.append(sql),
    )
    db.executescript("create table t(id integer primary key);")
    assert collected == ["create table t(id integer primary key);"]
    assert db.audit is None


def test_audit_parameters_are_metadata_only(fresh_db):
    db = Database(memory=True, audit=True)
    db.execute("create table t(id integer primary key, name text unique)")
    start = len(db.audit)
    db.execute("insert into t values (:id, :name)", {"id": 1, "name": "TopSecret"})

    plan = [e for e in _entries_since(db, start) if e.phase == "plan"][-1]
    assert plan.statement == "insert into t values (:id, :name)"
    assert [(p.name, p.type) for p in plan.parameters] == [
        ("id", "int"),
        ("name", "str"),
    ]
    assert plan.parameter_count == 2
    # The plan carries only approved parameter metadata - never the value
    plan_dict = plan.as_dict()
    assert "TopSecret" not in json.dumps(plan_dict)
    # The consume entry records the statement SQLite rendered with literal text;
    # that is the connection's own observation, not the bound parameter inventory
    consumed = [e for e in _entries_since(db, start) if e.phase == "consume"][-2]
    assert consumed.origin == plan.sequence
    assert consumed.parameters == ()


def test_audit_receipt_omits_internal_keys(fresh_db):
    db = Database(memory=True, audit=True)
    db.execute("create table t(id integer primary key)")
    receipt = db.audit.as_receipt()
    for entry in receipt:
        assert "sequence" not in entry
        assert "origin" not in entry
    # dicts remain available for full internal inspection
    assert all("sequence" in entry for entry in db.audit.as_dicts())


def test_audit_normal_bound_call(fresh_db):
    db = Database(memory=True, audit=True)
    db.execute("create table t(id integer primary key, name text unique)")
    start = len(db.audit)
    db.execute("insert into t values (?, ?)", [10, "Cleo"])

    phases = [(e.phase, e.result, e.statement) for e in _entries_since(db, start)]
    # Plan records placeholders; consume records what the connection ran,
    # including the implicit transaction wrapper SQLite itself issued
    assert phases[0] == ("plan", None, "insert into t values (?, ?)")
    assert ("consume", "ok", "BEGIN ") in phases
    assert ("consume", "ok", "insert into t values (10, 'Cleo')") in phases
    assert ("consume", "ok", "COMMIT") in phases
    assert phases[-1][:2] == ("transaction", "AUTOCOMMIT")
    assert list(db.table("t").rows) == [{"id": 10, "name": "Cleo"}]


def test_audit_script_two_steps_commits(fresh_db):
    db = Database(memory=True, audit=True)
    db.execute("create table t(id integer primary key, name text unique)")
    start = len(db.audit)

    with db.atomic():
        db.executescript(
            "insert into t values (1, 'Cleo'); insert into t values (2, 'Pancakes');"
        )

    entries = _entries_since(db, start)
    plan = [e for e in entries if e.phase == "plan"][0]
    consumed = [e for e in entries if e.phase == "consume"]
    assert plan.statement == (
        "insert into t values (1, 'Cleo'); insert into t values (2, 'Pancakes');"
    )
    # The script is split into two statements the connection really consumed,
    # each attributed back to the single planned script
    assert [e.statement for e in consumed] == [
        "insert into t values (1, 'Cleo');",
        "insert into t values (2, 'Pancakes');",
    ]
    assert all(e.origin == plan.sequence and e.result == "ok" for e in consumed)
    assert [e.result for e in entries if e.phase == "transaction"] == [
        "IN_TRANSACTION",
        "PENDING",
        "COMMITTED",
    ]
    # Both statements are visible in the database after the commit
    assert list(db.table("t").rows) == [
        {"id": 1, "name": "Cleo"},
        {"id": 2, "name": "Pancakes"},
    ]


@pytest.mark.parametrize("key", [1, 2])
def test_audit_script_constraint_error_rolls_back(fresh_db, key):
    """
    First statement succeeds, second hits a plain constraint error.

    Inside a transaction the pending first write is rolled back - and the audit
    says so - while the same script outside a transaction leaves its first,
    already-committed statement behind.
    """
    db = Database(memory=True, audit=True)
    db.execute("create table t(id integer primary key, name text unique)")
    db.execute("insert into t values (99, 'Existing')")
    script = (
        f"insert into t values ({key}, 'First'); "
        f"insert into t values ({key}, 'Duplicate');"
    )
    start = len(db.audit)

    with pytest.raises(sqlite3.IntegrityError):
        with db.atomic():
            db.executescript(script)

    entries = _entries_since(db, start)
    consumed = [e for e in entries if e.phase == "consume"]
    assert [e.result for e in consumed] == ["ok", "error"]
    assert "UNIQUE constraint failed" in consumed[1].error
    assert consumed[1].statement.endswith(f"insert into t values ({key}, 'Duplicate');")
    states = [e.result for e in entries if e.phase == "transaction"]
    assert states == ["IN_TRANSACTION", "PENDING", "ROLLED_BACK"]
    # The successful first step did not survive the rollback
    assert list(db.table("t").rows) == [{"id": 99, "name": "Existing"}]
    assert db.audit.transaction_state() == "AUTOCOMMIT"


def test_audit_script_constraint_error_outside_transaction_keeps_first_step(fresh_db):
    db = Database(memory=True, audit=True)
    db.execute("create table t(id integer primary key, name text unique)")
    start = len(db.audit)

    with pytest.raises(sqlite3.IntegrityError):
        db.executescript(
            "insert into t values (1, 'First'); "
            "insert into t values (1, 'Duplicate');"
        )

    entries = _entries_since(db, start)
    consumed = [e for e in entries if e.phase == "consume"]
    assert [e.result for e in consumed] == ["ok", "error"]
    assert "UNIQUE constraint failed" in consumed[1].error
    states = [e.result for e in entries if e.phase == "transaction"]
    # No transaction was open, so the first statement had already persisted
    assert states == ["AUTOCOMMIT"]
    assert list(db.table("t").rows) == [{"id": 1, "name": "First"}]


def test_audit_execute_failure_records_error(fresh_db):
    db = Database(memory=True, audit=True)
    db.execute("create table t(id integer primary key)")
    db.execute("insert into t values (1)")

    with pytest.raises(sqlite3.IntegrityError):
        db.execute("insert into t values (?)", [1])

    plan = [e for e in db.audit.entries if e.phase == "plan"][-1]
    consumed = [e for e in db.audit.entries if e.phase == "consume"][-1]
    assert consumed.result == "error"
    assert "UNIQUE constraint failed" in consumed.error
    assert consumed.origin == plan.sequence
    assert db.audit.transaction_state() == "ROLLED_BACK"
