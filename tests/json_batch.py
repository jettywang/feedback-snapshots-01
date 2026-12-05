"""Tests for playhouse.json_batch: exact-path batch JSON update chain.

These tests are self-contained (temporary SQLite files, no external services)
and exercise the same boundaries as the standalone ``verify_json_batch.py``
demo: dotted complete keys vs nested paths, array items, JSON null vs missing,
deletion, two-connection condition failure and transaction rollback.
"""

import json
import os
import sqlite3

import pytest

from peewee import AutoField, CharField, Model, SqliteDatabase

from playhouse.json_batch import (
    BatchConditionError,
    JsonBatch,
    JsonBatchRunner,
    JsonPath,
    Key,
    MISSING,
    JSON_NULL,
    WritePolicy,
    remove_op,
    set_op,
)
from playhouse.sqlite_ext import JSONField


SEED = [
    (1, "collision", {
        "doc": {
            "a.b": "DOTTED_OLD",
            "a": {"b": "NESTED_OLD"},
            "items": ["zero", "one", {"sku": "x", "qty": 1}],
            "to_null": "WILL_BE_NULL",
            "remove_me": {"n": 7},
            "untouched": {"deep": [1, 2, {"z": 9}]},
        },
        "state": "ready",
    }),
    (2, "array", {
        "doc": {"items": [{"name": "a"}, {"name": "b"}]},
        "tags": ["x", "y"],
    }),
    (3, "nulls", {"leaf": "v", "already_null": None, "num": 1}),
    (4, "rollback", {"rb": {"x": 1}, "state": "ready"}),
    (5, "conflict", {"cfg": {"state": "ready"}, "keep": "k"}),
    (8, "untouched", {"secret": "do-not-touch", "sub": [1, 2, 3]}),
]


@pytest.fixture()
def env(tmp_path):
    path = str(tmp_path / "json_batch.db")
    db = SqliteDatabase(path, pragmas={
        "journal_mode": "WAL", "busy_timeout": 5000})

    class BizRecord(Model):
        class Meta:
            database = db
            table_name = "biz_record"

        id = AutoField()
        label = CharField()
        payload = JSONField()

    db.connect()
    db.create_tables([BizRecord])
    for row_id, label, payload in SEED:
        BizRecord.create(id=row_id, label=label, payload=payload)

    raw = sqlite3.connect(path, isolation_level=None, timeout=5)
    raw.execute("PRAGMA busy_timeout=5000")
    baseline_raw = {
        row_id: text for row_id, text in raw.execute(
            "SELECT id, payload FROM biz_record")
    }
    runner = JsonBatchRunner.for_model(BizRecord, "payload")
    yield {
        "path": path, "db": db, "model": BizRecord, "raw": raw,
        "runner": runner, "baseline_raw": baseline_raw,
    }
    raw.close()
    db.close()


def read_doc(raw, row_id):
    text = raw.execute("SELECT payload FROM biz_record WHERE id=?",
                       (row_id,)).fetchone()[0]
    return json.loads(text), text


def sql_type(raw, row_id, path):
    return raw.execute(
        "SELECT json_type(payload, ?) FROM biz_record WHERE id=?",
        (path, row_id)).fetchone()[0]


# ---------------------------------------------------------------------------
# Path model boundaries
# ---------------------------------------------------------------------------

def test_dotted_key_and_nested_path_are_distinct_identities():
    dotted = JsonPath.parse(["doc", "a.b"])          # one literal key "a.b"
    nested = JsonPath.parse("doc.a.b")               # doc -> a -> b
    bracket = JsonPath.parse('doc["a.b"]')           # familiar bracket DSL

    assert dotted.identity() == (("k", "doc"), ("k", "a.b"))
    assert nested.identity() == (("k", "doc"), ("k", "a"), ("k", "b"))
    assert bracket.identity() == dotted.identity()

    assert dotted.compile_sqlite() == '$."doc"."a.b"'
    assert nested.compile_sqlite() == '$."doc"."a"."b"'
    assert bracket.compile_sqlite() == '$."doc"."a.b"'
    assert dotted.compile_sqlite() != nested.compile_sqlite()

    doc = {"doc": {"a.b": "dotted", "a": {"b": "nested"}}}
    assert dotted.lookup(doc).value == "dotted"
    assert nested.lookup(doc).value == "nested"


@pytest.mark.parametrize("key", ['a"b', "a\\b", "uni_键", "line\nkey"])
def test_special_key_encoding_matches_sqlite(env, key):
    raw = env["raw"]
    raw.execute("DELETE FROM biz_record WHERE id=1")
    raw.execute("INSERT INTO biz_record(id,label,payload) VALUES(1,'k',?)",
                (json.dumps({key: 42}),))
    raw.commit()
    path = JsonPath([Key(key)])
    got = raw.execute("SELECT json_extract(payload, ?) FROM biz_record WHERE id=1",
                      (path.compile_sqlite(),)).fetchone()[0]
    assert got == 42


def test_negative_and_append_index_compilation(env):
    path = JsonPath.parse("tags[-1]")
    assert path.compile_sqlite() == '$."tags"[#-1]'
    doc = {"tags": ["a", "b", "c"]}
    assert path.lookup(doc).value == "c"
    raw = env["raw"]
    raw.execute("INSERT INTO biz_record(id,label,payload) VALUES(9,'arr',?)",
                (json.dumps({"tags": ["a", "b", "c"]}),))
    assert raw.execute(
        "SELECT json_extract(payload, ?) FROM biz_record WHERE id=9",
        (path.compile_sqlite(),)).fetchone()[0] == "c"


def test_structured_sequence_does_not_split_dots():
    path = JsonPath.parse(["a.b", "c.d"])
    assert [seg.name for seg in path.segments] == ["a.b", "c.d"]


# ---------------------------------------------------------------------------
# Full batch chain
# ---------------------------------------------------------------------------

def test_batch_updates_collision_and_all_path_kinds(env):
    runner = env["runner"]
    raw = env["raw"]

    batch = JsonBatch([
        set_op(1, 'doc["a.b"]', "DOTTED_NEW", expect="DOTTED_OLD",
               ref="ev-dotted"),
        set_op(1, "doc.a.b", "NESTED_NEW", expect="NESTED_OLD",
               ref="ev-nested"),
        set_op(1, "doc.items[0]", "zero-new", expect="zero"),
        set_op(1, "doc.items[2].qty", 10, expect=1),
        set_op(1, "doc.items[1]", {"name": "one-updated"}, expect="one"),
        set_op(1, "doc.to_null", None, expect="WILL_BE_NULL"),
        remove_op(1, "doc.remove_me"),
        set_op(1, "doc.created.deep", 42),
        set_op(2, "tags[1]", "y2", expect="y"),
        remove_op(2, "doc.items[0]"),
        set_op(3, "leaf", "v2", expect="v"),
        set_op(3, "already_null", None, expect=JSON_NULL),  # unchanged null
        remove_op(3, "never_there"),                       # already absent
    ])

    report = runner.run(batch)

    assert report.counts == {
        "applied": 11,
        "skipped_unchanged": 1,
        "skipped_already_absent": 1,
    }
    # 1 plan SELECT + one chained UPDATE per touched row (1, 2, 3).
    assert report.sql_count == 4
    assert report.statement_counts == {"plan_select": 1, "row_update": 3}
    assert all(s.rowcount == 1 for s in report.statements
               if s.kind == "row_update")

    by_path = report.records_by_exact_path()
    dotted_key = (env["model"]._meta.table_name, json.dumps(1),
                  (("k", "doc"), ("k", "a.b")))
    nested_key = (env["model"]._meta.table_name, json.dumps(1),
                  (("k", "doc"), ("k", "a"), ("k", "b")))
    assert dotted_key in by_path and nested_key in by_path
    dotted_rec = by_path[dotted_key][0]
    nested_rec = by_path[nested_key][0]
    assert dotted_rec.sqlite_path == '$."doc"."a.b"'
    assert nested_rec.sqlite_path == '$."doc"."a"."b"'
    assert dotted_rec.status == "applied"
    assert nested_rec.status == "applied"
    assert dotted_rec.ref == "ev-dotted" and nested_rec.ref == "ev-nested"

    # Independent connection + SQLite JSON interface verify the persisted truth.
    doc1, raw1 = read_doc(raw, 1)
    assert doc1["doc"]["a.b"] == "DOTTED_NEW"
    assert doc1["doc"]["a"]["b"] == "NESTED_NEW"
    assert raw.execute(
        "SELECT json_extract(payload,'$.doc.\"a.b\"') FROM biz_record WHERE id=1"
    ).fetchone()[0] == "DOTTED_NEW"
    assert raw.execute(
        "SELECT json_extract(payload,'$.doc.a.b') FROM biz_record WHERE id=1"
    ).fetchone()[0] == "NESTED_NEW"
    assert doc1["doc"]["items"][0] == "zero-new"
    assert doc1["doc"]["items"][2]["qty"] == 10
    assert doc1["doc"]["items"][1] == {"name": "one-updated"}
    assert doc1["doc"]["created"] == {"deep": 42}

    # JSON null is explicit and present; deletion is absent; untouched subtree
    # is semantically identical.
    assert sql_type(raw, 1, '$."doc"."to_null"') == "null"
    assert doc1["doc"]["to_null"] is None
    assert sql_type(raw, 1, '$."doc"."remove_me"') is None
    assert "remove_me" not in doc1["doc"]
    assert doc1["doc"]["untouched"] == {"deep": [1, 2, {"z": 9}]}

    doc2, _ = read_doc(raw, 2)
    assert doc2["tags"] == ["x", "y2"]
    assert doc2["doc"]["items"] == [{"name": "b"}]  # index 0 removed + shift

    doc3, _ = read_doc(raw, 3)
    assert doc3["leaf"] == "v2"
    assert doc3["already_null"] is None
    assert sql_type(raw, 3, '$."already_null"') == "null"
    assert sql_type(raw, 3, '$."never_there"') is None

    # Rows 4 and 8 were not selected at all: stored text byte-identical.
    assert env["baseline_raw"][4] == raw.execute(
        "SELECT payload FROM biz_record WHERE id=4").fetchone()[0]
    assert env["baseline_raw"][8] == raw.execute(
        "SELECT payload FROM biz_record WHERE id=8").fetchone()[0]

    # Report is JSON-serializable and carries every change by exact path.
    encoded = json.loads(report.to_json())
    assert len(encoded["changes"]) == len(batch)
    assert all("sqlite_path" in c and "original_path" in c
               for c in encoded["changes"])


def test_prune_unchanged_row_emits_no_update(env):
    report = env["runner"].run(JsonBatch([
        set_op(3, "num", 1, expect=1),       # already 1, integer type matches
        set_op(3, "already_null", None),     # already JSON null
    ]))
    assert report.counts == {"skipped_unchanged": 2}
    assert report.statement_counts == {"plan_select": 1}
    assert env["baseline_raw"][3] == env["raw"].execute(
        "SELECT payload FROM biz_record WHERE id=3").fetchone()[0]


def test_replace_missing_path_is_skipped_not_created(env):
    from playhouse.json_batch import replace_op

    report = env["runner"].run([replace_op(3, "missing.deep", 1)])
    assert report.records[0].status == "skipped_replace_absent"
    assert sql_type(env["raw"], 3, '$."missing"') is None


# ---------------------------------------------------------------------------
# Two-connection concurrency / condition failure
# ---------------------------------------------------------------------------

def test_two_connections_condition_failure_reports_and_continues(env):
    runner = env["runner"]
    attacker = sqlite3.connect(env["path"], isolation_level=None, timeout=5)
    attacker.execute("PRAGMA busy_timeout=5000")

    plan = runner.plan([
        set_op(1, "state", "processed", expect="ready", ref="c1"),
        set_op(5, "cfg.state", "processed", expect="ready", ref="c2"),
    ])
    assert plan.statements[0].kind == "plan_select"

    # Concurrent writer (second connection) invalidates row 5's guard after the
    # plan snapshot was taken but before the guarded UPDATE executes.
    attacker.execute(
        "UPDATE biz_record SET payload=json_set(payload,'$.cfg.state',?) "
        "WHERE id=5", ("changed-by-conn2",))

    report = runner.execute(plan, WritePolicy(on_condition_failure="report"))
    statuses = {r.ref: r for r in report.records}
    assert statuses["c1"].status == "applied"
    assert statuses["c2"].status == "condition_failed"
    assert statuses["c2"].actual_state == "value"
    assert statuses["c2"].actual_value == "changed-by-conn2"

    doc1, _ = read_doc(env["raw"], 1)
    doc5, raw5 = read_doc(env["raw"], 5)
    assert doc1["state"] == "processed"
    assert doc5["cfg"]["state"] == "changed-by-conn2"  # batch did not overwrite
    assert doc5["keep"] == "k"
    attacker.close()


def test_raise_policy_inside_atomic_rolls_back_everything(env):
    runner = env["runner"]
    db = env["db"]
    before = dict(env["baseline_raw"])

    ops = [
        set_op(4, "rb.x", 999, expect=1, ref="r1"),
        set_op(5, "cfg.state", "nope", expect="STALE", ref="r2"),
    ]
    with pytest.raises(BatchConditionError) as excinfo:
        with db.atomic():
            plan = runner.plan(ops)
            runner.execute(plan, WritePolicy(on_condition_failure="raise"))

    error = excinfo.value
    partial = {r.ref: r for r in error.report.records}
    assert partial["r1"].status == "applied"  # statement ran inside tx...
    assert partial["r2"].status == "condition_failed"
    assert error.report.failures[0].ref == "r2"

    # ...but the controlled transaction rolled the whole batch back.
    for row_id, text in before.items():
        current = env["raw"].execute(
            "SELECT payload FROM biz_record WHERE id=?", (row_id,)).fetchone()[0]
        assert current == text, "row %s was not restored after rollback" % row_id
    doc4, _ = read_doc(env["raw"], 4)
    assert doc4["rb"]["x"] == 1
    doc5, _ = read_doc(env["raw"], 5)
    assert doc5["cfg"]["state"] == "ready"


def test_null_and_absent_guards_distinguish_json_null_from_missing(env):
    runner = env["runner"]
    # Row 3 has "already_null": None and no "ghost" key.
    report = runner.run([
        set_op(3, "already_null", "revived", expect=None, ref="null-guard-ok"),
        set_op(3, "ghost", "x", expect=MISSING, ref="absent-guard-ok"),
    ])
    by_ref = {r.ref: r for r in report.records}
    assert by_ref["null-guard-ok"].status == "applied"
    assert by_ref["absent-guard-ok"].status == "applied"
    doc3, _ = read_doc(env["raw"], 3)
    assert doc3["already_null"] == "revived"
    assert doc3["ghost"] == "x"

    # A null guard against an absent path must fail (JSON null != missing).
    plan = runner.plan([set_op(3, "ghost2", "y", expect=None)])
    # Simulate the current state: ghost2 is absent, so the guarded UPDATE
    # matches zero rows and classification reports condition_failed.
    failed = runner.execute(plan, WritePolicy(on_condition_failure="report"))
    assert failed.records[0].status == "condition_failed"
    assert failed.records[0].actual_state == "absent"


def test_runner_counts_actual_sql_via_trace(env):
    conn = env["db"].connection()
    traced = []
    conn.set_trace_callback(lambda statement: traced.append(statement))
    report = env["runner"].run(JsonBatch([
        set_op(3, "leaf", "trace-me", expect="v"),
    ]))
    conn.set_trace_callback(None)
    runner_sql = [s.sql for s in report.statements]
    assert report.sql_count == 2  # plan SELECT + one UPDATE
    # Every runner statement appears in the connection trace (trace may include
    # nothing else from our window because the connection is idle otherwise).
    for sql in runner_sql:
        assert any(sql.split()[0].upper() in t.upper() and
                   ("biz_record" in t) for t in traced), sql
