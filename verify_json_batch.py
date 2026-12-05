#!/usr/bin/env python3
"""Small, self-contained validation for ``playhouse.json_batch``.

Run with the repository virtualenv::

    .venv/bin/python verify_json_batch.py

It builds four temporary SQLite databases (Peewee ``SqliteDatabase`` +
``playhouse.sqlite_ext.JSONField``) and proves, with real SQL counts and an
independent second connection:

1. The optimized batch chain replaces row-by-row leaf updates:
   - naive maintenance: one SELECT + one full-document UPDATE per leaf;
   - batch chain: one planning SELECT + one chained UPDATE per touched row,
     folding every path mutation into nested ``json_set``/``json_remove``.
2. A complete key containing dots (``doc["a.b"]``) and the nested path
   (``doc.a.b``) stay distinct in compilation, evidence and persisted data.
3. Array items, explicit JSON null, missing paths and deletion are all
   distinguished and verified through SQLite JSON functions.
4. A two-connection concurrency change invalidates one guard: the batch
   reports ``condition_failed`` with the actual current value and leaves the
   concurrent write intact while the other rows still apply.
5. A failing condition under ``db.atomic()`` raises and rolls the whole batch
   back; an independent connection confirms every row returns to the seeded
   bytes.

Exit code is 0 only when every check passes.  A machine-readable evidence
report is written to ``json_batch_verification_report.json`` next to this
script.
"""

from __future__ import annotations

import json
import os
import sqlite3
import sys
import tempfile
import traceback
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(REPO_ROOT))

from peewee import AutoField, CharField, Model, SqliteDatabase  # noqa: E402
from playhouse.json_batch import (  # noqa: E402
    BatchConditionError,
    JsonBatch,
    JsonBatchRunner,
    JsonPath,
    WritePolicy,
    remove_op,
    set_op,
)
from playhouse.sqlite_ext import JSONField  # noqa: E402

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

TMP_DIR = tempfile.mkdtemp(prefix="json-batch-verify-",
                           dir=os.environ.get("TMPDIR") or None)
REPORT_PATH = REPO_ROOT / "json_batch_verification_report.json"

CHECKS: list[dict] = []
EVIDENCE: dict = {"tmp_dir": TMP_DIR, "scenarios": {}}


def check(name: str, condition: bool, detail: str = "") -> bool:
    CHECKS.append({"check": name, "passed": bool(condition), "detail": detail})
    mark = "PASS" if condition else "FAIL"
    print("  [%s] %s%s" % (mark, name, (" — " + detail) if detail else ""))
    if not condition:
        raise AssertionError("check failed: %s %s" % (name, detail))
    return True


def section(title: str) -> None:
    print("\n" + "=" * 78)
    print(title)
    print("=" * 78)


# ---------------------------------------------------------------------------
# Fixture data: two look-alike paths plus every required JSON boundary
# ---------------------------------------------------------------------------

SEED = [
    (1, "collision", {
        "doc": {
            "a.b": "DOTTED_OLD",          # one complete key whose name has a dot
            "a": {"b": "NESTED_OLD"},      # nested path doc.a.b
            "items": ["zero", "one", {"sku": "x", "qty": 1}],
            "to_null": "WILL_BE_NULL",     # will be overwritten with JSON null
            "remove_me": {"n": 7},         # will be deleted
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


def build_database(filename: str):
    path = os.path.join(TMP_DIR, filename)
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

    verify = sqlite3.connect(path, isolation_level=None, timeout=5)
    verify.execute("PRAGMA busy_timeout=5000")
    baseline_raw = {
        row_id: text for row_id, text in verify.execute(
            "SELECT id, payload FROM biz_record ORDER BY id")
    }
    runner = JsonBatchRunner.for_model(BizRecord, "payload")
    return {
        "path": path, "db": db, "model": BizRecord, "verify": verify,
        "runner": runner, "baseline_raw": baseline_raw,
    }


def read_doc(conn, row_id):
    text = conn.execute(
        "SELECT payload FROM biz_record WHERE id=?", (row_id,)).fetchone()[0]
    return json.loads(text), text


def json_type_at(conn, row_id, sqlite_path):
    return conn.execute(
        "SELECT json_type(payload, ?) FROM biz_record WHERE id=?",
        (sqlite_path, row_id)).fetchone()[0]


def trace_statements(db):
    conn = db.connection()
    traced: list[str] = []
    conn.set_trace_callback(lambda sql: traced.append(sql))
    return conn, traced


def stop_trace(conn):
    conn.set_trace_callback(None)


# ---------------------------------------------------------------------------
# Expected-state application (independent Python oracle for deep diff)
# ---------------------------------------------------------------------------

def apply_change(doc, record):
    path = JsonPath([
        KeySeg(seg["name"]) if seg["type"] == "key"
        else IndexSeg(seg["index"]) if seg["type"] == "index"
        else AppendSeg()
        for seg in record.segments
    ])
    segments = path.segments
    cur = doc
    for seg in segments[:-1]:
        if isinstance(seg, KeySeg):
            if seg.name not in cur:
                if record.operation == "remove":
                    raise KeyError(seg.name)
                # json_set auto-vivifies missing object containers.
                cur[seg.name] = {}
            cur = cur[seg.name]
        elif isinstance(seg, IndexSeg):
            cur = cur[seg.index if seg.index >= 0 else seg.index + len(cur)]
        else:
            raise AssertionError("append not used in oracle")
    last = segments[-1]
    if record.operation == "remove":
        if isinstance(last, KeySeg):
            del cur[last.name]
        else:
            cur.pop(last.index if last.index >= 0 else last.index + len(cur))
    else:
        value = None if record.intended_state == "json_null" \
            else record.intended_value
        if isinstance(last, KeySeg):
            cur[last.name] = value
        else:
            idx = last.index if last.index >= 0 else last.index + len(cur)
            cur[idx] = value


class KeySeg:
    def __init__(self, name): self.name = name


class IndexSeg:
    def __init__(self, index): self.index = index


class AppendSeg:
    pass


# ---------------------------------------------------------------------------
# Scenario A: the old row-by-row maintenance chain (cost + evidence merge)
# ---------------------------------------------------------------------------

def scenario_naive():
    section("Scenario A — legacy row-by-row leaf updates (baseline cost)")
    env = build_database("naive.db")
    db, verify = env["db"], env["verify"]

    # Each task is one leaf location + one full-document rewrite.  Paths are
    # dot-joined the way the old evidence/report did it: the complete key
    # "a.b" has no quoted segment, so its flat string collides with doc.a.b.
    tasks = [
        (1, "doc.a.b", "set", "DOTTED_NAIVE", "naive-dotted-key-intent"),
        (1, "doc.a.b", "set", "NESTED_NAIVE", "naive-nested-intent"),
        (1, "doc.items[0]", "set", "zero-naive", "n3"),
        (1, "doc.items[2].qty", "set", 11, "n4"),
        (1, "doc.items[1]", "set", "one-naive", "n5"),
        (1, "doc.to_null", "set", None, "n6"),
        (1, "doc.remove_me", "remove", None, "n7"),
        (1, "doc.created.deep", "set", 43, "n8"),
        (2, "tags[1]", "set", "y-naive", "n9"),
        (2, "doc.items[0]", "remove", None, "n10"),
        (3, "leaf", "set", "v-naive", "n11"),
        (3, "already_null", "set", None, "n12"),
        (3, "never_there", "remove", None, "n13"),
    ]

    def navigate(doc, flat):
        # Old navigator: split on dots, parse trailing [i] per token.
        tokens = flat.split(".")
        parsed = []
        for token in tokens:
            if "[" in token:
                name, rest = token.split("[", 1)
                indices = [int(x) for x in rest.replace("]", "").split("[")
                           if x != ""]
                parsed.append(("key", name))
                for idx in indices:
                    parsed.append(("index", idx))
            else:
                parsed.append(("key", token))
        return parsed

    def naive_set(doc, flat, value):
        # The legacy leaf writer locates/creates intermediate containers in
        # Python, then rewrites the whole document.
        steps = navigate(doc, flat)
        target = doc
        for kind, part in steps[:-1]:
            if kind == "key":
                if isinstance(target, dict) and part not in target:
                    target[part] = {}
                target = target[part]
            else:
                target = target[part]
        last_kind, last_part = steps[-1]
        if last_kind == "key":
            target[last_part] = value
        else:
            target[last_part] = value

    def naive_remove(doc, flat):
        steps = navigate(doc, flat)
        target = doc
        for kind, part in steps[:-1]:
            target = target[part]
        last_kind, last_part = steps[-1]
        if last_kind == "key":
            if isinstance(target, dict) and last_part in target:
                del target[last_part]
        elif isinstance(target, list) and 0 <= last_part < len(target):
            target.pop(last_part)

    conn, traced = trace_statements(db)
    evidence = []
    update_rows = 0
    for row_id, flat, op, value, ref in tasks:
        cur = db.execute_sql(
            "SELECT payload FROM biz_record WHERE id=?", (row_id,))
        raw_text = cur.fetchone()[0]
        doc = json.loads(raw_text)
        if op == "remove":
            naive_remove(doc, flat)
        else:
            naive_set(doc, flat, value)
        uc = db.execute_sql(
            "UPDATE biz_record SET payload=? WHERE id=?",
            (json.dumps(doc), row_id))
        update_rows += uc.rowcount or 0
        evidence.append({"ref": ref, "row_id": row_id,
                         "evidence_path": flat, "op": op})
    stop_trace(conn)

    select_count = sum(1 for s in traced if s.lstrip().upper().startswith("SELECT"))
    update_count = sum(1 for s in traced if s.lstrip().upper().startswith("UPDATE"))
    # Evidence identity in the legacy report is the flat dot string only; scoped
    # by row, the two row-1 collision intents still share one key.
    distinct_evidence = {(e["row_id"], e["evidence_path"]) for e in evidence}
    collision_keys = [e["evidence_path"] for e in evidence
                     if e["ref"].startswith("naive-")]

    doc1, _ = read_doc(verify, 1)
    merged = len(set(collision_keys)) == 1
    dotted_wrong = doc1["doc"]["a.b"] == "DOTTED_OLD"
    nested_after = doc1["doc"]["a"]["b"]
    print("  naive statements: total=%d SELECT=%d UPDATE=%d; "
          "sum UPDATE rowcount=%d" % (len(traced), select_count, update_count,
                                      update_rows))
    print("  naive evidence paths for the two look-alike intents: %r"
          % collision_keys)
    print("  after naive run: literal key doc['a.b']=%r (still old? %s); "
          "nested doc.a.b=%r" % (doc1["doc"]["a.b"], dotted_wrong, nested_after))
    check("naive emits 2 SQL per leaf (SELECT+full UPDATE)",
          len(traced) == 2 * len(tasks) and select_count == len(tasks)
          and update_count == len(tasks),
          "total=%d tasks=%d" % (len(traced), len(tasks)))
    check("naive UPDATEs each match exactly one row", update_rows == len(tasks),
          "matched=%d" % update_rows)
    check("naive evidence merges the dotted key with the nested path",
          merged and collision_keys[0] == "doc.a.b",
          "both intents reported as %r" % collision_keys)
    check("naive dotted-key write actually lands on the nested path (the bug)",
          dotted_wrong and nested_after == "NESTED_NAIVE",
          "dotted=%r nested=%r" % (doc1["doc"]["a.b"], nested_after))

    EVIDENCE["scenarios"]["naive"] = {
        "tasks": len(tasks), "sql_total": len(traced),
        "select": select_count, "update": update_count,
        "update_matched_rows": update_rows,
        "distinct_evidence_paths": len(distinct_evidence),
        "collision_evidence_keys": collision_keys,
        "final_dotted_key": doc1["doc"]["a.b"],
        "final_nested_path": doc1["doc"]["a"]["b"],
        "evidence": evidence,
    }
    db.close(); verify.close()
    return len(traced), len(tasks)


# ---------------------------------------------------------------------------
# Scenario B: optimized batched chain on the same logical workload
# ---------------------------------------------------------------------------

def optimized_ops():
    return JsonBatch([
        set_op(1, 'doc["a.b"]', "DOTTED_NEW", expect="DOTTED_OLD",
               ref="B1-dotted-complete-key",
               label="complete key whose name contains a dot"),
        set_op(1, "doc.a.b", "NESTED_NEW", expect="NESTED_OLD",
               ref="B2-nested-path", label="nested doc.a.b"),
        set_op(1, "doc.items[0]", "zero-new", expect="zero",
               ref="B3-array-index"),
        set_op(1, "doc.items[2].qty", 10, expect=1, ref="B4-array-then-key"),
        set_op(1, "doc.items[1]", {"name": "one-updated"}, expect="one",
               ref="B5-array-item-to-object"),
        set_op(1, "doc.to_null", None, expect="WILL_BE_NULL",
               ref="B6-write-json-null"),
        remove_op(1, "doc.remove_me", ref="B7-delete-object"),
        set_op(1, "doc.created.deep", 42, ref="B8-create-missing-nested"),
        set_op(2, "tags[1]", "y2", expect="y", ref="B9-array-index"),
        remove_op(2, "doc.items[0]", ref="B10-delete-array-item"),
        set_op(3, "leaf", "v2", expect="v", ref="B11-scalar"),
        set_op(3, "already_null", None, expect=None,
               ref="B12-null-already-null-pruned"),
        remove_op(3, "never_there", ref="B13-remove-missing-pruned"),
    ])


def scenario_batch():
    section("Scenario B — optimized batch chain (one chained UPDATE per row)")
    env = build_database("main.db")
    db, verify, runner = env["db"], env["verify"], env["runner"]
    baseline = env["baseline_raw"]
    batch = optimized_ops()

    conn, traced = trace_statements(db)
    report = runner.run(batch)
    stop_trace(conn)

    print(report.markdown())
    print("\n  runner SQL count=%d (%s); connection trace count=%d"
          % (report.sql_count, report.statement_counts, len(traced)))
    for stmt in report.statements:
        print("    #%d %-12s rowcount=%s | %s"
              % (stmt.seq, stmt.kind, stmt.rowcount,
                 stmt.sql[:160] + ("..." if len(stmt.sql) > 160 else "")))

    update_stmts = [s for s in report.statements if s.kind == "row_update"]
    matched = sum(s.rowcount or 0 for s in update_stmts)
    check("runner SQL count matches raw sqlite trace",
          report.sql_count == len(traced),
          "runner=%d trace=%d" % (report.sql_count, len(traced)))
    check("batch issues 1 plan SELECT + 3 row UPDATEs (13 ops, 2 pruned)",
          report.sql_count == 4 and report.statement_counts ==
          {"plan_select": 1, "row_update": 3},
          str(report.statement_counts))
    check("each chained UPDATE matches exactly its target row",
          all(s.rowcount == 1 for s in update_stmts) and matched == 3,
          "matched_rows=%d" % matched)
    check("evidence statuses: 11 applied, 1 unchanged-null pruned, "
          "1 already-absent pruned",
          report.counts == {"applied": 11, "skipped_unchanged": 1,
                             "skipped_already_absent": 1},
          str(report.counts))

    # Exact-path evidence: the two look-alike targets must be two records.
    index = report.records_by_exact_path()
    dotted_id = (env["model"]._meta.table_name, json.dumps(1),
                 (("k", "doc"), ("k", "a.b")))
    nested_id = (env["model"]._meta.table_name, json.dumps(1),
                 (("k", "doc"), ("k", "a"), ("k", "b")))
    rd = index[dotted_id][0]
    rn = index[nested_id][0]
    print("\n  collision evidence:")
    print("    dotted : original=%r compiled=%s old=%r new=%r status=%s"
          % (rd.original_path, rd.sqlite_path, rd.old_value,
             rd.intended_value, rd.status))
    print("    nested : original=%r compiled=%s old=%r new=%r status=%s"
          % (rn.original_path, rn.sqlite_path, rn.old_value,
             rn.intended_value, rn.status))
    check("dotted key and nested path keep distinct evidence identities",
          rd.path_identity != rn.path_identity and
          rd.sqlite_path != rn.sqlite_path and
          rd.original_path != rn.original_path,
          "%s vs %s" % (rd.sqlite_path, rn.sqlite_path))

    # Independent verification through a second connection + SQLite JSON API.
    for record in report.records:
        if record.status == "applied":
            if record.operation == "remove" and getattr(
                    record, "shifts_array", False):
                # json_remove on an array index deletes the slot and shifts
                # later elements: the same index path is occupied afterwards,
                # so verify the parent array length and the removed value.
                parent = JsonPath(record.path_obj.segments[:-1])
                parent_sql = parent.compile_sqlite()
                before_parent = parent.lookup(
                    json.loads(baseline[record.row_id])).value
                after_len = verify.execute(
                    "SELECT json_array_length(payload, ?) FROM biz_record "
                    "WHERE id=?", (parent_sql, record.row_id)).fetchone()[0]
                after_doc, _ = read_doc(verify, record.row_id)
                after_parent = parent.lookup(after_doc).value
                removed_value = record.old_value
                check("array-item deletion shifts indices: %s@%s "
                      "parent length %d -> %d"
                      % (record.original_path, record.row_id,
                         len(before_parent), after_len),
                      after_len == len(before_parent) - 1
                      and after_len == len(after_parent)
                      and removed_value not in after_parent,
                      "removed=%r after=%r" % (removed_value, after_parent))
            elif record.operation == "remove":
                actual_type = json_type_at(verify, record.row_id,
                                           record.sqlite_path)
                check("deleted object key absent: %s@%s"
                      % (record.original_path, record.row_id),
                      actual_type is None, "json_type=%r" % actual_type)
            else:
                got = verify.execute(
                    "SELECT json_extract(payload, ?) FROM biz_record WHERE id=?",
                    (record.sqlite_path, record.row_id)).fetchone()[0]
                if record.intended_state == "json_null":
                    jtype = json_type_at(verify, record.row_id,
                                         record.sqlite_path)
                    ok = jtype == "null" and got is None
                    detail = "json_type=%s extract=%r" % (jtype, got)
                else:
                    expected = record.intended_value
                    if isinstance(expected, (dict, list)):
                        jtype = json_type_at(verify, record.row_id,
                                             record.sqlite_path)
                        parsed_got = json.loads(got) if isinstance(got, str) \
                            else got
                        ok = jtype in ("object", "array") \
                            and parsed_got == expected
                        detail = "json_type=%s got=%r expected=%r" % (
                            jtype, parsed_got, expected)
                    else:
                        ok = got == expected and type(got) is type(expected)
                        detail = "got=%r expected=%r" % (got, expected)
                check("persisted exact path matches evidence: %s@%s -> %s"
                      % (record.original_path, record.row_id,
                         record.intended_value), ok, detail)

    # Type boundaries explicitly.
    doc1, _ = read_doc(verify, 1)
    check("written None is explicit JSON null (json_type='null'), not missing",
          json_type_at(verify, 1, '$."doc"."to_null"') == "null" and
          doc1["doc"]["to_null"] is None)
    check("deleted object path reports json_type NULL and key is gone",
          json_type_at(verify, 1, '$."doc"."remove_me"') is None and
          "remove_me" not in doc1["doc"])
    check("never-targeted missing path stays absent",
          json_type_at(verify, 3, '$."never_there"') is None)
    check("untouched subtree content identical",
          doc1["doc"]["untouched"] == {"deep": [1, 2, {"z": 9}]})
    doc2, _ = read_doc(verify, 2)
    check("array deletion shifts remaining items correctly",
          doc2["doc"]["items"] == [{"name": "b"}])
    check("array item set to object keeps JSON object type",
          doc1["doc"]["items"][1] == {"name": "one-updated"})

    # Oracle deep-diff: apply only the applied records to the seeded docs and
    # compare with what the independent connection reads.
    for row_id in (1, 2, 3):
        expected_doc = json.loads(baseline[row_id])
        for record in report.records:
            if record.row_id == row_id and record.status == "applied":
                apply_change(expected_doc, record)
        actual_doc, _ = read_doc(verify, row_id)
        check("row %d differs from seed exactly at reported paths" % row_id,
              actual_doc == expected_doc,
              "deep equality after replaying %d reported changes"
              % sum(1 for r in report.records if r.row_id == row_id
                    and r.status == "applied"))

    # Unselected rows: zero rewrites, stored bytes identical.
    for row_id in (4, 5, 8):
        current = verify.execute(
            "SELECT payload FROM biz_record WHERE id=?", (row_id,)).fetchone()[0]
        check("unselected row %d stored bytes untouched" % row_id,
              current == baseline[row_id])

    EVIDENCE["scenarios"]["batch"] = {
        "sql_count": report.sql_count,
        "trace_sql_count": len(traced),
        "statement_counts": report.statement_counts,
        "matched_update_rows": matched,
        "counts": report.counts,
        "report": report.to_dict(),
    }
    db.close(); verify.close()
    return report, len(traced)


# ---------------------------------------------------------------------------
# Scenario C: two connections, condition invalidated by a concurrent writer
# ---------------------------------------------------------------------------

def scenario_conflict():
    section("Scenario C — two connections: guard fails on concurrent change")
    env = build_database("conflict.db")
    db, runner = env["db"], env["runner"]
    path = env["path"]

    attacker = sqlite3.connect(path, isolation_level=None, timeout=5)
    attacker.execute("PRAGMA busy_timeout=5000")

    ops = [
        set_op(1, "state", "processed", expect="ready", ref="C1-row1-ok"),
        set_op(5, "cfg.state", "processed", expect="ready",
               ref="C2-row5-conflict"),
    ]
    plan = runner.plan(ops)
    print("  plan issued %d statement(s): %s"
          % (len(plan.statements), plan.statements[0].sql))

    # Connection 2 commits a concurrent change to the guarded leaf after the
    # planning read and before the batch UPDATE.
    attacker.execute(
        "UPDATE biz_record SET payload=json_set(payload, '$.cfg.state', ?) "
        "WHERE id=5", ("changed-by-conn2",))
    print("  connection 2 concurrently set row5 cfg.state="
          "changed-by-conn2 and committed")

    report = runner.execute(plan, WritePolicy(on_condition_failure="report"))
    by_ref = {r.ref: r for r in report.records}
    print("  report statuses: %s" % report.counts)
    for record in report.records:
        print("    %s -> %s (actual_state=%s actual_value=%r) %s"
              % (record.ref, record.status, record.actual_state,
                 record.actual_value, record.reason or ""))
    print("  statements: %s" % [(s.kind, s.rowcount) for s in report.statements])

    check("non-conflicting row still applies in the same batch",
          by_ref["C1-row1-ok"].status == "applied")
    check("invalidated condition is reported as condition_failed",
          by_ref["C2-row5-conflict"].status == "condition_failed")
    check("failure record carries the concurrent actual value",
          by_ref["C2-row5-conflict"].actual_value == "changed-by-conn2",
          "actual=%r" % by_ref["C2-row5-conflict"].actual_value)

    doc1, _ = read_doc(env["verify"], 1)
    doc5, _ = read_doc(env["verify"], 5)
    check("row1 write persisted", doc1["state"] == "processed")
    check("conflicted row keeps the concurrent write (batch did not "
          "overwrite)", doc5["cfg"]["state"] == "changed-by-conn2"
          and doc5["keep"] == "k")
    check("zero-match UPDATE plus one recheck SELECT recorded",
          report.statement_counts == {"plan_select": 1, "row_update": 2,
                                       "recheck_select": 1},
          str(report.statement_counts))

    EVIDENCE["scenarios"]["conflict"] = {
        "counts": report.counts,
        "statement_counts": report.statement_counts,
        "records": [r.to_dict() for r in report.records],
    }
    attacker.close(); db.close(); env["verify"].close()


# ---------------------------------------------------------------------------
# Scenario D: controllable transaction rollback after a condition failure
# ---------------------------------------------------------------------------

def scenario_rollback():
    section("Scenario D — controllable transaction: failure raises and rolls back")
    env = build_database("rollback.db")
    db, runner, verify = env["db"], env["runner"], env["verify"]
    before = dict(env["baseline_raw"])

    ops = [
        set_op(4, "rb.x", 999, expect=1, ref="D1-row4-will-rollback"),
        set_op(5, "cfg.state", "should-not-write", expect="STALE-GUARD",
               ref="D2-row5-stale-condition"),
    ]
    error = None
    try:
        with db.atomic():
            plan = runner.plan(ops)
            runner.execute(plan, WritePolicy(on_condition_failure="raise"))
    except BatchConditionError as exc:
        error = exc
    check("raise policy surfaces BatchConditionError", error is not None,
          str(error))
    partial = {r.ref: r for r in error.report.records}
    print("  partial report inside rolled-back transaction: %s"
          % error.report.counts)
    for record in error.report.records:
        print("    %s -> %s (matched_rows=%s) %s"
              % (record.ref, record.status, record.matched_rows,
                 record.reason or ""))
    check("earlier row statement had matched and was marked applied",
          partial["D1-row4-will-rollback"].status == "applied"
          and partial["D1-row4-will-rollback"].matched_rows == 1)
    check("stale guard row is classified condition_failed",
          partial["D2-row5-stale-condition"].status == "condition_failed")

    # Independent connection reads after ROLLBACK.
    mismatches = []
    for row_id, expected_text in before.items():
        current = verify.execute(
            "SELECT payload FROM biz_record WHERE id=?", (row_id,)).fetchone()[0]
        if current != expected_text:
            mismatches.append(row_id)
    check("all rows restored to seeded bytes after rollback",
          not mismatches, "mismatched rows=%s" % mismatches)
    doc4, _ = read_doc(verify, 4)
    doc5, _ = read_doc(verify, 5)
    check("row4 value rolled back (rb.x=1, not 999)", doc4["rb"]["x"] == 1)
    check("row5 untouched by the failed batch",
          doc5["cfg"]["state"] == "ready")

    EVIDENCE["scenarios"]["rollback"] = {
        "partial_counts": error.report.counts if error else None,
        "records": [r.to_dict() for r in error.report.records]
        if error else [],
        "byte_identical_rows": sorted(before),
        "mismatched_rows": mismatches,
    }
    db.close(); verify.close()


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    print("JSON batch update chain verification")
    print("Python %s | SQLite %s | temp dir %s"
          % (sys.version.split()[0], sqlite3.sqlite_version, TMP_DIR))
    try:
        naive_sql, naive_tasks = scenario_naive()
        batch_report, batch_trace = scenario_batch()
        scenario_conflict()
        scenario_rollback()
    except AssertionError as exc:
        EVIDENCE["fatal"] = str(exc)
        REPORT_PATH.write_text(json.dumps(EVIDENCE, indent=2,
                                          ensure_ascii=False, default=str),
                               encoding="utf-8")
        print("\nVERIFICATION FAILED: %s" % exc)
        traceback.print_exc()
        return 1
    except Exception as exc:  # noqa: BLE001
        EVIDENCE["fatal"] = "unexpected: %r" % exc
        REPORT_PATH.write_text(json.dumps(EVIDENCE, indent=2,
                                          ensure_ascii=False, default=str),
                               encoding="utf-8")
        print("\nVERIFICATION ERRORED: %r" % exc)
        traceback.print_exc()
        return 2

    section("Summary — SQL count / matched rows / boundary proof")
    print("  legacy row-by-row : %2d SQL for %2d leaf ops "
          "(1 SELECT + 1 full UPDATE each); collision evidence merged"
          % (naive_sql, naive_tasks))
    print("  optimized batch   : %2d SQL for %2d ops / %2d applied paths "
          "(%d plan SELECT + %d chained row UPDATEs); trace=%d"
          % (batch_report.sql_count, len(batch_report.records),
             len(batch_report.applied),
             batch_report.statement_counts["plan_select"],
             batch_report.statement_counts["row_update"], batch_trace))
    print("  every applied change was re-read through an independent "
          "connection at its exact compiled path; unselected rows are "
          "byte-identical; conflict and rollback scenarios reconciled.")

    EVIDENCE["all_checks_passed"] = True
    EVIDENCE["checks"] = CHECKS
    EVIDENCE["summary"] = {
        "naive_sql": naive_sql,
        "naive_tasks": naive_tasks,
        "batch_sql": batch_report.sql_count,
        "batch_trace_sql": batch_trace,
        "batch_ops": len(batch_report.records),
        "batch_applied": len(batch_report.applied),
        "checks_total": len(CHECKS),
    }
    REPORT_PATH.write_text(json.dumps(EVIDENCE, indent=2,
                                      ensure_ascii=False, default=str),
                           encoding="utf-8")
    print("\nEvidence report written to %s" % REPORT_PATH)
    print("ALL %d CHECKS PASSED" % len(CHECKS))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
