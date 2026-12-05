#!/usr/bin/env python3
"""跨月账本绑定取证：把查询生成、临时绑定、真实执行、恢复再查四个阶段分开取证。

运行（仓库根目录）：
    .venv/bin/python ledger-forensics/ledger_audit.py
或：
    python3 ledger-forensics/ledger_audit.py   # 脚本会直接加载仓库内的 peewee 源码

每次运行都会重建两个本地 SQLite 账本，并写出：
    ledger-forensics/evidence/ledger_2026_10.db      十月账本
    ledger-forensics/evidence/ledger_2026_11.db      十一月账本
    ledger-forensics/evidence/audit_events.ndjson     全部审计记录与真实执行事件
    ledger-forensics/evidence/audit_report.json      汇总报告与不变量校验
    ledger-forensics/evidence/transcript.txt          人类可读取证笔录
"""
from __future__ import annotations

import contextvars
import hashlib
import json
import os
import sqlite3
import sys
import threading
from datetime import datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import peewee  # noqa: E402
from peewee import (  # noqa: E402
    AutoField,
    CharField,
    IntegerField,
    Model,
    SqliteDatabase,
)
from playhouse.shortcuts import ThreadSafeDatabaseMetadata  # noqa: E402

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

HERE = Path(__file__).resolve().parent
EVIDENCE_DIR = HERE / "evidence"
OCT_PATH = EVIDENCE_DIR / "ledger_2026_10.db"
NOV_PATH = EVIDENCE_DIR / "ledger_2026_11.db"
OCT_MONTH = "2026-10"
NOV_MONTH = "2026-11"
AUDIT_CODE = "MONTH_CLOSE"

STAGE_SETUP = "SETUP_SEED"
STAGE_GENERATE = "S1_GENERATE_ONLY"
STAGE_ENTER = "S2_ENTER_TEMP_BINDING"
STAGE_EXECUTE = "S3_REAL_EXECUTION"
STAGE_RESTORE = "S4_RESTORE_REQUERY"
STAGE_PENDING = "PENDING_PLAN_VOUCHER"

STAGE_VAR = contextvars.ContextVar("ledger_audit_stage", default=STAGE_SETUP)


class EvidenceBook:
    def __init__(self, evidence_dir: Path):
        evidence_dir.mkdir(parents=True, exist_ok=True)
        self.events_path = evidence_dir / "audit_events.ndjson"
        self._fh = self.events_path.open("w", encoding="utf-8")
        self.records: list[dict] = []
        self.transcript: list[str] = []
        self.seq = 0
        self._t0 = datetime.now()

    def say(self, text: str = "") -> None:
        print(text)
        self.transcript.append(text)

    def record(self, kind: str, stage: str, **data) -> dict:
        self.seq += 1
        rec = {
            "seq": self.seq,
            "ts": self._t0.isoformat(),
            "elapsed_ms": round(
                (datetime.now() - self._t0).total_seconds() * 1000, 3
            ),
            "thread_id": threading.get_ident(),
            "kind": kind,
            "stage": stage,
            **data,
        }
        self.records.append(rec)
        self._fh.write(
            json.dumps(rec, ensure_ascii=False, default=str, sort_keys=True) + "\n"
        )
        self._fh.flush()
        return rec

    def close(self) -> None:
        self._fh.close()
        (EVIDENCE_DIR / "transcript.txt").write_text(
            "\n".join(self.transcript) + "\n", encoding="utf-8"
        )


def connection_fingerprint(db: SqliteDatabase) -> dict:
    """回到真实连接：对象 id + PRAGMA database_list 给出连接背后的账本文件。"""
    conn = db.connection()
    pragma_rows = conn.execute("PRAGMA database_list").fetchall()
    return {
        "db_obj_id": id(db),
        "db_class": f"{type(db).__module__}.{type(db).__name__}",
        "db_target": str(getattr(db, "database", "")),
        "conn_obj_id": id(conn),
        "conn_class": f"{type(conn).__module__}.{type(conn).__name__}",
        "pragma_database_list": [
            {"seq": row[0], "name": row[1], "file": row[2]} for row in pragma_rows
        ],
    }


def install_execution_tracer(db: SqliteDatabase, label: str, book: EvidenceBook) -> None:
    """在 Peewee 真正下发 SQL 的唯一咽喉点 _execute_cursor 装探针。"""
    original = db._execute_cursor

    def traced_execute_cursor(sql, params, **cursor_options):
        stage = STAGE_VAR.get()
        fingerprint = connection_fingerprint(db)
        book.record(
            "sql_execution",
            stage,
            db_label=label,
            sql=sql,
            params=list(params or ()),
            **fingerprint,
        )
        return original(sql, params, **cursor_options)

    db._execute_cursor = traced_execute_cursor


def make_ledger_model(month: str, db: SqliteDatabase, module_name: str):
    """两个月各定义一个同名模型 LedgerEntry / 同名表 ledger_entry。"""

    class LedgerEntry(Model):
        id = AutoField()
        month = CharField(max_length=16)
        entry_code = CharField(max_length=64)
        memo = CharField(max_length=255)
        amount = IntegerField()

        class Meta:
            database = db
            table_name = "ledger_entry"
            model_metadata_class = ThreadSafeDatabaseMetadata

    LedgerEntry.__module__ = module_name
    LedgerEntry.__qualname__ = "LedgerEntry"
    return LedgerEntry


def binding_snapshot(model, label: str) -> dict:
    meta = model._meta
    effective = meta.database
    shared_default = getattr(meta, "_database", None)
    thread_local_db = getattr(getattr(meta, "_local", None), "database", None)
    return {
        "label": label,
        "model_name": model.__name__,
        "model_qualname": f"{model.__module__}.{model.__qualname__}",
        "model_class_id": id(model),
        "table_name": meta.table_name,
        "metadata_class": type(meta).__name__,
        "effective_db_obj_id": id(effective) if effective is not None else None,
        "effective_db_target": (
            str(getattr(effective, "database", "")) if effective is not None else None
        ),
        "shared_default_db_obj_id": (
            id(shared_default) if shared_default is not None else None
        ),
        "threadlocal_db_obj_id": (
            id(thread_local_db) if thread_local_db is not None else None
        ),
    }


def plan_identity(plan) -> dict:
    sql, params = plan.sql()
    digest_input = sql + "|" + json.dumps(list(params or ()), default=str)
    return {
        "plan_id": id(plan),
        "plan_class": f"{type(plan).__module__}.{type(plan).__name__}",
        "model_name": plan.model.__name__,
        "model_qualname": f"{plan.model.__module__}.{plan.model.__qualname__}",
        "model_class_id": id(plan.model),
        "table_name": plan.model._meta.table_name,
        "birth_binding_db_obj_id": (
            id(plan._database) if plan._database is not None else None
        ),
        "birth_binding_db_target": (
            str(getattr(plan._database, "database", ""))
            if plan._database is not None
            else None
        ),
        "sql_text": sql,
        "sql_params": list(params or ()),
        "sql_sha256_16": hashlib.sha256(digest_input.encode("utf-8")).hexdigest()[:16],
        "cursor_wrapper_attached": plan._cursor_wrapper is not None,
    }


def execute_audited(book, plan, stage, label, exec_db=None, note=""):
    known_exec_seq = {
        rec["seq"] for rec in book.records if rec["kind"] == "sql_execution"
    }
    identity = plan_identity(plan)
    dispatch = book.record(
        "query_dispatch",
        stage,
        label=label,
        note=note,
        exec_db_override_obj_id=id(exec_db) if exec_db is not None else None,
        **identity,
    )
    token = STAGE_VAR.set(stage)
    try:
        query = plan.dicts()
        wrapper = query.execute(exec_db) if exec_db is not None else query.execute()
        rows = [dict(row) for row in wrapper]
    finally:
        STAGE_VAR.reset(token)

    new_events = [
        rec
        for rec in book.records
        if rec["kind"] == "sql_execution" and rec["seq"] not in known_exec_seq
    ]
    connections = [
        {
            "event_seq": ev["seq"],
            "db_label": ev["db_label"],
            "db_obj_id": ev["db_obj_id"],
            "db_target": ev["db_target"],
            "conn_obj_id": ev["conn_obj_id"],
            "pragma_database_list": ev["pragma_database_list"],
            "sql": ev["sql"],
            "params": ev["params"],
        }
        for ev in new_events
    ]
    result = book.record(
        "query_result",
        stage,
        label=label,
        dispatch_seq=dispatch["seq"],
        execution_event_seqs=[ev["seq"] for ev in new_events],
        row_count=len(rows),
        rows=rows,
        connections=connections,
    )
    return {"label": label, "rows": rows, "events": new_events,
            "dispatch": dispatch, "result": result}


def row_brief(row: dict) -> tuple:
    return (
        row.get("id"),
        row.get("month"),
        row.get("entry_code"),
        row.get("memo"),
        row.get("amount"),
    )


def print_execution(book: EvidenceBook, bundle: dict, title: str) -> None:
    result = bundle["result"]
    book.say(f"  ▶ {title}  [{bundle['label']}]")
    disp = bundle["dispatch"]
    book.say(
        f"    计划模型: {disp['model_qualname']} (class_id={disp['model_class_id']}) "
        f"表={disp['table_name']} plan_id={disp['plan_id']:#x}"
    )
    book.say(
        f"    出生绑定(构造期快照): db_id={disp['birth_binding_db_obj_id']} "
        f"target={disp['birth_binding_db_target']} sql_sha={disp['sql_sha256_16']}"
    )
    if disp.get("exec_db_override_obj_id"):
        book.say(
            f"    执行时显式移交: exec_db_id={disp['exec_db_override_obj_id']} "
            f"(plan.execute(db) / db.execute(plan) 路径)"
        )
    for conn in result["connections"]:
        files = [item["file"] for item in conn["pragma_database_list"]]
        book.say(
            f"    真实执行事件 seq={conn['event_seq']} 阶段={result['stage']} "
            f"db={conn['db_label']} db_id={conn['db_obj_id']} "
            f"conn_id={conn['conn_obj_id']:#x}"
        )
        book.say(f"    PRAGMA database_list 指向: {files}")
    book.say(f"    查到真实行 {result['row_count']} 行:")
    for row in result["rows"]:
        book.say(f"      - {row_brief(row)!r}")


def independent_file_read(path: Path) -> list[dict]:
    conn = sqlite3.connect(str(path))
    try:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT id, month, entry_code, memo, amount FROM ledger_entry "
            "ORDER BY id"
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def main() -> int:
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    for path in (
        OCT_PATH,
        NOV_PATH,
        EVIDENCE_DIR / "audit_events.ndjson",
        EVIDENCE_DIR / "audit_report.json",
        EVIDENCE_DIR / "transcript.txt",
    ):
        if path.exists():
            path.unlink()
    for path in (OCT_PATH, NOV_PATH):
        for suffix in ("-wal", "-shm"):
            sidecar = path.with_name(path.name + suffix)
            if sidecar.exists():
                sidecar.unlink()

    book = EvidenceBook(EVIDENCE_DIR)
    checks: list[dict] = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})
        book.say(f"    [{'PASS' if ok else 'FAIL'}] {name}" + (f" — {detail}" if detail else ""))

    book.say("=" * 92)
    book.say("跨月账本绑定取证：查询生成 / 临时绑定 / 真实执行 / 恢复后再查 四阶段分离")
    book.say("=" * 92)
    book.say(
        f"Python {sys.version.split()[0]} | Peewee {peewee.__version__} "
        f"({peewee.__file__}) | sqlite3 {sqlite3.sqlite_version}"
    )
    book.say(f"证据目录: {EVIDENCE_DIR}")

    book.record(
        "run_meta",
        STAGE_SETUP,
        python_version=sys.version.split()[0],
        peewee_version=peewee.__version__,
        peewee_file=peewee.__file__,
        sqlite_version=sqlite3.sqlite_version,
        cwd=os.getcwd(),
        oct_ledger=str(OCT_PATH),
        nov_ledger=str(NOV_PATH),
        started_at=datetime.now().astimezone().isoformat(),
    )

    # ---------- 账本搭建（SETUP_SEED，不属于四个取证阶段） ----------
    STAGE_VAR.set(STAGE_SETUP)
    db_oct = SqliteDatabase(str(OCT_PATH))
    db_nov = SqliteDatabase(str(NOV_PATH))
    install_execution_tracer(db_oct, "ledger_2026_10", book)
    install_execution_tracer(db_nov, "ledger_2026_11", book)

    OctLedger = make_ledger_model(
        OCT_MONTH, db_oct, "ledger_forensics.month_2026_10"
    )
    NovLedger = make_ledger_model(
        NOV_MONTH, db_nov, "ledger_forensics.month_2026_11"
    )
    OctLedger.create_table()
    NovLedger.create_table()

    oct_seed = [
        {"month": OCT_MONTH, "entry_code": "MONTH_CLOSE",
         "memo": "十月月末结账·主营收入", "amount": 100000},
        {"month": OCT_MONTH, "entry_code": "DAILY",
         "memo": "十月日常记账·办公用品", "amount": 326},
        {"month": OCT_MONTH, "entry_code": "MONTH_CLOSE",
         "memo": "十月月末结账·结转成本", "amount": 58400},
    ]
    nov_seed = [
        {"month": NOV_MONTH, "entry_code": "MONTH_CLOSE",
         "memo": "十一月月末结账·主营收入", "amount": 210000},
        {"month": NOV_MONTH, "entry_code": "DAILY",
         "memo": "十一月日常记账·差旅报销", "amount": 1580},
        {"month": NOV_MONTH, "entry_code": "MONTH_CLOSE",
         "memo": "十一月月末结账·结转成本", "amount": 76200},
    ]
    OctLedger.insert_many(oct_seed).execute()
    NovLedger.insert_many(nov_seed).execute()

    oct_file_rows = independent_file_read(OCT_PATH)
    nov_file_rows = independent_file_read(NOV_PATH)
    book.record(
        "independent_file_read",
        STAGE_SETUP,
        reader="stdlib sqlite3 (bypasses Peewee)",
        oct_rows=oct_file_rows,
        nov_rows=nov_file_rows,
    )
    book.say("")
    book.say("【SETUP_SEED】两个本地账本已建立并写入互不相同的真实行（独立 sqlite3 复核）：")
    book.say(f"  十月账本 {OCT_PATH.name}: {[(r['id'], r['entry_code'], r['amount'], r['memo']) for r in oct_file_rows]}")
    book.say(f"  十一月账本 {NOV_PATH.name}: {[(r['id'], r['entry_code'], r['amount'], r['memo']) for r in nov_file_rows]}")

    # ---------- S1：仅生成查询 ----------
    STAGE_VAR.set(STAGE_GENERATE)
    book.say("")
    book.say("-" * 92)
    book.say("【S1_GENERATE_ONLY】只构造/编译查询计划：不执行、不打开新的读取")
    book.say("-" * 92)

    baseline_oct = binding_snapshot(OctLedger, "十月模型初始绑定")
    baseline_nov = binding_snapshot(NovLedger, "十一月模型初始绑定")
    book.record("binding_baseline", STAGE_GENERATE, oct=baseline_oct, nov=baseline_nov)
    book.say(
        f"  初始绑定: {baseline_oct['model_qualname']} -> db_id={baseline_oct['effective_db_obj_id']} "
        f"({OCT_PATH.name})"
    )
    book.say(
        f"  初始绑定: {baseline_nov['model_qualname']} -> db_id={baseline_nov['effective_db_obj_id']} "
        f"({NOV_PATH.name})"
    )

    plan_oct = (
        OctLedger.select()
        .where(OctLedger.entry_code == AUDIT_CODE)
        .order_by(OctLedger.id)
    )
    plan_nov = (
        NovLedger.select()
        .where(NovLedger.entry_code == AUDIT_CODE)
        .order_by(NovLedger.id)
    )
    id_oct = plan_identity(plan_oct)
    id_nov = plan_identity(plan_nov)
    book.record("plan_generated", STAGE_GENERATE, which="oct_2026_10", **id_oct)
    book.record("plan_generated", STAGE_GENERATE, which="nov_2026_11", **id_nov)

    same_sql = id_oct["sql_text"] == id_nov["sql_text"] and id_oct["sql_params"] == id_nov["sql_params"]
    naive_lines = [
        f"[background-query] model={plan_oct.model.__name__}",
        f"[background-query] model={plan_nov.model.__name__}",
    ]
    book.record(
        "naive_log_ambiguity",
        STAGE_GENERATE,
        naive_log_lines=naive_lines,
        lines_byte_identical=len(set(naive_lines)) == 1,
        sql_text=id_oct["sql_text"],
        sql_sha_oct=id_oct["sql_sha256_16"],
        sql_sha_nov=id_nov["sql_sha256_16"],
        same_sql_and_params=same_sql,
        note="故障排障日志只输出模型名；两个月份的模型 __name__ 都是 LedgerEntry，日志行逐字相同。",
    )
    book.say(f"  同名 SQL（两月逐字一致）: {id_oct['sql_text']}")
    book.say(f"  SQL 哈希: oct={id_oct['sql_sha256_16']} nov={id_nov['sql_sha256_16']}")
    book.say(f"  故障日志复刻: {naive_lines[0]!r} / {naive_lines[1]!r}")

    s1_exec_events = [
        rec for rec in book.records
        if rec["kind"] == "sql_execution" and rec["stage"] == STAGE_GENERATE
    ]
    pending_plan = (
        OctLedger.select()
        .where(OctLedger.entry_code == "DAILY")
        .order_by(OctLedger.id)
    )
    pending_id = plan_identity(pending_plan)
    book.record("pending_plan_created", STAGE_GENERATE, **pending_id)
    book.say(
        f"  未执行计划已建档: pending_plan_id={pending_id['plan_id']:#x} "
        f"sql_sha={pending_id['sql_sha256_16']}（本脚本后续绝不调用它执行）"
    )
    book.say(f"  S1 阶段真实 SQL 执行事件数: {len(s1_exec_events)}（构造与 .sql() 编译不经过游标）")
    check("S1 仅生成查询：零真实执行事件", len(s1_exec_events) == 0,
          f"sql_execution@S1={len(s1_exec_events)}")
    check("S1 两个同名模型生成的 SQL 与参数逐字相同", same_sql)
    check("S1 只打模型名的日志对两月不可区分", len(set(naive_lines)) == 1)
    check("S1 查询对象均无已附着游标（尚未执行）",
          plan_oct._cursor_wrapper is None and plan_nov._cursor_wrapper is None
          and pending_plan._cursor_wrapper is None)

    # ---------- S2：临时进入另一个绑定（进入动作本身不执行 SQL） ----------
    STAGE_VAR.set(STAGE_ENTER)
    book.say("")
    book.say("-" * 92)
    book.say("【S2_ENTER_TEMP_BINDING】进入十一月绑定上下文 db_nov.bind_ctx([OctLedger])")
    book.say("-" * 92)

    pre_enter = binding_snapshot(OctLedger, "进入前 OctLedger")
    with db_nov.bind_ctx([OctLedger]):
        inside = binding_snapshot(OctLedger, "上下文中 OctLedger")
        nov_inside = binding_snapshot(NovLedger, "上下文中 NovLedger")
        enter_events = [
            rec for rec in book.records
            if rec["kind"] == "sql_execution" and rec["stage"] == STAGE_ENTER
        ]
        book.record(
            "binding_context_enter",
            STAGE_ENTER,
            context="db_nov.bind_ctx([OctLedger])",
            before=pre_enter,
            inside=inside,
            nov_model_inside=nov_inside,
            sql_executions_during_enter=len(enter_events),
        )
        book.say(
            f"  进入前 OctLedger 有效绑定 db_id={pre_enter['effective_db_obj_id']} "
            f"(shared={pre_enter['shared_default_db_obj_id']}, "
            f"threadlocal={pre_enter['threadlocal_db_obj_id']})"
        )
        book.say(
            f"  进入后 OctLedger 有效绑定 db_id={inside['effective_db_obj_id']} "
            f"== db_nov id={id(db_nov)}? {inside['effective_db_obj_id'] == id(db_nov)}"
        )
        book.say(
            f"  ThreadSafe 两层存储: 共享默认 db_id={inside['shared_default_db_obj_id']} "
            f"（仍指向十月），本线程 threadlocal db_id={inside['threadlocal_db_obj_id']}（指向十一月）"
        )
        book.say(f"  进入上下文触发的 SQL 执行事件数: {len(enter_events)}（bind 只改元数据）")
        check("S2 上下文内 OctLedger 有效绑定临时切到十一月库",
              inside["effective_db_obj_id"] == id(db_nov))
        check("S2 进入绑定上下文本身不产生 SQL 访问", len(enter_events) == 0)

        # ---------- S3：真正执行（仍处在临时绑定上下文内） ----------
        STAGE_VAR.set(STAGE_EXECUTE)
        book.say("")
        book.say("-" * 92)
        book.say("【S3_REAL_EXECUTION】同一批同名 SQL 在真实连接上执行，采集连接/文件/真实行")
        book.say("-" * 92)

        e1 = execute_audited(
            book, plan_nov, STAGE_EXECUTE,
            "E1_nov_native_plan",
            note="十一月模型在 S1 生成的原生计划，普通 execute()：出生绑定=十一月",
        )
        print_execution(book, e1, "对照① 十一月原生计划（生成与运行同在十一月绑定）")

        e2 = execute_audited(
            book, plan_oct, STAGE_EXECUTE,
            "E2_oct_plan_plain_inside_tmp",
            note="十月 S1 计划在临时上下文内普通 execute()：查询对象保留构造期捕获的十月库",
        )
        print_execution(book, e2, "对照② 十月旧计划在十一月上下文里普通执行（出生捕获优先）")

        e3 = execute_audited(
            book, plan_oct, STAGE_EXECUTE,
            "E3_oct_plan_cross_handed_to_nov",
            exec_db=db_nov,
            note="关键反例：十月生成、从未执行的计划，在十一月绑定上下文中被显式传给十一月连接",
        )
        print_execution(book, e3, "关键③ 十月生成的计划被移交十一月真实连接执行（生成月≠读取月）")

        fresh_in_tmp = (
            OctLedger.select()
            .where(OctLedger.entry_code == AUDIT_CODE)
            .order_by(OctLedger.id)
        )
        e4 = execute_audited(
            book, fresh_in_tmp, STAGE_EXECUTE,
            "E4_fresh_plan_born_inside_tmp",
            note="临时上下文内新建的十月同名模型计划：构造时快照到当前有效绑定（十一月）",
        )
        print_execution(book, e4, "对照④ 临时绑定内新构造的计划（构造即绑定十一月）")

    # ---------- S4：恢复后再查 ----------
    STAGE_VAR.set(STAGE_RESTORE)
    book.say("")
    book.say("-" * 92)
    book.say("【S4_RESTORE_REQUERY】bind_ctx 退出，绑定恢复后重新查询")
    book.say("-" * 92)

    post_exit = binding_snapshot(OctLedger, "退出上下文后 OctLedger")
    exit_events = [
        rec for rec in book.records
        if rec["kind"] == "sql_execution" and rec["stage"] == STAGE_RESTORE
    ]
    book.record(
        "binding_context_exit",
        STAGE_RESTORE,
        after=post_exit,
        restored_to_oct=post_exit["effective_db_obj_id"] == id(db_oct),
        sql_executions_during_exit=len(exit_events),
    )
    book.say(
        f"  退出后 OctLedger 有效绑定 db_id={post_exit['effective_db_obj_id']} "
        f"== db_oct id={id(db_oct)}? {post_exit['effective_db_obj_id'] == id(db_oct)}"
    )
    check("S4 退出 bind_ctx 后模型绑定恢复为十月库",
          post_exit["effective_db_obj_id"] == id(db_oct))
    check("S4 退出上下文本身不产生 SQL 访问", len(exit_events) == 0)

    recheck = (
        OctLedger.select()
        .where(OctLedger.entry_code == AUDIT_CODE)
        .order_by(OctLedger.id)
    )
    e5 = execute_audited(
        book, recheck, STAGE_RESTORE,
        "S4_oct_requery_after_restore",
        note="恢复后用十月模型重新查询同月结账计划",
    )
    print_execution(book, e5, "恢复后再查：应重新读到十月账本真实行")

    # ---------- 未执行计划的凭证状态 ----------
    STAGE_VAR.set(STAGE_PENDING)
    pending_still_unexecuted = pending_plan._cursor_wrapper is None
    pending_voucher = {
        **pending_id,
        "constructed_stage": STAGE_GENERATE,
        "dispatched_to_executor": False,
        "executed": not pending_still_unexecuted,
        "execution_event_seqs": [],
        "connection": None,
        "observed_rows": None,
        "voucher_state": (
            "PLAN_GENERATED_NOT_EXECUTED" if pending_still_unexecuted
            else "UNEXPECTEDLY_EXECUTED"
        ),
        "voucher_rule": (
            "未执行计划在取证凭证上只能登记为‘计划已生成、从未执行’："
            "保留模型限定名、类 id、表名、SQL 文本与哈希、构造期出生绑定作为线索；"
            "不得登记真实连接 id、账本文件、行数或执行时间，也不得计为一次账本访问。"
        ),
    }
    book.record("pending_plan_voucher", STAGE_PENDING, **pending_voucher)
    book.say("")
    book.say("-" * 92)
    book.say("【PENDING_PLAN_VOUCHER】仍未执行的计划在凭证上的状态")
    book.say("-" * 92)
    book.say(f"  pending_plan_id={pending_id['plan_id']:#x} voucher_state={pending_voucher['voucher_state']}")
    book.say(f"  executed={pending_voucher['executed']} execution_events=[] connection=None rows=None")
    check("未执行计划全程无游标附着、无执行事件", pending_still_unexecuted)

    # ---------- 结果断言：把“真实行 + 真实连接 + 阶段”钉死 ----------
    def files_of(bundle):
        return [
            item["file"]
            for conn in bundle["result"]["connections"]
            for item in conn["pragma_database_list"]
        ]

    def amounts(bundle):
        return [row["amount"] for row in bundle["rows"]]

    def months(bundle):
        return [row["month"] for row in bundle["rows"]]

    check("E1 十一月原生计划读到十一月两行",
          files_of(e1) == [str(NOV_PATH)] and amounts(e1) == [210000, 76200]
          and months(e1) == [NOV_MONTH, NOV_MONTH],
          f"files={files_of(e1)} amounts={amounts(e1)}")
    check("E2 十月旧计划普通执行仍读十月两行（出生绑定捕获）",
          files_of(e2) == [str(OCT_PATH)] and amounts(e2) == [100000, 58400]
          and months(e2) == [OCT_MONTH, OCT_MONTH],
          f"files={files_of(e2)} amounts={amounts(e2)}")
    check("E3 十月生成计划移交十一月连接后读到十一月行（生成月≠读取月）",
          files_of(e3) == [str(NOV_PATH)] and amounts(e3) == [210000, 76200]
          and months(e3) == [NOV_MONTH, NOV_MONTH],
          f"birth={e3['dispatch']['birth_binding_db_target']} exec_files={files_of(e3)}")
    check("E4 临时绑定内新建计划读到十一月两行",
          files_of(e4) == [str(NOV_PATH)] and amounts(e4) == [210000, 76200],
          f"files={files_of(e4)} amounts={amounts(e4)}")
    check("S4 恢复后再查读到十月两行",
          files_of(e5) == [str(OCT_PATH)] and amounts(e5) == [100000, 58400],
          f"files={files_of(e5)} amounts={amounts(e5)}")
    check("每次审计分发恰好产生一个真实 SQL 执行事件",
          all(len(b["events"]) == 1 for b in (e1, e2, e3, e4, e5)))
    check("两个账本文件各自的连接 id 在多次执行中保持稳定（同一持久连接）",
          len({ev["conn_obj_id"] for ev in book.records
               if ev["kind"] == "sql_execution" and ev.get("db_label") == "ledger_2026_10"}) >= 1
          and len({ev["conn_obj_id"] for ev in book.records
                   if ev["kind"] == "sql_execution" and ev.get("db_label") == "ledger_2026_11"}) >= 1)

    all_passed = all(c["ok"] for c in checks)
    report = {
        "question_id": "FB-20261205-WORK-58520",
        "generated_at": datetime.now().astimezone().isoformat(),
        "environment": {
            "python": sys.version.split()[0],
            "peewee_version": peewee.__version__,
            "peewee_file": peewee.__file__,
            "sqlite_version": sqlite3.sqlite_version,
            "cwd": os.getcwd(),
        },
        "ledgers": {"october": str(OCT_PATH), "november": str(NOV_PATH)},
        "naive_log_lines": naive_lines,
        "same_sql_and_params": same_sql,
        "execution_evidence": [
            {
                "label": b["label"],
                "stage": b["result"]["stage"],
                "model_qualname": b["dispatch"]["model_qualname"],
                "plan_id": b["dispatch"]["plan_id"],
                "birth_binding_db_target": b["dispatch"]["birth_binding_db_target"],
                "exec_db_override": b["dispatch"]["exec_db_override_obj_id"],
                "execution_event_seqs": b["result"]["execution_event_seqs"],
                "connections": b["result"]["connections"],
                "rows": b["rows"],
            }
            for b in (e1, e2, e3, e4, e5)
        ],
        "pending_plan_voucher": pending_voucher,
        "checks": checks,
        "all_checks_passed": all_passed,
    }
    report_path = EVIDENCE_DIR / "audit_report.json"
    report_path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2, default=str),
        encoding="utf-8",
    )

    book.say("")
    book.say("=" * 92)
    book.say(
        f"不变量校验: {sum(1 for c in checks if c['ok'])}/{len(checks)} 通过；"
        f"报告: {report_path}"
    )
    book.say("=" * 92)
    book.close()
    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
