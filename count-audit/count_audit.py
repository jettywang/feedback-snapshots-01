#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
count_audit.py — FB-20261208-WORK-58626《计数快照和权限表读口径对照》实操驱动。

所有读数均来自对真实 SQLite 文件的实际查询；脚本不内置任何预期读数，
只在关键节点用 assert 校验场景数学是否自洽。

阶段:
  S0 构造小库 feedback_launch.db(feedback 工单 + approval_scope 审批范围 + 角色视图),
     在“尚未建立快速计数基线”时冻结快照 01 并读数。
  S1 用 sqlite-utils CLI `enable-counts` 建立 _counts 基线与真实 AFTER INSERT/DELETE 触发器。
  S2 事务内插入一行 -> 同连接/独立只读连接/触发器缓存/审批范围 多口径读数 -> ROLLBACK -> 回滚后对照。
  S3 提交一笔审批状态 UPDATE(pending->approved): 全局触发器计数不变, 审批范围计数 +1。
  S4 收窄角色 launch_auditor 读取范围 v1(全部 approved) -> v2(支付组 approved), 重建视图,
     用只读角色连接按新口径读数, 并验证直查基表仍为全局量、只读 DSN 拒绝写入。
  S5 reset-counts 校准 + `tables --counts` 新进程真实计数 + 生成台账(readings.jsonl/csv/md)
     与 manifest.json(哈希/触发器/口径定义/版本时点)。
"""
from __future__ import annotations

import csv
import hashlib
import json
import shutil
import sqlite3
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

HERE = Path(__file__).resolve().parent
WORKSPACE = HERE.parent
sys.path.insert(0, str(WORKSPACE))

import importlib.metadata  # noqa: E402
import sqlite_utils  # noqa: E402

CST = ZoneInfo("Asia/Shanghai")
UTC = ZoneInfo("UTC")
DB = HERE / "feedback_launch.db"
SNAP_DIR = HERE / "snapshots"
EVID = HERE / "evidence"
CLI = WORKSPACE / ".venv" / "bin" / "sqlite-utils"

RUN_START = datetime.now(CST)
readings: list[dict] = []
events: list[dict] = []


def now_cst() -> datetime:
    return datetime.now(CST)


def iso(dt: datetime | None = None) -> str:
    return (dt or now_cst()).isoformat(timespec="microseconds")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def record(seq, stage, caliber, path_desc, sql, value, *, tx_state="autocommit",
           scope_version=None, connection="", counted_tickets=None, note="", pair=None,
           extra=None):
    rec = {
        "seq": seq,
        "id": f"R{seq:02d}",
        "ts_cst": iso(),
        "ts_utc": datetime.now(UTC).isoformat(timespec="microseconds"),
        "stage": stage,
        "caliber": caliber,
        "scope_version": scope_version,
        "connection": connection,
        "tx_state": tx_state,
        "path": path_desc,
        "sql": " ".join(str(sql).split()),
        "value": value,
        "counted_tickets": counted_tickets or [],
        "note": note,
        "pair": pair,
    }
    if extra:
        rec.update(extra)
    readings.append(rec)
    shown = "—" if value is None else str(value)
    print(f"[R{seq:02d}] {rec['ts_cst'][11:26]} | {caliber:<34} | value={shown:>4} | {note}")
    return rec


def ticket_list(conn, where="", params=()):
    sql = "SELECT ticket_no FROM feedback"
    if where:
        sql += f" WHERE {where}"
    sql += " ORDER BY id"
    return [row[0] for row in conn.execute(sql, params).fetchall()]


def ro_uri(path: Path) -> str:
    return path.as_uri() + "?mode=ro"


def run_cli(args, title):
    cmd = [str(CLI), *args]
    proc = subprocess.run(cmd, cwd=str(WORKSPACE), capture_output=True, text=True)
    block = (
        f"\n===== {title} @ {iso()} =====\n"
        f"$ {' '.join(cmd)}\n[exit={proc.returncode}]\n"
        f"--- stdout ---\n{proc.stdout}\n--- stderr ---\n{proc.stderr}\n"
    )
    with open(EVID / "cli-transcript.txt", "a", encoding="utf-8") as fh:
        fh.write(block)
    if proc.returncode != 0:
        raise RuntimeError(f"CLI 失败: {cmd}\n{proc.stderr}")
    return proc


# ---------------------------------------------------------------- clean slate
if DB.exists():
    DB.unlink()
if SNAP_DIR.exists():
    shutil.rmtree(SNAP_DIR)
SNAP_DIR.mkdir(parents=True)
EVID.mkdir(exist_ok=True)
for name in ("readings.jsonl", "readings.csv", "readings.md", "manifest.json", "cli-transcript.txt"):
    old = EVID / name
    if old.exists():
        old.unlink()

t_run = iso(RUN_START)

# ---------------------------------------------------------------- S0 建小库
SEED = [
    (1, "FB-2401", "支付组", "app", "approved", "2026-12-07T19:10:00+08:00"),
    (2, "FB-2402", "支付组", "web", "approved", "2026-12-07T19:12:00+08:00"),
    (3, "FB-2403", "支付组", "app", "pending", None),
    (4, "FB-2404", "登录组", "app", "approved", "2026-12-07T19:20:00+08:00"),
    (5, "FB-2405", "登录组", "app", "approved", "2026-12-07T19:21:00+08:00"),
    (6, "FB-2406", "登录组", "miniprogram", "pending", None),
    (7, "FB-2407", "消息组", "web", "approved", "2026-12-07T19:30:00+08:00"),
    (8, "FB-2408", "消息组", "web", "approved", "2026-12-07T19:31:00+08:00"),
    (9, "FB-2409", "消息组", "app", "rejected", "2026-12-07T20:05:00+08:00"),
    (10, "FB-2410", "支付组", "miniprogram", "approved", "2026-12-07T19:40:00+08:00"),
    (11, "FB-2411", "登录组", "web", "approved", "2026-12-07T19:45:00+08:00"),
    (12, "FB-2412", "消息组", "app", "pending", None),
]
PRED_V1 = "state = 'approved'"
PRED_V2 = "state = 'approved' AND team = '支付组'"
VIEW_NAME = "v_launch_auditor_feedback"

raw = sqlite3.connect(DB)
raw.executescript(
    """
    CREATE TABLE feedback (
        id INTEGER PRIMARY KEY,
        ticket_no TEXT NOT NULL UNIQUE,
        team TEXT NOT NULL,
        channel TEXT NOT NULL,
        state TEXT NOT NULL CHECK (state IN ('pending','approved','rejected')),
        created_at TEXT NOT NULL,
        reviewed_at TEXT
    );
    CREATE TABLE approval_scope (
        scope_key TEXT PRIMARY KEY,
        role_name TEXT NOT NULL,
        version INTEGER NOT NULL,
        predicate TEXT NOT NULL,
        caliber_desc TEXT NOT NULL,
        approved_by TEXT NOT NULL,
        approved_at TEXT NOT NULL,
        is_current INTEGER NOT NULL CHECK (is_current IN (0,1))
    );
    CREATE TABLE approval_scope_history (
        hist_id INTEGER PRIMARY KEY AUTOINCREMENT,
        scope_key TEXT NOT NULL,
        role_name TEXT NOT NULL,
        version INTEGER NOT NULL,
        predicate TEXT NOT NULL,
        caliber_desc TEXT NOT NULL,
        approved_by TEXT NOT NULL,
        approved_at TEXT NOT NULL,
        recorded_at TEXT NOT NULL,
        change_note TEXT
    );
    """
)
raw.executemany(
    "INSERT INTO feedback (id,ticket_no,team,channel,state,created_at,reviewed_at)"
    " VALUES (?,?,?,?,?,?,?)",
    [
        (row_id, ticket, team, channel, state, "2026-12-07T18:00:00+08:00", reviewed)
        for (row_id, ticket, team, channel, state, reviewed) in SEED
    ],
)
raw.execute(
    "INSERT INTO approval_scope VALUES (?,?,?,?,?,?,?,?)",
    (
        "launch_auditor@v1", "launch_auditor", 1, PRED_V1,
        "上线核查角色 launch_auditor 批准范围 v1：全部团队/渠道中 state='approved'（审批通过）的反馈",
        "backend-approval-board", t_run, 1,
    ),
)
raw.execute(
    "INSERT INTO approval_scope_history (scope_key,role_name,version,predicate,caliber_desc,"
    "approved_by,approved_at,recorded_at,change_note) VALUES (?,?,?,?,?,?,?,?,?)",
    (
        "launch_auditor@v1", "launch_auditor", 1, PRED_V1, "v1 初始批准范围：全部已审批反馈",
        "backend-approval-board", t_run, t_run, "上线前完整性核查演练建立的审批口径基线",
    ),
)
raw.execute(f"CREATE VIEW {VIEW_NAME} AS SELECT id,ticket_no,team,channel,state,reviewed_at "
            f"FROM feedback WHERE {PRED_V1}")
raw.commit()

seq = 1
value = raw.execute("SELECT count(*) FROM feedback").fetchone()[0]
assert value == 12, value
record(
    seq, "S0 建库后·快速计数基线建立前", "global-real-count（全局真实计数）",
    "原生 sqlite3 读写连接执行全表 COUNT(*)", "SELECT count(*) FROM feedback", value,
    connection="sqlite3 读写连接", counted_tickets=ticket_list(raw),
    note="小库初始 12 行；库内尚无 _counts 表与计数触发器",
)
seq += 1

trace_pre: list[tuple] = []
sdb_pre = sqlite_utils.Database(DB, tracer=lambda sql, params: trace_pre.append((sql, params)))
value = sdb_pre.table("feedback").count
assert value == 12, value
assert any('select count(*) from "feedback"' in sql for sql, _ in trace_pre), trace_pre
record(
    seq, "S0 建库后·快速计数基线建立前", "global-real-count（sqlite-utils 默认路径）",
    "sqlite_utils.Database 默认 use_counts_table=False，Table.count 真实下发 COUNT(*)",
    'select count(*) from "feedback"', value,
    connection="sqlite-utils Database(DB)", counted_tickets=ticket_list(raw),
    extra={"traced_sql": [sql for sql, _ in trace_pre]},
    note="未启用 enable_counts 时，sqlite-utils 的 count 回答的就是真实全表行数",
)
sdb_pre.close()
seq += 1
raw.close()

# ---- 冻结“尚未建立快速计数基线”的同一小库副本 ----
snap0 = SNAP_DIR / "01-feedback.pre-counts-baseline.db"
shutil.copy2(DB, snap0)
hash0 = sha256(snap0)
frozen = sqlite3.connect(snap0)
count_objects = frozen.execute(
    "SELECT name, type FROM sqlite_master WHERE name IN "
    "('_counts','feedback_counts_insert','feedback_counts_delete') ORDER BY name"
).fetchall()
assert count_objects == [], count_objects
value = frozen.execute("SELECT count(*) FROM feedback").fetchone()[0]
assert value == 12
record(
    seq, "S0 冻结基线前状态副本", "global-real-count（冻结副本实测）",
    f"独立打开快照 {snap0.name} 执行 COUNT(*)，并核对 sqlite_master 无计数对象",
    "SELECT count(*) FROM feedback", value,
    connection="sqlite3 打开冻结快照", counted_tickets=ticket_list(frozen),
    extra={"snapshot": str(snap0.relative_to(HERE)), "sha256": hash0,
           "count_objects_in_snapshot": count_objects},
    note=f"保留尚未建立快速计数基线的同一小库状态；sha256={hash0}",
)
frozen.close()
seq += 1

# ---------------------------------------------------------------- S1 启用触发器
run_cli(["enable-counts", str(DB), "feedback"], "sqlite-utils enable-counts feedback（建立快速计数基线）")

chk = sqlite3.connect(DB)
trigger_rows = chk.execute(
    "SELECT name, sql FROM sqlite_master WHERE type='trigger' ORDER BY name"
).fetchall()
trigger_sql = {name: sql for name, sql in trigger_rows}
assert set(trigger_sql) == {"feedback_counts_insert", "feedback_counts_delete"}, trigger_sql.keys()
counts_row = chk.execute('SELECT "table", count FROM _counts').fetchall()
assert counts_row == [("feedback", 12)], counts_row
record(
    seq, "S1 启用真实计数触发器", "global-fast-cache（_counts 触发器缓存）",
    "CLI enable-counts：先建 _counts，再用一次 SELECT count(*) 初始化基线，"
    "随后建 AFTER INSERT/DELETE 触发器",
    'SELECT "table", count FROM _counts', counts_row[0][1],
    connection="sqlite3 读写连接",
    extra={"trigger_names": sorted(trigger_sql), "trigger_sql": trigger_sql,
           "counts_table_ddl": '_COUNTS_TABLE: "table" TEXT PRIMARY KEY, count INTEGER DEFAULT 0'},
    note="快速计数基线=12；触发器在每次 INSERT/DELETE 后于同一事务内对 _counts ±1",
)
chk.close()
seq += 1

trace_cache: list[tuple] = []
sdb_cache = sqlite_utils.Database(
    DB, use_counts_table=True, tracer=lambda sql, params: trace_cache.append((sql, params))
)
trace_len = len(trace_cache)
value = sdb_cache.table("feedback").count
new_trace = trace_cache[trace_len:]
assert value == 12, value
assert any("_counts" in sql and "in (?)" in sql for sql, _ in new_trace), new_trace
record(
    seq, "S1 启用真实计数触发器", "global-fast-cache（sqlite-utils Table.count 缓存路径）",
    "Database(use_counts_table=True).table('feedback').count —— 命中 _counts 单行查询",
    'select "table", count from _counts where "table" in (?)  -- params=["feedback"]',
    value, connection="sqlite-utils cache-enabled",
    extra={"traced_sql": [sql for sql, _ in new_trace]},
    note="启用后同进程 Table.count 不再全表扫描，回答的是触发器维护的全局总行数缓存",
)
seq += 1
value_real = sdb_cache.table("feedback").execute_count()
assert value_real == 12
record(
    seq, "S1 启用真实计数触发器", "global-real-count（execute_count 独立复核）",
    "Table.execute_count() 绕过缓存执行真实 COUNT(*)", 'select count(*) from "feedback"',
    value_real, connection="sqlite-utils cache-enabled（强制真实计数）",
    note="基线值与真实全表计数一致，证明初始化正确",
)
sdb_cache.close()
seq += 1

# ---------------------------------------------------------------- S2 事务回滚对照
writer = sqlite_utils.Database(DB, use_counts_table=True)
wtrace: list[tuple] = []
writer._tracer = lambda sql, params: wtrace.append((sql, params))
writer.conn.execute("BEGIN")
tx_insert_ts = iso()
writer.execute(
    "INSERT INTO feedback (ticket_no,team,channel,state,created_at,reviewed_at)"
    " VALUES (?,?,?,?,?,?)",
    ("FB-2413", "支付组", "app", "approved", tx_insert_ts, tx_insert_ts),
)

value = writer.execute("SELECT count(*) FROM feedback").fetchone()[0]
assert value == 13
record(
    seq, "S2 事务内·插入后未提交", "global-real-count（事务内真实计数）",
    "写连接同一事务内 COUNT(*)，可见本事务未提交的 FB-2413",
    "SELECT count(*) FROM feedback", value, tx_state="open-tx-uncommitted",
    connection="sqlite-utils 写连接（已 BEGIN）", counted_tickets=ticket_list(writer.conn),
    note="事务内新行已对本连接可见：12 -> 13",
)
seq += 1

value = writer.execute('SELECT count FROM _counts WHERE "table"=?', ["feedback"]).fetchone()[0]
assert value == 13
record(
    seq, "S2 事务内·插入后未提交", "global-fast-cache（触发器缓存·事务内）",
    "AFTER INSERT 触发器已在同一事务内把 _counts 从 12 加到 13",
    'SELECT count FROM _counts WHERE "table" = \'feedback\'', value,
    tx_state="open-tx-uncommitted", connection="sqlite-utils 写连接（已 BEGIN）",
    note="触发器不是独立提交的：_counts 的 +1 与插入行在同一事务里",
)
seq += 1

wtrace_len = len(wtrace)
value = writer.table("feedback").count
w_cache_trace = wtrace[wtrace_len:]
assert value == 13 and any("_counts" in sql for sql, _ in w_cache_trace), w_cache_trace
record(
    seq, "S2 事务内·插入后未提交", "global-fast-cache（sqlite-utils 缓存读·事务内）",
    "同一写连接上 Table.count 走 _counts，读到触发器刚更新的 13",
    'select "table", count from _counts where "table" in (?)', value,
    tx_state="open-tx-uncommitted", connection="sqlite-utils cache-enabled 写连接",
    extra={"traced_sql": [sql for sql, _ in w_cache_trace]},
    note="证明 sqlite-utils 快速计数在事务内随触发器实时变化，但该值尚未对外提交",
)
seq += 1

role_reader = sqlite3.connect(ro_uri(DB), uri=True)
value = role_reader.execute("SELECT count(*) FROM feedback").fetchone()[0]
assert value == 12
record(
    seq, "S2 事务内·另一独立只读连接", "global-real-count（独立连接·已提交口径）",
    "另一个只读连接在写事务未提交时查询，看不到 FB-2413",
    "SELECT count(*) FROM feedback", value, tx_state="reader-sees-committed-only",
    connection="sqlite3 只读 URI 连接（独立）", counted_tickets=ticket_list(role_reader),
    note="未提交变更对其他连接不可见：独立读数仍为 12",
)
seq += 1

value = role_reader.execute('SELECT count FROM _counts WHERE "table"=?', ["feedback"]).fetchone()[0]
assert value == 12
record(
    seq, "S2 事务内·另一独立只读连接", "global-fast-cache（缓存·独立连接）",
    "独立连接读 _counts：触发器的 +1 同样未提交，仍为 12",
    'SELECT count FROM _counts WHERE "table" = \'feedback\'', value,
    tx_state="reader-sees-committed-only", connection="sqlite3 只读 URI 连接（独立）",
    note="缓存行与业务行共享事务可见性边界",
)
seq += 1

value = role_reader.execute(f"SELECT count(*) FROM {VIEW_NAME}").fetchone()[0]
assert value == 8
record(
    seq, "S2 事务内·另一独立只读连接", "scope-approved-v1（批准范围重算·角色视图）",
    "独立角色连接经 v1 批准视图计数：新插入行虽为 approved 但未提交，仍只看到 8",
    f"SELECT count(*) FROM {VIEW_NAME}  -- 视图谓词: {PRED_V1}", value,
    tx_state="reader-sees-committed-only", scope_version="launch_auditor@v1",
    connection="sqlite3 只读 URI 连接（独立）",
    counted_tickets=ticket_list(role_reader, f"state = 'approved'"),
    note="审批范围口径只认真实批准谓词；未提交行不计入公开读数",
)
seq += 1

value_tx_scope = writer.execute(
    "SELECT count(*) FROM feedback WHERE state = 'approved'"
).fetchone()[0]
tx_scope_tickets = ticket_list(writer.conn, "state = 'approved'")
assert value_tx_scope == 9 and "FB-2413" in tx_scope_tickets
record(
    seq, "S2 事务内·插入后未提交", "scope-approved-v1（按批准范围重算·事务内）",
    "写连接按 v1 批准谓词真实重算：8 条已批准种子 + 事务内新插入的 FB-2413",
    "SELECT count(*) FROM feedback WHERE state = 'approved'", value_tx_scope,
    tx_state="open-tx-uncommitted", scope_version="launch_auditor@v1",
    connection="sqlite-utils 写连接（已 BEGIN）", counted_tickets=tx_scope_tickets,
    pair="EQ-9",
    note="等值对照 EQ-9 之一：此刻范围读数=9，成员含未提交的 FB-2413，稍后回滚",
)
seq += 1

value = writer.execute(f"SELECT count(*) FROM {VIEW_NAME}").fetchone()[0]
assert value == 9
record(
    seq, "S2 事务内·插入后未提交", "scope-approved-v1（角色视图·写连接自身视角）",
    "同一写连接查 v1 视图，视图谓词同样能看到本事务未提交的 approved 新行",
    f"SELECT count(*) FROM {VIEW_NAME}", value, tx_state="open-tx-uncommitted",
    scope_version="launch_auditor@v1", connection="sqlite-utils 写连接（已 BEGIN）",
    note="视图是实时查询，不缓存；事务内视图计数=9",
)
seq += 1

writer.conn.execute("ROLLBACK")
gone = writer.execute(
    "SELECT count(*) FROM feedback WHERE ticket_no=?", ["FB-2413"]
).fetchone()[0]
assert gone == 0
value = writer.execute("SELECT count(*) FROM feedback").fetchone()[0]
assert value == 12
record(
    seq, "S2 ROLLBACK 之后", "global-real-count（回滚后真实计数）",
    "回滚后写连接全表 COUNT(*)：插入行消失，总数回到 12",
    "SELECT count(*) FROM feedback", value, tx_state="after-rollback",
    connection="sqlite-utils 写连接", counted_tickets=ticket_list(writer.conn),
    extra={"fb2413_rows_after_rollback": gone},
    note="ROLLBACK 同时撤销业务行与触发器对 _counts 的更新",
)
seq += 1

value = writer.execute('SELECT count FROM _counts WHERE "table"=?', ["feedback"]).fetchone()[0]
assert value == 12
record(
    seq, "S2 ROLLBACK 之后", "global-fast-cache（回滚后缓存）",
    "回滚后 _counts 回到基线 12：触发器计数没有留下“虚高”",
    'SELECT count FROM _counts WHERE "table" = \'feedback\'', value,
    tx_state="after-rollback", connection="sqlite-utils 写连接",
    note="证明触发器缓存与基表在同一事务语义内，回滚后自动一致",
)
seq += 1

value = role_reader.execute(f"SELECT count(*) FROM {VIEW_NAME}").fetchone()[0]
assert value == 8
value_cache = role_reader.execute('SELECT count FROM _counts WHERE "table"=?', ["feedback"]).fetchone()[0]
assert value_cache == 12
record(
    seq, "S2 ROLLBACK 之后", "scope-approved-v1（独立连接回滚后复核）",
    "独立只读连接复核：v1 批准视图回到 8，_counts 回到 12",
    f"SELECT count(*) FROM {VIEW_NAME}  -- 同时 SELECT _counts = {value_cache}",
    value, tx_state="after-rollback", scope_version="launch_auditor@v1",
    connection="sqlite3 只读 URI 连接（独立）",
    counted_tickets=ticket_list(role_reader, "state = 'approved'"),
    extra={"counts_cache_after_rollback": value_cache},
    note="回滚前后对照完成：事务内 13/9 的读数全部撤销",
)
role_reader.close()
writer.close()
seq += 1

snap2 = SNAP_DIR / "02-after-rollback.db"
shutil.copy2(DB, snap2)
hash2 = sha256(snap2)
events.append({"event": "snapshot", "file": str(snap2.relative_to(HERE)), "sha256": hash2,
               "at": iso(), "meaning": "事务回滚后的小库状态（含 _counts 与触发器，计数=12）"})

# ---------------------------------------------------------------- S3 提交审批状态变更
approve_ts = iso()
updb = sqlite_utils.Database(DB)
with updb.atomic():
    updb["feedback"].update(3, {"state": "approved", "reviewed_at": approve_ts})
updb.close()

cdb = sqlite_utils.Database(DB, use_counts_table=True)
value = cdb.table("feedback").count
assert value == 12
record(
    seq, "S3 提交一笔审批状态 UPDATE", "global-fast-cache（UPDATE 后）",
    "FB-2403 由 pending 改为 approved（已提交）；计数触发器只挂 INSERT/DELETE，"
    "UPDATE 不触发，_counts 仍为 12",
    'select "table", count from _counts where "table" in (?)', value,
    tx_state="committed", connection="sqlite-utils cache-enabled",
    note="全局总行数没变，但审批口径下的可见数变了——快计数回答不了这类变化",
)
seq += 1

value = cdb.table("feedback").execute_count()
assert value == 12
record(
    seq, "S3 提交一笔审批状态 UPDATE", "global-real-count（UPDATE 后）",
    "真实全表 COUNT(*) 同样为 12（UPDATE 不增减行数）", 'select count(*) from "feedback"',
    value, tx_state="committed", connection="sqlite-utils execute_count",
    note="全局口径在状态流转下保持 12，符合“行数”定义",
)
seq += 1

value_scope_committed = cdb.execute(
    "SELECT count(*) FROM feedback WHERE state = 'approved'"
).fetchone()[0]
committed_scope_tickets = ticket_list(cdb.conn, "state = 'approved'")
assert value_scope_committed == 9
assert "FB-2403" in committed_scope_tickets and "FB-2413" not in committed_scope_tickets
record(
    seq, "S3 提交一笔审批状态 UPDATE", "scope-approved-v1（按批准范围重算·已提交）",
    "按 v1 批准谓词真实重算：FB-2403 获批后范围数 8 -> 9，成员为已提交的 9 张工单",
    "SELECT count(*) FROM feedback WHERE state = 'approved'", value_scope_committed,
    tx_state="committed", scope_version="launch_auditor@v1",
    connection="sqlite-utils 连接", counted_tickets=committed_scope_tickets, pair="EQ-9",
    note="等值对照 EQ-9 之二：与 R13 数值同为 9，但时点、事务状态、成员均不同",
)
seq += 1

role_before = sqlite3.connect(ro_uri(DB), uri=True)
value = role_before.execute(f"SELECT count(*) FROM {VIEW_NAME}").fetchone()[0]
assert value == 9
record(
    seq, "S4 收窄角色范围前", "scope-approved-v1（角色只读连接·收窄前）",
    "角色 launch_auditor 经 v1 视图（全部已审批）读到 9",
    f"SELECT count(*) FROM {VIEW_NAME}", value, tx_state="committed",
    scope_version="launch_auditor@v1", connection="sqlite3 只读 URI 角色连接",
    counted_tickets=ticket_list(role_before, "state = 'approved'"),
    note="收窄前角色的批准读取范围口径=v1",
)
role_before.close()
seq += 1
cdb.close()

# ---------------------------------------------------------------- S4 收窄角色读取范围
narrow_ts = iso()
rw = sqlite3.connect(DB, isolation_level=None)
rw.execute("BEGIN")
view_sql_v1 = rw.execute(
    "SELECT sql FROM sqlite_master WHERE type='view' AND name=?", [VIEW_NAME]
).fetchone()[0]
rw.execute("UPDATE approval_scope SET is_current=0 WHERE role_name=? AND is_current=1",
           ("launch_auditor",))
rw.execute(
    "INSERT INTO approval_scope VALUES (?,?,?,?,?,?,?,?)",
    ("launch_auditor@v2", "launch_auditor", 2, PRED_V2,
     "角色 launch_auditor 批准范围 v2（收窄）：仅支付组(team='支付组')且 state='approved' 的反馈",
     "security-review", narrow_ts, 1),
)
rw.execute(
    "INSERT INTO approval_scope_history (scope_key,role_name,version,predicate,caliber_desc,"
    "approved_by,approved_at,recorded_at,change_note) VALUES (?,?,?,?,?,?,?,?,?)",
    ("launch_auditor@v2", "launch_auditor", 2, PRED_V2, "v2 收窄：支付组 + 已审批",
     "security-review", narrow_ts, narrow_ts,
     "上线前安全复核收窄 launch_auditor 读取范围：从全部已审批收窄到支付组已审批"),
)
rw.execute(f"DROP VIEW IF EXISTS {VIEW_NAME}")
rw.execute(f"CREATE VIEW {VIEW_NAME} AS SELECT id,ticket_no,team,channel,state,reviewed_at "
           f"FROM feedback WHERE {PRED_V2}")
view_sql_v2 = rw.execute(
    "SELECT sql FROM sqlite_master WHERE type='view' AND name=?", [VIEW_NAME]
).fetchone()[0]
policy_v2 = rw.execute("SELECT * FROM approval_scope WHERE scope_key='launch_auditor@v2'").fetchone()
rw.execute("COMMIT")
rw.close()

role = sqlite3.connect(ro_uri(DB), uri=True)
value_v2_view = role.execute(f"SELECT count(*) FROM {VIEW_NAME}").fetchone()[0]
v2_tickets = ticket_list(role, PRED_V2)
assert value_v2_view == 4 and v2_tickets == ["FB-2401", "FB-2402", "FB-2403", "FB-2410"], v2_tickets
record(
    seq, "S4 收窄角色读取范围后", "scope-approved-v2（角色视图·收窄后实测）",
    "重建后的 v2 角色视图只暴露支付组已审批工单：9 -> 4",
    f"SELECT count(*) FROM {VIEW_NAME}  -- 视图定义: {view_sql_v2}", value_v2_view,
    tx_state="committed", scope_version="launch_auditor@v2",
    connection="sqlite3 只读 URI 角色连接", counted_tickets=v2_tickets,
    extra={"view_sql": view_sql_v2, "policy_row": policy_v2},
    note="这才是收窄后角色真实可读条数；由视图谓词实时重算，与 _counts 全局缓存无关",
)
seq += 1

current = role.execute(
    "SELECT version, predicate FROM approval_scope WHERE role_name=? AND is_current=1",
    ("launch_auditor",),
).fetchone()
assert current[0] == 2 and current[1] == PRED_V2
value_reg = role.execute(f"SELECT count(*) FROM feedback WHERE {current[1]}").fetchone()[0]
reg_tickets = ticket_list(role, current[1])
assert value_reg == 4 and reg_tickets == v2_tickets
record(
    seq, "S4 收窄角色读取范围后", "scope-approved-v2（按审批登记表谓词重算）",
    "从 approval_scope 取当前生效谓词 v2 后直接对基表重算，与角色视图结果互相印证",
    f"SELECT count(*) FROM feedback WHERE {current[1]}", value_reg,
    tx_state="committed", scope_version="launch_auditor@v2",
    connection="sqlite3 只读 URI 角色连接", counted_tickets=reg_tickets,
    extra={"registry_version": current[0], "registry_predicate": current[1]},
    note="读数口径来自审批登记表的版本化谓词；视图与登记表两条路径数值/成员完全一致",
)
seq += 1

value_base_via_role = role.execute("SELECT count(*) FROM feedback").fetchone()[0]
assert value_base_via_role == 12
record(
    seq, "S4 收窄角色读取范围后", "global-real-count（角色连接直查基表·边界验证）",
    "同一个只读角色 DSN 若绕过视图直查 feedback 基表，仍得到全局 12",
    "SELECT count(*) FROM feedback", value_base_via_role,
    tx_state="committed", scope_version=None, connection="sqlite3 只读 URI 角色连接",
    counted_tickets=ticket_list(role),
    note="SQLite 无原生行级角色；mode=ro 只防写不防读，范围收窄必须由视图/应用路由强制",
)
seq += 1

write_error = None
try:
    role.execute(
        "INSERT INTO feedback (ticket_no,team,channel,state,created_at) VALUES (?,?,?,?,?)",
        ("FB-9999", "测试组", "app", "pending", iso()),
    )
    role.commit()
    write_error = "UNEXPECTED: 只读连接竟然写入成功"
except sqlite3.OperationalError as exc:
    write_error = f"{type(exc).__name__}: {exc}"
assert "readonly" in write_error.lower(), write_error
record(
    seq, "S4 收窄角色读取范围后", "role-write-denied（角色只读边界控制）",
    "用 mode=ro 角色连接尝试写入，SQLite 拒绝",
    "INSERT INTO feedback (...) VALUES ('FB-9999', ...)", None,
    tx_state="control-check", connection="sqlite3 只读 URI 角色连接",
    extra={"write_attempt_error": write_error},
    note=f"只读 DSN 纵深防御生效：{write_error}",
)
role.close()
seq += 1

snap3 = SNAP_DIR / "03-after-scope-narrow.db"
shutil.copy2(DB, snap3)
hash3 = sha256(snap3)
events.append({"event": "snapshot", "file": str(snap3.relative_to(HERE)), "sha256": hash3,
               "at": iso(), "meaning": "角色范围收窄到 v2 后的小库状态"})

# ---------------------------------------------------------------- S5 校准与独立 CLI 旁证
run_cli(["reset-counts", str(DB)], "sqlite-utils reset-counts 按真实 COUNT(*) 重建缓存")
run_cli(["tables", str(DB), "--counts"], "sqlite-utils tables --counts（新进程，默认真实计数）")

final_chk = sqlite3.connect(DB)
final_counts = final_chk.execute('SELECT "table", count FROM _counts ORDER BY "table"').fetchall()
assert final_counts == [("feedback", 12)], final_counts
value_final = final_chk.execute('SELECT count FROM _counts WHERE "table"=\'feedback\'').fetchone()[0]
record(
    seq, "S5 reset-counts 校准后", "global-fast-cache（reset 后缓存）",
    "reset-counts 删除 _counts 并重算：对有触发器的 feedback 执行真实 COUNT(*) 回填",
    'SELECT "table", count FROM _counts', value_final, tx_state="committed",
    connection="sqlite3 读写连接", extra={"all_counts_rows": final_counts},
    note="缓存漂移/触发器缺失时可用 reset-counts 或 execute_count 校准；它仍只是全局行数",
)
final_chk.close()
seq += 1

schema_proc = subprocess.run(["sqlite3", str(DB), ".schema"], capture_output=True, text=True)
(EVID / "schema-final.sql").write_text(schema_proc.stdout, encoding="utf-8")

# ---------------------------------------------------------------- 台账输出
jsonl_path = EVID / "readings.jsonl"
with open(jsonl_path, "w", encoding="utf-8") as fh:
    for rec in readings:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")

csv_path = EVID / "readings.csv"
csv_cols = ["seq", "id", "ts_cst", "stage", "caliber", "scope_version", "connection",
           "tx_state", "path", "sql", "value", "pair", "counted_tickets", "note"]
with open(csv_path, "w", encoding="utf-8", newline="") as fh:
    writer_csv = csv.DictWriter(fh, fieldnames=csv_cols, extrasaction="ignore")
    writer_csv.writeheader()
    for rec in readings:
        row = dict(rec)
        row["counted_tickets"] = "、".join(rec["counted_tickets"])
        writer_csv.writerow(row)

md_lines = [
    "# 实际查询读数表（由 count_audit.py 生成）",
    "",
    f"- 演练开始（CST）：{t_run}",
    f"- 读数条数：{len(readings)}；完整 SQL/成员/哈希见 `evidence/readings.jsonl` 与 `evidence/readings.csv`",
    "- 口径标签：`global-real-count`=真实全表 COUNT(*)；`global-fast-cache`=sqlite-utils `_counts` 触发器缓存；"
    "`scope-approved-v1/v2`=按审批登记谓词/角色视图重算的批准范围数。",
    "",
    "| 编号 | 时点 (Asia/Shanghai) | 阶段 | 读数口径 | 访问路径 | 事务状态/连接 | 数值 | 计入工单 |",
    "| --- | --- | --- | --- | --- | --- | --- | --- |",
]
for rec in readings:
    value_disp = "—（写入被拒）" if rec["value"] is None else str(rec["value"])
    tickets_disp = "、".join(rec["counted_tickets"]) if rec["counted_tickets"] else ""
    ts_short = rec["ts_cst"][5:26].replace("T", " ")
    md_lines.append(
        f"| {rec['id']} | {ts_short} | {rec['stage']} | {rec['caliber']} | "
        f"{rec['path']} | {rec['tx_state']} / {rec['connection']} | {value_disp} | {tickets_disp} |"
    )
(EVID / "readings.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8")

manifest = {
    "question_id": "FB-20261208-WORK-58626",
    "title": "计数快照和权限表读口径对照",
    "run_start_cst": t_run,
    "run_end_cst": iso(),
    "versions": {
        "python": sys.version.split()[0],
        "sqlite": sqlite3.sqlite_version,
        "sqlite_utils": importlib.metadata.version("sqlite-utils"),
        "cli": str(CLI.relative_to(WORKSPACE)),
    },
    "git_head": subprocess.run(["git", "-C", str(WORKSPACE), "rev-parse", "HEAD"],
                              capture_output=True, text=True).stdout.strip(),
    "database": str(DB.relative_to(HERE)),
    "scenario": {
        "main_table": "feedback",
        "seed_rows": len(SEED),
        "role": "launch_auditor",
        "scope_v1": {"key": "launch_auditor@v1", "predicate": PRED_V1,
                     "view_sql_at_stage4_before_drop": view_sql_v1,
                     "approved_at": t_run, "approved_by": "backend-approval-board"},
        "scope_v2": {"key": "launch_auditor@v2", "predicate": PRED_V2,
                     "view_sql_after_narrow": view_sql_v2,
                     "approved_at": narrow_ts, "approved_by": "security-review"},
        "role_view": VIEW_NAME,
    },
    "trigger_sql": trigger_sql,
    "snapshots": [
        {"file": str(snap0.relative_to(HERE)), "sha256": hash0,
         "meaning": "尚未建立快速计数基线的同一小库（无 _counts/触发器）"},
        {"file": str(snap2.relative_to(HERE)), "sha256": hash2,
         "meaning": "事务回滚后的小库（触发器缓存已随回滚复位）"},
        {"file": str(snap3.relative_to(HERE)), "sha256": hash3,
         "meaning": "角色范围收窄 v2 后的小库"},
    ],
    "pair_EQ_9": {
        "meaning": "两次数值同为 9 的批准范围读数，但真实口径时点/事务状态/成员不同",
        "readings": ["R13", "R20"],
        "R13": "事务未提交时按 v1 谓词重算=9，成员含未提交且随后回滚的 FB-2413",
        "R20": "FB-2403 审批提交后按 v1 谓词重算=9，成员为已提交的 FB-2403 等 9 张",
    },
    "artifacts": {
        "readings_jsonl": str(jsonl_path.relative_to(HERE)),
        "readings_csv": str(csv_path.relative_to(HERE)),
        "readings_md": str((EVID / "readings.md").relative_to(HERE)),
        "cli_transcript": str((EVID / "cli-transcript.txt").relative_to(HERE)),
        "schema_final": str((EVID / "schema-final.sql").relative_to(HERE)),
    },
    "db_sha256_final": sha256(DB),
    "events": events,
    "reading_count": len(readings),
}
(EVID / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")

print("\n=== 全部读数 ===")
for rec in readings:
    shown = "—" if rec["value"] is None else rec["value"]
    print(f"{rec['id']} {rec['ts_cst'][11:26]} {rec['caliber']:<34} = {shown}")
print(f"\nOK: {len(readings)} readings -> {EVID}")
print(f"snapshots: {[str(p.relative_to(HERE)) for p in SNAP_DIR.glob('*.db')]}")
