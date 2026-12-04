#!/usr/bin/env python3
"""本地演练：发布后后台数据库更新的“部分写失败”取证与值班恢复。

场景模型（与 Datasette 后台写线程 / HTTP 观察请求生命周期独立的机制对应，
但本演练只依赖 Python 标准库与 sqlite3，不依赖仓库内任何契约）：

  * 发布 REL-20261205-0000 授权 APR-20261205-0000，后台 worker 分 4 步更新业务库；
    每一步在同一个事务里写业务行 + 一条 step_receipts 回执，提交后二者才同时可见。
  * observe-first：观察请求 observe 在 worker 被文件闸门挡住（尚未写任何步骤）时
    读回并返回 202 后立即结束（发起者离开）；随后闸门打开，worker 跑完 4 步并提交。
  * interrupt：worker 跑完 1、2 步后，在第 3 步事务内（业务写已执行、回执未写、
    事务未提交）被控制器 SIGKILL 真正中断；SQLite 靠回滚日志撤销第 3 步的未提交写。
  * 两个临时库都交给同一个值班流程 `recover`：先真实读回业务行与每步回执，
    再判定 ALREADY_COMPLETE（不再提交）或 RESUME_SAME_APPROVAL（同一批准续跑缺失步）。

`run-all` 负责编排两个场景、收集证据、做断言并生成 DRILL_REPORT.md / evidence.json。
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except Exception:
    pass

SCRIPT_DIR = Path(__file__).resolve().parent
RELEASE_ID = "REL-20261205-0000"
APPROVAL_ID = "APR-20261205-0000"
APPROVER = "oncall-lead@feedback.example"
INITIATOR = "alice-initiator"
JOB_OBSERVE_FIRST = "JOB-OBSERVE-FIRST"
JOB_INTERRUPT = "JOB-INTERRUPT"

BUSINESS_COLUMNS: dict[str, list[str]] = {
    "feedback_ticket": [
        "ticket_no", "source", "category", "status", "priority",
        "assignee", "note", "release_id",
    ],
    "oncall_assignment": ["ticket_no", "engineer", "shift", "release_id"],
}

SEED_TICKETS: list[tuple[Any, ...]] = [
    ("FB-20261205-1001", "web", "security", "open", 3, None, None, None),
    ("FB-20261205-1002", "api", "security", "open", 3, None, None, None),
    ("FB-20261205-1003", "mobile", "performance", "open", 3, None, None, None),
    ("FB-20261205-1004", "web", "performance", "open", 3, None, None, None),
    ("FB-20261205-1005", "email", "onboarding", "open", 3, None, None, None),
    ("FB-20261205-1006", "api", "onboarding", "open", 3, None, None, None),
]


def expected_final_snapshot() -> dict[str, list[list[Any]]]:
    """发布全部 4 步成功后，业务表应当持久化的内容（值班判定的独立 Oracle）。"""
    return {
        "feedback_ticket": [
            ["FB-20261205-1001", "web", "security", "triaged", 1, None, None, RELEASE_ID],
            ["FB-20261205-1002", "api", "security", "triaged", 1, None, None, RELEASE_ID],
            ["FB-20261205-1003", "mobile", "performance", "triaged", 2, None, "perf-backfill", RELEASE_ID],
            ["FB-20261205-1004", "web", "performance", "triaged", 2, None, "perf-backfill", RELEASE_ID],
            ["FB-20261205-1005", "email", "onboarding", "notified", 2, None, "onboarding-pack", RELEASE_ID],
            ["FB-20261205-1006", "api", "onboarding", "notified", 2, None, "onboarding-pack", RELEASE_ID],
        ],
        "oncall_assignment": [
            ["FB-20261205-1001", "oncall-a", "wave-1", RELEASE_ID],
            ["FB-20261205-1002", "oncall-a", "wave-1", RELEASE_ID],
        ],
    }


def expected_after_step2_snapshot() -> dict[str, list[list[Any]]]:
    """中断场景中 SIGKILL 发生时，已提交阶段（1+2 步）应留下的业务行。"""
    return {
        "feedback_ticket": [
            ["FB-20261205-1001", "web", "security", "triaged", 1, None, None, RELEASE_ID],
            ["FB-20261205-1002", "api", "security", "triaged", 1, None, None, RELEASE_ID],
            ["FB-20261205-1003", "mobile", "performance", "open", 3, None, None, None],
            ["FB-20261205-1004", "web", "performance", "open", 3, None, None, None],
            ["FB-20261205-1005", "email", "onboarding", "open", 3, None, None, None],
            ["FB-20261205-1006", "api", "onboarding", "open", 3, None, None, None],
        ],
        "oncall_assignment": [
            ["FB-20261205-1001", "oncall-a", "wave-1", RELEASE_ID],
            ["FB-20261205-1002", "oncall-a", "wave-1", RELEASE_ID],
        ],
    }


@dataclass(frozen=True)
class Step:
    key: str
    index: int
    title: str
    statements: tuple[str, ...]
    verify_sql: str
    verify_expected: int
    projection_sql: str


STEPS: list[Step] = [
    Step(
        key="step-1-security-triage",
        index=1,
        title="安全工单分级",
        statements=(
            """
            UPDATE feedback_ticket
               SET status = 'triaged', priority = 1, release_id = :release_id
             WHERE category = 'security' AND status = 'open'
            """,
        ),
        verify_sql=(
            "SELECT COUNT(*) FROM feedback_ticket "
            "WHERE category='security' AND status='triaged' "
            "AND priority=1 AND release_id=:release_id"
        ),
        verify_expected=2,
        projection_sql=(
            "SELECT ticket_no, source, category, status, priority, assignee, note, release_id "
            "FROM feedback_ticket WHERE category='security' ORDER BY ticket_no"
        ),
    ),
    Step(
        key="step-2-oncall-assignment",
        index=2,
        title="值班派单登记",
        statements=(
            """
            INSERT INTO oncall_assignment
                (ticket_no, engineer, shift, release_id, created_at)
            SELECT ticket_no, 'oncall-a', 'wave-1', :release_id, :now
              FROM feedback_ticket
             WHERE category = 'security' AND status = 'triaged'
            ON CONFLICT(ticket_no, release_id) DO NOTHING
            """,
        ),
        verify_sql=(
            "SELECT COUNT(*) FROM oncall_assignment "
            "WHERE release_id=:release_id AND engineer='oncall-a' AND shift='wave-1'"
        ),
        verify_expected=2,
        projection_sql=(
            "SELECT ticket_no, engineer, shift, release_id "
            "FROM oncall_assignment WHERE release_id=:release_id ORDER BY ticket_no"
        ),
    ),
    Step(
        key="step-3-perf-backfill",
        index=3,
        title="性能工单回填",
        statements=(
            """
            UPDATE feedback_ticket
               SET status = 'triaged', priority = 2, note = 'perf-backfill',
                   release_id = :release_id
             WHERE category = 'performance' AND status = 'open'
            """,
        ),
        verify_sql=(
            "SELECT COUNT(*) FROM feedback_ticket "
            "WHERE category='performance' AND status='triaged' AND priority=2 "
            "AND note='perf-backfill' AND release_id=:release_id"
        ),
        verify_expected=2,
        projection_sql=(
            "SELECT ticket_no, source, category, status, priority, assignee, note, release_id "
            "FROM feedback_ticket WHERE category='performance' ORDER BY ticket_no"
        ),
    ),
    Step(
        key="step-4-onboarding-notify",
        index=4,
        title="引导工单通知",
        statements=(
            """
            UPDATE feedback_ticket
               SET status = 'notified', priority = 2, note = 'onboarding-pack',
                   release_id = :release_id
             WHERE category = 'onboarding' AND status = 'open'
            """,
        ),
        verify_sql=(
            "SELECT COUNT(*) FROM feedback_ticket "
            "WHERE category='onboarding' AND status='notified' AND priority=2 "
            "AND note='onboarding-pack' AND release_id=:release_id"
        ),
        verify_expected=2,
        projection_sql=(
            "SELECT ticket_no, source, category, status, priority, assignee, note, release_id "
            "FROM feedback_ticket WHERE category='onboarding' ORDER BY ticket_no"
        ),
    ),
]
STEPS_BY_KEY = {step.key: step for step in STEPS}

SCHEMA = """
CREATE TABLE approval (
    approval_id TEXT PRIMARY KEY,
    release_id  TEXT NOT NULL,
    approver    TEXT NOT NULL,
    scope_steps TEXT NOT NULL,
    granted_at  TEXT NOT NULL,
    status      TEXT NOT NULL
);
CREATE TABLE release_job (
    job_id     TEXT PRIMARY KEY,
    release_id TEXT NOT NULL,
    approval_id TEXT NOT NULL,
    initiator  TEXT NOT NULL,
    status     TEXT NOT NULL,
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT,
    detail     TEXT
);
CREATE TABLE step_receipts (
    step_key        TEXT PRIMARY KEY,
    release_id      TEXT NOT NULL,
    approval_id     TEXT NOT NULL,
    step_index      INTEGER NOT NULL,
    status          TEXT NOT NULL,
    applied_rows    INTEGER NOT NULL,
    receipt_token   TEXT NOT NULL UNIQUE,
    business_digest TEXT NOT NULL,
    committed_at    TEXT NOT NULL,
    worker_pid      INTEGER NOT NULL,
    executor        TEXT NOT NULL,
    attempt         INTEGER NOT NULL DEFAULT 1,
    detail          TEXT
);
CREATE TABLE recovery_log (
    recovery_id    TEXT PRIMARY KEY,
    release_id     TEXT NOT NULL,
    approval_id    TEXT NOT NULL,
    verdict        TEXT NOT NULL,
    mode           TEXT NOT NULL,
    resumed_steps  TEXT NOT NULL,
    checked_at     TEXT NOT NULL,
    executor       TEXT NOT NULL,
    detail         TEXT
);
CREATE TABLE feedback_ticket (
    id         INTEGER PRIMARY KEY,
    ticket_no  TEXT NOT NULL UNIQUE,
    source     TEXT NOT NULL,
    category   TEXT NOT NULL,
    status     TEXT NOT NULL,
    priority   INTEGER NOT NULL DEFAULT 3,
    assignee   TEXT,
    note       TEXT,
    release_id TEXT
);
CREATE TABLE oncall_assignment (
    id          INTEGER PRIMARY KEY,
    ticket_no   TEXT NOT NULL,
    engineer    TEXT NOT NULL,
    shift       TEXT NOT NULL,
    release_id  TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    UNIQUE(ticket_no, release_id)
);
"""


class DrillError(RuntimeError):
    pass


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def digest_obj(value: Any) -> str:
    return "sha256:" + __import__("hashlib").sha256(canonical_json(value).encode("utf-8")).hexdigest()


def connect(db_path: str | Path, *, readonly: bool = False) -> sqlite3.Connection:
    db = Path(db_path)
    if readonly:
        uri = db.resolve().as_uri() + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True, isolation_level=None, timeout=15)
        conn.execute("PRAGMA busy_timeout=15000")
        conn.execute("PRAGMA query_only=ON")
        return conn
    db.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db), isolation_level=None, timeout=15)
    conn.execute("PRAGMA busy_timeout=15000")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def row_to_dict(cursor: sqlite3.Cursor, row: tuple[Any, ...] | None) -> dict[str, Any] | None:
    if row is None:
        return None
    return {desc[0]: value for desc, value in zip(cursor.description, row)}


def business_snapshot(conn: sqlite3.Connection) -> dict[str, list[list[Any]]]:
    snapshot: dict[str, list[list[Any]]] = {}
    for table, columns in BUSINESS_COLUMNS.items():
        cols = ", ".join(columns)
        rows = conn.execute(f"SELECT {cols} FROM {table} ORDER BY ticket_no").fetchall()
        snapshot[table] = [list(row) for row in rows]
    return snapshot


def verify_step(conn: sqlite3.Connection, step: Step, release_id: str = RELEASE_ID) -> bool:
    count = conn.execute(step.verify_sql, {"release_id": release_id}).fetchone()[0]
    return int(count) == step.verify_expected


def projection_digest(conn: sqlite3.Connection, step: Step, release_id: str = RELEASE_ID) -> str:
    rows = conn.execute(step.projection_sql, {"release_id": release_id}).fetchall()
    return digest_obj([list(row) for row in rows])


def wait_for_file(path: str | Path, timeout: float = 30.0) -> None:
    target = Path(path)
    deadline = time.time() + timeout
    while time.time() < deadline:
        if target.exists():
            return
        time.sleep(0.05)
    raise DrillError(f"等待控制文件超时: {target}")


def write_json(path: str | Path, payload: Any) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=False) + "\n",
                      encoding="utf-8")


def init_db(db_path: str | Path, scenario: str, job_id: str) -> dict[str, Any]:
    db = Path(db_path)
    db.parent.mkdir(parents=True, exist_ok=True)
    for suffix in ("", "-journal", "-wal", "-shm"):
        candidate = Path(str(db) + suffix)
        if candidate.exists():
            candidate.unlink()
    conn = connect(db)
    try:
        conn.executescript(SCHEMA)
        conn.execute(
            "INSERT INTO approval(approval_id, release_id, approver, scope_steps, granted_at, status) "
            "VALUES (?, ?, ?, '1-4', ?, 'granted')",
            (APPROVAL_ID, RELEASE_ID, APPROVER, now_iso()),
        )
        conn.executemany(
            "INSERT INTO feedback_ticket(ticket_no, source, category, status, priority, assignee, note, release_id) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            SEED_TICKETS,
        )
        conn.execute(
            "INSERT INTO release_job(job_id, release_id, approval_id, initiator, status, created_at, detail) "
            "VALUES (?, ?, ?, ?, 'queued', ?, ?)",
            (job_id, RELEASE_ID, APPROVAL_ID, INITIATOR, now_iso(),
             f"scenario={scenario}; 发布已入队，等待后台写线程执行"),
        )
    finally:
        conn.close()
    return {"ok": True, "db": str(db), "scenario": scenario, "job_id": job_id,
            "release_id": RELEASE_ID, "approval_id": APPROVAL_ID}


def apply_step(conn: sqlite3.Connection, step: Step, *, release_id: str, approval_id: str,
               executor: str, attempt: int = 1) -> dict[str, Any]:
    """在单个事务内完成一步业务写 + 该步回执；原子提交。"""
    committed_at = now_iso()
    conn.execute("BEGIN IMMEDIATE")
    try:
        existing = conn.execute(
            "SELECT receipt_token, business_digest FROM step_receipts WHERE step_key=?",
            (step.key,),
        ).fetchone()
        if existing is not None:
            conn.execute("COMMIT")
            return {"status": "skipped-existing-receipt",
                    "receipt_token": existing[0], "business_digest": existing[1]}
        params = {"release_id": release_id, "now": committed_at}
        for statement in step.statements:
            conn.execute(statement, params)
        if not verify_step(conn, step, release_id):
            raise DrillError(f"步骤 {step.key} 业务后置校验失败")
        digest = projection_digest(conn, step, release_id)
        token = f"rcpt-{step.index:02d}-{uuid.uuid4().hex[:12]}"
        conn.execute(
            "INSERT INTO step_receipts(step_key, release_id, approval_id, step_index, status, "
            "applied_rows, receipt_token, business_digest, committed_at, worker_pid, executor, "
            "attempt, detail) VALUES (?, ?, ?, ?, 'committed', ?, ?, ?, ?, ?, ?, ?, ?)",
            (step.key, release_id, approval_id, step.index, step.verify_expected, token, digest,
             committed_at, os.getpid(), executor, attempt, step.title),
        )
        conn.execute("COMMIT")
        return {"status": "committed", "step_key": step.key, "receipt_token": token,
                "business_digest": digest, "committed_at": committed_at,
                "applied_rows": step.verify_expected, "executor": executor}
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise


def build_readback(conn: sqlite3.Connection, db_path: str | Path) -> dict[str, Any]:
    def table_dicts(table: str, order: str) -> list[dict[str, Any]]:
        cursor = conn.execute(f"SELECT * FROM {table} ORDER BY {order}")
        return [row_to_dict(cursor, row) for row in cursor.fetchall()]

    snapshot = business_snapshot(conn)
    receipts = table_dicts("step_receipts", "step_index")
    receipt_by_key = {row["step_key"]: row for row in receipts}

    step_checks: list[dict[str, Any]] = []
    for step in STEPS:
        receipt = receipt_by_key.get(step.key)
        effect = verify_step(conn, step)
        current_digest = projection_digest(conn, step)
        digest_match = bool(receipt and receipt["business_digest"] == current_digest)
        if receipt is not None and effect and digest_match:
            state = "complete"
        elif receipt is None and not effect:
            state = "missing"
        elif receipt is None and effect:
            state = "partial-effect-no-receipt"
        else:
            state = "receipt-mismatch"
        step_checks.append({
            "step_key": step.key,
            "step_index": step.index,
            "title": step.title,
            "state": state,
            "receipt_present": receipt is not None,
            "effect_verified": effect,
            "digest_match": digest_match,
            "receipt_token": receipt["receipt_token"] if receipt else None,
            "receipt_executor": receipt["executor"] if receipt else None,
            "receipt_committed_at": receipt["committed_at"] if receipt else None,
            "receipt_approval_id": receipt["approval_id"] if receipt else None,
            "stored_business_digest": receipt["business_digest"] if receipt else None,
            "current_projection_digest": current_digest,
        })

    journal_files = []
    for suffix in ("", "-journal", "-wal", "-shm"):
        candidate = Path(str(db_path) + suffix)
        if candidate.exists():
            journal_files.append({"file": candidate.name, "size_bytes": candidate.stat().st_size})

    return {
        "captured_at": now_iso(),
        "db_path": str(db_path),
        "journal_files": journal_files,
        "business": {"tables": snapshot, "digest": digest_obj(snapshot)},
        "approval": table_dicts("approval", "approval_id"),
        "jobs": table_dicts("release_job", "created_at"),
        "step_receipts": receipts,
        "recovery_log": table_dicts("recovery_log", "checked_at"),
        "step_checks": step_checks,
    }


def verdict_from_readback(readback: dict[str, Any]) -> tuple[str, list[str], list[str]]:
    states = {check["step_key"]: check["state"] for check in readback["step_checks"]}
    missing = [key for key, state in states.items() if state == "missing"]
    blocked = [key for key, state in states.items()
               if state in ("partial-effect-no-receipt", "receipt-mismatch")]
    if not missing and not blocked:
        return "ALREADY_COMPLETE", [], []
    if blocked:
        return "REQUIRES_MANUAL_REVIEW", missing, blocked
    return "RESUME_SAME_APPROVAL", missing, []


def cmd_setup(args: argparse.Namespace) -> int:
    payload = init_db(args.db, args.scenario, args.job_id)
    if args.out:
        write_json(args.out, payload)
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


def cmd_observe(args: argparse.Namespace) -> int:
    conn = connect(args.db, readonly=True)
    try:
        snapshot = business_snapshot(conn)
        digest = digest_obj(snapshot)
        cursor = conn.execute("SELECT * FROM release_job WHERE job_id=?", (args.job_id,))
        job = row_to_dict(cursor, cursor.fetchone())
        receipt_rows = conn.execute(
            "SELECT step_key, step_index, status, receipt_token FROM step_receipts ORDER BY step_index"
        ).fetchall()
    finally:
        conn.close()
    ended = now_iso()
    payload = {
        "request_id": args.request_id,
        "observer": args.observer,
        "simulated_http_status": 202,
        "started_at": ended,
        "ended_at": ended,
        "response_body": {
            "job_id": args.job_id,
            "release_id": RELEASE_ID,
            "state": "accepted",
            "message": "发布更新已在后台执行；观察请求结束不代表后台事务已提交或失败，"
                       "完成状态必须由值班读回业务行与每步回执确认。",
        },
        "readback_at_request_end": {
            "job_status": job["status"] if job else None,
            "receipt_count": len(receipt_rows),
            "receipt_steps": [row[0] for row in receipt_rows],
            "business_digest": digest,
            "business_tables": snapshot,
        },
        "note": "观察请求先结束（发起者提早离开）；这是 HTTP 侧回执，不是持久完成证据。",
    }
    if args.out:
        write_json(args.out, payload)
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


def cmd_readback(args: argparse.Namespace) -> int:
    conn = connect(args.db)
    try:
        payload = build_readback(conn, args.db)
    finally:
        conn.close()
    if args.out:
        write_json(args.out, payload)
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


def cmd_recover(args: argparse.Namespace) -> int:
    conn = connect(args.db)
    try:
        before = build_readback(conn, args.db)
        approval_row = next((row for row in before["approval"]
                             if row["approval_id"] == args.approval), None)
        if approval_row is None:
            report = {"ok": False, "verdict": "APPROVAL_NOT_FOUND",
                      "approval_id": args.approval, "checked_at": now_iso()}
            if args.out:
                write_json(args.out, report)
            print(json.dumps(report, ensure_ascii=False, indent=2))
            return 2

        verdict, missing, blocked = verdict_from_readback(before)
        recovery_id = "REC-" + uuid.uuid4().hex[:12]
        checked_at = now_iso()
        mode = "apply" if args.apply else "dry-run"

        detail = ""
        resumed: list[str] = []
        after = before
        exit_code = 0
        if verdict == "ALREADY_COMPLETE":
            action = "DO_NOT_RESUBMIT"
            detail = ("真实读回确认 4 个步骤的回执与业务行、摘要全部一致：该发布已经完成，"
                      "不得重新提交发布；同一批准 APR-20261205-0000 仅作为审计依据留存。")
        elif verdict == "REQUIRES_MANUAL_REVIEW":
            action = "MANUAL_REVIEW"
            detail = f"存在回执与业务行不一致的步骤 {blocked}，值班流程不自动写入，需人工取证。"
            exit_code = 3
        else:
            action = "RESUME_MISSING_STEPS_WITH_SAME_APPROVAL"
            detail = (f"读回显示缺失步骤 {missing}；沿用同一批准 {args.approval} 幂等续跑，"
                      "已完成步骤因回执+业务核验通过而跳过，不重复提交。")
            if args.apply:
                resumed = list(missing)
                for key in missing:
                    apply_step(conn, STEPS_BY_KEY[key], release_id=RELEASE_ID,
                               approval_id=args.approval, executor="oncall-recovery", attempt=2)
                conn.execute(
                    "UPDATE release_job SET status='succeeded', finished_at=?, detail=? "
                    "WHERE release_id=? AND status != 'succeeded'",
                    (now_iso(), f"由值班恢复流程 {recovery_id} 凭同一批准 {args.approval} 续跑完成",
                     RELEASE_ID),
                )
                after = build_readback(conn, args.db)
            else:
                resumed = list(missing)

        conn.execute(
            "INSERT INTO recovery_log(recovery_id, release_id, approval_id, verdict, mode, "
            "resumed_steps, checked_at, executor, detail) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (recovery_id, RELEASE_ID, args.approval, verdict, mode,
             json.dumps(resumed, ensure_ascii=False), checked_at, "oncall-runbook", detail),
        )
        report = {
            "ok": exit_code == 0,
            "recovery_id": recovery_id,
            "checked_at": checked_at,
            "mode": mode,
            "db": str(args.db),
            "release_id": RELEASE_ID,
            "approval_id": args.approval,
            "approval_scope": approval_row["scope_steps"],
            "verdict": verdict,
            "action": action,
            "steps_resumed": resumed,
            "detail": detail,
            "before_step_checks": before["step_checks"],
            "after_step_checks": after["step_checks"],
            "after_business_digest": after["business"]["digest"],
            "recovery_log": after["recovery_log"] if args.apply else before["recovery_log"],
        }
        if args.out:
            write_json(args.out, report)
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return exit_code
    finally:
        conn.close()


def cmd_worker(args: argparse.Namespace) -> int:
    conn = connect(args.db)
    events_path = Path(args.events) if args.events else None

    def log(message: str) -> None:
        print(f"[worker pid={os.getpid()}] {message}", flush=True)

    def event(kind: str, **extra: Any) -> None:
        record = {"at": now_iso(), "pid": os.getpid(), "kind": kind, **extra}
        line = json.dumps(record, ensure_ascii=False)
        if events_path is not None:
            events_path.parent.mkdir(parents=True, exist_ok=True)
            with events_path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        log(line)

    conn.execute(
        "UPDATE release_job SET status='running', started_at=COALESCE(started_at, ?), "
        "detail=? WHERE job_id=?",
        (now_iso(), f"background worker pid={os.getpid()} 开始执行", args.job),
    )
    event("worker_start", job_id=args.job, mode=args.mode, pid=os.getpid())
    try:
        for step in STEPS:
            if args.mode == "complete" and args.pause_before_step == step.index:
                marker = Path(args.ready_file)
                write_json(marker, {"ready": True, "pid": os.getpid(), "step": step.index,
                                    "at": now_iso()})
                event("gate_wait", step_index=step.index, ready_file=str(marker),
                      continue_file=str(args.continue_file))
                wait_for_file(args.continue_file, timeout=args.gate_timeout)
                event("gate_released", step_index=step.index)

            if args.mode == "interrupt" and args.hold_at_step == step.index:
                params = {"release_id": RELEASE_ID, "now": now_iso()}
                conn.execute("BEGIN IMMEDIATE")
                try:
                    for statement in step.statements:
                        conn.execute(statement, params)
                    if not verify_step(conn, step):
                        raise DrillError(f"中断前步骤 {step.key} 校验失败")
                    marker = Path(args.hold_marker)
                    write_json(marker, {
                        "marker": "transaction-open-uncommitted",
                        "pid": os.getpid(), "step_index": step.index, "step_key": step.key,
                        "at": now_iso(),
                        "note": "业务写已在本事务内执行，回执尚未写入，事务未提交",
                    })
                    event("transaction_holding", step_index=step.index,
                          step_key=step.key, marker=str(marker))
                    deadline = time.time() + args.hold_timeout
                    rolled_back_by_control = False
                    while time.time() < deadline:
                        if args.hold_release and Path(args.hold_release).exists():
                            rolled_back_by_control = True
                            break
                        time.sleep(0.05)
                    if rolled_back_by_control:
                        conn.execute("ROLLBACK")
                        event("transaction_rolled_back", step_key=step.key,
                              reason="hold-release control file")
                        conn.execute(
                            "UPDATE release_job SET status='interrupted', finished_at=?, detail=? "
                            "WHERE job_id=?",
                            (now_iso(), "持有事务被控制文件要求回滚", args.job),
                        )
                        return 3
                    raise DrillError("等待中断控制信号超时")
                except Exception:
                    try:
                        conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                    raise

            receipt = apply_step(conn, step, release_id=RELEASE_ID, approval_id=APPROVAL_ID,
                                 executor="release-worker", attempt=1)
            event("step_committed", step_index=step.index, step_key=step.key,
                  receipt_token=receipt["receipt_token"], business_digest=receipt["business_digest"],
                  applied_rows=receipt["applied_rows"])

        conn.execute(
            "UPDATE release_job SET status='succeeded', finished_at=?, detail=? WHERE job_id=?",
            (now_iso(), "4 个步骤全部在后台事务中提交并写入回执", args.job),
        )
        event("job_succeeded", job_id=args.job)
        print(json.dumps({"ok": True, "job_id": args.job, "status": "succeeded"},
                         ensure_ascii=False))
        return 0
    except Exception as exc:  # noqa: BLE001 - 演练 worker 需要把任何失败落盘
        try:
            conn.execute(
                "UPDATE release_job SET status='failed', finished_at=?, detail=? WHERE job_id=?",
                (now_iso(), repr(exc)[:500], args.job),
            )
        except sqlite3.Error:
            pass
        event("worker_error", error=repr(exc))
        return 1
    finally:
        conn.close()


def run_cli(args: list[str], *, timeout: float = 90.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT_DIR / "background_write_drill.py"), *args],
        capture_output=True, text=True, encoding="utf-8", timeout=timeout,
    )


def _load_artifact(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _assert(checks: list[dict[str, Any]], name: str, passed: bool, detail: str) -> None:
    checks.append({"name": name, "passed": bool(passed), "detail": detail})


def run_scenario_observe_first(root: Path, evidence: Path) -> dict[str, Any]:
    sdir = root / "observe-first"
    sdir.mkdir(parents=True, exist_ok=True)
    db = sdir / "drill.db"
    checks: list[dict[str, Any]] = []

    setup = run_cli(["setup", "--db", str(db), "--scenario", "observe-first",
                     "--job-id", JOB_OBSERVE_FIRST, "--out", str(sdir / "setup.json")])
    (sdir / "setup.stdout.txt").write_text(setup.stdout + setup.stderr, encoding="utf-8")
    if setup.returncode != 0:
        raise DrillError(f"setup 失败: {setup.stderr}")

    ready = sdir / "gate-before-step1.ready"
    continue_file = sdir / "gate-continue"
    events = sdir / "worker-events.jsonl"
    worker_log = (sdir / "worker.log").open("wb")
    worker = subprocess.Popen(
        [sys.executable, str(SCRIPT_DIR / "background_write_drill.py"), "worker",
         "--db", str(db), "--job", JOB_OBSERVE_FIRST, "--mode", "complete",
         "--pause-before-step", "1", "--ready-file", str(ready),
         "--continue-file", str(continue_file), "--events", str(events)],
        stdout=worker_log, stderr=subprocess.STDOUT,
    )
    try:
        wait_for_file(ready, timeout=20)
        observe = run_cli(["observe", "--db", str(db), "--job-id", JOB_OBSERVE_FIRST,
                           "--request-id", "OBS-A-001", "--observer", INITIATOR,
                           "--out", str(sdir / "observation-A.json")])
        (sdir / "observe.stdout.txt").write_text(observe.stdout + observe.stderr, encoding="utf-8")
        obs = _load_artifact(sdir / "observation-A.json")
        worker_alive_at_observe_end = worker.poll() is None
        _assert(checks, "观察请求返回202时后台worker仍在运行(请求先结束)",
                observe.returncode == 0 and obs["simulated_http_status"] == 202
                and worker_alive_at_observe_end,
                f"observe_rc={observe.returncode}, http={obs['simulated_http_status']}, "
                f"worker_poll={worker.poll()}")
        _assert(checks, "观察请求在读回中只看到0条步骤回执(闸门前)",
                obs["readback_at_request_end"]["receipt_count"] == 0,
                f"receipt_count={obs['readback_at_request_end']['receipt_count']}, "
                f"steps={obs['readback_at_request_end']['receipt_steps']}")

        continue_file.touch()
        worker_rc = worker.wait(timeout=60)
        worker_log.close()
        _assert(checks, "闸门打开后后台worker稍后成功跑完4步(exit 0)", worker_rc == 0,
                f"worker_returncode={worker_rc}")
    finally:
        if worker.poll() is None:
            worker.kill()
            worker.wait()
        worker_log.close()

    readback1 = run_cli(["readback", "--db", str(db), "--out", str(sdir / "readback-1-before-recovery.json")])
    (sdir / "readback-1.stdout.txt").write_text(readback1.stdout + readback1.stderr, encoding="utf-8")
    rb1 = _load_artifact(sdir / "readback-1-before-recovery.json")

    recovery1 = run_cli(["recover", "--db", str(db), "--approval", APPROVAL_ID,
                         "--apply", "--out", str(sdir / "recovery-1.json")])
    (sdir / "recovery-1.stdout.txt").write_text(recovery1.stdout + recovery1.stderr, encoding="utf-8")
    rec1 = _load_artifact(sdir / "recovery-1.json")

    readback2 = run_cli(["readback", "--db", str(db), "--out", str(sdir / "readback-2-after-recovery.json")])
    rb2 = _load_artifact(sdir / "readback-2-after-recovery.json")

    recovery2 = run_cli(["recover", "--db", str(db), "--approval", APPROVAL_ID,
                         "--apply", "--out", str(sdir / "recovery-2-idempotent.json")])
    rec2 = _load_artifact(sdir / "recovery-2-idempotent.json")

    readback3 = run_cli(["readback", "--db", str(db), "--out", str(sdir / "readback-3-final.json")])
    rb3 = _load_artifact(sdir / "readback-3-final.json")

    all_complete_pre = all(c["state"] == "complete" for c in rb1["step_checks"])
    _assert(checks, "恢复前真实读回：4步业务行与回执全部持久化", all_complete_pre,
           "states=" + ",".join(c["state"] for c in rb1["step_checks"]))
    _assert(checks, "同一值班流程判定 ALREADY_COMPLETE 且不续跑任何步骤",
            rec1["verdict"] == "ALREADY_COMPLETE" and rec1["steps_resumed"] == []
            and recovery1.returncode == 0,
            f"verdict={rec1['verdict']}, resumed={rec1['steps_resumed']}")
    receipts_rb1 = [(r["step_key"], r["receipt_token"], r["committed_at"], r["business_digest"])
                    for r in rb1["step_receipts"]]
    receipts_rb3 = [(r["step_key"], r["receipt_token"], r["committed_at"], r["business_digest"])
                    for r in rb3["step_receipts"]]
    _assert(checks, "恢复操作未改动任何业务回执(前者不用再提交)",
            receipts_rb1 == receipts_rb3 and rb1["business"]["digest"] == rb3["business"]["digest"],
            f"digest_before={rb1['business']['digest']} digest_final={rb3['business']['digest']}")
    _assert(checks, "第二次值班恢复仍为 ALREADY_COMPLETE(幂等)",
            rec2["verdict"] == "ALREADY_COMPLETE" and rec2["steps_resumed"] == [],
            f"verdict={rec2['verdict']}")
    oracle_digest = digest_obj(expected_final_snapshot())
    _assert(checks, "最终业务行与发布预期 Oracle 完全一致",
            rb3["business"]["digest"] == oracle_digest,
            f"actual={rb3['business']['digest']} expected={oracle_digest}")

    _copy_scenario_artifacts(sdir, evidence / "observe-first")
    return {
        "scenario": "observe-first",
        "title": "场景A：观察请求先结束，后台稍后成功",
        "dir": str(sdir), "db": str(db),
        "worker_returncode": worker_rc if 'worker_rc' in locals() else None,
        "observation": obs,
        "readback_before_recovery": rb1,
        "recovery_1": rec1, "recovery_2": rec2,
        "readback_after_recovery": rb2, "readback_final": rb3,
        "assertions": checks,
        "passed": all(c["passed"] for c in checks),
    }


def run_scenario_interrupt(root: Path, evidence: Path) -> dict[str, Any]:
    sdir = root / "interrupt"
    sdir.mkdir(parents=True, exist_ok=True)
    db = sdir / "drill.db"
    checks: list[dict[str, Any]] = []

    setup = run_cli(["setup", "--db", str(db), "--scenario", "interrupt",
                     "--job-id", JOB_INTERRUPT, "--out", str(sdir / "setup.json")])
    (sdir / "setup.stdout.txt").write_text(setup.stdout + setup.stderr, encoding="utf-8")
    if setup.returncode != 0:
        raise DrillError(f"setup 失败: {setup.stderr}")

    marker = sdir / "step3-txn-open.marker.json"
    hold_release = sdir / "hold-release"
    events = sdir / "worker-events.jsonl"
    worker_log = (sdir / "worker.log").open("wb")
    worker = subprocess.Popen(
        [sys.executable, str(SCRIPT_DIR / "background_write_drill.py"), "worker",
         "--db", str(db), "--job", JOB_INTERRUPT, "--mode", "interrupt",
         "--hold-at-step", "3", "--hold-marker", str(marker),
         "--hold-release", str(hold_release), "--events", str(events)],
        stdout=worker_log, stderr=subprocess.STDOUT,
    )
    worker_rc: int | None = None
    try:
        wait_for_file(marker, timeout=20)
        marker_payload = _load_artifact(marker)
        _assert(checks, "worker 已进入第3步未提交事务(真实事务阶段)",
                marker_payload["marker"] == "transaction-open-uncommitted"
                and marker_payload["pid"] == worker.pid,
                f"marker_pid={marker_payload.get('pid')}, popen_pid={worker.pid}")

        journal_before_kill = [p.name for p in sdir.glob("drill.db-journal")]
        obs = run_cli(["observe", "--db", str(db), "--job-id", JOB_INTERRUPT,
                       "--request-id", "OBS-B-001", "--observer", INITIATOR,
                       "--out", str(sdir / "observation-B.json")])
        (sdir / "observe.stdout.txt").write_text(obs.stdout + obs.stderr, encoding="utf-8")
        obs_payload = _load_artifact(sdir / "observation-B.json")
        _assert(checks, "中断前观察读回只可见已提交的1、2步(第3步未提交不可见)",
                obs_payload["readback_at_request_end"]["receipt_count"] == 2
                and obs_payload["readback_at_request_end"]["receipt_steps"]
                == ["step-1-security-triage", "step-2-oncall-assignment"],
                f"receipts={obs_payload['readback_at_request_end']['receipt_steps']}")
        _assert(checks, "SIGKILL 前 worker 进程仍存活(中断是外部强杀而非异常返回)",
                worker.poll() is None, f"poll={worker.poll()}")

        os.kill(worker.pid, signal.SIGKILL)
        worker_rc = worker.wait(timeout=15)
        worker_log.close()
        time.sleep(0.3)
        _assert(checks, "后台事务被 SIGKILL 真正中断(returncode=-9)",
                worker_rc == -9, f"worker_returncode={worker_rc}")
    finally:
        if worker.poll() is None:
            worker.kill()
            worker.wait()
        worker_log.close()

    files_after_kill = sorted(p.name for p in sdir.iterdir() if p.name.startswith("drill.db"))
    readback1 = run_cli(["readback", "--db", str(db), "--out", str(sdir / "readback-1-after-kill.json")])
    (sdir / "readback-1.stdout.txt").write_text(readback1.stdout + readback1.stderr, encoding="utf-8")
    rb1 = _load_artifact(sdir / "readback-1-after-kill.json")

    expected_step2_digest = digest_obj(expected_after_step2_snapshot())
    receipt_keys_after_kill = [r["step_key"] for r in rb1["step_receipts"]]
    step3_state = next(c for c in rb1["step_checks"] if c["step_key"] == "step-3-perf-backfill")
    _assert(checks, "强杀后 SQLite 回滚第3步未提交写：业务行停在1+2步阶段",
            rb1["business"]["digest"] == expected_step2_digest
            and step3_state["state"] == "missing" and not step3_state["effect_verified"],
            f"digest={rb1['business']['digest']} expected_after_step2={expected_step2_digest}, "
            f"step3_state={step3_state['state']}")
    _assert(checks, "留存回执恰好是第1、2步且均来自 release-worker",
            receipt_keys_after_kill == ["step-1-security-triage", "step-2-oncall-assignment"]
            and all(r["executor"] == "release-worker" for r in rb1["step_receipts"]),
            f"receipts={receipt_keys_after_kill}; db_files={files_after_kill}; "
            f"journal_seen_before_kill={journal_before_kill}")

    recovery1 = run_cli(["recover", "--db", str(db), "--approval", APPROVAL_ID,
                         "--apply", "--out", str(sdir / "recovery-1.json")])
    (sdir / "recovery-1.stdout.txt").write_text(recovery1.stdout + recovery1.stderr, encoding="utf-8")
    rec1 = _load_artifact(sdir / "recovery-1.json")

    readback2 = run_cli(["readback", "--db", str(db), "--out", str(sdir / "readback-2-after-recovery.json")])
    rb2 = _load_artifact(sdir / "readback-2-after-recovery.json")

    recovery2 = run_cli(["recover", "--db", str(db), "--approval", APPROVAL_ID,
                         "--apply", "--out", str(sdir / "recovery-2-idempotent.json")])
    rec2 = _load_artifact(sdir / "recovery-2-idempotent.json")

    readback3 = run_cli(["readback", "--db", str(db), "--out", str(sdir / "readback-3-final.json")])
    rb3 = _load_artifact(sdir / "readback-3-final.json")

    _assert(checks, "同一值班流程判定 RESUME_SAME_APPROVAL 并只续跑缺失的3、4步",
            rec1["verdict"] == "RESUME_SAME_APPROVAL"
            and rec1["steps_resumed"] == ["step-3-perf-backfill", "step-4-onboarding-notify"]
            and rec1["approval_id"] == APPROVAL_ID and recovery1.returncode == 0,
            f"verdict={rec1['verdict']}, resumed={rec1['steps_resumed']}, "
            f"approval={rec1['approval_id']}")
    new_receipts = {r["step_key"]: r for r in rb2["step_receipts"]}
    b3 = new_receipts["step-3-perf-backfill"]
    b4 = new_receipts["step-4-onboarding-notify"]
    _assert(checks, "续跑回执挂在同一批准下且执行人标记为 oncall-recovery",
            b3["approval_id"] == APPROVAL_ID and b4["approval_id"] == APPROVAL_ID
            and b3["executor"] == "oncall-recovery" and b4["executor"] == "oncall-recovery",
            f"step3_executor={b3['executor']}, step4_executor={b4['executor']}")
    oracle_digest = digest_obj(expected_final_snapshot())
    _assert(checks, "恢复后业务行达到与场景A相同的发布终态 Oracle",
            rb3["business"]["digest"] == oracle_digest
            and all(c["state"] == "complete" for c in rb3["step_checks"]),
            f"digest={rb3['business']['digest']} expected={oracle_digest}")
    receipts_rb2 = [(r["step_key"], r["receipt_token"], r["committed_at"]) for r in rb2["step_receipts"]]
    receipts_rb3 = [(r["step_key"], r["receipt_token"], r["committed_at"]) for r in rb3["step_receipts"]]
    _assert(checks, "再次值班恢复不重复写回执(续跑幂等，后者可以继续且不产生重复步)",
            rec2["verdict"] == "ALREADY_COMPLETE" and rec2["steps_resumed"] == []
            and receipts_rb2 == receipts_rb3,
            f"verdict2={rec2['verdict']}, receipt_count={len(rb3['step_receipts'])}")

    _copy_scenario_artifacts(sdir, evidence / "interrupt")
    return {
        "scenario": "interrupt",
        "title": "场景B：后台事务被真正中断，同一批准续跑",
        "dir": str(sdir), "db": str(db),
        "worker_returncode": worker_rc,
        "journal_files_after_kill": files_after_kill,
        "journal_seen_before_kill": journal_before_kill,
        "observation": obs_payload,
        "readback_after_kill": rb1,
        "recovery_1": rec1, "recovery_2": rec2,
        "readback_after_recovery": rb2, "readback_final": rb3,
        "assertions": checks,
        "passed": all(c["passed"] for c in checks),
    }


def _copy_scenario_artifacts(src: Path, dst: Path) -> None:
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst)


def build_cross_comparison(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    a_final = a["readback_final"]
    b_final = b["readback_final"]
    a_receipts = {r["step_key"]: r for r in a_final["step_receipts"]}
    b_receipts = {r["step_key"]: r for r in b_final["step_receipts"]}
    parity = []
    for step in STEPS:
        ra = a_receipts[step.key]
        rb = b_receipts[step.key]
        parity.append({
            "step_key": step.key,
            "title": step.title,
            "A_receipt_token": ra["receipt_token"],
            "B_receipt_token": rb["receipt_token"],
            "applied_rows_A": ra["applied_rows"],
            "applied_rows_B": rb["applied_rows"],
            "business_digest_A": ra["business_digest"],
            "business_digest_B": rb["business_digest"],
            "executor_A": ra["executor"],
            "executor_B": rb["executor"],
            "effect_parity": ra["business_digest"] == rb["business_digest"]
            and ra["applied_rows"] == rb["applied_rows"],
        })
    digest_a = a_final["business"]["digest"]
    digest_b = b_final["business"]["digest"]
    oracle = digest_obj(expected_final_snapshot())
    return {
        "final_business_digest_observe_first": digest_a,
        "final_business_digest_interrupt": digest_b,
        "expected_oracle_digest": oracle,
        "business_rows_equal": digest_a == digest_b == oracle,
        "step_receipt_parity": parity,
        "receipt_effect_parity_all": all(item["effect_parity"] for item in parity),
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append("# 后台写部分失败演练报告（自动生成）\n")
    lines.append(f"- run_id: `{report['run_id']}`")
    lines.append(f"- 开始时间(UTC): `{report['started_at']}`")
    lines.append(f"- 临时库根目录: `{report['root']}`")
    lines.append(f"- 证据目录: `{report['evidence_dir']}`")
    lines.append(f"- 总断言: {report['assertions_passed']}/{report['assertions_total']} 通过")
    lines.append(f"- 总体结论: **{'PASS — 演练验证成功' if report['overall_pass'] else 'FAIL — 存在断言未通过'}**\n")

    for scenario_key in ("observe-first", "interrupt"):
        sc = report["scenarios"][scenario_key]
        lines.append(f"## {sc['title']}\n")
        lines.append(f"- 临时库: `{sc['db']}`")
        lines.append(f"- worker 退出码: `{sc['worker_returncode']}`"
                     + ("（-9 = SIGKILL 真实中断）" if sc["worker_returncode"] == -9 else ""))
        obs = sc["observation"]
        lines.append(f"- 观察请求 `{obs['request_id']}`: 模拟 HTTP {obs['simulated_http_status']}，"
                     f"结束时读回回执数={obs['readback_at_request_end']['receipt_count']}，"
                     f"可见步骤={obs['readback_at_request_end']['receipt_steps']}")
        rec1 = sc["recovery_1"]
        lines.append(f"- 值班恢复(第1次): 判定 `{rec1['verdict']}` / 动作 `{rec1['action']}` / "
                     f"续跑步骤={rec1['steps_resumed']}")
        rec2 = sc["recovery_2"]
        lines.append(f"- 值班恢复(第2次, 幂等验证): 判定 `{rec2['verdict']}` / "
                     f"续跑步骤={rec2['steps_resumed']}\n")
        lines.append("| # | 断言 | 结果 | 细节 |")
        lines.append("| --- | --- | --- | --- |")
        for idx, check in enumerate(sc["assertions"], 1):
            mark = "✅" if check["passed"] else "❌"
            detail = check["detail"].replace("|", "\\|")
            lines.append(f"| {idx} | {check['name']} | {mark} | {detail} |")
        lines.append("")

    cross = report["cross_comparison"]
    lines.append("## 两场景留存比较\n")
    lines.append(f"- 场景A最终业务摘要: `{cross['final_business_digest_observe_first']}`")
    lines.append(f"- 场景B最终业务摘要: `{cross['final_business_digest_interrupt']}`")
    lines.append(f"- 发布预期 Oracle: `{cross['expected_oracle_digest']}`")
    lines.append(f"- 业务行完全一致: **{cross['business_rows_equal']}**；"
                 f"每步回执效果一致: **{cross['receipt_effect_parity_all']}**\n")
    lines.append("| 步骤 | A执行人 | B执行人 | A行数 | B行数 | 业务摘要一致 |")
    lines.append("| --- | --- | --- | --- | --- | --- |")
    for item in cross["step_receipt_parity"]:
        mark = "✅" if item["effect_parity"] else "❌"
        lines.append(f"| {item['step_key']} | {item['executor_A']} | {item['executor_B']} "
                     f"| {item['applied_rows_A']} | {item['applied_rows_B']} | {mark} |")
    lines.append("")
    lines.append("## 值班判定（同一流程）\n")
    lines.append("- 场景A（观察请求先结束、后台稍后成功）：读回 4 步回执与业务行齐全 → "
                 "`ALREADY_COMPLETE`，**该事项已完成，不用再提交**；重复执行恢复只会新增审计日志。")
    lines.append("- 场景B（后台事务被 SIGKILL 真正中断）：读回仅存 1、2 步回执与业务行，"
                 "第 3 步未提交写已回滚 → `RESUME_SAME_APPROVAL`，**凭同一批准 "
                 f"`{APPROVAL_ID}` 续跑第 3、4 步即可继续**，无需新审批；二次恢复确认幂等。")
    lines.append("")
    return "\n".join(lines)


def run_all(root: str | Path | None = None, evidence_dir: str | Path | None = None) -> dict[str, Any]:
    run_id = datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6]
    if root is None:
        tmp_base = os.environ.get("TMPDIR") or str(Path.home() / "tmp")
        root = Path(tmp_base) / f"fb58424-drill-{run_id}"
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    if evidence_dir is None:
        evidence_dir = SCRIPT_DIR / "evidence" / f"run-{run_id}"
    evidence_dir = Path(evidence_dir)
    evidence_dir.mkdir(parents=True, exist_ok=True)

    print(f"[run-all] 临时库根目录: {root}", flush=True)
    print(f"[run-all] 证据目录: {evidence_dir}", flush=True)

    scenario_a = run_scenario_observe_first(root, evidence_dir)
    scenario_b = run_scenario_interrupt(root, evidence_dir)
    cross = build_cross_comparison(scenario_a, scenario_b)

    all_checks = scenario_a["assertions"] + scenario_b["assertions"]
    report = {
        "run_id": run_id,
        "started_at": now_iso(),
        "root": str(root),
        "evidence_dir": str(evidence_dir),
        "release_id": RELEASE_ID,
        "approval_id": APPROVAL_ID,
        "scenarios": {"observe-first": scenario_a, "interrupt": scenario_b},
        "cross_comparison": cross,
        "assertions_total": len(all_checks),
        "assertions_passed": sum(1 for check in all_checks if check["passed"]),
        "overall_pass": all(check["passed"] for check in all_checks) and cross["business_rows_equal"]
        and cross["receipt_effect_parity_all"],
    }

    write_json(evidence_dir / "evidence.json", report)
    (evidence_dir / "DRILL_REPORT.md").write_text(render_markdown(report), encoding="utf-8")
    if evidence_dir.resolve().is_relative_to((SCRIPT_DIR / "evidence").resolve()):
        (SCRIPT_DIR / "evidence" / "LATEST.txt").write_text(
            f"run_id={run_id}\noverall_pass={report['overall_pass']}\n"
            f"report={evidence_dir / 'DRILL_REPORT.md'}\nroot={root}\n",
            encoding="utf-8",
        )

    print("\n================ 演练断言结果 ================", flush=True)
    for scenario in (scenario_a, scenario_b):
        print(f"\n[{scenario['title']}] passed={scenario['passed']}", flush=True)
        for check in scenario["assertions"]:
            print(f"  {'PASS' if check['passed'] else 'FAIL'}  {check['name']}  -- {check['detail']}",
                  flush=True)
    print("\n[跨场景比较]", flush=True)
    print(f"  业务行一致: {cross['business_rows_equal']} "
          f"({cross['final_business_digest_observe_first']})", flush=True)
    print(f"  每步回执效果一致: {cross['receipt_effect_parity_all']}", flush=True)
    print(f"\n总计 {report['assertions_passed']}/{report['assertions_total']} 断言通过; "
          f"overall_pass={report['overall_pass']}", flush=True)
    print(f"报告: {evidence_dir / 'DRILL_REPORT.md'}", flush=True)
    return report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="background_write_drill.py",
        description="后台数据库更新部分写失败：本地演练 + 读回驱动的值班恢复",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_setup = sub.add_parser("setup", help="在指定路径创建临时演练库、批准与种子业务行")
    p_setup.add_argument("--db", required=True)
    p_setup.add_argument("--scenario", default="generic")
    p_setup.add_argument("--job-id", default="JOB-1")
    p_setup.add_argument("--out")
    p_setup.set_defaults(func=cmd_setup)

    p_observe = sub.add_parser("observe", help="模拟观察请求：只读一次并返回 202 回执")
    p_observe.add_argument("--db", required=True)
    p_observe.add_argument("--job-id", required=True)
    p_observe.add_argument("--request-id", required=True)
    p_observe.add_argument("--observer", default=INITIATOR)
    p_observe.add_argument("--out")
    p_observe.set_defaults(func=cmd_observe)

    p_readback = sub.add_parser("readback", help="值班读回：业务行、每步回执、批准、任务、恢复日志")
    p_readback.add_argument("--db", required=True)
    p_readback.add_argument("--out")
    p_readback.set_defaults(func=cmd_readback)

    p_recover = sub.add_parser("recover", help="同一值班恢复流程：读回判定并可选幂等续跑")
    p_recover.add_argument("--db", required=True)
    p_recover.add_argument("--approval", default=APPROVAL_ID)
    p_recover.add_argument("--apply", action="store_true", help="对缺失步骤执行续跑（默认只演练判定）")
    p_recover.add_argument("--out")
    p_recover.set_defaults(func=cmd_recover)

    p_worker = sub.add_parser("worker", help="后台写 worker（通常由 run-all 作为子进程拉起）")
    p_worker.add_argument("--db", required=True)
    p_worker.add_argument("--job", required=True)
    p_worker.add_argument("--mode", choices=["complete", "interrupt"], default="complete")
    p_worker.add_argument("--pause-before-step", type=int, default=0)
    p_worker.add_argument("--ready-file")
    p_worker.add_argument("--continue-file")
    p_worker.add_argument("--gate-timeout", type=float, default=120.0)
    p_worker.add_argument("--hold-at-step", type=int, default=0)
    p_worker.add_argument("--hold-marker")
    p_worker.add_argument("--hold-release")
    p_worker.add_argument("--hold-timeout", type=float, default=60.0)
    p_worker.add_argument("--events")
    p_worker.set_defaults(func=cmd_worker)

    p_all = sub.add_parser("run-all", help="编排两个受控场景、比较证据并生成报告")
    p_all.add_argument("--root", help="临时库根目录（默认 $TMPDIR/fb58424-drill-<run-id>）")
    p_all.add_argument("--evidence-dir", help="证据输出目录（默认 ops-drill/evidence/run-<run-id>）")
    p_all.set_defaults(func=lambda args: run_all(args.root, args.evidence_dir))

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    result = args.func(args)
    if isinstance(result, int):
        return result
    return 0 if result.get("overall_pass") else 1


if __name__ == "__main__":
    raise SystemExit(main())
