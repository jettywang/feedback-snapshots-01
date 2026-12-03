#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
drill.py —— 校验模式发布流程演练编排器（工单 FB-20261204-WORK-58393）

设计原则
--------
1. 不模拟校验：所有“元模式检查 / 正式配置核验”都通过仓库自带的
   ``check-jsonschema`` 真实 CLI 完成（``--check-metaschema``、
   ``--schemafile``、``-o json``、真实退出码）。
2. 每份模式有稳定身份（``x-mode-id`` / ``x-mode-version`` / sha256），
   每次 CLI 调用都落回执（argv、stdout、stderr、退出码、耗时）。
3. 关键时刻只认台账：可被评审 ``reviewable_at``、批准启用 ``approved_at``、
   切换启用 ``activated_at``、实际核验实例 ``verified_at`` 全部带时间戳。
4. 切换失败不动全局指针；旧业务流水线解析模式时带 last-known-good 回退，
   任何情况下都写出业务结果记录。

子命令
------
init / meta-gates / triage / review / approve / switch / pipeline /
failover / discriminate / identify / board / report / all

仅依赖 Python 标准库。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:  # 保证中文输出在任意 locale 下可用
    sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
    sys.stderr.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
except Exception:
    pass

KIT_ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = KIT_ROOT.parents[1]
RUNS_DIR = KIT_ROOT / "runs"
META_MODE = KIT_ROOT / "meta" / "mode-bundle.meta.json"
BASELINE_MODE = KIT_ROOT / "modes" / "prod-baseline" / "baseline.mode.json"

# 演练中的全部模式资产（path 为相对 KIT_ROOT 的路径）
MODE_CATALOG: dict[str, dict[str, str]] = {
    "prod-baseline": {
        "path": "modes/prod-baseline/baseline.mode.json",
        "role": "active-baseline",
        "label": "现役模式（旧流水线全局规则 v1.0.0）",
    },
    "release-candidate": {
        "path": "modes/release-candidate/candidate.mode.json",
        "role": "release-candidate",
        "label": "发布候选模式 v2.0.0-rc1",
    },
    "order-standard": {
        "path": "modes/local/order-standard.mode.json",
        "role": "project-local",
        "label": "order-svc 显式选用的本地模式 v1.4.0",
    },
    "order-strict": {
        "path": "modes/local/order-strict.mode.json",
        "role": "comparison-local",
        "label": "order-svc 对照本地模式 v2.0.0-draft",
    },
    "faulty-switch": {
        "path": "modes/fault/faulty-switch.mode.json",
        "role": "fault-target",
        "label": "故障靶（损坏的切换模式包）",
        "identity": {
            "x_mode_id": "faulty-switch",
            "x_mode_version": "0.0.9-broken",
            "x_mode_scope": "global",
        },
    },
}

PROJECTS: dict[str, dict[str, Any]] = {
    "platform": {
        "declaration": None,
        "default_instance": KIT_ROOT / "fixtures" / "platform-formal.config.json",
        "label": "平台业务线（走全局活跃指针）",
    },
    "order-svc": {
        "declaration": KIT_ROOT / "projects" / "order-svc" / "mode-declaration.json",
        "default_instance": KIT_ROOT
        / "projects" / "order-svc" / "formal" / "order-formal.config.json",
        "label": "订单服务项目（走项目显式声明的本地模式）",
    },
}

STATE_REVIEWABLE = "pending_review"
STATE_APPROVED = "approved"
STATE_ENABLED = "enabled"


class DrillError(Exception):
    """流程性失败：消息面向值班人，code 作为进程退出码。"""

    def __init__(self, message: str, code: int = 2):
        super().__init__(message)
        self.code = code


# --------------------------------------------------------------------------- #
# 基础工具
# --------------------------------------------------------------------------- #
def now_ts() -> tuple[str, str]:
    utc = datetime.now(timezone.utc)
    return (
        utc.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        datetime.now().astimezone().isoformat(timespec="seconds"),
    )


def sha256_file(path: Path) -> str | None:
    try:
        h = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def read_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def write_json_atomic(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp-{uuid.uuid4().hex[:8]}")
    with tmp.open("w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    tmp.replace(path)


def rel_repo(path: Path) -> str:
    try:
        return str(Path(path).resolve().relative_to(REPO_ROOT))
    except ValueError:
        return str(path)


def slug(text: str) -> str:
    return "".join(ch if ch.isalnum() or ch in ".-_" else "-" for ch in text)


def find_cli_prefix(cli_override: str | None = None) -> list[str]:
    """定位真实的 check-jsonschema 可执行入口。"""
    if cli_override:
        return [cli_override]
    env_bin = os.environ.get("CHECK_JSONSCHEMA_BIN")
    if env_bin and Path(env_bin).exists():
        return [env_bin]
    venv_cli = REPO_ROOT / ".venv" / "bin" / "check-jsonschema"
    if venv_cli.exists():
        return [str(venv_cli)]
    found = shutil.which("check-jsonschema")
    if found:
        return [found]
    return [sys.executable, "-m", "check_jsonschema"]


# --------------------------------------------------------------------------- #
# 演练运行上下文（一次演练一个 run 目录，所有证据落在里面）
# --------------------------------------------------------------------------- #
class Ctx:
    def __init__(self, run_dir: Path, cli_prefix: list[str]):
        self.run_dir = run_dir
        self.cli = cli_prefix
        self.receipts_dir = run_dir / "receipts"
        self.business_dir = run_dir / "business-results"
        self.approvals_dir = run_dir / "approvals"
        self.state_dir = run_dir / "state"
        for d in (
            self.receipts_dir,
            self.business_dir,
            self.approvals_dir,
            self.state_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)
        self.ledger_path = run_dir / "ledger.jsonl"
        self.transcript_path = run_dir / "transcript.log"
        self.registry_path = self.state_dir / "registry.json"
        self.pointer_path = self.state_dir / "active-pointer.json"
        self._cli_seq = len(list(self.receipts_dir.glob("*.json")))
        self._event_seq = self._count_ledger_lines()

    def _count_ledger_lines(self) -> int:
        if not self.ledger_path.exists():
            return 0
        with self.ledger_path.open("r", encoding="utf-8") as fh:
            return sum(1 for _ in fh)

    # -- 台账 -------------------------------------------------------------- #
    def event(self, act: str, kind: str, **fields: Any) -> dict[str, Any]:
        self._event_seq += 1
        ts_utc, ts_local = now_ts()
        record = {
            "seq": self._event_seq,
            "ts_utc": ts_utc,
            "ts_local": ts_local,
            "act": act,
            "event": kind,
            **fields,
        }
        with self.ledger_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        return record

    def load_registry(self) -> dict[str, Any]:
        return read_json(self.registry_path)

    def save_registry(self, registry: dict[str, Any]) -> None:
        write_json_atomic(self.registry_path, registry)

    def load_ledger(self) -> list[dict[str, Any]]:
        if not self.ledger_path.exists():
            return []
        with self.ledger_path.open("r", encoding="utf-8") as fh:
            return [
                json.loads(line)
                for line in fh
                if line.strip()
            ]

    # -- 真实 CLI 调用与回执 ---------------------------------------------- #
    def run_cli(
        self, label: str, args: list[str], timeout: int = 180
    ) -> dict[str, Any]:
        self._cli_seq += 1
        seq = self._cli_seq
        ts_utc, ts_local = now_ts()
        argv = [*self.cli, "--color", "never", *[str(a) for a in args]]
        receipt_name = f"{seq:03d}-{slug(label)}.json"
        receipt_path = self.receipts_dir / receipt_name
        record: dict[str, Any] = {
            "seq": seq,
            "label": label,
            "ts_utc": ts_utc,
            "ts_local": ts_local,
            "argv": argv,
            "cwd": str(REPO_ROOT),
        }
        started = time.monotonic()
        try:
            proc = subprocess.run(
                argv,
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
            )
            record.update(
                returncode=proc.returncode,
                stdout=proc.stdout,
                stderr=proc.stderr,
                duration_s=round(time.monotonic() - started, 3),
            )
        except FileNotFoundError as exc:
            record.update(
                returncode=127,
                stdout="",
                stderr=f"check-jsonschema 入口不存在：{exc}",
                duration_s=round(time.monotonic() - started, 3),
            )
        except subprocess.TimeoutExpired:
            record.update(
                returncode=124,
                stdout="",
                stderr=f"CLI 调用超时（{timeout}s）",
                duration_s=round(time.monotonic() - started, 3),
            )
        record["receipt_file"] = receipt_name
        write_json_atomic(receipt_path, record)
        with self.transcript_path.open("a", encoding="utf-8") as fh:
            fh.write(
                f"\n[{ts_local}] cli#{seq} {label}\n"
                f"$ {shlex.join(argv)}\n"
                f"(exit={record['returncode']}, {record['duration_s']}s)\n"
            )
            if record.get("stdout"):
                fh.write("--- stdout ---\n" + record["stdout"] + "\n")
            if record.get("stderr"):
                fh.write("--- stderr ---\n" + record["stderr"] + "\n")
        return record

    @staticmethod
    def parse_json_stdout(receipt: dict[str, Any]) -> dict[str, Any] | None:
        stdout = (receipt.get("stdout") or "").strip()
        if not stdout:
            return None
        try:
            parsed = json.loads(stdout)
        except json.JSONDecodeError:
            return None
        return parsed if isinstance(parsed, dict) else None


# --------------------------------------------------------------------------- #
# 初始化
# --------------------------------------------------------------------------- #
def default_run_dir() -> Path:
    stamp = datetime.now().strftime("%Y%m%dT%H%M%S")
    return RUNS_DIR / f"run-{stamp}-{uuid.uuid4().hex[:6]}"


def write_latest_pointer(run_dir: Path) -> None:
    RUNS_DIR.mkdir(parents=True, exist_ok=True)
    target = run_dir.name if run_dir.parent == RUNS_DIR else str(run_dir)
    (RUNS_DIR / "LATEST").write_text(target + "\n", encoding="utf-8")


def resolve_run_dir(args: argparse.Namespace) -> Path:
    if getattr(args, "run_dir", None):
        return Path(args.run_dir).resolve()
    latest = RUNS_DIR / "LATEST"
    if latest.exists():
        name = latest.read_text(encoding="utf-8").strip()
        candidate = Path(name)
        if not candidate.is_absolute():
            candidate = RUNS_DIR / candidate
        if candidate.exists():
            return candidate.resolve()
    raise DrillError(
        "找不到演练运行目录：请先执行 `run-drill.sh` 或 `python drill.py init`",
        code=1,
    )


def act_init(run_dir: Path | None = None, cli_override: str | None = None) -> Ctx:
    run_dir = (run_dir or default_run_dir()).resolve()
    run_dir.mkdir(parents=True, exist_ok=True)
    ctx = Ctx(run_dir, find_cli_prefix(cli_override))
    ts_utc, ts_local = now_ts()
    run_id = run_dir.name

    modes_registry: dict[str, Any] = {}
    for mode_id, spec in MODE_CATALOG.items():
        mode_path = KIT_ROOT / spec["path"]
        meta = {}
        if mode_path.exists():
            try:
                meta = read_json(mode_path)
            except json.JSONDecodeError:
                meta = {"_unparseable": True}
        fallback_identity = spec.get("identity", {})
        entry: dict[str, Any] = {
            "role": spec["role"],
            "label": spec["label"],
            "path_kit": spec["path"],
            "path_repo": rel_repo(mode_path),
            "sha256": sha256_file(mode_path),
            "x_mode_id": meta.get("x-mode-id") or fallback_identity.get("x_mode_id"),
            "x_mode_version": meta.get("x-mode-version")
            or fallback_identity.get("x_mode_version"),
            "x_mode_scope": meta.get("x-mode-scope")
            or fallback_identity.get("x_mode_scope"),
            "status": "landed",
            "milestones": {},
        }
        if mode_id == "prod-baseline":
            entry["status"] = STATE_ENABLED
            entry["milestones"]["active_at"] = {
                "ts_utc": ts_utc,
                "ts_local": ts_local,
                "note": "演练开始时现役模式已在旧流水线上服役（模拟生产指针）",
            }
        if mode_id in ("order-standard", "order-strict"):
            entry["status"] = "project-local-present"
        if mode_id == "faulty-switch":
            entry["status"] = "fault-target"
        modes_registry[mode_id] = entry

    registry = {
        "run_id": run_id,
        "created_at_utc": ts_utc,
        "created_at_local": ts_local,
        "kit_root": str(KIT_ROOT),
        "cli_prefix": ctx.cli,
        "active_pointer": {
            "mode_id": "prod-baseline",
            "path_kit": MODE_CATALOG["prod-baseline"]["path"],
            "updated_at_utc": ts_utc,
            "updated_by": "drill-init",
            "note": "演练内模拟仓库 release/active-pointer.json",
        },
        "projects": {
            project: {
                "label": spec["label"],
                "declaration_path_repo": rel_repo(spec["declaration"])
                if spec["declaration"]
                else None,
            }
            for project, spec in PROJECTS.items()
        },
        "modes": modes_registry,
    }
    ctx.save_registry(registry)
    write_json_atomic(ctx.pointer_path, registry["active_pointer"])

    ctx.event(
        "init",
        "drill-started",
        run_id=run_id,
        cli_prefix=ctx.cli,
        message="发布流程演练开始：现役模式、候选、项目本地模式、故障靶同时在场",
    )
    ctx.event(
        "init",
        "mode-active",
        mode_id="prod-baseline",
        stage="enabled",
        ts_moment=ts_utc,
        evidence="state/active-pointer.json",
        message="现役模式 prod-baseline 持有全局指针，旧流水线可正常出业务结果",
    )
    if run_dir.parent == RUNS_DIR:
        write_latest_pointer(run_dir)
    return ctx


# --------------------------------------------------------------------------- #
# 元模式闸门
# --------------------------------------------------------------------------- #
def mode_path_of(registry: dict[str, Any], mode_id: str) -> Path:
    entry = registry["modes"].get(mode_id)
    if not entry:
        raise DrillError(f"台账中没有模式 {mode_id}")
    return KIT_ROOT / entry["path_kit"]


def run_mode_gates(
    ctx: Ctx, mode_id: str
) -> dict[str, Any]:
    """对一份模式执行两道元模式检查，返回结构化闸门结果。"""
    registry = ctx.load_registry()
    mode_path = mode_path_of(registry, mode_id)
    mode_rel = rel_repo(mode_path)

    engine = ctx.run_cli(
        f"meta-engine-{mode_id}",
        ["--check-metaschema", mode_rel],
    )
    bundle = ctx.run_cli(
        f"meta-bundle-{mode_id}",
        [
            "--schemafile",
            rel_repo(META_MODE),
            mode_rel,
        ],
    )
    engine_ok = engine["returncode"] == 0
    bundle_ok = bundle["returncode"] == 0
    return {
        "mode_id": mode_id,
        "mode_path_repo": mode_rel,
        "mode_sha256": sha256_file(mode_path),
        "engine_metaschema": {
            "passed": engine_ok,
            "returncode": engine["returncode"],
            "receipt": engine["receipt_file"],
            "output": (engine.get("stdout") or engine.get("stderr") or "").strip(),
        },
        "bundle_meta": {
            "passed": bundle_ok,
            "returncode": bundle["returncode"],
            "receipt": bundle["receipt_file"],
            "output": (bundle.get("stdout") or bundle.get("stderr") or "").strip(),
        },
        "passed": engine_ok and bundle_ok,
    }


def act_meta_gates(ctx: Ctx, mode_ids: list[str] | None = None) -> dict[str, Any]:
    ids = mode_ids or list(MODE_CATALOG.keys())
    results = {mid: run_mode_gates(ctx, mid) for mid in ids}
    write_json_atomic(ctx.run_dir / "state" / "meta-gates.json", results)
    for mid, result in results.items():
        ctx.event(
            "meta-gates",
            "meta-gate-result",
            mode_id=mid,
            passed=result["passed"],
            engine_passed=result["engine_metaschema"]["passed"],
            bundle_passed=result["bundle_meta"]["passed"],
            evidence=[
                result["engine_metaschema"]["receipt"],
                result["bundle_meta"]["receipt"],
            ],
        )
    return results


# --------------------------------------------------------------------------- #
# 状态一：配置没过（业务实例被模式拒绝）
# --------------------------------------------------------------------------- #
def act_triage(ctx: Ctx) -> dict[str, Any]:
    bad_instance = KIT_ROOT / "fixtures" / "bad-config.json"
    schema_rel = rel_repo(BASELINE_MODE)
    instance_rel = rel_repo(bad_instance)

    text_receipt = ctx.run_cli(
        "triage-bad-config-text",
        ["--schemafile", schema_rel, instance_rel],
    )
    json_receipt = ctx.run_cli(
        "triage-bad-config-json",
        ["-o", "json", "--schemafile", schema_rel, instance_rel],
    )
    parsed = Ctx.parse_json_stdout(json_receipt) or {}
    errors = parsed.get("errors", [])
    summary = {
        "state_class": "config-failed",
        "state_label": "配置没过（业务实例未通过现役模式）",
        "mode_id": "prod-baseline",
        "mode_path_repo": schema_rel,
        "instance_path_repo": instance_rel,
        "instance_sha256": sha256_file(bad_instance),
        "exit_code_text": text_receipt["returncode"],
        "text_output": (text_receipt.get("stdout") or "").strip()
        + (text_receipt.get("stderr") or "").strip(),
        "exit_code_json": json_receipt["returncode"],
        "errors": errors,
        "receipts": [text_receipt["receipt_file"], json_receipt["receipt_file"]],
        "lesson": "退出码 1 与 Schema 报错描述的是‘这份配置不合法’，"
        "不是‘模式待审核’或‘模式启用失败’；模式本身元校验通过且仍在指针上。",
    }
    write_json_atomic(ctx.run_dir / "triage.json", summary)
    ctx.event(
        "triage",
        "config-rejected",
        state="config-failed",
        mode_id="prod-baseline",
        instance=instance_rel,
        exit_code=text_receipt["returncode"],
        error_count=len(errors),
        evidence=summary["receipts"],
        message="反例配置被现役模式拒绝：值班人应走配置修复流程，而非模式发布流程",
    )
    return summary


# --------------------------------------------------------------------------- #
# 状态二：候选通过元模式 → 可被评审（待审核）
# --------------------------------------------------------------------------- #
def act_review_candidate(ctx: Ctx) -> dict[str, Any]:
    gates = run_mode_gates(ctx, "release-candidate")
    ts_utc, ts_local = now_ts()
    registry = ctx.load_registry()
    entry = registry["modes"]["release-candidate"]
    entry["meta_gates"] = {
        "passed": gates["passed"],
        "engine_receipt": gates["engine_metaschema"]["receipt"],
        "bundle_receipt": gates["bundle_meta"]["receipt"],
        "checked_at_utc": ts_utc,
    }
    if not gates["passed"]:
        entry["status"] = "meta-rejected"
        ctx.save_registry(registry)
        ctx.event(
            "review",
            "candidate-review-blocked",
            mode_id="release-candidate",
            gates=gates,
        )
        raise DrillError(
            "候选未通过元模式闸门，不能进入待审核队列（见 state/meta-gates.json）"
        )
    entry["status"] = STATE_REVIEWABLE
    entry["milestones"]["reviewable_at"] = {
        "ts_utc": ts_utc,
        "ts_local": ts_local,
        "evidence": [
            gates["engine_metaschema"]["receipt"],
            gates["bundle_meta"]["receipt"],
        ],
        "note": "两道元模式均通过，候选包进入评审队列——这是‘可被评审’的时刻",
    }
    ctx.save_registry(registry)
    write_json_atomic(
        ctx.state_dir / "review-queue.json",
        {
            "generated_at_utc": ts_utc,
            "queue": [
                {
                    "mode_id": "release-candidate",
                    "version": entry["x_mode_version"],
                    "status": STATE_REVIEWABLE,
                    "reviewable_at_utc": ts_utc,
                    "gates": gates,
                }
            ],
        },
    )
    record = ctx.event(
        "review",
        "release-candidate-reviewable",
        mode_id="release-candidate",
        stage="pending_review",
        ts_moment=ts_utc,
        evidence=entry["milestones"]["reviewable_at"]["evidence"],
        message="候选通过元模式：状态=模式待审核，等待值班负责人批准，尚不得处理正式实例",
    )
    return {"gates": gates, "reviewable_at_utc": ts_utc, "event_seq": record["seq"]}


# --------------------------------------------------------------------------- #
# 批准启用
# --------------------------------------------------------------------------- #
def act_approve(ctx: Ctx, reviewer: str, note: str) -> dict[str, Any]:
    ts_utc, ts_local = now_ts()
    registry = ctx.load_registry()
    entry = registry["modes"]["release-candidate"]
    if entry["status"] not in (STATE_REVIEWABLE, STATE_APPROVED):
        raise DrillError(
            f"候选当前状态为 {entry['status']}，只有 pending_review 可批准"
        )
    gates = entry.get("meta_gates", {})
    approval = {
        "approval_id": f"APR-release-candidate-{datetime.now().strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:4]}",
        "mode_id": "release-candidate",
        "mode_version": entry["x_mode_version"],
        "mode_sha256": entry["sha256"],
        "reviewer": reviewer,
        "approved_at_utc": ts_utc,
        "approved_at_local": ts_local,
        "decision": "approved-for-activation",
        "scope": "global",
        "review_note": note,
        "gate_evidence": {
            "engine_metaschema_receipt": gates.get("engine_receipt"),
            "bundle_meta_receipt": gates.get("bundle_receipt"),
        },
        "condition": "批准只代表允许切换启用；启用后仍需以真实实例核验回执作为生效证据",
    }
    approval_path = ctx.approvals_dir / "release-candidate.approval.json"
    write_json_atomic(approval_path, approval)
    entry["status"] = STATE_APPROVED
    entry["milestones"]["approved_at"] = {
        "ts_utc": ts_utc,
        "ts_local": ts_local,
        "approval_id": approval["approval_id"],
        "reviewer": reviewer,
        "evidence": [str(approval_path.relative_to(ctx.run_dir))],
        "note": "评审批准：这是‘批准启用’的时刻",
    }
    ctx.save_registry(registry)
    record = ctx.event(
        "approve",
        "release-candidate-approved",
        mode_id="release-candidate",
        stage="approved",
        reviewer=reviewer,
        ts_moment=ts_utc,
        approval_id=approval["approval_id"],
        evidence=[approval_path.name],
        message=f"值班负责人 {reviewer} 批准候选启用（批准记录已归档）",
    )
    return {"approval": approval, "approved_at_utc": ts_utc, "event_seq": record["seq"]}


# --------------------------------------------------------------------------- #
# 切换全局指针（带门禁；失败不动指针）
# --------------------------------------------------------------------------- #
def write_pointer(ctx: Ctx, pointer: dict[str, Any]) -> None:
    write_json_atomic(ctx.pointer_path, pointer)


def act_switch(ctx: Ctx, mode_id: str, actor: str) -> dict[str, Any]:
    registry = ctx.load_registry()
    if mode_id not in registry["modes"]:
        raise DrillError(f"未知模式 {mode_id}")
    entry = registry["modes"][mode_id]
    mode_path = mode_path_of(registry, mode_id)

    # 门禁：目标必须真实通过两道元模式（损坏靶在此被拦）
    gates = run_mode_gates(ctx, mode_id)
    if not gates["passed"]:
        ts_utc, _ = now_ts()
        attempt = {
            "attempt_at_utc": ts_utc,
            "target_mode_id": mode_id,
            "actor": actor,
            "result": "blocked-by-gate",
            "pointer_before": registry["active_pointer"],
            "gates": gates,
        }
        write_json_atomic(ctx.state_dir / f"switch-attempt-{mode_id}.json", attempt)
        ctx.event(
            "switch",
            "switch-failed",
            mode_id=mode_id,
            actor=actor,
            reason="元模式门禁未通过，指针保持不变",
            gates_passed=False,
            evidence=[
                gates["engine_metaschema"]["receipt"],
                gates["bundle_meta"]["receipt"],
            ],
            message=f"切换到 {mode_id} 失败：门禁拒绝；全局指针仍为 "
            f"{registry['active_pointer']['mode_id']}，旧流水线继续服务",
        )
        raise DrillError(
            f"切换到 {mode_id} 失败：元模式门禁未通过"
            f"（engine={gates['engine_metaschema']['passed']}, "
            f"bundle={gates['bundle_meta']['passed']}）；指针未改动"
        )

    # 作用域策略：项目本地模式不得写入全局指针
    if entry.get("x_mode_scope") == "project":
        raise DrillError(
            f"{mode_id} 是 project 作用域本地模式，只能由项目声明选用，不能写全局指针"
        )

    # 候选必须先批准
    if mode_id == "release-candidate" and entry["status"] not in (
        STATE_APPROVED,
        STATE_ENABLED,
    ):
        raise DrillError(
            f"候选状态为 {entry['status']}，尚未批准，不能切换启用"
        )

    ts_utc, ts_local = now_ts()
    previous_id = registry["active_pointer"]["mode_id"]
    pointer = {
        "mode_id": mode_id,
        "path_kit": entry["path_kit"],
        "updated_at_utc": ts_utc,
        "updated_at_local": ts_local,
        "updated_by": actor,
        "mode_sha256": entry["sha256"],
        "note": "drill 演练的全局活跃指针（生产中对应仓库 release/active-pointer.json）",
    }
    write_pointer(ctx, pointer)
    registry["active_pointer"] = pointer

    # 状态迁移
    if previous_id != mode_id and previous_id in registry["modes"]:
        prev_entry = registry["modes"][previous_id]
        if previous_id == "release-candidate":
            prev_entry["status"] = STATE_APPROVED
            prev_entry.setdefault("milestones", {})["deactivated_at"] = ts_utc
    entry["status"] = STATE_ENABLED
    entry.setdefault("milestones", {})["activated_at"] = {
        "ts_utc": ts_utc,
        "ts_local": ts_local,
        "actor": actor,
        "evidence": ["state/active-pointer.json"],
        "note": "指针原子切换完成：这是‘模式已经启用’的时刻",
    }
    ctx.save_registry(registry)
    ctx.event(
        "switch",
        "switch-activated",
        mode_id=mode_id,
        stage="enabled",
        actor=actor,
        previous_mode=previous_id,
        ts_moment=ts_utc,
        evidence=["state/active-pointer.json"],
        message=f"全局指针 {previous_id} -> {mode_id} 切换成功并原子落盘",
    )
    return {"pointer": pointer, "previous_mode": previous_id}


# --------------------------------------------------------------------------- #
# 旧业务流水线：解析模式（项目显式 > 全局指针 > last-known-good 回退）→ 真实核验
# --------------------------------------------------------------------------- #
def _mode_identity(mode_path: Path) -> dict[str, Any]:
    try:
        meta = read_json(mode_path)
    except (json.JSONDecodeError, OSError):
        return {"x_mode_id": None, "x_mode_version": None}
    return {
        "x_mode_id": meta.get("x-mode-id"),
        "x_mode_version": meta.get("x-mode-version"),
    }


def resolve_pipeline_mode(ctx: Ctx, project: str) -> dict[str, Any]:
    spec = PROJECTS[project]
    declaration = spec["declaration"]

    # 1) 项目显式声明：项目作用域内权威，不做静默回退（保证选用证据不被污染）
    if declaration is not None and declaration.exists():
        decl = read_json(declaration)
        mode_path = (declaration.parent / decl["mode"]).resolve()
        ident = _mode_identity(mode_path)
        return {
            "scope": "project-explicit",
            "mode_id": decl.get("mode_id") or ident["x_mode_id"],
            "mode_version": decl.get("mode_version") or ident["x_mode_version"],
            "mode_path": mode_path,
            "declaration": decl,
            "fallback_reason": None,
        }

    # 2) 全局活跃指针
    pointer = read_json(ctx.pointer_path)
    mode_id = pointer["mode_id"]
    mode_path = KIT_ROOT / pointer["path_kit"]
    preflight = ctx.run_cli(
        f"preflight-pointer-{mode_id}",
        ["--check-metaschema", rel_repo(mode_path)],
    )
    usable = mode_path.exists() and preflight["returncode"] == 0
    if usable:
        ident = _mode_identity(mode_path)
        return {
            "scope": "global-active",
            "mode_id": mode_id,
            "mode_version": ident["x_mode_version"],
            "mode_path": mode_path,
            "declaration": None,
            "fallback_reason": None,
            "preflight_receipt": preflight["receipt_file"],
        }

    # 3) 回退到 last-known-good 现役基线 —— 旧流水线继续出业务结果
    reason = (
        f"指针模式 {mode_id} 不可用"
        f"（exists={mode_path.exists()}, "
        f"metaschema_rc={preflight['returncode']}）"
    )
    ctx.event(
        "pipeline",
        "mode-fallback",
        project=project,
        pointer_mode=mode_id,
        fallback_mode="prod-baseline",
        reason=reason,
        evidence=[preflight["receipt_file"]],
        message="全局指针模式预检失败，旧流水线回退到 prod-baseline 继续运行",
    )
    ident = _mode_identity(BASELINE_MODE)
    return {
        "scope": "fallback-last-known-good",
        "mode_id": "prod-baseline",
        "mode_version": ident["x_mode_version"],
        "mode_path": BASELINE_MODE,
        "declaration": None,
        "fallback_reason": reason,
        "preflight_receipt": preflight["receipt_file"],
    }


def act_pipeline(
    ctx: Ctx, project: str, instance: str | Path | None = None
) -> dict[str, Any]:
    if project not in PROJECTS:
        raise DrillError(f"未知项目 {project}")
    spec = PROJECTS[project]
    instance_path = Path(instance).resolve() if instance else spec["default_instance"].resolve()
    if not instance_path.exists():
        raise DrillError(f"业务实例不存在：{instance_path}")

    choice = resolve_pipeline_mode(ctx, project)
    mode_path: Path = choice["mode_path"]
    ts_utc, ts_local = now_ts()

    receipt = ctx.run_cli(
        f"pipeline-{project}",
        [
            "-o",
            "json",
            "--schemafile",
            rel_repo(mode_path),
            rel_repo(instance_path),
        ],
    )
    parsed = Ctx.parse_json_stdout(receipt) or {}
    rc = receipt["returncode"]
    json_status = parsed.get("status")
    if rc == 0 and json_status in ("pass", "ok"):
        validation_status = "pass"
    elif rc == 1:
        validation_status = "fail"
    else:
        validation_status = "error"
    decision = {
        "pass": "PROCEED",
        "fail": "BLOCK_CONFIG",
        "error": "BLOCK_MODE_ERROR",
    }[validation_status]

    result_id = (
        f"BR-{datetime.now().strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:4]}"
    )
    result = {
        "result_id": result_id,
        "ts_utc": ts_utc,
        "ts_local": ts_local,
        "project": project,
        "project_label": spec["label"],
        "scope": choice["scope"],
        "mode_id": choice["mode_id"],
        "mode_version": choice["mode_version"],
        "mode_sha256": sha256_file(mode_path) if mode_path.exists() else None,
        "schema_path_repo": rel_repo(mode_path),
        "instance_path_repo": rel_repo(instance_path),
        "instance_sha256": sha256_file(instance_path),
        "cli_argv": receipt["argv"],
        "cli_returncode": rc,
        "cli_duration_s": receipt["duration_s"],
        "receipt": f"receipts/{receipt['receipt_file']}",
        "validation_status": validation_status,
        "errors": parsed.get("errors", []),
        "parse_errors": parsed.get("parse_errors", []),
        "business_decision": decision,
        "fallback_reason": choice["fallback_reason"],
        "business_message": (
            f"[{ts_local}] 业务流水线 project={project} "
            f"scope={choice['scope']} mode={choice['mode_id']}@{choice['mode_version']} "
            f"instance={rel_repo(instance_path)} -> 校验{validation_status} "
            f"业务决定={decision}"
        ),
    }
    write_json_atomic(ctx.business_dir / f"{result_id}.json", result)
    with (ctx.business_dir / "business-output.ndjson").open(
        "a", encoding="utf-8"
    ) as fh:
        fh.write(json.dumps(result, ensure_ascii=False) + "\n")
    write_json_atomic(ctx.business_dir / "latest.json", result)
    ctx.event(
        "pipeline",
        "business-result",
        project=project,
        scope=choice["scope"],
        mode_id=choice["mode_id"],
        mode_version=choice["mode_version"],
        validation_status=validation_status,
        business_decision=decision,
        result_id=result_id,
        evidence=[f"business-results/{result_id}.json", result["receipt"]],
        message=result["business_message"],
    )

    # 流水线是“实际核验实例”的消费侧：把核验时刻回写模式台账，
    # 这样无论走一键 all 还是值班分步 pipeline，时刻都有记录。
    registry = ctx.load_registry()
    mode_entry = registry["modes"].get(choice["mode_id"])
    if mode_entry is not None:
        milestones = mode_entry.setdefault("milestones", {})
        moment = {
            "ts_utc": result["ts_utc"],
            "ts_local": result["ts_local"],
            "result_id": result_id,
            "scope": choice["scope"],
            "evidence": [f"business-results/{result_id}.json", result["receipt"]],
        }
        if choice["scope"] == "project-explicit":
            milestones["project_verified_at"] = {
                **moment,
                "note": "项目声明的本地模式被流水线实际用于正式文件核验",
            }
        elif choice["scope"] == "global-active" and choice["mode_id"] == (
            "release-candidate"
        ):
            milestones["verified_at"] = {
                **moment,
                "note": "已启用候选对正式实例完成真实 CLI 核验",
            }
        elif (
            choice["scope"] == "global-active"
            and choice["mode_id"] == "prod-baseline"
            and "verified_at" not in milestones
        ):
            milestones["verified_at"] = {
                **moment,
                "note": "现役模式在演练中的首次正式实例核验",
            }
        ctx.save_registry(registry)
    return result


# --------------------------------------------------------------------------- #
# 故障切换演练：坏切换被拦 / 坏指针落盘后旧流水线回退仍出结果
# --------------------------------------------------------------------------- #
def act_failover(ctx: Ctx) -> dict[str, Any]:
    registry = ctx.load_registry()
    pointer_before = json.dumps(registry["active_pointer"], ensure_ascii=False, sort_keys=True)
    pointer_sha_before = hashlib.sha256(pointer_before.encode()).hexdigest()

    # 1) 切换到损坏靶：门禁必须拒绝，指针不动
    blocked = {"attempted_mode": "faulty-switch"}
    try:
        act_switch(ctx, "faulty-switch", actor="oncall-drill")
        blocked["blocked"] = False
        blocked["unexpectedly_succeeded"] = True
    except DrillError as exc:
        blocked["blocked"] = True
        blocked["reason"] = str(exc)
    pointer_after_attempt = read_json(ctx.pointer_path)
    pointer_sha_after_attempt = hashlib.sha256(
        json.dumps(pointer_after_attempt, ensure_ascii=False, sort_keys=True).encode()
    ).hexdigest()
    blocked["pointer_unchanged_after_gate_reject"] = (
        pointer_sha_before == pointer_sha_after_attempt
    )

    # 2) 模拟“坏指针已经落盘”（绕过门禁的半成品切换 / 手工误改）
    ts_utc, ts_local = now_ts()
    bad_pointer = {
        "mode_id": "faulty-switch",
        "path_kit": MODE_CATALOG["faulty-switch"]["path"],
        "updated_at_utc": ts_utc,
        "updated_at_local": ts_local,
        "updated_by": "chaos-inject",
        "note": "故障演练注入：模拟绕过门禁落盘的坏指针",
    }
    write_pointer(ctx, bad_pointer)
    registry = ctx.load_registry()
    registry["active_pointer"] = bad_pointer
    ctx.save_registry(registry)
    ctx.event(
        "failover",
        "bad-pointer-injected",
        mode_id="faulty-switch",
        message="注入坏指针：模拟切换流程在门禁之外落盘",
    )

    # 3) 旧流水线照跑：应预检失败并回退 prod-baseline，业务结果照常产出
    fallback_result = act_pipeline(ctx, "platform")
    fallback_ok = (
        fallback_result["scope"] == "fallback-last-known-good"
        and fallback_result["mode_id"] == "prod-baseline"
        and fallback_result["validation_status"] == "pass"
        and fallback_result["business_decision"] == "PROCEED"
    )

    # 4) 值班回滚指针到现役基线（真实门禁 + 原子切换）
    rollback = act_switch(ctx, "prod-baseline", actor="oncall-drill-rollback")

    evidence = {
        "drill": "switch-failure-fallback",
        "generated_at_utc": ts_utc,
        "gate_reject_attempt": blocked,
        "bad_pointer_pipeline": {
            "result_id": fallback_result["result_id"],
            "scope": fallback_result["scope"],
            "resolved_mode": fallback_result["mode_id"],
            "validation_status": fallback_result["validation_status"],
            "business_decision": fallback_result["business_decision"],
            "fallback_reason": fallback_result["fallback_reason"],
            "business_result_file": f"business-results/{fallback_result['result_id']}.json",
            "receipt": fallback_result["receipt"],
        },
        "fallback_assertion_passed": fallback_ok,
        "rollback": {
            "previous_mode": rollback["previous_mode"],
            "new_pointer": rollback["pointer"],
        },
        "conclusion": (
            "切换失败被门禁拦截且指针未变；即使坏指针落盘，旧流水线也回退到 "
            "prod-baseline 并继续产出 PROCEED 业务结果；随后指针已回滚。"
        ),
    }
    write_json_atomic(ctx.run_dir / "failover-evidence.json", evidence)
    ctx.event(
        "failover",
        "failover-drill-complete",
        passed=fallback_ok and blocked.get("pointer_unchanged_after_gate_reject"),
        evidence=["failover-evidence.json", fallback_result["result_id"]],
        message="故障切换演练完成：旧流水线未中断，业务结果持续产出",
    )
    if not (fallback_ok and blocked.get("pointer_unchanged_after_gate_reject")):
        raise DrillError("故障回退演练断言失败，详见 failover-evidence.json")
    return evidence


# --------------------------------------------------------------------------- #
# 两份本地模式对照辨认 + 项目显式选用单独证据
# --------------------------------------------------------------------------- #
def _mode_rule_fingerprint(mode_path: Path) -> dict[str, Any]:
    try:
        schema = read_json(mode_path)
    except (json.JSONDecodeError, OSError):
        return {}
    props = schema.get("properties", {}) if isinstance(schema, dict) else {}
    return {
        "allows_owner_field": "owner" in props,
        "additional_properties_false": schema.get("additionalProperties") is False,
        "registered_properties": sorted(props.keys()) if isinstance(props, dict) else [],
        "required": schema.get("required", []),
    }


def act_discriminate(ctx: Ctx) -> dict[str, Any]:
    instance = KIT_ROOT / "projects" / "order-svc" / "formal" / "order-formal.config.json"
    instance_sha = sha256_file(instance)
    pair = [
        ("order-standard", KIT_ROOT / MODE_CATALOG["order-standard"]["path"]),
        ("order-strict", KIT_ROOT / MODE_CATALOG["order-strict"]["path"]),
    ]
    verdicts: list[dict[str, Any]] = []
    for mode_id, mode_path in pair:
        schema_rel = rel_repo(mode_path)
        inst_rel = rel_repo(instance)
        text_rec = ctx.run_cli(
            f"identify-{mode_id}-text",
            ["--schemafile", schema_rel, inst_rel],
        )
        json_rec = ctx.run_cli(
            f"identify-{mode_id}-json",
            ["-o", "json", "--schemafile", schema_rel, inst_rel],
        )
        parsed = Ctx.parse_json_stdout(json_rec) or {}
        status = (
            "pass"
            if text_rec["returncode"] == 0
            else ("fail" if text_rec["returncode"] == 1 else "error")
        )
        meta = _mode_identity(mode_path)
        verdicts.append(
            {
                "mode_id": mode_id,
                "mode_version": meta["x_mode_version"],
                "mode_path_repo": schema_rel,
                "mode_sha256": sha256_file(mode_path),
                "rule_fingerprint": _mode_rule_fingerprint(mode_path),
                "cli": {
                    "text_argv": text_rec["argv"],
                    "text_exit_code": text_rec["returncode"],
                    "text_output": (text_rec.get("stdout") or "").strip()
                    + (text_rec.get("stderr") or "").strip(),
                    "text_receipt": text_rec["receipt_file"],
                    "json_argv": json_rec["argv"],
                    "json_exit_code": json_rec["returncode"],
                    "json_receipt": json_rec["receipt_file"],
                    "errors": parsed.get("errors", []),
                },
                "verdict_on_formal_file": status,
            }
        )

    same_input = len({v["mode_sha256"] for v in verdicts}) == 2 and instance_sha
    differ = len({v["verdict_on_formal_file"] for v in verdicts}) == 2
    if not (same_input and differ):
        raise DrillError(
            "对照演练不变量被破坏：两份本地模式必须对同一正式文件给出不同结论"
        )

    conclusion = {
        "instance_path_repo": rel_repo(instance),
        "instance_sha256": instance_sha,
        "same_instance_used": True,
        "verdicts_differ": True,
        "forensic_rule": (
            "两条命令的输入是同一文件（sha256 相同）；结果差异只能来自 --schemafile "
            "指向的模式。出现 `Additional properties are not allowed ('owner' was "
            "unexpected)` 与退出码 1 的那条，其 argv 指向 order-strict（闭集未登记 "
            "owner）；出现 `ok -- validation done` 与退出码 0 的那条指向 "
            "order-standard（登记了 owner）。值班人据此从真实命令行结果辨认处理正式"
            "文件的模式。"
        ),
    }
    discrimination = {"conclusion": conclusion, "verdicts": verdicts}
    write_json_atomic(ctx.run_dir / "discrimination.json", discrimination)

    # 项目显式选用：管线按声明实际跑一次，形成独立证据
    project_result = act_pipeline(ctx, "order-svc")
    stamp_mode_milestone(
        ctx,
        "order-standard",
        "project_verified_at",
        project_result,
        note="项目按 mode-declaration.json 显式选用该本地模式，管线对正式文件完成真实核验",
    )
    declaration_path = PROJECTS["order-svc"]["declaration"]
    declaration = read_json(declaration_path)
    declared_mode_path = (declaration_path.parent / declaration["mode"]).resolve()
    scope_evidence = {
        "project": "order-svc",
        "evidence_kind": "project-explicit-mode-selection",
        "generated_at_utc": now_ts()[0],
        "declaration": {
            "path_repo": rel_repo(declaration_path),
            "sha256": sha256_file(declaration_path),
            "content": declaration,
        },
        "declared_mode": {
            "mode_id": declaration["mode_id"],
            "mode_version": declaration["mode_version"],
            "resolved_path_repo": rel_repo(declared_mode_path),
            "sha256": sha256_file(declared_mode_path),
        },
        "pipeline_actual_run": {
            "result_id": project_result["result_id"],
            "scope": project_result["scope"],
            "mode_id_used": project_result["mode_id"],
            "mode_sha256_used": project_result["mode_sha256"],
            "argv": project_result["cli_argv"],
            "exit_code": project_result["cli_returncode"],
            "validation_status": project_result["validation_status"],
            "business_decision": project_result["business_decision"],
            "business_result_file": f"business-results/{project_result['result_id']}.json",
            "receipt": project_result["receipt"],
        },
        "cross_check": {
            "declaration_matches_pipeline_schema": (
                sha256_file(declared_mode_path) == project_result["mode_sha256"]
            ),
            "declaration_mode_id_matches": (
                declaration["mode_id"] == project_result["mode_id"]
            ),
        },
        "note": "声明文件（人选的意图）与管线回执（实际执行）是两份独立证据，"
        "sha256 与 mode_id 交叉一致才可认定项目显式选用的模式真正处理了正式文件。",
    }
    write_json_atomic(
        ctx.run_dir / "project-scope-evidence.json", scope_evidence
    )
    ctx.event(
        "discriminate",
        "local-modes-discriminated",
        instance_sha256=instance_sha,
        verdicts={v["mode_id"]: v["verdict_on_formal_file"] for v in verdicts},
        evidence=["discrimination.json"],
        message="两份本地模式对同一正常配置给出相反结论，CLI 回执可辨认实际处理者",
    )
    ctx.event(
        "discriminate",
        "project-scope-evidence-recorded",
        project="order-svc",
        declared_mode=declaration["mode_id"],
        pipeline_mode=project_result["mode_id"],
        cross_check_passed=scope_evidence["cross_check"][
            "declaration_matches_pipeline_schema"
        ],
        evidence=["project-scope-evidence.json"],
        message="order-svc 显式声明模式与管线实际调用一致，单独证据已归档",
    )
    write_discrimination_md(ctx, discrimination, scope_evidence)
    return {
        "discrimination": discrimination,
        "scope_evidence": scope_evidence,
        "project_result": project_result,
    }


def write_discrimination_md(
    ctx: Ctx, discrimination: dict[str, Any], scope_evidence: dict[str, Any]
) -> Path:
    lines = [
        "# 两份本地模式对照辨认记录",
        "",
        f"- 正式文件：`{discrimination['conclusion']['instance_path_repo']}`",
        f"- 正式文件 sha256：`{discrimination['conclusion']['instance_sha256']}`（两次运行完全相同）",
        "",
        "## 真实命令行结果对照",
        "",
        "| 模式 | 命令行中的 `--schemafile` | 退出码 | 实际输出（节选） | 对正式文件结论 |",
        "|---|---|---:|---|---|",
    ]
    for v in discrimination["verdicts"]:
        out = v["cli"]["text_output"].replace("|", "\\|").replace("\n", " ⏎ ")
        if len(out) > 180:
            out = out[:180] + "…"
        lines.append(
            f"| `{v['mode_id']}` {v['mode_version']} | "
            f"`{v['mode_path_repo']}` | {v['cli']['text_exit_code']} | "
            f"{out} | **{v['verdict_on_formal_file']}** |"
        )
    lines += [
        "",
        "## 辨认规则（值班人操作）",
        "",
        discrimination["conclusion"]["forensic_rule"],
        "",
        "## 规则指纹交叉验证",
        "",
        "| 模式 | 登记的属性 | 禁止额外属性 | 允许 `owner` |",
        "|---|---|---|---|",
    ]
    for v in discrimination["verdicts"]:
        fp = v["rule_fingerprint"]
        lines.append(
            f"| `{v['mode_id']}` | {', '.join(fp.get('registered_properties', []))} | "
            f"{fp.get('additional_properties_false')} | {fp.get('allows_owner_field')} |"
        )
    se = scope_evidence
    lines += [
        "",
        "## 项目显式选用的单独证据",
        "",
        f"- 声明文件：`{se['declaration']['path_repo']}`（sha256 `{se['declaration']['sha256'][:16]}…`）",
        f"- 声明模式：`{se['declared_mode']['mode_id']}` "
        f"`{se['declared_mode']['mode_version']}` → "
        f"`{se['declared_mode']['resolved_path_repo']}`",
        f"- 管线实际回执：`{se['pipeline_actual_run']['business_result_file']}` / "
        f"`{se['pipeline_actual_run']['receipt']}`",
        f"- 管线 argv 的 schema 与声明文件 sha256 一致："
        f"**{se['cross_check']['declaration_matches_pipeline_schema']}**",
        f"- 管线核验结论：`{se['pipeline_actual_run']['validation_status']}` / "
        f"业务决定 `{se['pipeline_actual_run']['business_decision']}`",
        "",
        "完整结构化证据：`discrimination.json`、`project-scope-evidence.json`。",
        "",
    ]
    path = ctx.run_dir / "discrimination.md"
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


# --------------------------------------------------------------------------- #
# 状态板与总报告
# --------------------------------------------------------------------------- #
MILESTONE_LABELS = [
    ("reviewable_at", "可被评审"),
    ("approved_at", "批准启用"),
    ("activated_at", "切换启用"),
    ("verified_at", "实际核验实例"),
    ("active_at", "现役生效"),
    ("project_verified_at", "项目作用域核验"),
]


def _fmt_moment(milestones: dict[str, Any], key: str) -> str:
    m = milestones.get(key)
    if not m:
        return "—"
    return f"{m.get('ts_local') or m.get('ts_utc')}"


def act_board(ctx: Ctx) -> Path:
    registry = ctx.load_registry()
    ledger = ctx.load_ledger()
    triage = _load_sidecar(ctx, "triage.json")
    failover = _load_sidecar(ctx, "failover-evidence.json")
    discrim = _load_sidecar(ctx, "discrimination.json")
    scope_ev = _load_sidecar(ctx, "project-scope-evidence.json")

    lines = [
        "# 校验模式发布演练 · 值班状态板",
        "",
        f"- Run：`{registry['run_id']}`",
        f"- 生成时间：{registry['created_at_local']}",
        f"- 当前全局指针：**`{registry['active_pointer']['mode_id']}`** "
        f"（{registry['active_pointer'].get('updated_by')}，"
        f"{registry['active_pointer'].get('updated_at_local') or registry['active_pointer'].get('updated_at_utc')}）",
        "",
        "## 值班第一判断：三类状态不要混",
        "",
        "| 值班看到的现象 | 属于哪一类 | 本次演练证据 | 处置方向 |",
        "|---|---|---|---|",
    ]
    if triage:
        err0 = (triage.get("errors") or [{}])[0]
        err_msg = err0.get("message", triage.get("text_output", ""))[:80]
        lines.append(
            f"| CLI 退出码 1，报 `{err_msg}` | **配置没过**（实例不合法，模式是好的） | "
            f"`triage.json`、receipts `{', '.join(triage['receipts'])}` | 退回配置作者修复实例 |"
        )
    lines.append(
        "| 候选已过元模式、台账状态 `pending_review`，审批记录不存在 | "
        "**模式待审核**（不得处理正式实例） | `state/review-queue.json`、"
        "ledger 事件 `release-candidate-reviewable` | 评审人审阅后 `approve` |"
    )
    cur_status = registry["modes"]["release-candidate"]["status"]
    lines.append(
        f"| 指针指向模式且有 `activated_at`，管线回执对正式文件给出结论 | "
        f"**模式已经启用**（候选当前台账状态 `{cur_status}`） | "
        "`state/active-pointer.json`、business-results 回执 | 按启用模式值班，关注核验结果 |"
    )
    lines += [
        "",
        "## 模式台账与关键时刻",
        "",
        "| 模式 | 角色/作用域 | 台账状态 | 可被评审 | 批准启用 | 切换启用 | 实际核验实例 |",
        "|---|---|---|---|---|---|---|",
    ]
    for mode_id, entry in registry["modes"].items():
        ms = entry.get("milestones", {})
        verified = ms.get("verified_at") or ms.get("project_verified_at")
        lines.append(
            f"| `{mode_id}` | {entry['role']}/{entry.get('x_mode_scope','-')} | "
            f"`{entry['status']}` | {_fmt_moment(ms, 'reviewable_at')} | "
            f"{_fmt_moment(ms, 'approved_at')} | {_fmt_moment(ms, 'activated_at')} | "
            f"{(verified or {}).get('ts_local') if verified else '—'} |"
        )
    lines += ["", "## 关键结论", ""]
    if failover:
        g = failover["gate_reject_attempt"]
        lines.append(
            f"- 故障切换：目标 `{g['attempted_mode']}` 被门禁拦截="
            f"{g.get('blocked')}，指针未变={g.get('pointer_unchanged_after_gate_reject')}；"
            f"坏指针下管线回退 `{failover['bad_pointer_pipeline']['resolved_mode']}`，"
            f"业务决定 `{failover['bad_pointer_pipeline']['business_decision']}`。"
        )
    if discrim:
        for v in discrim["verdicts"]:
            lines.append(
                f"- 本地对照 `{v['mode_id']}` 对同一正式文件结论：**{v['verdict_on_formal_file']}**"
                f"（CLI 退出码 {v['cli']['text_exit_code']}）。"
            )
    if scope_ev:
        cc = scope_ev["cross_check"]
        lines.append(
            f"- 项目 `order-svc` 显式选用 `{scope_ev['declared_mode']['mode_id']}`；"
            f"声明与管线实际 schema sha256 一致={cc['declaration_matches_pipeline_schema']}。"
        )
    lines += [
        "",
        "## 产物索引",
        "",
        "- `ledger.jsonl`：只追加台账（全部事件与时刻）",
        "- `transcript.log` + `receipts/`：每条真实 CLI 的命令、输出、退出码",
        "- `state/registry.json` / `state/active-pointer.json`：模式台账与全局指针",
        "- `approvals/`：批准记录",
        "- `business-results/`：旧流水线业务结果（含回退记录）",
        "- `discrimination.md` / `discrimination.json`：双本地模式辨认",
        "- `project-scope-evidence.json`：项目显式选用的单独证据",
        "- `failover-evidence.json`：切换失败与回退证据",
        "- `DRILL-REPORT.md`：完整演练报告",
        "",
    ]
    path = ctx.run_dir / "board.md"
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def _load_sidecar(ctx: Ctx, name: str) -> Any:
    path = ctx.run_dir / name
    if not path.exists():
        return None
    try:
        return read_json(path)
    except json.JSONDecodeError:
        return None


def act_report(ctx: Ctx) -> Path:
    board = act_board(ctx)
    registry = ctx.load_registry()
    ledger = ctx.load_ledger()
    meta_gates = _load_sidecar(ctx, "state/meta-gates.json") or {}
    triage = _load_sidecar(ctx, "triage.json")
    failover = _load_sidecar(ctx, "failover-evidence.json")
    discrim = _load_sidecar(ctx, "discrimination.json")
    scope_ev = _load_sidecar(ctx, "project-scope-evidence.json")
    business_lines = [
        json.loads(line)
        for line in (ctx.business_dir / "business-output.ndjson").read_text(
            encoding="utf-8"
        ).splitlines()
        if line.strip()
    ] if (ctx.business_dir / "business-output.ndjson").exists() else []

    L: list[str] = [
        "# 校验模式发布流程 · 完整演练报告",
        "",
        f"- 工单：FB-20261204-WORK-58393",
        f"- Run：`{registry['run_id']}`",
        f"- 开始（本地）：{registry['created_at_local']}",
        f"- 演练工具：`drills/mode-release/bin/drill.py` + 仓库真实 "
        "`check-jsonschema` CLI",
        "",
        "## 1. 演练目标与结论",
        "",
        "团队把校验模式先入库、流水线升级后再核验实物。本演练用真实 CLI 组合验证了"
        "发布流程的三个值班状态与三条证据链：",
        "",
        "- **配置没过**：`fixtures/bad-config.json` 被现役模式拒绝（CLI 退出码 1），"
        "证明实例问题与模式生命周期是两件事。",
        "- **模式待审核**：候选 `release-candidate` 两层元模式通过后进入 "
        "`pending_review`，台账记录 `reviewable_at`；批准前不处理正式实例。",
        "- **模式已经启用**：批准记录归档后指针原子切换到候选，管线对平台正式配置"
        "完成真实核验并记录 `verified_at`。",
        "- **故障韧性**：损坏靶切换被门禁拒绝、指针不变；坏指针落盘后旧流水线回退 "
        "`prod-baseline`，仍产出 `PROCEED` 业务结果。",
        "- **本地模式辨认**：`order-standard` 与 `order-strict` 都通过元模式，却对"
        "同一正式配置分别给出通过/拒绝；真实 CLI 回执可定位处理者；`order-svc` 的"
        "显式声明与管线回执交叉一致。",
        "",
        "## 2. 关键时刻台账（可被评审 / 批准启用 / 实际核验实例）",
        "",
        "| 序号 | 本地时刻 | 事件 | 模式 | 关键字段 |",
        "|---:|---|---|---|---|",
    ]
    for ev in ledger:
        if ev["event"] in (
            "release-candidate-reviewable",
            "release-candidate-approved",
            "switch-activated",
            "candidate-instance-verified",
            "mode-active",
            "business-result",
            "local-modes-discriminated",
            "project-scope-evidence-recorded",
            "switch-failed",
            "failover-drill-complete",
            "config-rejected",
        ):
            extra = ev.get("mode_id") or ev.get("project") or ""
            if ev["event"] == "business-result":
                extra = (
                    f"{ev.get('project')} / {ev.get('scope')} / "
                    f"{ev.get('mode_id')} / {ev.get('validation_status')} / "
                    f"{ev.get('business_decision')}"
                )
            L.append(
                f"| {ev['seq']} | {ev['ts_local']} | `{ev['event']}` | "
                f"{extra} | {ev.get('message', '')[:90].replace('|', '/')} |"
            )
    L += [
        "",
        "结构化时刻见 `state/registry.json` 各模式 `milestones` 与 `ledger.jsonl`。",
        "",
        "## 3. 模式清单（演练中同时保留的四个角色 + 故障靶）",
        "",
        "| 模式 ID | 版本 | 作用域/角色 | 文件 | sha256(前16) |",
        "|---|---|---|---|---|",
    ]
    for mode_id, entry in registry["modes"].items():
        L.append(
            f"| `{mode_id}` | {entry.get('x_mode_version')} | "
            f"{entry['role']} / {entry.get('x_mode_scope')} | "
            f"`{entry['path_repo']}` | `{(entry.get('sha256') or '')[:16]}` |"
        )
    L += ["", "## 4. 元模式预检（真实 `--check-metaschema` + 发布元模式）", ""]
    L.append("| 模式 | JSON Schema 元模式 | 发布元模式 `mode-bundle.meta.json` |")
    L.append("|---|---|---|")
    for mode_id, g in meta_gates.items():
        L.append(
            f"| `{mode_id}` | {'✅ 通过' if g['engine_metaschema']['passed'] else '❌ 未过'} "
            f"(rc={g['engine_metaschema']['returncode']}, "
            f"receipt `{g['engine_metaschema']['receipt']}`) | "
            f"{'✅ 通过' if g['bundle_meta']['passed'] else '❌ 未过'} "
            f"(rc={g['bundle_meta']['returncode']}, "
            f"receipt `{g['bundle_meta']['receipt']}`) |"
        )
    if triage:
        L += [
            "",
            "## 5. 状态一：配置没过（真实 CLI）",
            "",
            f"命令（从仓库根目录执行）：",
            "",
            "```sh",
            f".venv/bin/check-jsonschema --color never --schemafile "
            f"{triage['mode_path_repo']} {triage['instance_path_repo']}",
            "```",
            "",
            f"退出码 `{triage['exit_code_text']}`；输出：",
            "",
            "```text",
            triage["text_output"][:1200],
            "```",
            "",
            f"结构化错误见 `triage.json`；这是**实例配置失败**，与模式审批状态无关。",
        ]
    L += ["", "## 6. 候选发布链路：待审核 → 批准 → 启用 → 核验", ""]
    cand = registry["modes"]["release-candidate"]
    ms = cand.get("milestones", {})
    L += [
        f"- 可被评审 `reviewable_at`：`{_fmt_moment(ms, 'reviewable_at')}`",
        f"- 批准启用 `approved_at`：`{_fmt_moment(ms, 'approved_at')}`"
        f"（审批单 `approvals/release-candidate.approval.json`，"
        f"批准人见该文件）",
        f"- 切换启用 `activated_at`：`{_fmt_moment(ms, 'activated_at')}`",
        f"- 实际核验实例 `verified_at`：`{_fmt_moment(ms, 'verified_at')}`"
        if ms.get("verified_at")
        else "- 实际核验实例 `verified_at`：见业务结果回执",
        "",
        "批准记录内容（摘要）：",
        "",
        "```json",
    ]
    approval_path = ctx.approvals_dir / "release-candidate.approval.json"
    if approval_path.exists():
        L.append(json.dumps(read_json(approval_path), ensure_ascii=False, indent=2))
    L += ["```", "", "## 7. 切换失败与旧流水线连续性", ""]
    if failover:
        g = failover["gate_reject_attempt"]
        L += [
            f"- 对 `{g['attempted_mode']}` 的切换尝试被门禁拦截：`{g.get('blocked')}`；"
            f"拦截后指针 sha 不变：`{g.get('pointer_unchanged_after_gate_reject')}`。",
            f"- 注入坏指针后，流水线解析为 "
            f"`{failover['bad_pointer_pipeline']['scope']}` → "
            f"模式 `{failover['bad_pointer_pipeline']['resolved_mode']}`，"
            f"核验 `{failover['bad_pointer_pipeline']['validation_status']}`，"
            f"业务决定 `{failover['bad_pointer_pipeline']['business_decision']}`。",
            f"- 业务结果文件：`{failover['bad_pointer_pipeline']['business_result_file']}`。",
            f"- 回滚切换：`{failover['rollback']['previous_mode']} -> "
            f"{failover['rollback']['new_pointer']['mode_id']}`。",
            "",
            "完整证据：`failover-evidence.json` 与 `business-results/`。",
        ]
    L += ["", "## 8. 两份本地模式对同一正常配置的相反结论", ""]
    if discrim:
        L.append(
            f"共用正式文件：`{discrim['conclusion']['instance_path_repo']}`，"
            f"sha256 `{discrim['conclusion']['instance_sha256']}`。"
        )
        L.append("")
        L.append("值班人可直接重跑以下两条命令（仓库根目录）：")
        L.append("")
        L.append("```sh")
        for v in discrim["verdicts"]:
            L.append(
                f".venv/bin/check-jsonschema --color never --schemafile "
                f"{v['mode_path_repo']} "
                f"{discrim['conclusion']['instance_path_repo']}   "
                f"# {v['mode_id']}: exit={v['cli']['text_exit_code']}"
            )
        L.append("```")
        L.append("")
        L.append("实际输出与辨认结论见 `discrimination.md` / `discrimination.json`。")
    if scope_ev:
        L += [
            "",
            "## 9. 项目显式选用模式的单独证据",
            "",
            f"- 声明：`{scope_ev['declaration']['path_repo']}`",
            f"- 证据包：`project-scope-evidence.json`",
            f"- 声明与管线实际 schema 一致性："
            f"`{scope_ev['cross_check']['declaration_matches_pipeline_schema']}`；"
            f"mode_id 一致性："
            f"`{scope_ev['cross_check']['declaration_mode_id_matches']}`。",
        ]
    L += [
        "",
        "## 10. 本次演练全部业务结果（旧流水线产出）",
        "",
        "| 结果 ID | 项目 | 作用域 | 实际模式 | 核验 | 业务决定 |",
        "|---|---|---|---|---|---|",
    ]
    for br in business_lines:
        L.append(
            f"| `{br['result_id']}` | {br['project']} | {br['scope']} | "
            f"`{br['mode_id']}` | {br['validation_status']} | "
            f"**{br['business_decision']}** |"
        )
    L += [
        "",
        "## 11. 值班手动速查（不依赖编排器也能复核）",
        "",
        "```sh",
        "cd <仓库根目录>",
        ".venv/bin/check-jsonschema --version",
        "# 元模式检查（模式是否为合法 JSON Schema）",
        ".venv/bin/check-jsonschema --color never --check-metaschema \\",
        "  drills/mode-release/modes/release-candidate/candidate.mode.json",
        "# 发布元模式检查（模式包治理元数据）",
        ".venv/bin/check-jsonschema --color never --schemafile \\",
        "  drills/mode-release/meta/mode-bundle.meta.json \\",
        "  drills/mode-release/modes/release-candidate/candidate.mode.json",
        "# 配置没过的真实样子",
        ".venv/bin/check-jsonschema --color never --schemafile \\",
        "  drills/mode-release/modes/prod-baseline/baseline.mode.json \\",
        "  drills/mode-release/fixtures/bad-config.json; echo exit=$?",
        "# 双本地模式对照（同一正式文件，结论相反）",
        ".venv/bin/check-jsonschema --color never --schemafile \\",
        "  drills/mode-release/modes/local/order-standard.mode.json \\",
        "  drills/mode-release/projects/order-svc/formal/order-formal.config.json; echo exit=$?",
        ".venv/bin/check-jsonschema --color never --schemafile \\",
        "  drills/mode-release/modes/local/order-strict.mode.json \\",
        "  drills/mode-release/projects/order-svc/formal/order-formal.config.json; echo exit=$?",
        "```",
        "",
        "流程命令：`./drills/mode-release/run-drill.sh`（一键全流程）；"
        "分步：`python drills/mode-release/bin/drill.py <init|review|approve|switch|"
        "failover|discriminate|board>`。",
        "",
    ]
    path = ctx.run_dir / "DRILL-REPORT.md"
    path.write_text("\n".join(L), encoding="utf-8")
    return path


def link_candidate_verified(ctx: Ctx, result: dict[str, Any]) -> None:
    stamp_mode_milestone(
        ctx,
        "release-candidate",
        "verified_at",
        result,
        note="候选启用后首次对平台正式配置完成真实 CLI 核验——这是‘实际核验实例’的时刻",
    )
    ctx.event(
        "verify",
        "candidate-instance-verified",
        mode_id="release-candidate",
        stage="verified",
        ts_moment=result["ts_utc"],
        result_id=result["result_id"],
        validation_status=result["validation_status"],
        evidence=[f"business-results/{result['result_id']}.json", result["receipt"]],
        message="已启用候选对正式实例完成实际核验并留存回执",
    )


def stamp_mode_milestone(
    ctx: Ctx,
    mode_id: str,
    milestone_key: str,
    result: dict[str, Any],
    note: str,
) -> None:
    registry = ctx.load_registry()
    entry = registry["modes"][mode_id]
    entry.setdefault("milestones", {})[milestone_key] = {
        "ts_utc": result["ts_utc"],
        "ts_local": result["ts_local"],
        "result_id": result["result_id"],
        "mode_id_used": result["mode_id"],
        "scope": result["scope"],
        "evidence": [f"business-results/{result['result_id']}.json", result["receipt"]],
        "note": note,
    }
    ctx.save_registry(registry)


# --------------------------------------------------------------------------- #
# 一键全流程
# --------------------------------------------------------------------------- #
def cmd_all(args: argparse.Namespace) -> int:
    ctx = act_init(run_dir=Path(args.run_dir).resolve() if args.run_dir else None,
                   cli_override=args.cli)
    print(f"\n=== 演练 run 目录：{ctx.run_dir} ===")
    print(f"=== CLI 入口：{' '.join(ctx.cli)} ===\n")

    print("[1/9] 全部模式元模式预检（含故障靶，失败为预期）...")
    act_meta_gates(ctx)

    print("[2/9] 演练开始：旧流水线按现役指针与项目声明各出一份业务结果 ...")
    br_platform_0 = act_pipeline(ctx, "platform")
    br_order_0 = act_pipeline(ctx, "order-svc")
    stamp_mode_milestone(
        ctx,
        "prod-baseline",
        "verified_at",
        br_platform_0,
        note="演练开始时旧流水线用现役模式对平台正式配置完成的首次核验",
    )
    print(f"  platform -> {br_platform_0['scope']}/{br_platform_0['mode_id']} "
          f"{br_platform_0['validation_status']} {br_platform_0['business_decision']}")
    print(f"  order-svc -> {br_order_0['scope']}/{br_order_0['mode_id']} "
          f"{br_order_0['validation_status']} {br_order_0['business_decision']}")

    print("[3/9] 状态辨认：坏配置 vs 现役模式（配置没过，退出码 1）...")
    triage = act_triage(ctx)
    print(f"  配置核验退出码={triage['exit_code_text']}，错误数={len(triage['errors'])}")

    print("[4/9] 候选过元模式 → 可被评审（模式待审核）...")
    review = act_review_candidate(ctx)
    print(f"  reviewable_at={review['reviewable_at_utc']}")

    print("[5/9] 故障切换演练：坏切换被拦 + 坏指针回退，旧流水线不停 ...")
    failover = act_failover(ctx)
    print(f"  门禁拦截={failover['gate_reject_attempt']['blocked']}，"
          f"回退业务决定={failover['bad_pointer_pipeline']['business_decision']}")

    print("[6/9] 评审批准候选 ...")
    approval = act_approve(ctx, reviewer=args.reviewer, note=args.note)
    print(f"  approved_at={approval['approved_at_utc']} reviewer={args.reviewer}")

    print("[7/9] 切换全局指针到候选（模式启用）...")
    switched = act_switch(ctx, "release-candidate", actor=args.reviewer)
    print(f"  pointer: {switched['previous_mode']} -> "
          f"{switched['pointer']['mode_id']} @ {switched['pointer']['updated_at_utc']}")

    print("[8/9] 候选实际核验平台正式实例（记录 verified_at）...")
    br_verify = act_pipeline(ctx, "platform")
    link_candidate_verified(ctx, br_verify)
    print(f"  核验 {br_verify['instance_path_repo']} under {br_verify['mode_id']} "
          f"-> {br_verify['validation_status']} / {br_verify['business_decision']} "
          f"(exit={br_verify['cli_returncode']})")

    print("[9/9] 两份本地模式对照辨认 + 项目显式选用单独证据 + 出报告 ...")
    disc = act_discriminate(ctx)
    for v in disc["discrimination"]["verdicts"]:
        print(f"  对照 {v['mode_id']} ({v['mode_version']}): "
              f"exit={v['cli']['text_exit_code']} -> {v['verdict_on_formal_file']}")
    se = disc["scope_evidence"]
    print(f"  项目证据交叉一致={se['cross_check']['declaration_matches_pipeline_schema']}")

    board_path = act_board(ctx)
    report_path = act_report(ctx)
    if ctx.run_dir.parent == RUNS_DIR:
        write_latest_pointer(ctx.run_dir)

    print("\n=== 演练完成 ===")
    print(f"状态板：{board_path}")
    print(f"完整报告：{report_path}")
    print(f"台账：{ctx.ledger_path}")
    print(f"最新 run 指针：{RUNS_DIR / 'LATEST'}")
    print("\n值班复核命令：")
    print("  .venv/bin/python drills/mode-release/bin/drill.py board")
    print("  .venv/bin/python drills/mode-release/bin/drill.py discriminate")
    return 0


# --------------------------------------------------------------------------- #
# CLI 入口
# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--run-dir", help="指定 run 目录（默认新建或读取 runs/LATEST）")
    common.add_argument("--cli", help="覆盖 check-jsonschema 可执行入口")

    parser = argparse.ArgumentParser(
        prog="drill.py",
        description="校验模式发布流程可演练编排器（真实调用 check-jsonschema）",
        parents=[common],
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init", parents=[common], help="初始化一次演练 run")
    sub.add_parser("meta-gates", parents=[common], help="对全部模式执行两道元模式检查")
    sub.add_parser("triage", parents=[common], help="演示‘配置没过’：坏配置被现役模式拒绝")
    sub.add_parser("review", parents=[common], help="候选过元模式并进入待审核（记录 reviewable_at）")

    p_approve = sub.add_parser("approve", parents=[common], help="批准候选启用（记录 approved_at）")
    p_approve.add_argument("--reviewer", default="oncall-drill-lead")
    p_approve.add_argument("--note", default="演练评审：元模式与对照证据齐全，批准进入切换演练")

    p_switch = sub.add_parser("switch", parents=[common], help="切换全局指针（带门禁与原子落盘）")
    p_switch.add_argument("--mode", required=True)
    p_switch.add_argument("--actor", default="oncall-drill")

    p_pipe = sub.add_parser("pipeline", parents=[common], help="运行旧业务流水线（解析模式并真实核验）")
    p_pipe.add_argument("--project", choices=sorted(PROJECTS), required=True)
    p_pipe.add_argument("--instance", default=None)

    sub.add_parser("failover", parents=[common], help="故障切换 + 坏指针回退演练")
    sub.add_parser("discriminate", parents=[common], help="两份本地模式对照辨认 + 项目证据")
    sub.add_parser("identify", parents=[common], help="discriminate 的值班辨认别名")
    sub.add_parser("board", parents=[common], help="生成并打印值班状态板")
    sub.add_parser("report", parents=[common], help="生成完整演练报告")

    p_all = sub.add_parser("all", parents=[common], help="一键执行完整演练")
    p_all.add_argument("--reviewer", default="oncall-drill-lead")
    p_all.add_argument("--note", default="演练评审：元模式与对照证据齐全，批准进入切换演练")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    cli_override = getattr(args, "cli", None)

    try:
        if args.command == "all":
            return cmd_all(args)

        if args.command == "init":
            run_dir = Path(args.run_dir).resolve() if args.run_dir else None
            ctx = act_init(run_dir=run_dir, cli_override=cli_override)
            print(f"已初始化演练 run：{ctx.run_dir}")
            return 0

        run_dir = resolve_run_dir(args)
        ctx = Ctx(run_dir, find_cli_prefix(cli_override))

        if args.command == "meta-gates":
            results = act_meta_gates(ctx)
            for mid, g in results.items():
                print(f"{mid}: passed={g['passed']} "
                      f"engine_rc={g['engine_metaschema']['returncode']} "
                      f"bundle_rc={g['bundle_meta']['returncode']}")
            return 0
        if args.command == "triage":
            s = act_triage(ctx)
            print(f"配置核验 exit={s['exit_code_text']}；错误：")
            for e in s["errors"]:
                print(f"  - {e.get('filename')} {e.get('path')}: {e.get('message')}")
            return 0
        if args.command == "review":
            r = act_review_candidate(ctx)
            print(f"候选进入待审核：reviewable_at={r['reviewable_at_utc']}")
            return 0
        if args.command == "approve":
            r = act_approve(ctx, args.reviewer, args.note)
            print(f"已批准：{r['approval']['approval_id']} at {r['approved_at_utc']}")
            return 0
        if args.command == "switch":
            r = act_switch(ctx, args.mode, args.actor)
            print(f"指针切换：{r['previous_mode']} -> {r['pointer']['mode_id']}")
            return 0
        if args.command == "pipeline":
            r = act_pipeline(ctx, args.project, args.instance)
            print(r["business_message"])
            print(f"业务结果文件：business-results/{r['result_id']}.json")
            return 0
        if args.command == "failover":
            e = act_failover(ctx)
            print(json.dumps(e, ensure_ascii=False, indent=2))
            return 0
        if args.command in ("discriminate", "identify"):
            r = act_discriminate(ctx)
            for v in r["discrimination"]["verdicts"]:
                print(f"{v['mode_id']}@{v['mode_version']} "
                      f"exit={v['cli']['text_exit_code']} -> {v['verdict_on_formal_file']}")
            print(f"项目证据交叉一致："
                  f"{r['scope_evidence']['cross_check']['declaration_matches_pipeline_schema']}")
            print(f"对照记录：{ctx.run_dir / 'discrimination.md'}")
            return 0
        if args.command == "board":
            path = act_board(ctx)
            print(path.read_text(encoding="utf-8"))
            return 0
        if args.command == "report":
            path = act_report(ctx)
            print(f"报告已生成：{path}")
            return 0
        parser.error(f"未实现的命令 {args.command}")
    except DrillError as exc:
        print(f"[演练流程错误] {exc}", file=sys.stderr)
        return exc.code
    return 1


if __name__ == "__main__":
    sys.exit(main())
