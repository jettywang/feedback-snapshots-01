"""End-to-end drill: interrupted clean, same-name source swap, env switch.

Run: ``PYTHONPATH=patch_recovery python -m patch_recovery.drill``
or ``./patch_recovery/run_drill.sh``.

The drill is deterministic and offline: it builds fixture site-packages trees
from the fixed manifest, drives the recording uninstaller through the
interrupted batch, simulates the concurrent approved reinstall, then runs the
identity-gated recovery and the target-environment switch.  Every expected
outcome in ``manifest["oracles"]`` is asserted as a check; the process exits
non-zero if any check fails.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .approval import ApprovalRegistry, load_lock_basis
from .manifest import (
    DEFAULT_MANIFEST_PATH,
    build_worlds,
    load_manifest,
    materialize_dist_in_bundle,
)
from .inventory import TreeInventory
from .model import canonical_name, identity_fingerprint
from .reconcile import build_recovery_plan, classify_dist, load_pending_intents
from .recovery import run_recovery
from .report import write_report_files
from .uninstaller import (
    RecordingUninstaller,
    UninstallRequest,
    build_uninstall_argv,
)

PACKAGE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT_DIR = PACKAGE_DIR / "output"


@dataclass
class DrillResult:
    ok: bool
    checks: list[dict[str, Any]]
    report: dict[str, Any]
    json_path: Path | None = None
    md_path: Path | None = None
    work_root: str | None = None


def spec_fp(spec: dict[str, Any]) -> str:
    return identity_fingerprint(
        spec.get("name", ""),
        spec.get("version", ""),
        spec.get("source_id", ""),
        spec.get("artifact"),
        spec.get("sha256"),
    )


def approval_to_spec(approval: Any, env_id: str, dist_id: str, role: str) -> dict[str, Any]:
    return {
        "dist_id": dist_id,
        "env_id": env_id,
        "name": approval.name,
        "metadata_name": approval.name,
        "version": approval.version,
        "installer": "pip",
        "source_kind": approval.source_kind,
        "source_id": approval.source_id,
        "source_url": approval.source_url,
        "artifact": approval.artifact,
        "sha256": approval.sha256,
        "role": role,
    }


COMMAND_MAP = [
    {
        "purpose": "建立锁批准依据：查看 Pipfile.lock 中各 section 的批准版本与哈希",
        "command": "python -m json.tool Pipfile.lock   # 工具内由 load_lock_basis 直接解析",
        "anchor": "pipenv/routines/clean.py:49-54（锁内全部 section 的包名集合）",
    },
    {
        "purpose": "预演名称级清理（只打印将卸载的名称，不执行）",
        "command": "pipenv clean --dry-run",
        "anchor": "pipenv/routines/clean.py:60-62（dry_run 分支只输出名称）",
    },
    {
        "purpose": "确认当前目标解释器/虚拟环境，防止切换环境后误用旧台账",
        "command": "pipenv --venv && pipenv --python /srv/release/.venv/bin/python",
        "anchor": "pipenv/cli/command.py:cmd_clean；pipenv/utils/shell.py:project_python",
    },
    {
        "purpose": "盘点当前解释器实际分发（名称/版本/路径）",
        "command": "<venv>/bin/python -c \"import importlib.metadata as m; print([(d.metadata['Name'], d.version) for d in m.distributions()])\"",
        "anchor": "pipenv/environment.py:488-544（importlib.metadata.distributions(path=[libdir])）",
    },
    {
        "purpose": "核对实际分发来源身份（PEP 610 direct_url / INSTALLER / RECORD）",
        "command": "<venv>/bin/python -c \"import importlib.metadata as m; print(m.distribution('sharedkit').read_text('direct_url.json'))\"",
        "anchor": "pipenv/environment.py:4（importlib.metadata）；PEP 610 direct_url.json",
    },
    {
        "purpose": "中断清理发出的真实卸载命令（pipenv clean 内部逐包执行的同形 argv）",
        "command": "<venv>/bin/python <pipenv>/patched/pip/__pip-runner__.py uninstall <name> -y",
        "anchor": "pipenv/routines/clean.py:69-81（cmd=[project_python, get_runnable_pip(), 'uninstall', name, '-y']）",
    },
    {
        "purpose": "单包卸载入口（注意：会同时编辑 Pipfile，基线清退锁内包时不要用它）",
        "command": "pipenv uninstall <name>",
        "anchor": "pipenv/routines/uninstall.py:31-57（_uninstall_from_environment）",
    },
    {
        "purpose": "清除旧实例后按锁补齐批准版本、闭合补丁缺口",
        "command": "pipenv sync --dev",
        "anchor": "pipenv/routines/sync.py:13-45（只以 Pipfile.lock 为准安装）",
    },
    {
        "purpose": "对真实发布环境运行身份核对扫描（本交付工具）",
        "command": "PYTHONPATH=patch_recovery python -m patch_recovery.cli scan --lock Pipfile.lock --python <venv>/bin/python --approvals patch_recovery/manifest.json",
        "anchor": "patch_recovery/patch_recovery/inventory.py + reconcile.py",
    },
]

REAPPROVAL_CONDITIONS = [
    {
        "condition": "同名同版本但当前来源身份/制品哈希不匹配任何批准绑定（换过来源的包）",
        "verdict": "replaced_by_approved / unregistered_source",
        "action": "作废针对旧身份的卸载意图；若当前实例匹配批准则保护保留，否则冻结取证并提交基线委员会绑定新 approval_id 后再恢复",
    },
    {
        "condition": "失回执复查发现同名分发但指纹与台账目标不同，且不匹配批准",
        "verdict": "residual_other_identity",
        "action": "标记为不明残留，禁止按名称重放；比对 direct_url/RECORD/安装日志后决定清除或补批准",
    },
    {
        "condition": "缺少 direct_url.json / INSTALLER，或 METADATA、RECORD 损坏、同名多个 dist-info",
        "verdict": "source_evidence_missing / duplicate_identity",
        "action": "在目标环境补齐来源证据（pip 事务日志、制品仓哈希记录）；无法补证时重建该虚拟环境并 `pipenv sync --dev`",
    },
    {
        "condition": "台账记录的目标环境/prefix 与当前解释器不一致（shell 切换、PIPENV_PYTHON 变更）",
        "verdict": "env_target_mismatch",
        "action": "编排器整体阻断且零卸载；用 `pipenv --venv` 确认后以显式 `--python`/目标 env 重新运行",
    },
    {
        "condition": "锁版本与已装版本不一致，但来源不在吊销清单（可能是批准源上的旧版）",
        "verdict": "unregistered_source / noncompliant_old_version(非吊销源)",
        "action": "不使用卸载器直接删；走 `pipenv sync --dev` 或升级审批把版本对齐到锁批准版本",
    },
    {
        "condition": "Pipfile.lock 有条目但批准注册表缺少该名称的来源+哈希绑定",
        "verdict": "approval-binding-missing",
        "action": "锁只证明版本与哈希；需维护流程补充来源批准映射后，工具才把该身份判为 approved_current",
    },
    {
        "condition": "卸载返回非零、记录器出现 failed，或复查后精确旧指纹仍在",
        "verdict": "old_identity_residual / uninstall-failed",
        "action": "保留 journal 与现场，按 clean 的逐包继续策略处理其余确定项；失败项修正权限/占用后单独重发并复查",
    },
    {
        "condition": "拟执行 argv 的解释器路径不是已确认的目标 venv（路径不存在或指向其他环境）",
        "verdict": "env_target_mismatch",
        "action": "停止执行，核对 `sys.executable`/pyvenv.cfg 与台账 target，修正后重跑演练或生产恢复",
    },
]

RECOVERY_STEPS = [
    "冻结现场：保留中断时的 shell 历史、pipenv/pip 日志和记录型卸载器 JSONL 台账，不再直接重跑 `pipenv clean`。",
    "确认目标：用 `pipenv --venv`、`pipenv --python` 与 pyvenv.cfg 核对当前解释器就是台账目标环境；不一致先切换，禁止跨环境沿用台账。",
    "建立三依据：解析 Pipfile.lock 批准版本与哈希；用 importlib.metadata 盘点目标解释器；逐个读取 direct_url.json/INSTALLER/RECORD 形成安装身份指纹。",
    "重建失回执台账：从 JSONL 中找出 `issued` 无 `receipt` 的意图，逐条用当前状态对账，归入旧实例消失 / 新批准实例存在 / 精确旧残留 / 其他不明残留 / 环境错配。",
    "生成身份闸门计划：只把‘来源已吊销或不在锁中且证据完整’以及‘精确旧指纹仍在’的对象列为动作；匹配批准的当前实例一律保护；证据不足或来源未注册转重新批准。",
    "执行前最后复核：每个动作执行前按目标指纹重新扫描，若身份已被并发进程替换为批准实例则跳过；argv 固定为与 `pipenv clean` 同形的 `python <pip-runner> uninstall <name> -y`。",
    "执行后复查：重新盘点确认目标指纹消失、受保护实例指纹不变；对清除的旧版本按 `pipenv sync --dev` 补齐锁批准版本，闭合补丁缺口。",
    "归档与放行：输出 JSON/Markdown 逐项报告与检查结果；所有 hold/block 项按重新批准条件流转，全部检查通过且基线一致后结束维护窗口。",
]


def run_drill(
    output_dir: str | Path | None = None,
    work_root: str | Path | None = None,
) -> DrillResult:
    manifest = load_manifest()
    out_dir = Path(output_dir) if output_dir else DEFAULT_OUTPUT_DIR
    out_dir.mkdir(parents=True, exist_ok=True)
    root = Path(work_root) if work_root else Path(
        tempfile.mkdtemp(prefix="pb-recovery-drill-", dir=os.environ.get("TMPDIR") or None)
    )
    root.mkdir(parents=True, exist_ok=True)

    checks: list[dict[str, Any]] = []

    def check(cid: str, scenario: str, name: str, passed: bool, detail: str = "") -> None:
        checks.append(
            {"id": cid, "scenario": scenario, "name": name,
             "passed": bool(passed), "detail": detail}
        )

    bundle = build_worlds(manifest, root)
    lock = load_lock_basis(bundle.project_dir / "Pipfile.lock")
    registry = ApprovalRegistry.from_manifest(manifest)
    env_specs = {env["env_id"]: env for env in manifest["environments"]}

    items: list[dict[str, Any]] = []
    seed_rows_by_dist: dict[str, dict[str, Any]] = {}

    # ---- S0: three evidence bases + fixed roster oracle ------------------
    check(
        "S0-LOCK-SECTIONS", "S0", "Pipfile.lock 六个批准名称（default+develop）可解析",
        len(lock.entries) == 6,
        f"names={sorted(lock.entries)}",
    )
    seed_inventories = {
        env_id: TreeInventory.scan(bundle.env(env_id)) for env_id in env_specs
    }
    check(
        "S0-WORLD-ROSTER", "S0",
        f"固定清单 {len(manifest['distributions'])} 个分发身份全部物化为可扫描 dist-info",
        sum(len(inv.dists) for inv in seed_inventories.values()) == len(manifest["distributions"]),
        f"dists={ {k: len(v.dists) for k, v in seed_inventories.items()} }",
    )

    env_fp_to_dist_id: dict[tuple[str, str], str] = {}
    for spec in manifest["distributions"]:
        env_fp_to_dist_id[(spec["env_id"], spec_fp(spec))] = spec["dist_id"]

    for env_id, inventory in seed_inventories.items():
        for dist in inventory.dists:
            classification = classify_dist(dist, lock, registry)
            row = classification.to_row()
            row["stage"] = "T0-中断前"
            row["dist_id"] = env_fp_to_dist_id.get((env_id, classification.dist.fp), "?")
            items.append(row)
            seed_rows_by_dist[row["dist_id"]] = row

    oracles = manifest["oracles"]
    oracle = oracles["seed_classification"]
    oracle_failures = []
    for dist_id, expected_verdict in oracle.items():
        row = seed_rows_by_dist.get(dist_id)
        actual = row["verdict"] if row else "missing"
        passed = actual == expected_verdict
        if not passed:
            oracle_failures.append(f"{dist_id}: expected {expected_verdict}, got {actual}")
        check(
            f"S0-ORACLE-{dist_id}", "S0",
            f"固定清单预言 {dist_id} → {expected_verdict}",
            passed, f"actual={actual}",
        )
    check("S0-ORACLE-ALL", "S0",
          f"T0 全部 {len(oracle)} 项分类与清单预言一致",
          not oracle_failures, "; ".join(oracle_failures))

    # ---- S1: interrupted first pass with recording uninstaller -----------
    interrupted = manifest["interrupted_run"]
    journal1 = out_dir / interrupted["journal_filename"]
    if journal1.exists():
        journal1.unlink()
    faults = {item["intent_id"]: item["fault"] for item in interrupted["batch"]}
    recorder1 = RecordingUninstaller(
        bundle, journal_path=journal1, faults=faults, label="interrupted-clean"
    )
    prod_seed = seed_inventories["release-prod"]
    prod_specs = {
        spec["dist_id"]: spec
        for spec in manifest["distributions"] if spec["env_id"] == "release-prod"
    }
    first_pass: list[dict[str, Any]] = []
    for item in interrupted["batch"]:
        spec = prod_specs[item["dist_id"]]
        fp = spec_fp(spec)
        dist = prod_seed.find_fp(fp)
        argv = build_uninstall_argv(
            env_specs["release-prod"]["python_executable"],
            canonical_name(spec["name"]),
        )
        request = UninstallRequest(
            action_id=item["intent_id"],
            sequence=item["sequence"],
            env_id="release-prod",
            python_executable=env_specs["release-prod"]["python_executable"],
            name=canonical_name(spec["name"]),
            target_fp=fp,
            identity=dist.identity_snapshot() if dist else {"spec": spec},
            argv=argv,
        )
        try:
            recorder1.uninstall(request)
            first_pass.append({"intent_id": item["intent_id"], "phase": "receipted"})
        except Exception as exc:  # ReceiptLostError models the lost receipt
            phase = getattr(exc, "phase", "unknown")
            first_pass.append({"intent_id": item["intent_id"], "phase": phase})

    pending = load_pending_intents(journal1)
    check("S1-JOURNAL-PENDING", "S1", "中断台账保留 3 条已发出无回执意图",
          [intent.intent_id for intent in pending] == ["INT-001", "INT-002", "INT-003"],
          f"pending={[i.intent_id for i in pending]}")
    phases = {entry["intent_id"]: entry["phase"] for entry in first_pass}
    check("S1-FAULT-PHASES", "S1",
          "故障脚本复现：INT-001/002 生效后失回执，INT-003 生效前失回执",
          phases == {"INT-001": "after_apply", "INT-002": "after_apply",
                     "INT-003": "before_apply"},
          json.dumps(phases, ensure_ascii=False))

    # ---- Concurrent approved reinstall of same name+version --------------
    event = manifest["concurrent_events"][0]
    approval3 = next(a for a in registry.approvals if a.approval_id == event["approval_id"])
    new_shared_spec = approval_to_spec(
        approval3, "release-prod", event["dist_id_after"], "concurrent-approved-reinstall"
    )
    materialize_dist_in_bundle(bundle, new_shared_spec)
    events_log = out_dir / "concurrent-events.jsonl"
    with events_log.open("w", encoding="utf-8") as handle:
        handle.write(json.dumps(event, ensure_ascii=False) + "\n")

    prod_after_swap = TreeInventory.scan(bundle.env("release-prod"))
    old_shared_fp = spec_fp(next(s for s in manifest["distributions"]
                                 if s["dist_id"] == "D-PROD-SHAREDKIT-OLD"))
    new_shared_fp = spec_fp(new_shared_spec)
    check("S2-SWAP-STATE", "S2",
          "并发进程后：旧 sharedkit 指纹消失、批准新指纹 b3 就位（同名同版本不同身份）",
          prod_after_swap.find_fp(old_shared_fp) is None
          and prod_after_swap.find_fp(new_shared_fp) is not None
          and old_shared_fp != new_shared_fp,
          f"old={old_shared_fp} new={new_shared_fp}")

    # ---- Recovery plan + three-way resolution -----------------------------
    prod_recovery_scan = TreeInventory.scan(bundle.env("release-prod"))
    plan = build_recovery_plan(
        prod_recovery_scan, lock, registry,
        pending_intents=pending,
        sync_command=manifest["post_recovery_sync"]["command"],
    )
    resolution_rows = []
    for resolution in plan.resolutions:
        resolution_rows.append(resolution.to_dict())
        expected = oracles["intent_resolution_after_recovery"][resolution.intent.intent_id]
        check(
            f"S1-RESOLVE-{resolution.intent.intent_id}", "S1",
            f"失回执三分支 {resolution.intent.intent_id} → {expected}",
            resolution.outcome == expected,
            f"actual={resolution.outcome}; reasons={'；'.join(resolution.reasons)}",
        )
    int2 = next(r for r in plan.resolutions if r.intent.intent_id == "INT-002")
    check("S2-INT002-APPROVAL-BINDING", "S2",
          "INT-002 新实例绑定批准 APR-PB2026-003，处置为保护",
          int2.approval is not None and int2.approval.approval_id == "APR-PB2026-003"
          and int2.decision == "protect_replaced",
          f"approval={int2.approval.approval_id if int2.approval else None}")

    recorder2 = RecordingUninstaller(
        bundle, journal_path=out_dir / "recovery-clean-journal.jsonl",
        label="identity-gated-recovery",
    )
    outcome = run_recovery(
        plan, prod_recovery_scan, recorder2, lock, registry,
        dry_run=False, rescan=lambda: TreeInventory.scan(bundle.env("release-prod")),
    )
    executed_names = outcome.executed_names if outcome else []
    expected_prod = oracles["prod_recovery_uninstall_names"]
    check("S1-RECOVERY-ACTION-ORDER", "S1",
          f"恢复执行顺序与对象 = {expected_prod}（先精确残留后全新扫描）",
          executed_names == expected_prod, f"executed={executed_names}")
    called_names = [call.name for call in recorder2.calls]
    forbidden = oracles["prod_must_never_uninstall_names"]
    violated = [name for name in called_names if name in forbidden]
    check("S2-NEVER-NAME-REPLAY-SWAP", "S2",
          "恢复卸载调用绝不触及批准/换来源同名包（含 sharedkit 新实例）",
          not violated and "sharedkit" not in called_names,
          f"calls={called_names}; violated={violated}")
    check("S1-RECORDER-ARGV-SHAPE", "S1",
          "每条记录命令与 pipenv clean 同形：<python> <pip入口> uninstall <name> -y",
          all(call.argv[-3:] == ["uninstall", call.name, "-y"]
              and call.argv[0] == env_specs["release-prod"]["python_executable"]
              and ("pip" in " ".join(call.argv[:3]) or call.argv[1].endswith("__pip-runner__.py"))
              for call in recorder2.calls),
          json.dumps([c.argv for c in recorder2.calls], ensure_ascii=False))

    actions_report: list[dict[str, Any]] = []
    record_by_action = {record.action_id: record for record in outcome.records}
    for action in plan.actions:
        row = action.to_dict()
        record = record_by_action.get(action.action_id)
        row["execution"] = record.to_dict() if record else {"status": "not-run"}
        actions_report.append(row)

    # ---- Post-recovery verification + approved sync -----------------------
    prod_post = TreeInventory.scan(bundle.env("release-prod"))
    check("S1-GONE-LEGACYUTIL", "S1", "INT-001 旧实例复查确认已消失",
          prod_post.by_name("legacyutil") == [])
    check("S1-GONE-ORPHANWIDGET", "S1", "中断后未发出的 orphanwidget 已在续跑中清除",
          prod_post.by_name("orphanwidget") == [])
    old_vuln_fp = spec_fp(next(s for s in manifest["distributions"]
                               if s["dist_id"] == "D-PROD-VULNCORE-OLD"))
    check("S1-GONE-VULNCORE-OLD", "S1", "INT-003 精确旧残留重卸后消失",
          prod_post.find_fp(old_vuln_fp) is None)
    check("S2-SHAREDKIT-NEW-STILL-APPROVED", "S2",
          "批准新 sharedkit 身份在恢复后原样存在且仍匹配批准",
          prod_post.find_fp(new_shared_fp) is not None
          and registry.match(prod_post.find_fp(new_shared_fp)) is not None)
    untouched = ["D-PROD-APPROVEDLIB", "D-PROD-PATCHGUARD", "D-PROD-DEVTOOL",
                 "D-PROD-SETUPTOOLS"]
    untouched_ok = True
    for dist_id in untouched:
        spec = prod_specs[dist_id]
        if prod_post.find_fp(spec_fp(spec)) is None:
            untouched_ok = False
    check("S1-APPROVED-ANCHORS-UNTOUCHED", "S1",
          "批准锚点与 BAD_PACKAGE(setuptools) 指纹全部未被触动", untouched_ok)

    sync_spec = manifest["post_recovery_sync"]["materialized_dist"]
    materialize_dist_in_bundle(bundle, sync_spec)
    prod_synced = TreeInventory.scan(bundle.env("release-prod"))
    sync_fp = spec_fp(sync_spec)
    sync_dist = prod_synced.find_fp(sync_fp)
    check("S1-SYNC-VULNCORE-121", "S1",
          "按 `pipenv sync --dev` 模拟补齐 vulncore==1.2.1 批准身份",
          sync_dist is not None and registry.match(sync_dist) is not None,
          f"fp={sync_fp}")
    final_plan = build_recovery_plan(prod_synced, lock, registry)
    check("S1-BASELINE-CONFORMANT", "S1",
          "最终生产环境：无动作、无同步缺口、全部锁条目为批准身份",
          final_plan.actions == [] and final_plan.sync_requirements == []
          and not final_plan.holds,
          f"actions={final_plan.action_names()}; sync={final_plan.sync_requirements}; "
          f"holds={[h.dist.canonical for h in final_plan.holds]}")
    for classification in final_plan.findings:
        row = classification.to_row()
        row["stage"] = "T2-恢复并sync后"
        row["dist_id"] = env_fp_to_dist_id.get(
            ("release-prod", classification.dist.fp), "?"
        )
        items.append(row)

    # ---- S3: target environment switch ------------------------------------
    staging_seed = seed_inventories["release-staging"]
    wrong_plan = build_recovery_plan(
        staging_seed, lock, registry, pending_intents=pending
    )
    check("S3-WRONG-ENV-BLOCK", "S3",
          "用生产台账在暂存解释器上恢复 → 三个意图全部 env_target_mismatch 且计划阻断",
          wrong_plan.blocked and len(wrong_plan.env_blocks) == 3,
          f"blocks={[r.intent.intent_id for r in wrong_plan.env_blocks]}")
    recorder3 = RecordingUninstaller(
        bundle, journal_path=out_dir / "staging-wrongtarget-journal.jsonl",
        label="wrong-target-attempt",
    )
    blocked_outcome = run_recovery(
        wrong_plan, staging_seed, recorder3, lock, registry
    )
    check("S3-BLOCK-ZERO-CALLS", "S3",
          "阻断时编排器不调用卸载器：错误目标环境卸载调用数为 0",
          blocked_outcome is None and recorder3.calls == []
          and manifest["oracles"]["wrong_target_blocked_calls"] == 0,
          f"calls={len(recorder3.calls)}")

    staging_plan = build_recovery_plan(staging_seed, lock, registry)
    expected_staging = oracles["staging_recovery_uninstall_names"]
    check("S3-STAGING-PLAN", "S3",
          f"显式切换到暂存环境后重新规划：{expected_staging}",
          staging_plan.action_names() == expected_staging,
          f"plan={staging_plan.action_names()}")
    recorder4 = RecordingUninstaller(
        bundle, journal_path=out_dir / "staging-recovery-journal.jsonl",
        label="staging-recovery",
    )
    staging_outcome = run_recovery(
        staging_plan, staging_seed, recorder4, lock, registry,
        dry_run=False, rescan=lambda: TreeInventory.scan(bundle.env("release-staging")),
    )
    staging_executed = staging_outcome.executed_names if staging_outcome else []
    check("S3-STAGING-EXECUTED", "S3",
          "暂存环境身份限定卸载实际执行且顺序正确",
          staging_executed == expected_staging, f"executed={staging_executed}")
    staging_python = env_specs["release-staging"]["python_executable"]
    check("S3-ARGV-SCOPED", "S3",
          "暂存卸载 argv 全部使用暂存解释器路径，绝不指向生产 prefix",
          all(call.argv[0] == staging_python for call in recorder4.calls)
          and all("/srv/staging/" in call.argv[0] for call in recorder4.calls),
          json.dumps([c.argv for c in recorder4.calls], ensure_ascii=False))
    staging_post = TreeInventory.scan(bundle.env("release-staging"))
    check("S3-STAGING-CLEAN", "S3",
          "暂存环境最终只剩批准锚点 stagekeeper",
          staging_post.names() == {"stagekeeper"}, f"names={sorted(staging_post.names())}")

    record_by_action_staging = {
        record.action_id: record for record in (staging_outcome.records if staging_outcome else [])
    }
    for action in staging_plan.actions:
        row = action.to_dict()
        record = record_by_action_staging.get(action.action_id)
        row["execution"] = record.to_dict() if record else {"status": "not-run"}
        actions_report.append(row)

    prod_isolation = TreeInventory.scan(bundle.env("release-prod"))
    check("S3-PROD-ISOLATED", "S3",
          "暂存卸载只影响暂存树：生产批准 sharedkit/vulncore-1.2.1 指纹仍在",
          prod_isolation.find_fp(new_shared_fp) is not None
          and prod_isolation.find_fp(sync_fp) is not None,
          "cross-environment mutation detected" if False else "isolated")

    # ---- Assemble report --------------------------------------------------
    scenario_order = ["S0", "S1", "S2", "S3"]
    scenario_titles = {
        "S0": "三依据建立与固定清单预言",
        "S1": "中断、失回执与三分支恢复",
        "S2": "同名同版本换来源保护闸门",
        "S3": "目标环境切换与隔离",
    }
    scenarios = []
    for sid in scenario_order:
        sc_checks = [check for check in checks if check["scenario"] == sid]
        scenarios.append({
            "id": sid, "title": scenario_titles[sid],
            "passed": all(check["passed"] for check in sc_checks),
            "checks": sc_checks,
        })

    ok = all(check["passed"] for check in checks)
    report = {
        "tool": "patch_recovery",
        "report_title": "补丁基线中断清理恢复演练报告",
        "generated_at": _now(),
        "manifest_id": manifest["manifest_id"],
        "baseline_id": manifest["baseline"]["baseline_id"],
        "ok": ok,
        "summary": {
            "checks_total": len(checks),
            "checks_passed": sum(1 for check in checks if check["passed"]),
            "prod_uninstalls": executed_names,
            "prod_protected": oracles["prod_must_never_uninstall_names"],
            "staging_uninstalls": staging_executed,
            "wrong_target_calls": len(recorder3.calls),
        },
        "bases": {
            "lock": {
                "path": lock.path,
                "sources": lock.sources,
                "approved": [
                    {
                        "name": canonical,
                        "versions": sorted(entries and {e.version for e in entries}),
                        "sections": sorted({e.section for e in entries}),
                        "hashes": sorted(lock.lock_hashes(canonical)),
                    }
                    for canonical, entries in sorted(lock.entries.items())
                ],
            },
            "approvals": [approval.to_dict() for approval in registry.approvals],
            "environments": [
                {
                    **env_specs[env_id],
                    "dist_count": len(seed_inventories[env_id].dists),
                }
                for env_id in env_specs
            ],
        },
        "items": items,
        "intent_resolutions": resolution_rows,
        "actions": actions_report,
        "scenarios": scenarios,
        "command_map": COMMAND_MAP,
        "recovery_steps": RECOVERY_STEPS,
        "reapproval_conditions": REAPPROVAL_CONDITIONS,
        "artifacts": {
            "work_root": str(root),
            "journals": [
                str(journal1),
                str(out_dir / "recovery-clean-journal.jsonl"),
                str(out_dir / "staging-wrongtarget-journal.jsonl"),
                str(out_dir / "staging-recovery-journal.jsonl"),
                str(events_log),
            ],
        },
    }

    json_path, md_path = write_report_files(report, out_dir)

    return DrillResult(
        ok=ok, checks=checks, report=report,
        json_path=json_path, md_path=md_path, work_root=str(root),
    )


def _now() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def main(argv: list[str] | None = None) -> int:
    result = run_drill()
    print(f"[drill] manifest={result.report['manifest_id']}")
    for scenario in result.report["scenarios"]:
        passed = sum(1 for c in scenario["checks"] if c["passed"])
        total = len(scenario["checks"])
        print(f"[drill] {scenario['id']} {scenario['title']}: {passed}/{total} passed "
              f"-> {'OK' if scenario['passed'] else 'FAIL'}")
        for check in scenario["checks"]:
            if not check["passed"]:
                print(f"  FAIL {check['id']} {check['name']} :: {check['detail']}")
    print(f"[drill] report JSON: {result.json_path}")
    print(f"[drill] report MD:   {result.md_path}")
    print(f"[drill] fixture root: {result.work_root}")
    print("[drill] RESULT:", "PASS" if result.ok else "FAIL")
    return 0 if result.ok else 1


if __name__ == "__main__":
    sys.exit(main())
