"""预检结论、切换时间判断与可续跑的权限收窄执行。

预检、``migrate`` 续跑、``status`` 共用 :func:`inspect_directory` 同一套检查；
执行时按读回的当前属主/模式做幂等调和，每个路径改动后立即重新 stat 验证。
"""

from __future__ import annotations

import datetime as dt
import errno
import os
import stat
import time
from typing import Any, Callable

from . import (
    EXIT_BLOCKED,
    EXIT_OK,
    EXIT_WAIT,
    VERDICT_ALREADY,
    VERDICT_BLOCKED_CONFIG,
    VERDICT_BLOCKED_PRIVILEGE,
    VERDICT_COMPLETED,
    VERDICT_GRACE_EXPIRED,
    VERDICT_PERMISSION_FAILED,
    VERDICT_READY,
    VERDICT_WAIT,
)
from .config import MigrationConfig
from .inspect import InspectionReport, inspect_directory
from .model import Decision, GraceInfo, TargetPlan, now, now_iso, parse_iso, to_jsonable
from .state import (
    STAGE_APPLYING,
    STAGE_COMPLETED,
    STAGE_FAILED,
    STAGE_FAILED_PERMISSION,
    STAGE_WAITING,
    RunState,
    load_state,
    new_state,
    save_state,
)


def build_grace(config: MigrationConfig, state: RunState | None, moment=None) -> GraceInfo:
    moment = moment or now()
    if state is not None and state.started_at:
        started = parse_iso(state.started_at)
        seconds = int(config.grace_seconds)
        deadline = (started + dt.timedelta(seconds=seconds)) if started else None
        remaining = (deadline - moment).total_seconds() if deadline else None
        return GraceInfo(
            grace_seconds=seconds,
            started_at=state.started_at,
            deadline=deadline.isoformat(timespec="seconds") if deadline else None,
            remaining_seconds=round(remaining, 1) if remaining is not None else None,
            expired=bool(remaining is not None and remaining <= 0),
            forecast=False,
        )
    deadline = moment + dt.timedelta(seconds=int(config.grace_seconds))
    return GraceInfo(
        grace_seconds=int(config.grace_seconds),
        started_at=None,
        deadline=deadline.isoformat(timespec="seconds"),
        remaining_seconds=float(config.grace_seconds),
        expired=False,
        forecast=True,
    )


def readback_all_match(report: InspectionReport, config: MigrationConfig) -> bool:
    return bool(report.readback_summary()) and all(row["matches_target"] for row in report.readback_summary())


def evaluate(
    report: InspectionReport,
    config: MigrationConfig,
    state: RunState | None = None,
    moment=None,
) -> Decision:
    """根据最新读回事实 + 检查点 + 兼容窗口给出统一结论。"""
    moment = moment or now()
    grace = build_grace(config, state, moment)
    target_label = report.service_account.name if report.service_account else config.service_account
    group_label = report.service_group.name if report.service_group else "?"

    # 1) 硬性配置问题：目录缺失 / 账号或组无法解析。
    if not report.lock_dir_fact.exists or report.lock_dir_fact.kind != "dir":
        return Decision(
            verdict=VERDICT_BLOCKED_CONFIG,
            exit_code=EXIT_BLOCKED,
            can_apply=False,
            reasons=[f"锁目录不存在或不是目录：{report.lock_dir}"],
            next_action="先创建锁目录并放入标记文件，或用 --lock-dir 指向实际目录后重跑预检。",
            completion_hint="目录就绪后即可重新预检。",
            grace=grace,
        )
    if not report.service_account or not report.service_account.exists:
        return Decision(
            verdict=VERDICT_BLOCKED_CONFIG,
            exit_code=EXIT_BLOCKED,
            can_apply=False,
            reasons=[f"目标服务账号无法解析：{config.service_account!r}（{report.service_account.reason if report.service_account else ''}）"],
            next_action="在系统中创建该服务账号（或改用本机已存在账号演练）后重跑。",
            completion_hint="账号可解析后检查方可继续。",
            grace=grace,
        )
    if config.service_group and (not report.service_group or not report.service_group.exists):
        return Decision(
            verdict=VERDICT_BLOCKED_CONFIG,
            exit_code=EXIT_BLOCKED,
            can_apply=False,
            reasons=[f"目标组无法解析：{config.service_group!r}"],
            next_action="修正 --service-group / 配置文件中的组名，或省略该参数使用账号主组。",
            completion_hint="组可解析后检查方可继续。",
            grace=grace,
        )

    priv_problems: list[str] = []
    cap = report.capability
    if not cap.get("chown_owner_possible"):
        priv_problems.append(
            f"当前 euid={report.current_principal.uid} 无权 chown 属主到 {target_label}(uid={report.service_account.uid})"
        )
    if not cap.get("chown_group_possible"):
        priv_problems.append(
            f"当前进程无权 chown 属组到 {group_label}(gid={report.service_group.gid if report.service_group else '?'})"
        )

    readback_ok = readback_all_match(report, config)
    held_names = list(report.held_markers)
    pid_text = ", ".join(map(str, report.holder_pids)) or "PID 未归因"

    # 2) 上次权限设置失败且读回仍未达标：维护者据此决定修复后续跑。
    if state is not None and state.stage == STAGE_FAILED_PERMISSION and not readback_ok:
        last = state.last_error or {}
        reasons = [
            f"上一次设置权限失败：{last.get('error_type', 'Error')}: {last.get('error', '')}",
            f"读回：目录 {report.lock_dir_fact.mode_octal} {report.lock_dir_fact.owner}:{report.lock_dir_fact.group}；"
            f"活跃旧锁 {len(held_names)} 个。",
        ]
        reasons.extend(priv_problems)
        return Decision(
            verdict=VERDICT_PERMISSION_FAILED,
            exit_code=EXIT_BLOCKED,
            can_apply=False,
            reasons=reasons,
            next_action=(
                "按错误原因处理（生产以 root/具备 chown 权限的身份运行，或把 --service-account 改成"
                "当前可设的账号），然后用同一条 --state-path 重跑 migrate；程序会重新检查并按读回继续。"
            ),
            completion_hint="修复权限身份后重跑，已达标路径自动跳过，通常秒级完成。",
            grace=grace,
        )

    # 3) 仍有历史持有者：兼容窗口内等待，窗口外默认拦截。
    if held_names and not config.allow_active_holders:
        hold_reason = f"标记 {', '.join(held_names)} 仍被 filelock 探测为 held（{pid_text}）"
        if grace.expired:
            return Decision(
                verdict=VERDICT_GRACE_EXPIRED,
                exit_code=EXIT_WAIT,
                can_apply=False,
                reasons=[hold_reason, f"兼容窗口 {grace.grace_seconds}s 已于 {grace.deadline} 截止"],
                next_action=(
                    "先确认历史持有者是否卡死：可延长 --grace-seconds 后重跑 migrate --wait，"
                    "或在核实风险后加 --allow-active-holders 强制执行（不推荐）。"
                ),
                completion_hint="持有者释放锁并通过同一检查后，migrate 立即完成切换。",
                grace=grace,
            )
        remaining = f"剩余约 {grace.remaining_seconds:.0f}s" if grace.remaining_seconds is not None else ""
        deadline_text = f"窗口截止 {grace.deadline}" if grace.deadline else ""
        return Decision(
            verdict=VERDICT_WAIT,
            exit_code=EXIT_WAIT,
            can_apply=False,
            reasons=[hold_reason, f"兼容窗口 {grace.grace_seconds}s（{deadline_text}，{remaining}）"],
            next_action=(
                "等待历史持有者归还锁；可执行 `migrate --wait` 自动轮询并在释放后切换，"
                "或释放后重跑本命令/`status` 复检。"
            ),
            completion_hint="旧锁归还后重跑 migrate，权限收窄本身 1–2 秒完成；当前无法给出确定完成时刻，以窗口截止时间为最晚等待点。",
            grace=grace,
        )

    # 4) 读回已全部达标。
    if readback_ok:
        if state is not None and state.stage == STAGE_COMPLETED:
            return Decision(
                verdict=VERDICT_COMPLETED,
                exit_code=EXIT_OK,
                can_apply=True,
                reasons=["目录与全部标记的属主/属组/模式读回均符合目标，且无活跃锁。"],
                next_action="切换已完成；值班记录可归档本报告与状态文件。",
                completion_hint="无需进一步操作。",
                grace=grace,
            )
        return Decision(
            verdict=VERDICT_ALREADY,
            exit_code=EXIT_OK,
            can_apply=True,
            reasons=["读回的属主/属组/模式均已符合目标，且无活跃锁。"],
            next_action="无需变更；可运行 status 留存读回证据。",
            completion_hint="切换在权限层面已经生效。",
            grace=grace,
        )

    # 5) 无锁但权限未达标：预检若发现身份不足，明确列为拦截项；
    #    migrate 不在这里硬拦——真实系统调用会产生可记录的权限错误并支持续跑。
    if priv_problems:
        return Decision(
            verdict=VERDICT_BLOCKED_PRIVILEGE,
            exit_code=EXIT_BLOCKED,
            can_apply=False,
            reasons=priv_problems + [f"读回权限尚未达到目标 {report.target_dir_mode_octal}/"
                                    f"{report.target_file_mode_octal}。"],
            next_action="以 root 运行 migrate，或在本地演练中把 --service-account/--service-group 设为当前账号与所属组。",
            completion_hint="具备权限后重跑即可；执行期若仍报错，会写入检查点并可同检查续跑。",
            grace=grace,
        )

    return Decision(
        verdict=VERDICT_READY,
        exit_code=EXIT_OK,
        can_apply=True,
        reasons=["无活跃旧锁，目标账号可解析，当前身份具备权限，读回权限尚未达标。"],
        next_action="执行 `migrate` 完成收窄（演练可先加 --dry-run 查看计划）。",
        completion_hint="现在执行可在数秒内完成切换。",
        grace=grace,
    )


def build_plan(report: InspectionReport, config: MigrationConfig) -> list[TargetPlan]:
    target_uid = report.service_account.uid if report.service_account and report.service_account.exists else None
    target_gid = report.service_group.gid if report.service_group else (
        report.service_account.gid if report.service_account else None
    )
    if target_uid is None or target_gid is None:
        return []

    plans: list[TargetPlan] = []
    dir_fact = report.lock_dir_fact
    dir_mode = int(dir_fact.mode_octal, 8) if dir_fact.mode_octal else None
    plans.append(
        TargetPlan(
            path=report.lock_dir,
            kind="dir",
            current_uid=dir_fact.uid,
            current_gid=dir_fact.gid,
            current_mode=dir_mode,
            target_uid=target_uid,
            target_gid=target_gid,
            target_mode=config.dir_mode,
            needs_chown=(dir_fact.uid != target_uid or dir_fact.gid != target_gid),
            needs_chmod=(dir_mode != config.dir_mode),
        )
    )
    for marker in report.markers:
        fact = marker.fact
        mode = int(fact.mode_octal, 8) if fact.mode_octal else None
        plans.append(
            TargetPlan(
                path=marker.path,
                kind="marker",
                current_uid=fact.uid,
                current_gid=fact.gid,
                current_mode=mode,
                target_uid=target_uid,
                target_gid=target_gid,
                target_mode=config.file_mode,
                needs_chown=(fact.uid != target_uid or fact.gid != target_gid),
                needs_chmod=(mode != config.file_mode),
            )
        )
    return plans


def _stat_brief(st: os.stat_result) -> dict[str, Any]:
    return {
        "uid": st.st_uid,
        "gid": st.st_gid,
        "mode_octal": format(stat.S_IMODE(st.st_mode), "04o"),
    }


def apply_plan(config: MigrationConfig, report: InspectionReport) -> dict[str, Any]:
    """按计划逐路径调和权限，返回每条路径的动作与读回验证。"""
    targets = build_plan(report, config)
    records: list[dict[str, Any]] = []
    applied: list[dict[str, Any]] = []
    fault_armed = config.inject_fault == "perm-error"

    for plan in targets:
        record: dict[str, Any] = {
            "path": plan.path,
            "kind": plan.kind,
            "planned": {
                "target_uid": plan.target_uid,
                "target_gid": plan.target_gid,
                "target_mode_octal": format(plan.target_mode, "04o"),
                "needs_chown": plan.needs_chown,
                "needs_chmod": plan.needs_chmod,
            },
            "actions": [],
            "ok": False,
        }
        try:
            before = os.stat(plan.path)
            record["before"] = _stat_brief(before)

            if plan.needs_chown:
                if fault_armed:
                    raise PermissionError(errno.EPERM, "演练注入：模拟设置属主/属组失败", plan.path)
                os.chown(plan.path, plan.target_uid, plan.target_gid)
                record["actions"].append(f"chown {plan.target_uid}:{plan.target_gid}")

            if plan.needs_chmod:
                if fault_armed:
                    raise PermissionError(errno.EPERM, "演练注入：模拟 chmod 失败", plan.path)
                os.chmod(plan.path, plan.target_mode)
                record["actions"].append(f"chmod {format(plan.target_mode, '04o')}")

            after = os.stat(plan.path)
            record["after"] = _stat_brief(after)
            record["verified"] = (
                after.st_uid == plan.target_uid
                and after.st_gid == plan.target_gid
                and stat.S_IMODE(after.st_mode) == plan.target_mode
            )
            record["ok"] = bool(record["verified"])
            records.append(record)
            if record["actions"]:
                applied.append(record)
        except OSError as exc:
            record["ok"] = False
            record["error_type"] = type(exc).__name__
            record["error"] = f"{type(exc).__name__}: {exc}"
            record["errno"] = exc.errno
            try:
                record["readback"] = _stat_brief(os.stat(plan.path))
            except OSError:
                pass
            records.append(record)
            return {
                "ok": False,
                "error": {
                    "error_type": type(exc).__name__,
                    "error": str(exc),
                    "errno": exc.errno,
                    "path": plan.path,
                },
                "targets": records,
                "applied_records": applied,
            }

    return {"ok": True, "error": None, "targets": records, "applied_records": applied}


def get_or_create_state(config: MigrationConfig) -> RunState:
    path = config.resolved_state_path()
    state = load_state(path)
    if state is None:
        state = new_state(path, config.to_dict(), config.grace_seconds, str(config.lock_dir))
        save_state(state)
    state.config = config.to_dict()
    state.grace_seconds = int(config.grace_seconds)
    return state


def run_preflight(config: MigrationConfig) -> tuple[InspectionReport, Decision]:
    report = inspect_directory(config)
    decision = evaluate(report, config, None)
    return report, decision


def run_status(config: MigrationConfig) -> tuple[InspectionReport, Decision, RunState | None]:
    state = None
    state_path = config.resolved_state_path()
    if state_path.exists():
        state = load_state(state_path)
    report = inspect_directory(config)
    decision = evaluate(report, config, state)
    return report, decision, state


def _wait_until_ready(
    config: MigrationConfig,
    state: RunState,
    on_poll: Callable[[InspectionReport, Decision], None] | None = None,
) -> tuple[InspectionReport, Decision]:
    while True:
        report = inspect_directory(config)
        decision = evaluate(report, config, state)
        if on_poll is not None:
            on_poll(report, decision)
        if decision.verdict not in (VERDICT_WAIT, VERDICT_GRACE_EXPIRED):
            return report, decision
        if decision.grace is not None and decision.grace.expired:
            return report, decision
        time.sleep(max(0.05, float(config.poll_interval)))


def run_migrate(
    config: MigrationConfig,
    *,
    wait: bool = False,
    dry_run: bool = False,
    on_poll: Callable[[InspectionReport, Decision], None] | None = None,
) -> dict[str, Any]:
    """执行迁移；返回可直接 JSON 化的结果信封数据。"""
    state_path = config.resolved_state_path()
    report = inspect_directory(config)

    if dry_run:
        decision = evaluate(report, config, None)
        plan = to_jsonable(build_plan(report, config))
        return {
            "command": "migrate",
            "dry_run": True,
            "state_path": str(state_path),
            "report": to_jsonable(report),
            "decision": to_jsonable(decision),
            "plan": plan,
            "result": {"completed": False, "dry_run": True, "targets": plan},
        }

    state = get_or_create_state(config)
    decision = evaluate(report, config, state)
    plan = to_jsonable(build_plan(report, config))

    # 等待旧锁释放（--wait）；非 wait 模式下遇到持有即落检查点并返回。
    if decision.verdict in (VERDICT_WAIT, VERDICT_GRACE_EXPIRED):
        if wait:
            report, decision = _wait_until_ready(config, state, on_poll)
        if decision.verdict in (VERDICT_WAIT, VERDICT_GRACE_EXPIRED):
            state.stage = STAGE_WAITING
            state.add_attempt(
                {
                    "command": "migrate --wait" if wait else "migrate",
                    "ok": False,
                    "stage": STAGE_WAITING,
                    "verdict": decision.verdict,
                    "reasons": decision.reasons,
                }
            )
            save_state(state)
            return {
                "command": "migrate",
                "dry_run": False,
                "state_path": str(state_path),
                "report": to_jsonable(report),
                "decision": to_jsonable(decision),
                "plan": plan,
                "state": state.to_dict(),
                "result": {"completed": False, "waiting": True, "verdict": decision.verdict},
            }

    if decision.verdict == VERDICT_BLOCKED_CONFIG:
        state.stage = STAGE_FAILED
        state.last_error = {"error_type": "ConfigError", "error": "; ".join(decision.reasons)}
        state.add_attempt(
            {"command": "migrate", "ok": False, "stage": STAGE_FAILED, "error": state.last_error["error"]}
        )
        save_state(state)
        return {
            "command": "migrate",
            "dry_run": False,
            "state_path": str(state_path),
            "report": to_jsonable(report),
            "decision": to_jsonable(decision),
            "plan": plan,
            "state": state.to_dict(),
            "result": {"completed": False, "blocked": True},
        }

    # 进入权限设置阶段。BLOCKED_PRIVILEGE 不在这里硬拦：让真实系统调用报错，
    # 这样演练/生产都能留下真实的“设置权限报错 + 读回”记录并支持续跑。
    state.stage = STAGE_APPLYING
    state.updated_at = now_iso()
    save_state(state)

    outcome = apply_plan(config, report)

    if not outcome["ok"]:
        state.stage = STAGE_FAILED_PERMISSION
        state.last_error = outcome["error"]
        state.add_attempt(
            {
                "command": "migrate",
                "ok": False,
                "stage": STAGE_FAILED_PERMISSION,
                "error": outcome["error"],
                "targets": outcome["targets"],
            }
        )
        save_state(state)
        report_after = inspect_directory(config)
        decision_after = evaluate(report_after, config, state)
        return {
            "command": "migrate",
            "dry_run": False,
            "state_path": str(state_path),
            "report": to_jsonable(report_after),
            "decision": to_jsonable(decision_after),
            "plan": plan,
            "state": state.to_dict(),
            "result": {"completed": False, "permission_error": outcome["error"], "targets": outcome["targets"]},
        }

    state.applied.extend(outcome["applied_records"])
    state.stage = STAGE_COMPLETED
    state.completed_at = now_iso()
    state.last_error = None
    state.add_attempt(
        {
            "command": "migrate",
            "ok": True,
            "stage": STAGE_COMPLETED,
            "targets": outcome["targets"],
        }
    )
    save_state(state)

    final_report = inspect_directory(config)
    final_decision = evaluate(final_report, config, state)
    if readback_all_match(final_report, config) and not final_report.held_markers:
        final_decision.verdict = VERDICT_COMPLETED
        final_decision.exit_code = EXIT_OK
        final_decision.can_apply = True
        final_decision.reasons = ["全部目标路径读回属主/属组/模式一致，且无活跃旧锁。"]
        final_decision.next_action = "切换完成；可用 status 或验收记录归档读回证据。"

    return {
        "command": "migrate",
        "dry_run": False,
        "state_path": str(state_path),
        "report": to_jsonable(final_report),
        "decision": to_jsonable(final_decision),
        "plan": plan,
        "state": state.to_dict(),
        "result": {"completed": True, "targets": outcome["targets"], "applied": outcome["applied_records"]},
    }
