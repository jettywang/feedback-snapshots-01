"""值班人可读的文本报告渲染；机器消费统一用 ``--json``。"""

from __future__ import annotations

import json
from typing import Any

from .model import Decision
from .inspect import InspectionReport

VERDICT_TITLE = {
    "READY_TO_SWITCH": "可以切换：无活跃旧锁，权限待收窄",
    "SWITCH_COMPLETED": "切换完成：权限已收窄并读回验证",
    "ALREADY_TARGET": "已是目标权限：无需变更",
    "WAIT_HOLDERS": "等待中：旧锁尚未归还",
    "GRACE_EXPIRED": "兼容窗口已截止：仍有旧锁",
    "BLOCKED_CONFIG": "检查阻断：配置或目录问题",
    "BLOCKED_PRIVILEGE": "预检阻断：当前身份无权设置目标属主",
    "PERMISSION_FAILED": "设置权限失败：检查点已保存，可同检查续跑",
}


def render_human(
    command: str,
    report: InspectionReport,
    decision: Decision,
    *,
    state: dict[str, Any] | None = None,
    result: dict[str, Any] | None = None,
    plan: list[dict[str, Any]] | None = None,
) -> str:
    lines: list[str] = []
    lines.append("=" * 72)
    lines.append(f"文件锁目录权限收窄 · {command} · {report.generated_at}")
    lines.append("=" * 72)
    lines.append(f"锁目录      : {report.lock_dir}")
    account = report.service_account
    group = report.service_group
    lines.append(
        f"目标账号    : {account.name if account else '?'} "
        f"(uid={account.uid if account else '?'})"
        f" / 目标组 {group.name if group else '?'} (gid={group.gid if group else '?'})"
        f"  模式 目录 {report.target_dir_mode_octal} / 标记 {report.target_file_mode_octal}"
    )
    current = report.current_principal
    lines.append(f"当前身份    : {current.name} (euid={current.uid}, egid={current.gid}, 组={current.reason})")

    lines.append("")
    lines.append("【实际读回：目录与标记文件所有权 / 权限 / 持有状态】")
    d = report.lock_dir_fact
    if d.exists:
        lines.append(
            f"  [目录] {d.mode_string} {d.mode_octal}  {d.owner}:{d.group} "
            f"(uid={d.uid}, gid={d.gid})"
        )
        if d.listing:
            lines.append(f"         ls: {d.listing}")
    else:
        lines.append(f"  [目录] 不存在：{d.path}（{d.error}）")
    if d.acl_text:
        lines.append(f"         ACL:\n{_indent(d.acl_text, '         ')}")

    if report.markers:
        for marker in report.markers:
            f = marker.fact
            hold = {"held": "旧锁持有中", "free": "无持有", "unknown": "状态未知"}[marker.hold_state]
            pids = f" PID={','.join(map(str, marker.holder_pids))}" if marker.holder_pids else ""
            lines.append(
                f"  [标记] {marker.name}  {f.mode_string} {f.mode_octal}  {f.owner}:{f.group} "
                f"(uid={f.uid}, gid={f.gid})  持有={hold}{pids}"
            )
            if f.listing:
                lines.append(f"         ls: {f.listing}")
            if marker.probe_error:
                lines.append(f"         探测错误: {marker.probe_error}")
    else:
        lines.append("  [标记] 未发现匹配的锁/标记文件")

    lines.append("")
    lines.append("【影响清单（预检只列出影响，不做修改）】")
    for index, item in enumerate(report.impact, 1):
        lines.append(f"  {index}. {item}")
    for note in report.notes:
        lines.append(f"  · 备注: {note}")

    if plan:
        lines.append("")
        lines.append("【执行计划（按读回差异幂等调和）】")
        for item in plan:
            actions = []
            if item.get("needs_chown"):
                actions.append(f"chown -> {item['target_uid']}:{item['target_gid']}")
            if item.get("needs_chmod"):
                actions.append(f"chmod -> {format(item['target_mode'], '04o')}")
            lines.append(f"  - {item['kind']} {item['path']}: {'；'.join(actions) or '已符合，跳过'}")

    lines.append("")
    lines.append("【切换时间判断】")
    lines.append(f"  结论: {decision.verdict} — {VERDICT_TITLE.get(decision.verdict, decision.verdict)}")
    for reason in decision.reasons:
        lines.append(f"  · {reason}")
    grace = decision.grace
    if grace:
        scope = "预测（若现在开始）" if grace.forecast else f"检查点 {grace.started_at} 起算"
        remaining = f"，剩余 {grace.remaining_seconds:.0f}s" if grace.remaining_seconds is not None else ""
        lines.append(
            f"  · 兼容历史持有者窗口: {grace.grace_seconds}s（{scope}；截止 {grace.deadline}{remaining}）"
        )
    lines.append(f"  · 何时能完成: {decision.completion_hint}")
    lines.append(f"  · 下一步: {decision.next_action}")

    if state:
        lines.append("")
        lines.append("【迁移检查点】")
        lines.append(f"  run_id={state.get('run_id')}  stage={state.get('stage')}  state={state.get('state_path')}")
        lines.append(f"  started_at={state.get('started_at')}  updated_at={state.get('updated_at')}  completed_at={state.get('completed_at')}")
        attempts = state.get("attempts", [])
        lines.append(f"  历史尝试 {len(attempts)} 次")
        last_error = state.get("last_error")
        if last_error:
            lines.append(f"  最近错误: {last_error.get('error_type')}: {last_error.get('error')} (errno={last_error.get('errno')})")

    if result and result.get("targets"):
        lines.append("")
        lines.append("【权限设置读回明细】")
        for target in result["targets"]:
            status = "OK" if target.get("ok") else "FAIL"
            lines.append(
                f"  [{status}] {target.get('kind')} {target['path']}  动作={','.join(target.get('actions', [])) or '无'}"
            )
            if target.get("before"):
                lines.append(f"       before: {target['before']}")
            if target.get("after"):
                lines.append(f"       after : {target['after']} verified={target.get('verified')}")
            if target.get("error"):
                lines.append(f"       error : {target['error']}")
            if target.get("readback"):
                lines.append(f"       报错后读回: {target['readback']}")

    lines.append("")
    lines.append(f"退出码: {decision.exit_code}（0=可切换/已完成，2=等待旧锁/窗口，3=阻断/权限错误，4=工具错误）")
    lines.append("=" * 72)
    return "\n".join(lines)


def render_json(envelope: dict[str, Any]) -> str:
    return json.dumps(envelope, ensure_ascii=False, indent=2, default=str)


def _indent(text: str, prefix: str) -> str:
    return "\n".join(prefix + line for line in text.splitlines())
