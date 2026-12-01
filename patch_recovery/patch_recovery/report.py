"""JSON / Markdown report rendering for recovery drills and scans."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def short_hash(value: str | None, length: int = 10) -> str:
    if not value:
        return "-"
    return value[:length] + ("…" if len(value) > length else "")


def _identity_cell(row: dict[str, Any]) -> str:
    source = row.get("source") or {}
    version = row.get("observed_version") or row.get("version") or "?"
    source_id = source.get("source_id") or source.get("url") or "来源未知"
    digest = short_hash(source.get("sha256"), 12)
    return f"{version} @ `{source_id}` sha={digest}"


def render_markdown(report: dict[str, Any]) -> str:
    lines: list[str] = []
    add = lines.append

    add(f"# 补丁基线中断清理 · 恢复核对报告")
    add("")
    add(f"- 生成时间：{report.get('generated_at', '-')}")
    add(f"- 固定清单：`{report.get('manifest_id', '-')}`")
    add(f"- 补丁基线：`{report.get('baseline_id', '-')}`")
    add(f"- 工具：`patch_recovery`（身份优先的中断恢复核对）")
    summary = report.get("summary", {})
    ok = report.get("ok", False)
    add(
        f"- 演练总判定：**{'全部通过 ✅' if ok else '存在未通过项 ❌'}** "
        f"（检查 {summary.get('checks_passed', 0)}/{summary.get('checks_total', 0)}）"
    )
    add("")

    # ---- Scenario summary -------------------------------------------------
    add("## 1. 演练场景结论")
    add("")
    add("| 场景 | 结果 | 关键验证 |")
    add("| --- | --- | --- |")
    for scenario in report.get("scenarios", []):
        check_text = "；".join(
            f"{'✓' if check['passed'] else '✗'} {check['name']}"
            for check in scenario.get("checks", [])
        )
        add(
            f"| {scenario['id']} {scenario['title']} | "
            f"{'通过' if scenario.get('passed') else '失败'} | {check_text} |"
        )
    add("")
    if summary.get("prod_uninstalls") is not None:
        add(
            f"- 生产环境恢复实际发出的卸载（记录型卸载器）："
            f"`{', '.join(summary.get('prod_uninstalls') or []) or '无'}`"
        )
        add(
            f"- 生产环境受保护未卸载："
            f"`{', '.join(summary.get('prod_protected') or []) or '无'}`"
        )
        add(
            f"- 暂存环境切换后卸载："
            f"`{', '.join(summary.get('staging_uninstalls') or []) or '无'}`"
        )
        add(f"- 错误目标环境阻断时卸载调用数：`{summary.get('wrong_target_calls', 0)}`")
    add("")

    # ---- Three evidence bases --------------------------------------------
    add("## 2. 三条核对依据")
    add("")
    bases = report.get("bases", {})
    lock = bases.get("lock") or {}
    add("### 2.1 Pipfile.lock 批准依据")
    add("")
    add(f"- 锁文件：`{lock.get('path', '-')}`")
    sources = lock.get("sources") or {}
    if sources:
        add(f"- `_meta.sources`：" + "；".join(f"`{name}` → `{url}`" for name, url in sources.items()))
    approved = lock.get("approved") or []
    if approved:
        add("- 批准版本（按 section）：")
        for item in approved:
            add(
                f"  - `{item['name']}` {item['versions']} "
                f"（sections: {', '.join(item.get('sections', []))}；"
                f"锁哈希 {', '.join(short_hash(h, 12) for h in item.get('hashes', [])) or '无'}）"
            )
    approvals = bases.get("approvals") or []
    if approvals:
        add(f"- 来源批准注册表：{len(approvals)} 条绑定（名称+版本+来源身份+制品哈希）")
        for approval in approvals:
            add(
                f"  - `{approval['approval_id']}` `{approval['name']}=={approval['version']}` "
                f"← `{approval['source_id']}` sha=`{short_hash(approval.get('sha256'), 12)}`"
            )
    add("")
    add("### 2.2 当前解释器 / 目标环境依据")
    add("")
    add("| 环境 | 角色 | 解释器 | prefix | Python | 分发数 |")
    add("| --- | --- | --- | --- | --- | --- |")
    for env in bases.get("environments", []):
        add(
            f"| `{env.get('env_id')}` | {env.get('label', '')} | "
            f"`{env.get('python_executable')}` | `{env.get('prefix')}` | "
            f"{env.get('python_version')} | {env.get('dist_count', '-')} |"
        )
    add("")
    add("### 2.3 实际分发来源依据")
    add("")
    add(
        "每个分发实例读取 `.dist-info/direct_url.json`（PEP 610）、`INSTALLER`、"
        "`RECORD` 与 `METADATA`，生成安装身份指纹；无来源证据的实例不允许按名称处置。"
    )
    add("")

    # ---- Item-by-item reconciliation -------------------------------------
    add("## 3. 逐项核对：安装身份、补丁缺口与判定")
    add("")
    add("| 对象（环境 / 规范化名） | 锁批准 | 当前安装身份（版本 @ 来源 / 哈希） | 判定 | 处置 | 补丁缺口与原因 |")
    add("| --- | --- | --- | --- | --- | --- |")
    for item in report.get("items", []):
        lock_entries = item.get("lock") or []
        lock_versions = item.get("lock_versions") or [
            entry.get("version") for entry in lock_entries if entry.get("version")
        ]
        lock_sections = item.get("lock_sections") or sorted(
            {entry.get("section") for entry in lock_entries if entry.get("section")}
        )
        lock_cell = ", ".join(lock_versions) if lock_versions else "不在锁中"
        if lock_sections:
            lock_cell += f" [{', '.join(lock_sections)}]"
        identity = _identity_cell(item)
        reasons = "；".join(item.get("reasons") or [])
        gap = "；".join(item.get("patch_gap") or [])
        detail = (gap + ("；" if gap and reasons else "") + reasons)[:240]
        add(
            f"| `{item.get('env_id')}` / `{item.get('canonical_name')}` "
            f"（{item.get('stage', '-')}） | {lock_cell} | {identity} | "
            f"`{item.get('verdict')}` | `{item.get('decision')}` | {detail} |"
        )
    add("")

    # ---- Lost receipt ledger ---------------------------------------------
    resolutions = report.get("intent_resolutions") or []
    if resolutions:
        add("## 4. 失回执卸载的三分支判定")
        add("")
        add("| 台账意图 | 目标身份指纹 | 复查结果 | 判定 | 处置 | 依据 |")
        add("| --- | --- | --- | --- | --- | --- |")
        for res in resolutions:
            add(
                f"| `{res['intent_id']}` `{res['name']}` | `{short_hash(res.get('target_fp'), 16)}` | "
                f"当前 `{short_hash(res.get('current_fp'), 16) or '不存在'}`"
                f"{' / 批准 ' + res['approval_id'] if res.get('approval_id') else ''} | "
                f"`{res['outcome']}` | `{res['decision']}` | "
                f"{'；'.join(res.get('reasons') or [])[:220]} |"
            )
        add("")
        add("分支口径：`old_instance_gone`=旧实例确已消失（闭环）；"
            "`replaced_by_approved`=同名同版本新实例来自批准来源（保护，禁止再卸）；"
            "`old_identity_residual`=精确旧身份仍在（可身份限定重卸并复查）；"
            "`residual_other_identity`/`env_target_mismatch`=不明残留或环境错配（冻结/阻断）。")
        add("")

    # ---- Commands actually recorded --------------------------------------
    actions = report.get("actions") or []
    if actions:
        add("## 5. 记录型卸载器的真实命令对照与执行记录")
        add("")
        add("| 动作 | 类型 | 对象 / 指纹 | 真实 argv（与 pipenv clean 同形） | 记录状态 |")
        add("| --- | --- | --- | --- | --- |")
        for action in actions:
            execution = action.get("execution") or {}
            status = execution.get("status", action.get("status", "planned"))
            argv = " ".join(action.get("argv") or [])
            add(
                f"| `{action.get('action_id')}` | {action.get('kind')} | "
                f"`{action.get('name')}` `{short_hash(action.get('target_fp'), 16)}` | "
                f"`{argv}` | `{status}` |"
            )
        add("")

    # ---- Real command map -------------------------------------------------
    command_map = report.get("command_map") or []
    if command_map:
        add("## 6. 真实命令与仓库调用边界对照")
        add("")
        add("| 核对/处置目的 | 真实命令或入口 | 代码依据 |")
        add("| --- | --- | --- |")
        for entry in command_map:
            add(
                f"| {entry['purpose']} | `{entry['command']}` | {entry['anchor']} |"
            )
        add("")

    # ---- Recovery & re-approval ------------------------------------------
    steps = report.get("recovery_steps") or []
    if steps:
        add("## 7. 安全恢复规程（本次演练验证的顺序）")
        add("")
        for index, step in enumerate(steps, 1):
            add(f"{index}. {step}")
        add("")
    conditions = report.get("reapproval_conditions") or []
    if conditions:
        add("## 8. 必须重新批准 / 人工确认的条件")
        add("")
        add("| 触发条件 | 系统判定 | 恢复动作 |")
        add("| --- | --- | --- |")
        for condition in conditions:
            add(
                f"| {condition['condition']} | `{condition['verdict']}` | "
                f"{condition['action']}"
            )
        add("")

    add("---")
    add("本报告由 `patch_recovery` 工具基于固定清单与记录型卸载器演练生成；"
        "所有夹具分发均位于临时本地树，未访问网络、未触碰真实发布环境。")
    return "\n".join(lines) + "\n"


def write_report_files(report: dict[str, Any], output_dir: str | Path) -> tuple[Path, Path]:
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    json_path = out / "recovery-report.json"
    md_path = out / "recovery-report.md"
    json_path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2, default=str) + "\n",
        encoding="utf-8",
    )
    md_path.write_text(render_markdown(report), encoding="utf-8")
    return json_path, md_path
