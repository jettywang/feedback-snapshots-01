"""Terminal and Markdown rendering for gate runs, rechecks and the dashboard.

All output is plain text (no third-party rendering dependencies) so the demo
transcript stays readable in CI logs and in the sandboxed terminal review.
"""

from __future__ import annotations

import unicodedata
from pathlib import Path
from typing import Any, Iterable

from release_gate.model import ACTION_ZH, VERDICT_ZH, GateRunResult, RecheckRecord


RULE = "=" * 92
THIN = "-" * 92


def display_width(text: str) -> int:
    width = 0
    for char in str(text):
        width += 2 if unicodedata.east_asian_width(char) in ("W", "F") else 1
    return width


def pad(text: Any, width: int) -> str:
    text = str(text)
    gap = width - display_width(text)
    return text + " " * max(0, gap)


def render_table(headers: list[str], rows: list[list[Any]]) -> str:
    widths = [display_width(header) for header in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], display_width(str(cell)))
    line = " | ".join(pad(header, widths[index]) for index, header in enumerate(headers))
    separator = "-+-".join("-" * width for width in widths)
    body = [" | ".join(pad(cell, widths[index]) for index, cell in enumerate(row)) for row in rows]
    return "\n".join([line, separator, *body])


def verdict_tag(result: GateRunResult) -> str:
    return f"[TAG={result.verdict}] {VERDICT_ZH.get(result.verdict, result.verdict)}"


def action_line(result: GateRunResult) -> str:
    return f"值班动作 → 【{ACTION_ZH.get(result.action, result.action)}】"


def gate_block_lines(result: GateRunResult, *, index: str | None = None) -> list[str]:
    prefix = f"▶ {index} " if index else "▶ "
    lines = [
        THIN,
        f"{prefix}项目 {result.project_id}（{result.project_name}）  决策号 {result.decision_id}",
        f"  声明: {result.declaration}",
        f"  词表: {result.vocab_id}@{result.vocab_version}  指纹 {result.vocab_fingerprint[:25]}…"
        f"  政策 {result.policy_version}",
    ]
    if result.parse_error:
        lines.append(f"  解析: 失败 → {result.parse_error}")
    else:
        lines.append(f"  解析(strict=True): 通过 → 规范式 {result.parsed_canonical!r}")
    if result.unknown_keys:
        lines.append(f"  未知词条: {', '.join(result.unknown_keys)}")
    for unit in result.units:
        role = "WITH组合" if unit.unit_kind == "with_combo" else "裸许可"
        state = "获准" if unit.authorized else "未获准"
        source = f"（依据 {unit.grant_source}）" if unit.grant_source else ""
        lines.append(f"  单元[{role}] {unit.canonical} → {state}{source}")
        if not unit.authorized and unit.reason:
            lines.append(f"      原因: {unit.reason}")
    lines.append(f"  判定: {verdict_tag(result)}")
    for reason in result.blocking_reasons:
        lines.append(f"  阻断依据: {reason}")
    lines.append(f"  {action_line(result)}")
    lines.append(f"  门禁结论: {'PASS 放行' if result.gate_passed else 'BLOCK 阻断发布'}")
    return lines


def print_gate_run(result: GateRunResult, *, index: str | None = None) -> None:
    print("\n".join(gate_block_lines(result, index=index)))


def recheck_block_lines(record: RecheckRecord) -> list[str]:
    lines = [
        THIN,
        f"▶ 复核 {record.ref_kind}: {record.ref_id}（项目 {record.project_id}）",
        f"  声明/范围: {record.declaration}",
        f"  机器状态: {record.status}  上一份结论: {record.prior_verdict or '-'} → "
        f"当前复核: {record.current_verdict or '-'}  结论变化: {'是' if record.changed else '否'}",
        f"  说明: {record.narrative}",
    ]
    if record.status == "OLD_APPROVAL_CONTINUES":
        lines.append("  >>> 旧批准当前可以继续（仅限其登记范围；条件：当前词表同键同角色且政策仍覆盖）")
    if record.status == "SCOPE_MISMATCH":
        lines.append("  >>> 旧批准不能用于该 WITH 组合；组合必须凭新的例外批准")
    return lines


def print_recheck(record: RecheckRecord) -> None:
    print("\n".join(recheck_block_lines(record)))


def dashboard_rows(report: Any) -> list[list[str]]:
    """Build the on-call board rows from a ScenarioReport."""
    rows: list[list[str]] = []

    def vocab_judgement(run: GateRunResult) -> str:
        if run.verdict == "MISSING_VOCABULARY":
            return f"缺词条 {','.join(run.unknown_keys)}"
        if run.parse_error:
            return "解析失败"
        return f"已识别（{run.vocab_id}@{run.vocab_version}）"

    def auth_judgement(run: GateRunResult) -> str:
        if run.verdict == "MISSING_VOCABULARY" or run.parse_error:
            return "未进入授权评估"
        if run.verdict == "AUTHORIZED":
            source = run.evidence[0] if run.evidence else "政策"
            return f"获准（{source.split(' 由 ')[-1] if ' 由 ' in source else source}）"
        if run.verdict == "COMBO_NOT_APPROVED":
            return "组合未获准"
        return VERDICT_ZH.get(run.verdict, run.verdict)

    round_name = {"r1": "第一轮(批准前)", "r2": "第二轮(批准后)", "taxonomy": "动作对照"}
    for run in report.runs:
        rows.append(
            [
                round_name.get(run.round_label, run.round_label),
                run.project_id,
                f"{run.vocab_id}@{run.vocab_version}",
                vocab_judgement(run),
                auth_judgement(run),
                "放行" if run.gate_passed else "阻断",
                ACTION_ZH.get(run.action, run.action).split("：")[0],
                run.verdict,
            ]
        )

    for record in report.rechecks:
        if record.ref_kind == "prior_decision":
            rows.append(
                [
                    "词表切换复核",
                    record.project_id,
                    str(record.details.get("vocab_version", "-")),
                    "当前版本复核",
                    VERDICT_ZH.get(record.current_verdict or "", record.current_verdict or ""),
                    "—",
                    "按复核结论处置",
                    record.status,
                ]
            )
        elif record.ref_kind == "old_approval":
            rows.append(
                [
                    "旧批准复核",
                    record.project_id,
                    str(record.details.get("vocab_version", "-")),
                    "同键同角色" if record.status == "OLD_APPROVAL_CONTINUES" else "身份漂移/失效",
                    "旧批准范围授权",
                    "可继续" if record.status == "OLD_APPROVAL_CONTINUES" else "不可直接继续",
                    "继续(限裸声明)" if record.status == "OLD_APPROVAL_CONTINUES" else "重新确认",
                    record.status,
                ]
            )
        elif record.ref_kind == "scope_check":
            rows.append(
                [
                    "旧批准×WITH范围",
                    record.project_id,
                    "v2 当前词表",
                    "组合可解析",
                    "范围不匹配" if record.status == "SCOPE_MISMATCH" else "范围匹配",
                    "不可覆盖" if record.status == "SCOPE_MISMATCH" else "可覆盖",
                    "凭新例外批准" if record.status == "SCOPE_MISMATCH" else "沿用旧批准",
                    record.status,
                ]
            )

    for probe in report.taxonomy:
        rows.append(
            [
                "动作分类对照",
                probe.project_id + ("(hard-deny)" if probe.decision_id.endswith("STOP") else ""),
                f"{probe.vocab_id}@{probe.vocab_version}",
                vocab_judgement(probe),
                auth_judgement(probe),
                "放行" if probe.gate_passed else "阻断",
                ACTION_ZH.get(probe.action, probe.action).split("：")[0],
                probe.verdict,
            ]
        )
    return rows


DASHBOARD_HEADERS = ["阶段", "项目门禁", "词表版本", "词表判断", "授权判断", "门禁", "值班动作", "机器标签"]


def render_dashboard(report: Any) -> str:
    rows = dashboard_rows(report)
    header = (
        "值班发布门禁看板（同一声明按两个项目实际门禁各跑一遍；打开一项例外批准后再跑）\n"
        f"声明: {report.declaration}\n" + RULE
    )
    table = render_table(DASHBOARD_HEADERS, rows)
    footer = (
        THIN
        + "\n三类处置的判据：缺词条 → 补词表（词表证据）；解析通过但 WITH 组合未获准 → 重新确认例外（授权证据）；"
        "策略硬禁止 → 停止发布。旧裸许可批准在当前词表同键同角色且政策仍覆盖时可继续，但不延伸到 WITH 组合。"
    )
    return "\n".join([header, table, footer])


def render_terminal_report(report: Any) -> str:
    sections: list[str] = [
        RULE,
        f"发布门禁值班演练  {report.question_id}",
        f"生成时间: {report.generated_at}",
        f"运行环境: Python {report.environment.get('python')} / "
        f"license-expression {report.environment.get('license_expression_distribution')} "
        f"({report.environment.get('license_expression_file', '')})",
        f"固定声明: {report.declaration}",
        "证据分库: 词表判断(识别) 与 项目授权(政策+批准台账) 分别保存；以下判定全部来自 "
        "license-expression 的真实词法/严格解析/AST 与渲染。",
        RULE,
        "[阶段0] 初始登记词表（本地标识尚未登记）",
        f"  {report.baseline_vocab['vocab_id']}@{report.baseline_vocab['version']} "
        f"词条 {report.baseline_vocab['entry_count']} 指纹 {report.baseline_vocab['fingerprint']}",
        f"  本地标识 {report.local_key} 在初始词表中: "
        f"{'已登记' if report.baseline_vocab['local_key_registered'] else '未知（UNKNOWN，缺词条）'}",
        THIN,
        "[阶段1] 第一轮：同一声明 × 两个项目实际门禁（例外批准尚未打开）",
        "",
    ]
    for run in report.runs[:2]:
        sections.extend(gate_block_lines(run))
        sections.append("")
    sections.extend(
        [
            "[阶段2] 补词表：把普通本地标识登记进公司登记词表（版本切换，指纹变化）",
            f"  新词表 {report.registry_after['vocab_id']}@{report.registry_after['version']} "
            f"词条 {report.registry_after['entry_count']}",
            f"  新指纹 {report.registry_after['fingerprint']}",
            f"  父指纹 {report.registry_after['parent_fingerprint']}",
            THIN,
            "[阶段3] 用当前版本复核上一份结论与旧批准（写入磁盘的决策/台账被重新读取）",
            "",
        ]
    )
    for record in report.rechecks:
        sections.extend(recheck_block_lines(record))
        sections.append("")
    sections.extend(
        [
            "[阶段4] 打开一项例外批准（仅内部项目、仅该 WITH 规范组合）",
            f"  新批准 {[a.approval_id for a in report.approvals if a.source == 'duty-grant'][-1]}",
            THIN,
            "[阶段5] 第二轮：批准打开后，同一声明再按两个项目门禁各执行一遍",
            "",
        ]
    )
    for run in report.runs[2:]:
        sections.extend(gate_block_lines(run))
        sections.append("")
    sections.extend(
        [
            "[阶段6] 值班动作分类对照（同一声明、同一解析产物的三种政策姿态）",
            "",
        ]
    )
    for probe in report.taxonomy:
        sections.extend(gate_block_lines(probe))
        sections.append("")
    sections.extend([RULE, render_dashboard(report), RULE])
    return "\n".join(sections)


def write_markdown_report(report: Any, out_dir: str | Path) -> Path:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    lines = [
        f"# 发布门禁值班演练报告（{report.question_id}）",
        "",
        f"- 生成时间：{report.generated_at}",
        f"- 环境：Python {report.environment.get('python')}；"
        f"license-expression {report.environment.get('license_expression_distribution')}",
        f"- 固定声明：`{report.declaration}`",
        "- 机制：词表判断（能否识别）与项目授权（政策+批准台账）分库保存；"
        "登记词表不授予 WITH 组合许可；词表切换后用当前版本复核上一份结论与旧批准。",
        "",
        "## 值班看板",
        "",
        "| " + " | ".join(DASHBOARD_HEADERS) + " |",
        "| " + " | ".join(["---"] * len(DASHBOARD_HEADERS)) + " |",
    ]
    for row in dashboard_rows(report):
        lines.append("| " + " | ".join(str(cell).replace("|", "\\|") for cell in row) + " |")
    lines.extend(["", "## 各次门禁明细", ""])
    for run in report.runs + report.taxonomy:
        lines.extend(
            [
                f"### {run.decision_id} · {run.project_id} · {run.verdict}",
                "",
                f"- 声明：`{run.declaration}`",
                f"- 词表：`{run.vocab_id}@{run.vocab_version}` "
                f"（`{run.vocab_fingerprint}`）；政策 `{run.policy_version}`",
                f"- 规范化解析：`{run.parsed_canonical or run.parse_error}`",
                f"- 未知词条：{', '.join(run.unknown_keys) or '无'}",
                f"- 判定：**{VERDICT_ZH.get(run.verdict, run.verdict)}**",
                f"- 值班动作：**{ACTION_ZH.get(run.action, run.action)}**",
                f"- 门禁：{'PASS' if run.gate_passed else 'BLOCK'}",
            ]
        )
        for unit in run.units:
            lines.append(
                f"  - 单元 `{unit.canonical}`（{unit.unit_kind}）："
                f"{'获准' if unit.authorized else '未获准'}"
                + (f"，依据 `{unit.grant_source}`" if unit.grant_source else "")
                + (f"；{unit.reason}" if unit.reason else "")
            )
        for reason in run.blocking_reasons:
            lines.append(f"  - 阻断依据：{reason}")
        lines.append("")
    lines.extend(["## 复核记录（当前词表版本）", ""])
    for record in report.rechecks:
        lines.extend(
            [
                f"### {record.ref_kind}: {record.ref_id} — `{record.status}`",
                "",
                f"- 项目：`{record.project_id}`；范围：`{record.declaration}`",
                f"- 上一份结论：`{record.prior_verdict}` → 当前：`{record.current_verdict}`",
                f"- {record.narrative}",
                "",
            ]
        )
    path = out_dir / "demo-report.md"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path
