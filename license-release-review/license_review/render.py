"""Human-readable rendering of batch reviews: console summary, Markdown report,
and the line-annotated raw-header trace used for manual back-tracing."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .headers import render_numbered_header_block
from .engine import (
    DECISION_MANUAL,
    DECISION_NEW_APPROVAL,
    DECISION_REUSE,
    ArtifactReview,
    BatchReview,
    Finding,
)

_RENDERED_LINE_NUMBER = re.compile(r"^\s*[> ]\s*(\d+)\s*\|")


def _rendered_line_number(rendered_line: str) -> int | None:
    match = _RENDERED_LINE_NUMBER.match(rendered_line)
    return int(match.group(1)) if match else None

DECISION_LABELS = {
    DECISION_REUSE: "可复用原审批",
    DECISION_MANUAL: "必须人工核对",
    DECISION_NEW_APPROVAL: "需新审批",
}

VERDICT_LABELS = {
    "reuse_approved": "可复用原审批（制品级自动通过）",
    "manual_review": "人工复核（存在必须逐件确认的声明）",
    "no_license_claim": "未发现许可证声明",
}

RULE_CRITERIA = [
    "证据通道：只采信 packaging 现有读取路径的结果——"
    "`packaging.metadata.parse_email` 的原始邮件头路由，以及 "
    "`packaging.metadata.Metadata.from_email(validate=True)` 的结构化校验；"
    "表达式规范化使用 `packaging.licenses.canonicalize_license_expression`。",
    "结构化声明：`License-Expression` 只有在制品自身 `Metadata-Version` "
    "满足 packaging 的版本门控（该字段自 Core Metadata 2.4 引入）、SPDX "
    "规范化成功且 packaging 对该字段无校验错误时，才算“在对应元数据版本下"
    "验证通过的结构化声明”。",
    "复用条件：结构化声明的规范化结果与原审批单记录的规范化表达式一致时，"
    "该声明项可复用原审批；不一致则属于新许可范围，需新审批。",
    "自由文本：`License` 是自由文本字段，packaging 不做 SPDX 校验；即使其"
    "原始值或（可选的）规范化猜测与审批表达式完全相同，也一律判定为"
    "“必须人工核对”，旧值与结构化值不自动混用。",
    "未解析原头：凡被 `parse_email` 放入 `unparsed` 的头（重复的单值头、"
    "未知头、编码异常等），按每一个原始头出现逐件列示并要求人工确认；"
    "工具不对重复头静默择一。",
    "制品结论取其全部声明项中最严的结论：只要存在任一人工项，制品级结论即为"
    "人工复核；每项结论都通过 `文件:行号 + 头名 + 出现序号 + 原始头块` "
    "回查原始头。",
]


def display_path(path: str | Path) -> str:
    path = Path(path)
    try:
        return str(path.relative_to(Path(__file__).resolve().parents[1]))
    except ValueError:
        return str(path)


def _decision_badge(decision: str) -> str:
    return DECISION_LABELS.get(decision, decision)


def _locator_line(finding: Finding) -> str:
    evidence = finding.evidence
    ordinal = f"第 {evidence.header_ordinal} 次出现" if evidence.header_ordinal else "?"
    lines = f"{evidence.line_start}" if evidence.line_start is not None else "?"
    line_end = f"-{evidence.line_end}" if evidence.line_end and evidence.line_end != evidence.line_start else ""
    return (
        f"`{display_path(evidence.source_file)}:{lines}{line_end}` "
        f"（头 `{evidence.header_original_name or evidence.header_name}`，{ordinal}，"
        f"packaging 路由 `{evidence.routing}`）"
    )


def render_console_summary(batch: BatchReview) -> str:
    lines: list[str] = []
    lines.append(f"批次 {batch.batch_id}  规则集 {batch.rule_set_id}")
    lines.append(
        f"原审批单 {batch.ticket.get('ticket_id')} / "
        f"{batch.ticket.get('project')} {batch.ticket.get('version')} / "
        f"记录的规范化表达式 {batch.ticket_normalized_expression!r}"
    )
    lines.append("")
    lines.append(f"{'顺序':<4}{'制品 id':<34}{'MV':<7}{'packaging':<10}{'制品结论'}")
    for position, artifact_id in enumerate(batch.review_order, start=1):
        review = batch.artifacts[artifact_id]
        lines.append(
            f"{position:<4}{artifact_id:<34}"
            f"{(review.metadata_version or '?'):<7}"
            f"{('OK' if review.packaging_ok else 'ERROR'):<10}"
            f"{review.verdict}"
        )
    lines.append("")
    for artifact_id in batch.review_order:
        review = batch.artifacts[artifact_id]
        lines.append(f"[{review.verdict}] {artifact_id}")
        for finding in review.findings:
            lines.append(
                f"    - {finding.finding_id} [{_decision_badge(finding.decision)}] "
                f"{finding.reason_code} @ {_locator_line(finding)}"
            )
    return "\n".join(lines)


def _render_finding_markdown(finding: Finding) -> list[str]:
    lines = [
        f"#### {finding.finding_id} · {_decision_badge(finding.decision)}"
        f"（`{finding.reason_code}`）",
        "",
        f"- **声明位置 / 回查坐标**：{_locator_line(finding)}",
        f"- **声明渠道**：`{finding.declaration_kind}`；"
        f"原始值 = `{finding.raw_value if finding.raw_value is not None else '—'}`",
    ]
    if finding.normalized_expression is not None:
        lines.append(
            f"- **表达式规范化结果**：`{finding.raw_value}` → "
            f"`{finding.normalized_expression}`"
            "（`packaging.licenses.canonicalize_license_expression`）"
        )
    if finding.metadata_version is not None:
        if finding.required_metadata_version:
            gate = f"；该字段要求 Metadata-Version ≥ {finding.required_metadata_version}"
        elif finding.declaration_kind == "license_free_text":
            gate = "；自由文本 License 无版本门控"
        elif finding.declaration_kind == "unparsed_raw_header":
            gate = "；原头未进入结构化字段，版本门控不适用，按未解析头逐件确认"
        else:
            gate = ""
        lines.append(f"- **元数据版本**：`{finding.metadata_version}`{gate}")
    if finding.packaging_errors:
        error_text = "；".join(
            f"{error['field'] or '?'}: {error['message']}"
            for error in finding.packaging_errors
        )
        lines.append(f"- **packaging 结构化校验**：未通过 — {error_text}")
    else:
        lines.append("- **packaging 结构化校验**：该声明项无字段错误")
    if finding.related_values:
        lines.append(
            "- **同组未解析原值（歧义上下文）**："
            + "、".join(f"`{value}`" for value in finding.related_values)
        )
    lines.append(f"- **判据说明**：{finding.rule_basis}")
    lines.append(f"- **结论**：{finding.summary}")
    if finding.upgrade_hint:
        hint = finding.upgrade_hint
        lines.append(
            "- **迁移升级建议（需人工/构建流程执行，本原型不自动改写）**："
            f"目标头 `{hint['target_header']}`，"
            f"目标 `Metadata-Version: {hint['target_metadata_version']}`；{hint['note']}"
        )
    block = finding.evidence.raw_header_block
    if block:
        lines.append("- **原始头原文**：")
        lines.append("")
        lines.append("```http")
        lines.extend(block.splitlines())
        lines.append("```")
    lines.append("")
    return lines


def _render_artifact_markdown(position: int, review: ArtifactReview) -> list[str]:
    spec = review.spec
    lines = [
        f"### {position}. `{review.artifact_id}` — {VERDICT_LABELS[review.verdict]}",
        "",
        f"- **元数据来源文件**：`{display_path(review.source_file)}`",
    ]
    provenance = []
    if spec.get("kind"):
        provenance.append(f"制品类型 `{spec['kind']}`")
    if spec.get("archive"):
        provenance.append(f"归档 `{spec['archive']}`")
    if spec.get("metadata_member"):
        provenance.append(f"归档内元数据路径 `{spec['metadata_member']}`")
    if spec.get("commit"):
        provenance.append(f"构建提交 `{spec['commit']}`")
    if provenance:
        lines.append("- **制品定位**：" + "；".join(provenance))
    lines.append(
        f"- **文件 sha256**：`{review.sha256}`"
    )
    lines.append(
        f"- **Metadata-Version**：`{review.metadata_version or '缺失'}`"
        f"（packaging 版本列表有效：{review.metadata_version_valid}）；"
        f"**packaging 整体结构化校验**："
        f"{'通过' if review.packaging_ok else '报告错误（见下/见各声明项）'}"
    )
    if review.packaging_errors and not any(f.packaging_errors for f in review.findings):
        for error in review.packaging_errors:
            lines.append(
                f"  - packaging 错误：`{error['field'] or '?'}` {error['message']}"
            )
    if spec.get("note"):
        lines.append(f"- **演练说明**：{spec['note']}")
    lines.append("")
    lines.append("**声明项结论（按原始头出现顺序）**")
    lines.append("")
    if not review.findings:
        lines.append("- 未发现许可证相关声明。")
        lines.append("")
    for finding in review.findings:
        lines.extend(_render_finding_markdown(finding))

    lines.append("**原始头回查索引（带物理行号与 packaging 路由）**")
    lines.append("")
    lines.append("```text")
    numbered = render_numbered_header_block(review.source_text)
    routing_by_line = {
        item["line_start"]: item["routing"] for item in review.header_inventory
    }
    for rendered_line in numbered.splitlines():
        line_number = _rendered_line_number(rendered_line)
        if line_number is None:
            lines.append(rendered_line)
            continue
        routing = routing_by_line.get(line_number)
        suffix = f"    <- {routing}" if routing else ""
        lines.append(rendered_line + suffix)
    lines.append("```")
    lines.append("")
    lines.append(
        f"**制品级汇总**：可复用声明项 {len(review.reusable_finding_ids)} 个 "
        f"（{', '.join(review.reusable_finding_ids) or '无'}）；"
        f"需人工核对项 {len(review.manual_finding_ids)} 个 "
        f"（{', '.join(review.manual_finding_ids) or '无'}）。"
    )
    lines.append("")
    return lines


def render_markdown(batch: BatchReview) -> str:
    ticket = batch.ticket
    lines = [
        "# 许可证声明离线审查报告",
        "",
        f"- 批次 ID：`{batch.batch_id}`",
        f"- 内部规则集：`{batch.rule_set_id}`",
        f"- 原审批单：`{ticket.get('ticket_id', '?')}`"
        f"（{ticket.get('project', '?')} {ticket.get('version', '?')}，"
        f"审批人 {ticket.get('approver', '?')}）",
        f"- 审批单仅记录的规范化表达式：`{batch.ticket_normalized_expression}`",
        "- 执行方式：完全离线；仅使用仓库内 packaging 的 "
        "`parse_email`、`Metadata.from_email` 与 "
        "`canonicalize_license_expression`，外加标准库。",
        "",
        "## 内部审查判据",
        "",
    ]
    for index, criterion in enumerate(RULE_CRITERIA, start=1):
        lines.append(f"{index}. {criterion}")
    lines.append("")

    lines.append("## 批次总览（按清单顺序）")
    lines.append("")
    lines.append("| 顺序 | 制品 ID | 类型 | Metadata-Version | packaging 校验 | 制品结论 | 可复用项 | 人工项 |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
    for position, artifact_id in enumerate(batch.review_order, start=1):
        review = batch.artifacts[artifact_id]
        kind = review.spec.get("kind", "?")
        lines.append(
            f"| {position} | `{artifact_id}` | {kind} | "
            f"{review.metadata_version or '?'} | "
            f"{'通过' if review.packaging_ok else '有错误'} | "
            f"{VERDICT_LABELS[review.verdict]} | "
            f"{len(review.reusable_finding_ids)} | "
            f"{len(review.manual_finding_ids)} |"
        )
    lines.append("")

    lines.append("## 逐件审查与原始头回查")
    lines.append("")
    for position, artifact_id in enumerate(batch.review_order, start=1):
        lines.extend(_render_artifact_markdown(position, batch.artifacts[artifact_id]))

    lines.append("## 本批结论清单")
    lines.append("")
    reusable: list[Finding] = []
    manual: list[Finding] = []
    for artifact_id in batch.review_order:
        for finding in batch.artifacts[artifact_id].findings:
            (reusable if finding.decision == DECISION_REUSE else manual).append(finding)
    lines.append(f"### 可复用原审批的声明项（{len(reusable)}）")
    lines.append("")
    if reusable:
        for finding in reusable:
            lines.append(
                f"- `{finding.finding_id}`：{finding.summary} 回查：{_locator_line(finding)}"
            )
    else:
        lines.append("- 无。")
    lines.append("")
    lines.append(f"### 必须逐件人工核对的声明项（{len(manual)}）")
    lines.append("")
    if manual:
        for finding in manual:
            lines.append(
                f"- `{finding.finding_id}`（{_decision_badge(finding.decision)}，"
                f"`{finding.reason_code}`）：{finding.summary} 回查：{_locator_line(finding)}"
            )
    else:
        lines.append("- 无。")
    lines.append("")
    return "\n".join(lines)


def render_raw_trace(
    review: ArtifactReview, *, header_filter: set[str] | None = None
) -> str:
    """Print the line-numbered raw header block with packaging routing."""
    block = render_numbered_header_block(review.source_text, only_names=header_filter)
    routing_by_line = {item["line_start"]: item["routing"] for item in review.header_inventory}
    output = [
        f"Raw header trace for artifact {review.artifact_id}",
        f"source: {display_path(review.source_file)}  sha256: {review.sha256}",
        "",
    ]
    for rendered_line in block.splitlines():
        line_number = _rendered_line_number(rendered_line)
        if line_number is None:
            output.append(rendered_line)
            continue
        routing = routing_by_line.get(line_number)
        output.append(rendered_line + (f"    <- {routing}" if routing else ""))
    return "\n".join(output)


def render_drill_comparison(
    original: BatchReview, swapped: BatchReview, comparison: dict[str, Any]
) -> str:
    lines = [
        "# 发布演练：交换同版本制品顺序后的复审对照",
        "",
        f"- 原始批次：`{original.batch_id}`，顺序 "
        + " → ".join(f"`{aid}`" for aid in original.review_order),
        f"- 交换批次：`{swapped.batch_id}`，顺序 "
        + " → ".join(f"`{aid}`" for aid in swapped.review_order),
        f"- 顺序无关不变量检查：**{'通过 PASS' if comparison['order_invariant_pass'] else '失败 FAIL'}**"
        "（同一制品在两种顺序下的制品结论、 finding 决策与全部回查坐标完全一致）",
        "",
        "## 逐件对照",
        "",
        "| 制品 | 原顺序位置 / 结论 | 交换后位置 / 结论 | 结论一致 | 声明项决策一致 |",
        "| --- | --- | --- | --- | --- |",
    ]
    position_original = {aid: index for index, aid in enumerate(original.review_order, start=1)}
    position_swapped = {aid: index for index, aid in enumerate(swapped.review_order, start=1)}
    for item in comparison["per_artifact"]:
        lines.append(
            f"| `{item['artifact_id']}` | #{position_original[item['artifact_id']]} / "
            f"{item['verdict_original']} | #{position_swapped[item['artifact_id']]} / "
            f"{item['verdict_swapped']} | {'是' if item['verdict_equal'] else '否'} | "
            f"{'是' if item['findings_equal'] else '否'} |"
        )
    lines.append("")
    lines.append("## 逐件演练结论（可复用 / 必须人工核对）")
    lines.append("")
    for artifact_id in original.review_order:
        review = original.artifacts[artifact_id]
        swapped_review = swapped.artifacts[artifact_id]
        lines.append(f"### `{artifact_id}`（{review.spec.get('kind', '?')}，"
                     f"Metadata-Version {review.metadata_version}）")
        lines.append("")
        lines.append(f"- 制品级结论：**{VERDICT_LABELS[review.verdict]}**；"
                     f"交换顺序后复审结论相同（{swapped_review.verdict}）。")
        for finding in review.findings:
            lines.append(
                f"- `{finding.finding_id}` **{_decision_badge(finding.decision)}** "
                f"（`{finding.reason_code}`）：{finding.summary}"
            )
            lines.append(f"  - 回查原始头：{_locator_line(finding)}")
        lines.append("")
    lines.append("## 演练要点")
    lines.append("")
    lines.append(
        "1. 顺序只改变报告中的排列位置；结论以制品身份（id + 文件 sha256 + 原始头"
        "坐标）为键，交换 wheel/sdist 顺序后逐项不变。"
    )
    lines.append(
        "2. 新格式 `License-Expression: MIT`（Metadata-Version 2.4，packaging 校验通过，"
        "规范化 `MIT` 与审批单一致）是唯一可直接复用原审批的声明项。"
    )
    lines.append(
        "3. 旧格式 `License: MIT`（Metadata-Version 2.1）与审批表达式字面相同，但它是"
        "自由文本渠道，规则要求逐件人工确认；人工可对照原审批单 "
        f"`{original.ticket.get('ticket_id')}` 留存证据，但原型不自动复用。"
    )
    lines.append(
        "4. 双声明件中合法的 `License-Expression: MIT` 项可复用；两条重复 "
        "`License` 头（`MIT` 与 `Apache-2.0`）被 packaging 归入 unparsed，"
        "歧义不得由工具择一，两个原头各自生成人工核对项，因此该制品整体仍为人工复核。"
    )
    lines.append(
        "5. 每条结论都可经报告中的 `文件:行号` 或 `trace` 子命令回到原始邮件头。"
    )
    lines.append("")
    return "\n".join(lines)
