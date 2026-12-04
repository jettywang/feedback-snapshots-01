"""把确定性报告渲染为 Markdown 摘要并写盘。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

STATUS_LABEL = {
    "resolved": "已还原（无差异）",
    "resolved_with_approval": "已还原（审批映射生效）",
    "needs_verification": "需核验差异",
    "historical_unreproducible": "历史判断无法重放（错误）",
}


def write_json(path: str | Path, payload: Any) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
    )
    return path


def render_markdown(report: dict[str, Any], replay_ok: bool | None = None) -> str:
    lines: list[str] = []
    lines.append("# 许可证词表升级与历史清单还原报告")
    lines.append("")
    lines.append(
        "本报告由 `sbom_ledger` 基于 `license-expression` 对两份小词表与三条合成表达式"
        "真实解析生成；所有指纹与决策 ID 均为内容派生，重复运行结果一致。"
    )
    lines.append("")

    inv = report["inventory"]
    lines.append("## 1. 场景输入")
    lines.append("")
    lines.append(f"- 历史清单：`{inv['inventory_id']}`（`{inv['path']}`，sha256 `{inv['sha256'][:16]}…`）")
    lines.append(f"- 清单声明绑定词表：`{inv['pinned_vocab']}`，记录数：{inv['record_count']}")
    engine = report.get("engine", {})
    le_ver = engine.get("distribution_version") or (
        report["records"][0]["historical_replay"]["license_expression_version"]
        if report["records"]
        else "?"
    )
    commit = engine.get("git_commit", "")[:12]
    lines.append(
        f"- 解析引擎：`license-expression {le_ver}`（可编辑源码 `src/license_expression`"
        + (f"，git `{commit}`" if commit else "")
        + "）"
    )
    if replay_ok is not None:
        lines.append(f"- replay 校验：{'✅ 通过（重算结果与报告一致）' if replay_ok else '❌ 不一致，见 replay-check.json'}")
    lines.append("")

    lines.append("## 2. 版本绑定的符号与例外集合")
    lines.append("")
    lines.append("指纹覆盖词表中**真正装入解析自动机**的全部主键与别名（许可证 + 例外），"
                 "即每个 `(kind, canonical, surface)` 注册记录的确定性 SHA-256。")
    lines.append("")
    lines.append("| 角色 | 词表版本 | 文件 sha256（前16） | 符号集合 ID | 规范条目 | 注册表面 |")
    lines.append("| --- | --- | --- | --- | --- | --- |")
    for role, key in (("历史（清单当时）", "historical"), ("当前（升级后）", "current")):
        v = report["vocabularies"][key]
        lines.append(
            f"| {role} | `{v['vocab_ref']}` | `{v['vocab_file_sha256'][:16]}` | "
            f"`{v['symbol_set_id']}` | {v['entry_count']} | {v['surface_count']} |"
        )
    lines.append("")
    s = report["summary"]["symbol_sets"]
    lines.append(
        f"历史使用符号组 `{s['historical']}`；当前使用符号组 `{s['current']}`。"
        "每条记录还在 `effective_symbols` 中列出本次表达式实际命中的规范符号子集。"
    )
    lines.append("")

    diff = report["mapping_diff"]
    lines.append("## 3. 词表映射差异（v1 → v2）")
    lines.append("")
    counts = diff["change_counts"]
    lines.append(
        "- 变更分类计数："
        + "，".join(f"{k}={v}" for k, v in sorted(counts.items()))
    )
    lines.append("")
    lines.append("### 3.1 需审批的映射变更组")
    lines.append("")
    if diff["groups"]:
        for group in diff["groups"]:
            lines.append(
                f"- `{group['group_id']}` {group['title']}；涉及表面："
                + ", ".join(f"`{x}`" for x in group["surfaces"])
            )
    else:
        lines.append("- 无")
    lines.append("")
    lines.append("| 表面原文 | 类别 | v1 去向 | v2 去向 | 变更 ID |")
    lines.append("| --- | --- | --- | --- | --- |")
    type_label = {
        "mapping_changed": "映射变更",
        "alias_removed": "别名移除",
        "surface_added": "新增表面",
        "unchanged": "不变",
    }
    for ch in diff["changes"]:
        lines.append(
            f"| `{ch['surface']}` | {type_label.get(ch['type'], ch['type'])} "
            f"({ch['kind']}) | `{ch['old_canonical'] or '—'}` ({ch['old_via'] or '—'}) "
            f"| `{ch['new_canonical'] or '—'}` ({ch['new_via'] or '—'}) "
            f"| `{ch['change_id']}` |"
        )
    lines.append("")

    ledger = report["approval_ledger"]
    lines.append("## 4. 维护人审批台账（可重做）")
    lines.append("")
    lines.append(
        f"- 台账文件：`{ledger['path']}`；记录数：{ledger['decision_count']}；"
        f"sha256：`{(ledger['sha256'] or '—')[:16]}`"
    )
    lines.append(f"- 决策 ID：{', '.join(f'`{d}`' for d in ledger['decision_ids']) or '无'}")
    if ledger["verification_issues"]:
        lines.append("- 台账校验问题：")
        for issue in ledger["verification_issues"]:
            lines.append(f"  - {issue}")
    else:
        lines.append("- 台账与重算差异逐条核对：通过。")
    lines.append("")
    lines.append("审批判断由判断内容（词表版本、变更组、决定、审批人、理由）派生 `decision_id`；"
                 "同一审批重复执行 `approve` 幂等不重复入账，`replay` 可随时重做全部判断。")
    lines.append("")

    lines.append("## 5. 三条表达式的还原结果")
    lines.append("")
    for rec in report["records"]:
        status = STATUS_LABEL.get(rec["status"], rec["status"])
        lines.append(f"### {rec['record_id']} · {rec.get('component') or ''} — {status}")
        lines.append("")
        lines.append(f"- 原始表达式（原文保留）：`{rec['raw_expression']}`")
        lines.append(f"- 清单留存规范化：`{rec.get('stored_normalized')}`")
        h = rec["historical_replay"]
        c = rec["current_reparse"]
        lines.append(
            f"- 历史词表重放（`{h['symbol_set_id']}`）：`{h['rendered']}`；"
            f"与留存一致：{h['stored_normalized_reproduced']}；未知符号：{h['unknown_keys'] or '无'}"
        )
        lines.append(
            f"- 当前词表直解析（`{c['symbol_set_id']}`）：`{c['rendered']}`；"
            f"未知符号：{c['unknown_keys'] or '无'}"
            + (f"；解析错误：{c['error']['message']}" if c.get("error") else "")
        )
        if rec.get("sanctioned_rendered") is not None:
            lines.append(f"- 审批治理后的采信结果：`{rec['sanctioned_rendered']}`")
        if rec["applied_approvals"]:
            lines.append("- 应用的审批：")
            for ap in rec["applied_approvals"]:
                lines.append(
                    f"  - `{ap['decision_id']}` {ap['record_type']}/{ap['decision']} "
                    f"by {ap['approver']}：{ap['rationale']}"
                )
        if rec["review_diffs"]:
            lines.append("- 需核验差异：")
            for diff_item in rec["review_diffs"]:
                lines.append(
                    f"  - **[{diff_item['severity']}] {diff_item['code']}**：{diff_item['message']}"
                )
        lines.append("- 逐表面去向：")
        for occ in rec["occurrences"]:
            cur = occ["current"]
            lines.append(
                f"  - `{occ['surface']}` ({occ['kind']})：历史 "
                f"`{occ['historical']['canonical']}`/{occ['historical']['via']} → "
                f"当前 `{cur['canonical'] if cur else '—（表面不存在）'}`"
                f"/{cur['via'] if cur else '—'}；分类 `{occ['classification']}`"
            )
        lines.append("")

    lines.append("## 6. 结论与复现方式")
    lines.append("")
    lines.append(f"- 状态汇总：{json.dumps(report['summary']['status_counts'], ensure_ascii=False)}")
    lines.append(f"- 核验差异条目总数：{report['summary']['review_diff_count']}")
    lines.append("")
    lines.append("```sh")
    lines.append("# 从仓库根目录运行（.venv 已以可编辑方式安装 license-expression）")
    lines.append(".venv/bin/python -m sbom_ledger.cli diff \\")
    lines.append("  --old sbom_ledger/data/vocab-1.0.0.json \\")
    lines.append("  --new sbom_ledger/data/vocab-2.0.0.json \\")
    lines.append("  -o sbom_ledger/out/mapping-diff.json")
    lines.append(".venv/bin/python -m sbom_ledger.cli resolve \\")
    lines.append("  --inventory sbom_ledger/data/inventory-historical.json \\")
    lines.append("  --old sbom_ledger/data/vocab-1.0.0.json \\")
    lines.append("  --new sbom_ledger/data/vocab-2.0.0.json \\")
    lines.append("  --ledger sbom_ledger/data/approvals.jsonl \\")
    lines.append("  -o sbom_ledger/out/resolution-report.json")
    lines.append(".venv/bin/python -m sbom_ledger.cli replay")
    lines.append("```")
    lines.append("")
    return "\n".join(lines) + "\n"
