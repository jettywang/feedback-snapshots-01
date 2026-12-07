"""把解析、绑定与复核结果渲染成中文 Markdown 审核报告。"""

from __future__ import annotations

from typing import Any

from . import VERDICT_ICONS, VERDICT_LABELS_ZH


def _short_sha(value: str | None, length: int = 12) -> str:
    if not value:
        return "—"
    return value[:length] + ("…" if len(value) > length else "")


def _cell(value: Any) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\n", " ")


def render_markdown(
    *,
    task_id: str,
    run_id: str,
    issued_at: str,
    scene_root: str,
    parser_version: str,
    stylesheets: list[dict[str, Any]],
    decisions: list[dict[str, Any]],
    receipts: list[dict[str, Any]],
    manifest_raw: dict[str, Any],
    summary: dict[str, Any],
) -> str:
    lines: list[str] = []
    lines.append("# 样式导入发布复核报告")
    lines.append("")
    lines.append(f"- 任务编号：`{task_id}`")
    lines.append(f"- 复核运行：`{run_id}`")
    lines.append(f"- 出具时间：{issued_at}")
    lines.append(f"- 场景根目录：`{scene_root}`")
    lines.append(f"- 解析器：tinycss2 {parser_version}（`parse_stylesheet` / 字节解码）")
    lines.append(f"- 本地清单：`registry/materials-manifest.json`（schema {manifest_raw.get('schema')}）")
    lines.append("")

    lines.append("## 1. 解析出的导入（保留原始规则位置）")
    lines.append("")
    lines.append("| # | 主样式 | 规则位置（行:列 / 规则路径） | 导入原文 | 目标 | 外层规则 |")
    lines.append("|---|---|---|---|---|---|")
    index = 0
    for sheet in stylesheets:
        for occ in sheet["imports"]:
            index += 1
            position = f"`{occ['main_stylesheet']}:{occ['line']}:{occ['column']}`"
            rule_path = f"`{occ['rule_path']}`"
            parent = "；".join(occ.get("parent_chain") or []) or "（顶层）"
            target = occ.get("import_url") or "（无法解析）"
            syntax = occ.get("url_syntax") or "-"
            lines.append(
                f"| {index} | `{_cell(occ['main_stylesheet'])}` | "
                f"{position}<br>{rule_path} | `{_cell(occ['rule_text'])}` | "
                f"`{_cell(target)}`（{syntax}） | {_cell(parent)} |"
            )
    lines.append("")
    lines.append(
        f"共解析 {summary['total_imports']} 条 `@import`，"
        f"覆盖 {len(stylesheets)} 个主样式；每条均保留 1 基源码行列、AST 规则路径与原文切片。"
    )
    lines.append("")

    lines.append("## 2. 依赖绑定（主样式 → 清单记录，禁止按文件名串绑）")
    lines.append("")
    lines.append("| 绑定 ID | 主样式 | 授权导入名 | 允许的清单记录 | 本地材料路径 | 批准状态 | 版本 |")
    lines.append("|---|---|---|---|---|---|---|")
    for binding in manifest_raw.get("bindings", []):
        record = next(
            (r for r in manifest_raw["records"] if r["record_id"] == binding["record_id"]),
            {},
        )
        lines.append(
            f"| `{_cell(binding.get('binding_id'))}` | `{_cell(binding['main_stylesheet'])}` | "
            f"`{_cell(binding['import_spec'])}` | `{_cell(binding['record_id'])}` | "
            f"`{_cell(record.get('local_path'))}` | {_cell(record.get('approval_status'))} | "
            f"{_cell(record.get('version'))} |"
        )
    same_name = summary.get("same_name_groups", {})
    if same_name:
        lines.append("")
        lines.append("**同名资料守卫：** 清单中存在同名导入记录组：")
        for import_name, record_ids in same_name.items():
            lines.append(f"- `{import_name}` → " + "、".join(f"`{rid}`" for rid in record_ids))
        lines.append(
            "  两个目录中的同名文件必须经由各自母样式的绑定选择记录，"
            "报告不会按文件名或字符串路径跨目录确认。"
        )
    lines.append("")

    lines.append("## 3. 复核结论：谁只看过名字，谁已用本地批准资料复核")
    lines.append("")
    lines.append(
        "| # | 主样式与位置 | 导入名 | 判定 | 绑定记录 / 本地材料 | 内容指纹 | 回执 |"
    )
    lines.append("|---|---|---|---|---|---|---|")
    receipt_by_occ = {r["import"]["occurrence_id"]: r for r in receipts}
    for number, decision in enumerate(decisions, start=1):
        occ = decision["occurrence"]
        verdict = decision["verdict"]
        icon = VERDICT_ICONS.get(verdict, "•")
        label = VERDICT_LABELS_ZH.get(verdict, verdict)
        confirmed = decision.get("confirmed_material")
        record = decision.get("record") or {}
        check = decision.get("material_check") or {}
        if confirmed:
            material_cell = (
                f"`{confirmed['local_path']}`<br>"
                f"{confirmed['record_id']} · {confirmed['version']} · "
                f"{confirmed['approval_status']}"
            )
            fingerprint = f"sha256 `{_short_sha(confirmed.get('sha256'), 16)}`"
        else:
            bound_path = check.get("resolved_path") or (record or {}).get("local_path") or "—"
            record_id = (decision.get("binding") or {}).get("record_id")
            if record_id:
                material_cell = f"绑定 `{record_id}`<br>`{_cell(bound_path)}`（{_cell((record or {}).get('approval_status') or verdict)}）"
            elif verdict == "binding_target_mismatch":
                material_cell = "母样式有绑定，但本导入名不在授权范围"
            else:
                material_cell = "无清单绑定（仅预览线索）"
            actual = check.get("actual_sha256")
            fingerprint = f"实际 `{_short_sha(actual, 16)}`" if actual else "无实际内容指纹"
        receipt = receipt_by_occ.get(occ["occurrence_id"], {})
        receipt_id = receipt.get("receipt_id", "—")
        lines.append(
            f"| {number} | `{_cell(occ['main_stylesheet'])}:{occ['line']}:{occ['column']}` | "
            f"`{_cell(occ.get('import_url') or '?')}` | {icon} **{_cell(label)}** | "
            f"{material_cell} | {fingerprint} | `{receipt_id}` |"
        )
    lines.append("")
    counts = summary.get("verdict_counts", {})
    lines.append("**判定统计：** " + "；".join(
        f"{VERDICT_LABELS_ZH.get(verdict, verdict)} {count}"
        for verdict, count in sorted(counts.items())
    ))
    lines.append("")

    lines.append("## 4. 复核回执索引（发布人查询入口）")
    lines.append("")
    lines.append("每份导入确认（或预览留存）对应一份回执，台账：`out/ledger/receipts.jsonl`。")
    lines.append("查询示例：")
    lines.append("")
    lines.append("```sh")
    lines.append("python -m release_review query --out out")
    lines.append("python -m release_review query --out out --record MAT-TOKENS-ALPHA")
    lines.append("python -m release_review query --out out --main campaign.css")
    lines.append("python -m release_review query --out out --receipt RCP-xxxx")
    lines.append("python -m release_review verify-ledger --out out")
    lines.append("```")
    lines.append("")
    lines.append("| 回执 ID | 出具时间 | 判定 | 主样式:位置 | 确认的本地材料 |")
    lines.append("|---|---|---|---|---|")
    for receipt in receipts:
        imp = receipt.get("import", {})
        confirmed = receipt.get("confirmed_material")
        if confirmed:
            material = f"`{confirmed['local_path']}` @ {confirmed['version']}（`{_short_sha(confirmed['sha256'], 10)}`）"
        else:
            material = "—（未确认批准材料，仅预览线索）"
        lines.append(
            f"| `{receipt['receipt_id']}` | {receipt.get('issued_at', '')} | "
            f"{VERDICT_ICONS.get(receipt.get('verdict'), '•')} {_cell(VERDICT_LABELS_ZH.get(receipt.get('verdict'), receipt.get('verdict')))} | "
            f"`{_cell(imp.get('main_stylesheet'))}:{imp.get('line')}:{imp.get('column')}` | "
            f"{material} |"
        )
    lines.append("")

    lines.append("## 5. 非复核项的预览线索")
    lines.append("")
    for decision in decisions:
        if decision["verdict"] == "verified_approved":
            continue
        occ = decision["occurrence"]
        lines.append(f"### {VERDICT_ICONS.get(decision['verdict'], '•')} "
                     f"`{occ['main_stylesheet']}:{occ['line']}:{occ['column']}` "
                     f"— `{occ.get('import_url')}`")
        lines.append("")
        lines.append(f"- 结论：{decision['finding_zh']}")
        for clue in decision.get("preview_clues", []):
            kind = clue.get("kind")
            if kind == "rule_position":
                lines.append(
                    f"- 规则位置：`{clue['main_stylesheet']}` {clue['source_line']}:"
                    f"{clue['source_column']}，路径 `{clue['rule_path']}`；原文 "
                    f"`{clue['rule_text']}`"
                )
            elif kind == "binding":
                lines.append(f"- 绑定：`{clue.get('binding_id')}` → 记录 `{clue.get('record_id')}`")
            elif kind == "manifest_record_declaration":
                meta = clue.get("approval") or clue.get("declaration") or {}
                lines.append(
                    f"- 清单记录：`{clue['record_id']}`（{clue.get('catalog_id')}）"
                    f"版本 {clue.get('version')}，状态 `{clue.get('approval_status')}`，"
                    f"登记路径 `{clue.get('bound_local_path')}`"
                )
                if meta.get("declared_by"):
                    lines.append(f"  - 声明方：{meta.get('declared_by')}；时间：{meta.get('declared_at')}")
                if meta.get("declared_preview"):
                    lines.append(f"  - 登记预览线索：{_cell(meta.get('declared_preview'))}")
            elif kind == "material_unavailable":
                lines.append(f"- 缺材料：期望路径 `{clue.get('expected_local_path')}`，本地不存在。")
            elif kind == "declared_preview_clue":
                lines.append(f"- 预览线索：{_cell(clue.get('text'))}")
            elif kind == "declaration_preview_excerpt":
                lines.append(f"- 本地声明稿预览（未经批准，不作为确认内容）：")
                lines.append("")
                lines.append("  ```css")
                for excerpt_line in str(clue.get("text", "")).splitlines():
                    lines.append("  " + excerpt_line)
                lines.append("  ```")
            elif kind == "no_binding":
                lines.append("- 清单中没有该主样式的任何绑定，导入完全未授权。")
            elif kind == "import_spec_not_authorized":
                lines.append(
                    f"- 导入名不在授权范围；已授权：{', '.join(f'`{s}`' for s in clue.get('authorized_import_specs', []))}"
                )
            elif kind == "content_drift":
                lines.append(
                    f"- 哈希不符：清单 `{_short_sha(clue.get('expected_sha256'), 16)}` vs "
                    f"实际 `{_short_sha(clue.get('actual_sha256'), 16)}`。"
                )
        lines.append("")

    lines.append("## 6. 安全不变量")
    lines.append("")
    lines.append(
        "1. **位置保留**：每条导入的行/列、AST 规则路径与原文切片来自 tinycss2 实际解析。"
    )
    lines.append(
        "2. **绑定优先**：解析出的名字只用于匹配「母样式 + import_spec」绑定；"
        "同名资料组不会触发全局文件名查找。"
    )
    lines.append(
        "3. **内容核验**：绑定记录指向的本地文件按 sha256/大小与清单登记版本比对；"
        "路径字符串本身不构成批准。"
    )
    lines.append(
        "4. **批准语义**：只有哈希一致且 `approval_status=approved_release` 才生成"
        "「已复核」确认；声明稿、缺件、哈希漂移、未绑定均只留线索。"
    )
    lines.append("")
    return "\n".join(lines)
