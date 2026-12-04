"""Report serialization: machine JSON (written then re-read), human Markdown
and the position-free plain-symbol table (Markdown + CSV + JSON)."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from typing import Any


def write_report_json(report: dict[str, Any], out_dir: str | Path) -> Path:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "forensic_report.json"
    path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
    )
    return path


def read_report_json(path: str | Path) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write_verification_json(verification: dict[str, Any], out_dir: str | Path) -> Path:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "verification.json"
    path.write_text(
        json.dumps(verification, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return path


def write_simple_table_files(table: dict[str, Any], out_dir: str | Path) -> list[Path]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    rows = table["symbols"]

    json_path = out_dir / "symbols_simple.json"
    json_path.write_text(
        json.dumps(table, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    csv_buffer = io.StringIO()
    writer = csv.writer(csv_buffer)
    writer.writerow(
        ["order", "symbol_key", "symbol_type", "aliases",
         "occurrence_record_count", "branches"]
    )
    for row in rows:
        writer.writerow(
            [
                row["order"],
                row["symbol_key"],
                row["symbol_type"],
                "; ".join(row["aliases"]),
                row["occurrence_record_count"],
                "; ".join(row["branches"]),
            ]
        )
    csv_path = out_dir / "symbols_simple.csv"
    csv_path.write_text(csv_buffer.getvalue(), encoding="utf-8")

    md_lines = [
        f"# {table['title']}",
        "",
        f"- 生成 API：`{table['api']}`",
        f"- 说明：{table['note']}",
        "",
        "| # | 规范符号键 | 类型 | 别名 | 出现记录数 | 所在分支 |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for row in rows:
        md_lines.append(
            "| {order} | `{key}` | {kind} | {aliases} | {count} | {branches} |".format(
                order=row["order"],
                key=row["symbol_key"],
                kind=row["symbol_type"],
                aliases=", ".join(f"`{a}`" for a in row["aliases"]) or "—",
                count=row["occurrence_record_count"],
                branches=", ".join(f"`{b}`" for b in row["branches"]) or "—",
            )
        )
    md_path = out_dir / "symbols_simple.md"
    md_path.write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    return [json_path, csv_path, md_path]


def _cell(value: Any) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\n", " ")


def _md_table(headers: list[str], rows: list[list[Any]]) -> str:
    lines = ["| " + " | ".join(headers) + " |",
             "| " + " | ".join(["---"] * len(headers)) + " |"]
    for row in rows:
        lines.append("| " + " | ".join(_cell(v) for v in row) + " |")
    return "\n".join(lines)


def render_report_markdown(report: dict[str, Any], verification: dict[str, Any] | None = None) -> str:
    tool = report.get("tool", {})
    snapshot = report.get("snapshot", {})
    case_meta = report.get("case", {})
    prefix = case_meta.get("case_root_rel") or ""

    def loc(file: str, line: Any, column: Any = None) -> str:
        """Repo-relative, clickable-looking location string."""
        base = f"{prefix}/{file}" if prefix and not file.startswith(prefix) else file
        if column in (None, ""):
            return f"`{base}:{line}`"
        return f"`{base}:{line}:{column}`"

    def yn(value: bool) -> str:
        return "是 ✅" if value else "否 ❌"

    lines: list[str] = []
    add = lines.append

    add(f"# 许可证例外取证报告 · {snapshot.get('snapshot_id', '?')}")
    add("")
    add(f"- 案例工单：`{case_meta.get('ticket', '?')}`")
    add(f"- 快照：`{snapshot.get('snapshot_id')}` — {snapshot.get('title', '')}")
    add(f"- 原型：`forensic_proto {tool.get('prototype_version', '?')}`；"
        f"license-expression `{tool.get('license_expression_version', '?')}`；"
        f"Python {tool.get('python', '?')}")
    add(f"- 生成时间（UTC）：{tool.get('generated_at_utc', '?')}")
    if tool.get("workspace_git_head"):
        add(f"- 仓库基线：`{tool.get('workspace_git_ref')}` @ `{tool['workspace_git_head'][:12]}`")
    add(f"- 案例根目录：`{case_meta.get('case_root', '?')}`"
        + (f"（仓库相对路径 `{prefix}`）" if prefix else ""))
    add(f"- 报告 schema：`{report.get('schema')}`（JSON 已写入并重新读取核对）")
    if verification is not None:
        badge = "✅ 全部核对通过" if verification.get("ok") else "❌ 存在未通过核对"
        add(f"- 重读核对：{badge}（{verification.get('passed_count')}/{verification.get('check_count')} 项）")
    add("")

    # Executive summary -----------------------------------------------------
    add("## 1. 结论摘要")
    add("")
    pair_records = [r for r in report["occurrences"] if r["kind"] == "with_pair"]
    bare_records = [r for r in report["occurrences"] if r["kind"] == "bare_symbol"]
    add(f"- 本次共记录 **{report['occurrence_count']}** 个原文出现："
        f"WITH 配对 **{len(pair_records)}** 个，裸符号 **{len(bare_records)}** 个；"
        "每个出现都保留独立范围，不做跨分支去重。")
    by_id = {r["occurrence_id"]: r for r in report["occurrences"]}
    for group in report.get("same_named_exceptions", []):
        locs = []
        for oid in group["exception_occurrence_ids"]:
            rec = by_id[oid]
            locs.append(
                f"{rec['branch']} → `{rec['pairing']['pairing_key']}` "
                f"（{loc(rec['file'], rec['line'], rec['column'])}，{oid}）"
            )
        add(f"- 同名例外 `{group['exception_key']}` 共 **{group['count']}** 次："
            + "；".join(locs) + "。")
    for bare in report.get("bare_licenses", []):
        add(f"- 裸许可 `{bare['license_key']}` 单独出现于 "
            f"{loc(bare['file'], bare['line'], bare['column'])}（{bare['occurrence_id']}），"
            "与 WITH 内的同名许可分别立档。")
    equiv = report.get("equivalence_checks", {})
    add(f"- 等价重排矩阵：{len(equiv.get('pairings', []))} 组配对、"
        f"{sum(len(p['variants']) for p in equiv.get('pairings', []))} 种表面形式，"
        f"逻辑配对稳定 = **{yn(bool(equiv.get('all_stable')))}**。")
    recon = report.get("reconciliation")
    if recon:
        summary = recon["summary"]
        stale_ids = ", ".join(summary["stale_approval_ids"]) or "无"
        add(f"- 审批对账：匹配 {summary['matched_count']} 份旧批准，"
            f"失效 {summary['stale_count']} 份（{stale_ids}），"
            f"当前未批准出现 {summary['unapproved_current_count']} 处。")
    add("")

    # Occurrence detail -----------------------------------------------------
    add("## 2. 配对、原文范围与判定依据（逐出现）")
    add("")
    for record in report["occurrences"]:
        pairing = record["pairing"]
        add(f"### {record['occurrence_id']} · `{record['kind']}` · 分支 `{record['branch']}`")
        add("")
        add(f"- 分支位置：{loc(record['file'], record['line'], record['column'])}"
            f"（文件 SHA-256 `{record['file_sha256'][:16]}…`）")
        add(f"- 登记表达式原文：`{record['expression_text']}`")
        span = record["expression_span"]
        add(f"- 表达式文件范围：闭区间 offset `{span['start']}..{span['end']}`"
            f"（长度 {span['length']}，约定 `text[start:end+1]`）；"
            f"回切校验 = {'✅' if record['expression_slice_verified'] else '❌'}")
        add(f"- 逻辑配对（规范渲染）：`{pairing['pairing_key']}`")
        add(f"- AST 节点：`{record['ast']['node_type']}`；"
            f"strict 解析 = {'✅' if record['ast']['strict_parse_ok'] else '❌'}；"
            f"词法分组与 AST 一致 = {'✅' if record['ast']['structure_consistent'] else '❌'}")
        add("")
        comp_rows = []
        for comp in record["components"]:
            cspan = comp["span"]
            comp_rows.append([
                comp["role"],
                f"`{comp['surface']}`",
                comp.get("canonical_key", "—"),
                comp.get("resolved_by", "—"),
                f"{comp.get('line', '?')}:{comp.get('column', '?')}",
                f"{cspan['start']}..{cspan['end']}",
                "✅" if comp.get("slice_verified") else "❌",
            ])
        add(_md_table(
            ["组件角色", "原文表面", "规范键", "词法判定依据", "文件行:列", "范围", "回切"],
            comp_rows,
        ))
        add("")
        add("判定依据（实际库管线）：")
        for basis in record["evidence_basis"]:
            add(f"  - {basis}")
        add("")

    # Two same-named exceptions ---------------------------------------------
    add("## 3. 两个同名例外核对（报告写入并重读后）")
    add("")
    rows = []
    for group in report.get("same_named_exceptions", []):
        for oid in group["exception_occurrence_ids"]:
            rec = by_id[oid]
            es = rec["expression_span"]
            rows.append([
                group["exception_key"],
                oid,
                rec["branch"],
                loc(rec["file"], rec["line"], rec["column"]),
                f"`{rec['pairing']['pairing_key']}`",
                f"{es['start']}..{es['end']}",
                "✅" if rec["expression_slice_verified"] else "❌",
            ])
    add(_md_table(
        ["同名例外键", "出现 ID", "分支", "当前原文位置", "稳定逻辑配对", "表达式范围", "回切"],
        rows,
    ))
    add("")
    add("> 两处例外同名但配对许可不同；报告按 occurrence 分别保存，"
        "因此跨分支的同一例外不会被去重符号列表合并。")
    add("")

    # Bare license ----------------------------------------------------------
    add("## 4. 裸许可核对")
    add("")
    bare_rows = []
    for bare in report.get("bare_licenses", []):
        bare_rows.append([
            f"`{bare['license_key']}`",
            bare["occurrence_id"],
            bare["branch"],
            loc(bare["file"], bare["line"], bare["column"]),
            f"{bare['expression_span']['start']}..{bare['expression_span']['end']}",
            f"`{bare['surface_text']}`",
        ])
    add(_md_table(
        ["裸许可规范键", "出现 ID", "分支", "当前原文位置", "范围", "表面原文"],
        bare_rows,
    ))
    add("")
    add("> 裸许可记录的 `kind=bare_symbol`，与 `kind=with_pair` 中同键许可"
        "（如 WITH 左侧的 `MIT`）是不同证据；审批匹配按类型区分，不会互相顶替。")
    add("")

    # Equivalence -----------------------------------------------------------
    add("## 5. 等价重排稳定性（别名 / 括号 / 不同空格）")
    add("")
    eq_rows = []
    for pairing_item in equiv.get("pairings", []):
        for variant in pairing_item["variants"]:
            eq_rows.append([
                f"`{pairing_item['expected_pairing_key']}`",
                f"`{variant['surface']}`",
                f"`{variant['canonical_render']}`",
                "✅" if variant["stable"] else "❌",
                "✅" if variant["span_slice_verified"] else "❌",
            ])
    add(_md_table(
        ["期望规范配对", "本地表面形式", "渲染结果", "配对稳定", "范围回切"],
        eq_rows,
    ))
    add("")

    # Reconciliation --------------------------------------------------------
    if recon:
        add("## 6. 旧批准对账：定位不再适用的批准")
        add("")
        matched_rows = [
            [
                m["approval_id"], m["branch"], m.get("component", "—"),
                f"`{m['recorded_expression']}`", m["occurrence_id"],
                loc(m["current_location"]["file"], m["current_location"]["line"]),
            ]
            for m in recon["matched"]
        ]
        add("### 6.1 仍然适用的旧批准")
        add("")
        add(_md_table(
            ["批准号", "分支", "组件", "台账登记表达式", "命中出现", "当前位置"],
            matched_rows,
        ))
        add("")
        add("### 6.2 不再适用的旧批准（仅交换例外归属后）")
        add("")
        if not recon["stale"]:
            add("本快照没有失效批准：台账中每份旧批准都能在当前分支原文中找到同契约出现。")
            add("")
        for stale_item in recon["stale"]:
            locator = stale_item["approval_locator"]
            add(f"- **失效批准 `{stale_item['approval_id']}`**（{stale_item.get('component', '')}，"
                f"分支 `{stale_item['branch']}`，{stale_item.get('reviewer', '')}，"
                f"{stale_item.get('approved_at', '')}）")
            add(f"  - 台账定位：`{locator['ledger_file']}:{locator['line']}-{locator['end_line']}`"
                f"（记录对象闭区间 offset `{locator['span']['start']}..{locator['span']['end']}`，"
                f"切片含批准号 = {'✅' if locator['record_slice_contains_approval_id'] else '❌'}）")
            add(f"  - 旧契约：`{stale_item['recorded_expression']}`"
                f"（解析为 {stale_item.get('contract_label') or stale_item.get('parsed_contract')}）")
            old_source = stale_item.get("recorded_source") or {}
            if old_source:
                add(f"  - 台账保存的旧原文线索：`{old_source.get('file', '?')}:{old_source.get('line', '?')}`"
                    f"（{old_source.get('context', '')}）；当前位置以下方候选与第 2/3 节重算范围为准")
            add(f"  - 判定：{stale_item['reason']}")
            cand_rows = [
                [c["occurrence_id"], f"`{c['pairing_key']}`", c["branch"],
                 loc(c["file"], c["line"], c["column"]), c["interpretation"]]
                for c in stale_item.get("same_exception_attribution_candidates", [])
            ]
            if cand_rows:
                add("  - 同一例外在当前原文中的归属候选（引用已跳到当前位置）：")
                add("")
                add("  " + _md_table(
                    ["出现 ID", "当前配对", "分支", "当前位置", "解释"], cand_rows
                ).replace("\n", "\n  "))
                add("")
        if recon["unapproved_current"]:
            add("### 6.3 当前原文中尚无同分支批准的出现")
            add("")
            add(_md_table(
                ["出现 ID", "分支", "配对", "位置", "表面原文"],
                [[u["occurrence_id"], u["branch"], f"`{u['pairing_key']}`",
                  loc(u["file"], u["line"], u["column"]), f"`{u['surface_text']}`"]
                 for u in recon["unapproved_current"]],
            ))
            add("")

    # Simple table pointer ---------------------------------------------------
    table = report.get("simple_symbol_table")
    if table:
        add("## 7. 普通符号简表（无位置要求，可单独查看）")
        add("")
        add(f"独立文件：`symbols_simple.md` / `symbols_simple.csv` / `symbols_simple.json`；"
            f"生成 API：`{table['api']}`")
        add("")
        add(_md_table(
            ["#", "规范符号键", "类型", "别名", "出现记录数", "分支"],
            [[row["order"], f"`{row['symbol_key']}`", row["symbol_type"],
              ", ".join(f"`{a}`" for a in row["aliases"]) or "—",
              row["occurrence_record_count"], ", ".join(row["branches"])]
             for row in table["symbols"]],
        ))
        add("")

    # Verification ----------------------------------------------------------
    if verification is not None:
        add("## 8. 写入→重读核对结果")
        add("")
        check_rows = [
            [c["id"], "✅" if c["ok"] else "❌", c["title"]]
            for c in verification["checks"]
        ]
        add(_md_table(["核对项", "结果", "说明"], check_rows))
        add("")

    add("## 9. 可重跑入口")
    add("")
    add("```sh")
    add("# 一键：基线审计 + 交换归属审计 + 独立简表 + 重读核对 + 原型自测")
    add("./forensic_proto/run_demo.sh")
    add("")
    add("# 或分步执行（仓库根目录，使用 .venv 或设置 PYTHONPATH=src）")
    add("python -m forensic_proto.cli audit --snapshot baseline \\")
    add("  --out forensic_proto/out/baseline")
    add("python -m forensic_proto.cli audit --snapshot swapped-attribution \\")
    add("  --out forensic_proto/out/swapped-attribution")
    add("python -m forensic_proto.cli symbols --snapshot baseline \\")
    add("  --out forensic_proto/out/baseline")
    add("python -m forensic_proto.cli verify \\")
    add("  --report forensic_proto/out/baseline/forensic_report.json")
    add("python -m pytest -q -o addopts= forensic_proto/test_forensic_proto.py")
    add("```")
    add("")
    return "\n".join(lines)
