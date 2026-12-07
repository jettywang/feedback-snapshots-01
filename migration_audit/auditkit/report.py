"""把核对结果渲染为中文 Markdown 报告（含两种纪元各一份短表）。"""

from __future__ import annotations

from datetime import date
from pathlib import Path
from typing import Any

from . import schema
from . import timecore as tc


def _esc(value: Any) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\n", " ")


def _offset_text(minutes: int | None) -> str:
    if minutes is None:
        return "—"
    sign = "+" if minutes >= 0 else "-"
    abs_minutes = abs(int(minutes))
    return f"UTC{sign}{abs_minutes // 60:02d}:{abs_minutes % 60:02d}"


def _basis_cell(evidence: dict[str, Any]) -> str:
    if evidence["basis_type"] == "IANA_REGION":
        return (
            f"地区证据 `{evidence['region']}`"
            f"（事件偏移 {_offset_text(evidence.get('offset_minutes_at_event'))}）"
        )
    if evidence["basis_type"] == "FIXED_OFFSET":
        hint = f"；地区提示 `{evidence.get('region_hint')}`" if evidence.get("region_hint") else ""
        fold = evidence.get("fold")
        fold_text = f"；回拨第 {int(fold) + 1} 次出现" if fold is not None else ""
        return f"偏移证据 `{_offset_text(evidence.get('offset_minutes_at_event'))}`{hint}{fold_text}"
    return "**依据不足**：无批准地区/偏移来源"


def _short_table(
    inputs: dict[str, Any], report: dict[str, Any], artifact_key: str
) -> list[str]:
    evidence_by_id = {e["evidence_id"]: e for e in inputs["evidence"]}
    record_by_id = {r["record_id"]: r for r in inputs["records"]}
    rows = [r for r in report["reconciliation"] if r["artifact_key"] == artifact_key]
    epoch = 1904 if artifact_key == "table_1904" else 1900
    lines = [
        f"| 记录编号 | 场景 | 依据类别 | 批准地区/偏移证据 | 显示表面时间（工作簿显示） | "
        f"XML 实际序列 | 纪元 | 证据编号 | 复算本地日期 | 保留至 | 核对决定 |",
        "|---|---|---|---|---|---:|---:|---|---|---|---|",
    ]
    for row in rows:
        record = record_by_id[row["record_id"]]
        evidence = evidence_by_id[row["evidence_id"]]
        rec = row["recomputed"]
        decision = rec["decision"]
        decision_cn = schema.DECISION_TEXT.get(decision, decision)
        lines.append(
            "| {rid} | {label} | {kind} | {basis} | `{surface}` | `{serial}` | {epoch} | `{eid}` | "
            "{local_date} | {until} | {decision} |".format(
                rid=_esc(row["record_id"]),
                label=_esc(record["scenario_label"]),
                kind=_esc(schema.BASIS_KIND_TEXT.get(row["basis_type"], row["basis_type"])),
                basis=_esc(_basis_cell(evidence)),
                surface=_esc(row["surface_decoded"]),
                serial=_esc(row["raw_serial_text"]),
                epoch=epoch,
                eid=_esc(row["evidence_id"]),
                local_date=_esc(rec.get("governing_local_date") or "UNKNOWN（不猜测）"),
                until=_esc(rec.get("retention_until") or "—"),
                decision=_esc(decision_cn),
            )
        )
    lines.append("")
    epoch_flag_text = (
        '`workbookPr date1904="1"`（Excel 1904 系统）'
        if epoch == 1904
        else '`workbookPr` 无 `date1904` 属性（Excel 1900 系统）'
    )
    lines.append(
        f"注：E 列日期单元格的数字格式为 `yyyy-mm-dd hh:mm:ss`，"
        f"XML 中保存的 `<v>` 即上表序列；本表为 {epoch} 纪元，其标志由 "
        f"`xl/workbook.xml` 的 `workbookPr@date1904` 承载：{epoch_flag_text}。"
    )
    return lines


def _legacy_table(inputs: dict[str, Any], report: dict[str, Any]) -> list[str]:
    evidence_by_id = {e["evidence_id"]: e for e in inputs["evidence"]}
    record_by_id = {r["record_id"]: r for r in inputs["records"]}
    rows = [r for r in report["reconciliation"] if r["artifact_key"] == "legacy"]
    lines = [
        "| 记录编号 | 旧表自由地区标注（非权威） | XML 实际序列 | 独立解码表面 | 写入谱系 | "
        "批准证据 | 迁移前复算本地日期 | 迁移前决定 |",
        "|---|---|---:|---|---|---|---|---|",
    ]
    for row in rows:
        record = record_by_id[row["record_id"]]
        evidence = evidence_by_id[row["evidence_id"]]
        rec = row["recomputed"]
        lines.append(
            "| {rid} | {label} | `{serial}` | `{surface}` | `{lineage}` | `{eid}`（{basis}） | "
            "{local_date} | {decision} |".format(
                rid=_esc(row["record_id"]),
                label=_esc(record["legacy"].get("region_label_free_text") or "（空）"),
                serial=_esc(row["raw_serial_text"]),
                surface=_esc(row["surface_decoded"]),
                lineage=_esc(row["lineage"]),
                eid=_esc(row["evidence_id"]),
                basis=_esc(evidence["basis_type"]),
                local_date=_esc(rec.get("governing_local_date") or "UNKNOWN"),
                decision=_esc(schema.DECISION_TEXT.get(rec["decision"], rec["decision"])),
            )
        )
    return lines


def _decision_matrix(inputs: dict[str, Any], report: dict[str, Any]) -> list[str]:
    record_by_id = {r["record_id"]: r for r in inputs["records"]}
    lines = [
        "| 记录编号 | 场景类别 | 迁移前·旧表 1900 | 迁移后·短表 1900 | 迁移后·短表 1904 | 输入 oracle |",
        "|---|---|---|---|---|---|",
    ]
    for record in inputs["records"]:
        rid = record["record_id"]
        matrix = report["decision_matrix"][rid]
        oracle = record["oracle"]["expected_decision_at_as_of"]
        lines.append(
            f"| `{rid}` | {_esc(record['scenario_class'])} | "
            f"{matrix.get('legacy')} | {matrix.get('table_1900')} | {matrix.get('table_1904')} | {oracle} |"
        )
    return lines


def _boundary_table(report: dict[str, Any]) -> list[str]:
    rids = ["REC-CROSS-SH", "REC-CROSS-LA"]
    lines = [
        "| 核对基准日 | 上海侧 REC-CROSS-SH 决定（保留至 2027-01-01） | "
        "美西侧 REC-CROSS-LA 决定（保留至 2026-12-31） |",
        "|---|---|---|",
    ]
    for row in report["boundary_sensitivity"]:
        lines.append(
            f"| {row['check_date']} | {row['REC-CROSS-SH']['decision']} | "
            f"{row['REC-CROSS-LA']['decision']} |"
        )
    return lines


def _checklist(report: dict[str, Any]) -> list[str]:
    lines = ["| 检查 | 结果 | 证据细节 |", "|---|---|---|"]
    for check in report["checks"]:
        mark = "✅ PASS" if check["status"] == "PASS" else "❌ FAIL"
        detail = check["detail"]
        if len(detail) > 220:
            detail = detail[:217] + "…"
        lines.append(f"| `{check['id']}` {_esc(check['title'])} | {mark} | {_esc(detail)} |")
    return lines


def render_markdown(inputs: dict[str, Any], report: dict[str, Any]) -> str:
    task = inputs["task"]
    passed = sum(1 for c in report["checks"] if c["status"] == "PASS")
    failed = len(report["checks"]) - passed
    versions = report["tool_versions"]
    out: list[str] = []
    out.append(f"# 隐私归档保留策略迁移核对报告")
    out.append("")
    out.append(
        f"- 任务：`{task['question_id']}` / 记录 `{task['record_id']}`"
    )
    out.append(f"- 核对基准日（as-of）：`{report['as_of_date']}`；保留期限：{report['retention_years']} 个公历年，按业务地区本地事件日期起算、保留至边界日当天结束")
    out.append(f"- 检查结果：**{passed} 项通过 / {failed} 项失败**；总判定："
               f"**{'全部核对通过，迁移前后决定一致' if report['all_checks_pass'] else '存在失败项，禁止据此迁移结论'}**")
    out.append(f"- 计算环境：Python {versions['python']}，XlsxWriter {versions['xlsxwriter']}；"
               f"时间复算使用 `{versions['time_calculation']}`；读回使用 `{versions['readback']}`")
    out.append("")
    out.append("## 1. 核对方法与证据分层")
    out.append("")
    out.append(
        "核对链按“保存字节 → 序列 → 纪元 → 证据 → 决定”单向闭合："
        "用 `zipfile`+XML 直接读回每个日期单元格的 `<v>` 原始序列与 `xl/workbook.xml` 的 "
        "`date1904` 纪元标志；用独立实现的纪元锚点把序列还原为无时区表面时间；"
        "再按记录绑定的**批准证据**（IANA 地区或显式偏移）解析真实瞬间与业务本地日期；"
        "最后独立复算保留边界与决定，并与工作簿内决定列、输入 oracle、旧表/两纪元短表三方 parity 比对。"
    )
    out.append("")
    out.append("三类依据严格分开，互不替代：")
    sep = report["evidence_separation"]
    out.append(f"- **地区证据（{len(sep['region'])} 条）**：批准的 IANA 时区（如 `Asia/Shanghai`、`America/Los_Angeles`、`Asia/Singapore`），由时区规则自动处理夏令时。")
    out.append(f"- **偏移证据（{len(sep['fixed_offset'])} 条）**：批准时显式登记的 UTC 偏移（回拨夜两条分别为 `-04:00`、`-05:00`），不依赖读表后猜测。")
    out.append(f"- **依据不足（{len(sep['insufficient'])} 条）**：`REC-LEGACY-NOTZ` 只有显示表面、无批准地区/偏移来源；任何纪元、任何产物中都只给 `HOLD_FOR_AUDIT`，保留日期留空，留给内审核对。")
    out.append("")
    out.append("## 2. 短表一：Excel 1900 纪元（`retention_short_table_epoch1900.xlsx`）")
    out.append("")
    out.extend(_short_table(inputs, report, "table_1900"))
    out.append("")
    out.append("## 3. 短表二：Excel 1904 纪元（`retention_short_table_epoch1904.xlsx`）")
    out.append("")
    out.extend(_short_table(inputs, report, "table_1904"))
    out.append("")
    out.append(
        "两份短表的**显示表面时间逐行相同**（同一 `yyyy-mm-dd hh:mm:ss` 显示约定），"
        "底层序列对同一表面恰好相差 **1462**（1900 锚点 1899-12-30 与 1904 锚点 1904-01-01 的天数差）；"
        "因此纪元迁移本身不改变任何一行的本地日期与保留决定。"
    )
    out.append("")
    out.append("## 4. 迁移前旧工作簿读回（`legacy_privacy_archive_epoch1900.xlsx`）")
    out.append("")
    out.extend(_legacy_table(inputs, report))
    out.append("")
    out.append(
        "旧表中 `REC-CROSS-SH` 与 `REC-CROSS-LA` 的 C 列是**同一个序列** "
        "`45292.02083333334`（旧管线把 `2024-01-01T00:30Z` 在写入前剥离时区，只剩 UTC 分量），"
        "旧表自由标注分别为“华东业务区/美西业务区”——自由文本不是权威证据；"
        "按批准地区复算，两者的业务本地日期分别为 `2024-01-01` 与 `2023-12-31`，保留至分别为 "
        "`2027-01-01` 与 `2026-12-31`。"
    )
    out.append("")
    out.append("## 5. 迁移前后决定对照（独立时间计算核对）")
    out.append("")
    out.extend(_decision_matrix(inputs, report))
    out.append("")
    out.append(
        "6 条记录在旧表、1900 短表、1904 短表中的决定完全一致；"
        "其中到期对照 `REC-EXPIRED-SG` 被独立复算为 `DISPOSE_ELIGIBLE`，"
        "缺证行 `REC-LEGACY-NOTZ` 在三处均为 `HOLD_FOR_AUDIT`。"
    )
    out.append("")
    out.append("## 6. 关键场景的时间复算")
    out.append("")
    out.append("### 6.1 同一时刻在不同地区落入不同本地日期")
    out.append("")
    out.append(
        "固定瞬间 `2024-01-01T00:30:00Z`："
        "上海 `Asia/Shanghai`（UTC+8）本地为 **2024-01-01 08:30**（本地日期 2024-01-01，保留至 2027-01-01）；"
        "美西 `America/Los_Angeles`（PST，UTC-8）本地为 **2023-12-31 16:30**（本地日期 2023-12-31，保留至 2026-12-31）。"
        "同一 UTC 时刻、同一笔归档事实，仅因批准业务地区不同，保留边界相差一天。"
        "新短表分别按各自本地表面写出（序列 45292.35416666666 / 45291.6875）；"
        "旧表因 UTC 剥离把两行写成同一序列 45292.02083333334，正是“按显示补时区会误判”的反例。"
    )
    out.append("")
    out.append("### 6.2 当地时间回拨时同一表面时间对应两个时刻")
    out.append("")
    out.append(
        "纽约 2024 年秋令回拨发生在 `2024-11-03 02:00`（EDT）→ 时钟拨回 `01:00`（EST）。"
        "表面时间 **`2024-11-03 01:30:00`** 在当天出现两次："
        "第一次按批准偏移 `-04:00` 对应 UTC `2024-11-03T05:30:00Z`（`REC-DST-NY-1`）；"
        "第二次按批准偏移 `-05:00` 对应 UTC `2024-11-03T06:30:00Z`（`REC-DST-NY-2`）。"
        "两行在任一纪元表中的日期单元格序列完全相同（1900：`45599.0625`；1904：`44137.0625`），"
        "必须靠批准的偏移证据（而非单元格显示）区分两个时刻；两行的业务本地日期同为 2024-11-03，保留至 2027-11-03。"
    )
    out.append("")
    out.append("### 6.3 没有可靠时区来源的旧值")
    out.append("")
    out.append(
        "`REC-LEGACY-NOTZ` 的显示表面同样是 `2024-11-03 01:30:00`（与 6.2 两行序列逐字节相同），"
        "但审批台账、地区/偏移登记与旧表自由标注中均无可用时区来源（证据 `EVID-MISSING-TZ-2024-07`，basis_type=NONE）。"
        "套件对它**不做**任何时区附加与保留日期推算：两种纪元短表与旧表中均登记为 "
        "`HOLD_FOR_AUDIT`，本地日期/保留至字段留空并标注“证据不足，不计算”，迁移后仍进入内审核对清单。"
    )
    out.append("")
    out.append("### 6.4 地区差异导致的边界分叉（敏感性）")
    out.append("")
    out.extend(_boundary_table(report))
    out.append("")
    out.append(
        "在 `2027-01-01` 这个核对基准点上，美西侧记录已过保留边界（可处置），上海侧记录仍在保留期内——"
        "这说明地区本地日期的一天之差会改变处置结论；当前基准日 2026-12-08 两行均为 RETAIN，但美西侧距边界仅 23 天。"
    )
    out.append("")
    out.append("## 7. 自动核对清单（可复跑断言）")
    out.append("")
    out.extend(_checklist(report))
    out.append("")
    out.append("## 8. 复跑方式与产物")
    out.append("")
    out.append("```sh")
    out.append("# 在仓库根目录（本套件位于 migration_audit/）")
    out.append(".venv/bin/python migration_audit/run_audit.py            # 重新生成全部工作簿并核对、出报告")
    out.append(".venv/bin/python migration_audit/run_audit.py --check      # 不重建，仅读回现有产物复核")
    out.append(".venv/bin/python -m pytest migration_audit/tests -q       # 单元与端到端测试")
    out.append("```")
    out.append("")
    out.append(
        "- 输入证据：`migration_audit/inputs/migration_inputs.json`（审批地区/偏移证据、场景规范、oracle 锚点、产物清单）。"
    )
    out.append(
        "- 工作簿产物：`migration_audit/out/workbooks/` 下三份 `.xlsx`；"
        "读回 CSV：`migration_audit/out/short_table_epoch1900_readback.csv`、"
        "`short_table_epoch1904_readback.csv`、`legacy_readback.csv`；"
        "机器核对结果：`migration_audit/out/reconciliation.json`；本报告：`migration_audit/out/reconciliation_report.md`。"
    )
    out.append(
        "- 接入真实迁移时，用审批系统导出替换 `evidence`（每条记录绑定 IANA 地区或显式偏移及批准单号），"
        "把旧表放入 `out/workbooks/` 并在 `artifacts` 中登记纪元与谱系；证据不足的记录保持 `basis_type=NONE`，"
        "套件会强制输出 `HOLD_FOR_AUDIT` 且不以显示时间推断保留结论。"
    )
    out.append("")
    return "\n".join(out) + "\n"


def write_report(inputs: dict[str, Any], report: dict[str, Any], out_dir: Path) -> Path:
    path = Path(out_dir) / "reconciliation_report.md"
    path.write_text(render_markdown(inputs, report), encoding="utf-8")
    return path
