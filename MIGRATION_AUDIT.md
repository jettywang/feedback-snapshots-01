# 迁移核对交付说明：隐私保留边界 × 地区本地日期 × 工作簿纪元 × 时区证据

任务 `FB-20261208-WORK-58657`。完整可复跑套件在 `migration_audit/`，
完整报告见 `migration_audit/out/reconciliation_report.md`，机器结果见
`migration_audit/out/reconciliation.json`。

## 复跑

```sh
./migration_audit/run.sh                 # 重建两份纪元短表+旧表，读回核对并出报告（退出码 0=全过）
.venv/bin/python migration_audit/run_audit.py --check   # 仅读回现有产物复核
.venv/bin/python -m pytest migration_audit/tests -q     # 12 项测试
```

最近一次复跑：**126 项自动检查全部 PASS，12 个 pytest 全部通过，仓库基线 29 项测试通过**。

## 短表一：Excel 1900 纪元（`migration_audit/out/workbooks/retention_short_table_epoch1900.xlsx`）

| 记录 | 场景 | 证据（类别） | 显示表面 `yyyy-mm-dd hh:mm:ss` | XML 实际序列 | 复算本地日期 | 保留至 | 决定 |
|---|---|---|---|---:|---|---|---|
| REC-CROSS-SH | 同一时刻跨地区·上海 | `Asia/Shanghai`（地区 +08:00） | 2024-01-01 08:30:00 | `45292.35416666666` | 2024-01-01 | 2027-01-01 | RETAIN |
| REC-CROSS-LA | 同一时刻跨地区·美西 | `America/Los_Angeles`（地区 -08:00） | 2023-12-31 16:30:00 | `45291.6875` | 2023-12-31 | 2026-12-31 | RETAIN |
| REC-DST-NY-1 | 回拨表面 01:30 第一次 | 批准偏移 `-04:00` | 2024-11-03 01:30:00 | `45599.0625` | 2024-11-03 | 2027-11-03 | RETAIN（UTC 05:30Z） |
| REC-DST-NY-2 | 回拨表面 01:30 第二次 | 批准偏移 `-05:00` | 2024-11-03 01:30:00 | `45599.0625` | 2024-11-03 | 2027-11-03 | RETAIN（UTC 06:30Z） |
| REC-LEGACY-NOTZ | 旧值无可靠时区来源 | `NONE`（依据不足） | 2024-11-03 01:30:00 | `45599.0625` | 不计算 | — | **HOLD_FOR_AUDIT** |
| REC-EXPIRED-SG | 到期对照·新加坡 | `Asia/Singapore`（地区 +08:00） | 2021-06-15 09:00:00 | `44362.375` | 2021-06-15 | 2024-06-15 | DISPOSE_ELIGIBLE |

## 短表二：Excel 1904 纪元（`migration_audit/out/workbooks/retention_short_table_epoch1904.xlsx`）

显示表面与上表逐行相同；`xl/workbook.xml` 带 `workbookPr date1904="1"`，同一表面序列恰好多减 1462：

| 记录 | 显示表面 | XML 实际序列 | 本地日期/保留至/决定 |
|---|---|---:|---|
| REC-CROSS-SH | 2024-01-01 08:30:00 | `43830.35416666666` | 2024-01-01 / 2027-01-01 / RETAIN |
| REC-CROSS-LA | 2023-12-31 16:30:00 | `43829.6875` | 2023-12-31 / 2026-12-31 / RETAIN |
| REC-DST-NY-1 | 2024-11-03 01:30:00 | `44137.0625` | 2024-11-03 / 2027-11-03 / RETAIN |
| REC-DST-NY-2 | 2024-11-03 01:30:00 | `44137.0625` | 2024-11-03 / 2027-11-03 / RETAIN |
| REC-LEGACY-NOTZ | 2024-11-03 01:30:00 | `44137.0625` | 不计算 / — / **HOLD_FOR_AUDIT** |
| REC-EXPIRED-SG | 2021-06-15 09:00:00 | `42900.375` | 2021-06-15 / 2024-06-15 / DISPOSE_ELIGIBLE |

## 核对闭环要点

- **实际序列对上**：验证器用标准库直接解析三份 xlsx 的工作表 XML，逐单元格取 `<v>` 原始序列与
  `workbook.xml` 纪元标志、`styles.xml` 日期格式；`reconciliation.json` 记录到单元格引用（如 `E2`）。
- **证据三类分开**：地区证据 3 条（IANA）、批准偏移证据 2 条（回拨双时刻）、依据不足 1 条（缺证旧值）；
  证据包 `migration_audit/inputs/migration_inputs.json` 含批准单号与批准时间。
- **独立时间计算**：`auditkit/timecore.py` 不依赖 XlsxWriter 实现纪元换算与 zoneinfo 解析；
  测试另将其与 `xlsxwriter.utility._datetime_to_excel_datetime` 交叉比对到 ULP。
- **迁移前后一致**：旧表 `legacy_privacy_archive_epoch1900.xlsx` 中上海/美西两行因写入前剥离时区
  同为序列 `45292.02083333334`，按各自批准地区复算得 `2024-01-01` 与 `2023-12-31` 两个本地日期；
  6 条记录在旧表/1900/1904 三处决定全部 parity 一致。
- **缺证不猜测**：`REC-LEGACY-NOTZ` 与回拨两行显示完全相同，但无地区/偏移来源，
  三份产物均强制 `HOLD_FOR_AUDIT`、保留日期留空，进入内审核对。
- **边界分叉实证**：基准日 2026-12-08 两跨地区行均 RETAIN（美西 2026-12-31 到期）；
  检查点 2027-01-01 美西 `DISPOSE_ELIGIBLE`、上海仍 `RETAIN`。
