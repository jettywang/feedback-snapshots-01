# 隐私归档保留策略迁移核对套件（FB-20261208-WORK-58657）

隐私资料保留边界按**业务地区的本地日期**决定。本套件用一套可复跑的流水线，把
XlsxWriter 两种日期纪元（Excel 1900 / 1904）写出的真实单元格序列、工作簿纪元标志、
以及**批准时保留的地区/偏移证据**对齐，并用独立时间计算复算迁移前后的保留决定。
依据不足的旧值一律 `HOLD_FOR_AUDIT`，不允许按显示时间猜测。

## 一键复跑

```sh
# 仓库根目录（本目录位于 <workspace>/migration_audit/）
./migration_audit/run.sh                 # 重建三份 xlsx，读回核对，生成报告/JSON/CSV
# 或显式使用仓库虚拟环境：
.venv/bin/python migration_audit/run_audit.py
.venv/bin/python migration_audit/run_audit.py --check   # 不重建，仅复核 out/ 现有产物
.venv/bin/python -m pytest migration_audit/tests -q      # 12 个单元/端到端测试
```

退出码 `0` 表示全部断言通过；任何核对失败返回 `1` 并在控制台列出失败项。
仅需 Python 3.12 标准库 + 仓库内 XlsxWriter 3.3.5（`.venv` 已 editable 安装），
时间时区使用 stdlib `zoneinfo`（本机系统 tzdata 含 `Asia/Shanghai`、
`America/Los_Angeles`、`America/New_York`、`Asia/Singapore`）。

## 交付物

- `inputs/migration_inputs.json`：唯一输入事实包。
  - `evidence`：批准时的地区/偏移证据，分三类：`IANA_REGION`（3 条）、
    `FIXED_OFFSET`（2 条）、`NONE`（1 条，缺证登记）；含批准单号、批准日期、偏移、fold。
  - `records`：6 条记录的场景规范、规范 UTC 瞬间、旧表写入谱系与**独立 oracle 锚点**
    （手算本地日期、保留至、决定、两纪元序列）。
  - `artifacts`：三份产物的文件名、工作表名、纪元。
- `out/workbooks/`：
  - `retention_short_table_epoch1900.xlsx` —— **短表一（1900 纪元）**，工作表 `保留核对_1900`。
  - `retention_short_table_epoch1904.xlsx` —— **短表二（1904 纪元）**，工作表 `保留核对_1904`。
  - `legacy_privacy_archive_epoch1900.xlsx` —— 迁移前旧表夹具（1900；跨地区两行用
    aware UTC + `remove_timezone=True` 写入，复现“写入前去掉时区信息”）。
  - 每份工作簿含 `核对说明`/`旧表说明` 说明页。
- `out/reconciliation_report.md`：中文核对报告，含两种纪元各一份完整短表、旧表读回表、
  迁移前后决定矩阵、三个关键场景复算、边界敏感性与 126 项检查清单。
- `out/reconciliation.json`：机器可读的完整对账结果（每个单元格的引用、XML 原始序列、
  解码表面、证据 join、复算结论、全部检查状态）。
- `out/short_table_epoch1900_readback.csv`、`short_table_epoch1904_readback.csv`、
  `out/legacy_readback.csv`：从产物读回并复算后的 CSV（UTF-8-BOM，可直接 Excel 打开）。
- `auditkit/`：
  - `timecore.py`：**独立时间计算**——两纪元序列编解码（1900 锚点 1899-12-30、
    1904 锚点 1904-01-01，同表面序列差 1462）、IANA/固定偏移解析、回拨 fold、
    保留年限与决定；不导入 XlsxWriter。
  - `readback.py`：仅用 `zipfile`+`ElementTree` 解析 xlsx 的 `workbook.xml`
    （`date1904`）、`styles.xml`（数字格式）、`sharedStrings.xml` 与工作表 XML，
    保留每个单元格的原始 `<v>` 文本。
  - `build_workbooks.py`：用仓库 XlsxWriter 生成三份工作簿；日期单元格保持
    `yyyy-mm-dd hh:mm:ss` 显示约定，另设“独立编码序列对照”数值列供交叉验证。
  - `verify.py`：126 项断言（C1 纪元标志、C2 日期格式、C3 序列还原、C4 双编码一致、
    C5 纪元差 1462、C6 规范瞬间/oracle、C7 迁移前后 parity、C8 工作簿结论列、
    C9 缺证 HOLD 与同显示分组、C11 边界分叉、C12 三类证据分离）。
  - `report.py` / `pipeline.py` / `schema.py`：报告渲染、流水线编排、表头约定。
- `tests/test_auditkit.py`：硬编码 oracle 锚点、timecore 与 XlsxWriter 编码器交叉一致、
  跨日/回拨/缺证场景、tmp 目录端到端流水线与 `--check` 等价路径。

## 场景与结论（基准日 2026-12-08，保留 3 年，含边界日）

| 记录 | 场景 | 证据类别 | 关键时间事实 | 本地日期 | 保留至 | 决定 |
|---|---|---|---|---|---|---|
| `REC-CROSS-SH` | 同一 UTC 瞬间跨地区 | IANA `Asia/Shanghai` | `2024-01-01T00:30Z` → 本地 `2024-01-01 08:30`（+08:00） | 2024-01-01 | 2027-01-01 | RETAIN |
| `REC-CROSS-LA` | 同一 UTC 瞬间跨地区 | IANA `America/Los_Angeles` | 同瞬间 → 本地 `2023-12-31 16:30`（-08:00 PST） | 2023-12-31 | 2026-12-31 | RETAIN（距边界 23 天） |
| `REC-DST-NY-1` | 回拨同一表面时间第一次 | 批准偏移 `-04:00` | 表面 `2024-11-03 01:30` → UTC `05:30Z` | 2024-11-03 | 2027-11-03 | RETAIN |
| `REC-DST-NY-2` | 回拨同一表面时间第二次 | 批准偏移 `-05:00` | 同表面 → UTC `06:30Z` | 2024-11-03 | 2027-11-03 | RETAIN |
| `REC-LEGACY-NOTZ` | 旧值无可靠时区来源 | `NONE` | 显示与回拨两行完全相同（序列 `45599.0625`/`44137.0625`）但无证据 | 不计算 | — | **HOLD_FOR_AUDIT** |
| `REC-EXPIRED-SG` | 到期对照 | IANA `Asia/Singapore` | 本地 `2021-06-15 09:00`（+08:00） | 2021-06-15 | 2024-06-15 | DISPOSE_ELIGIBLE |

关键对账事实：

- 两纪元短表显示表面逐行相同；同一表面的 XML 序列差恒为 **1462**
  （如上海跨日行 `45292.35416666666` vs `43830.35416666666`），
  `xl/workbook.xml` 中仅 1904 表有 `workbookPr date1904="1"`。
- 旧表中上海/美西两行被 UTC 剥离写成**同一序列** `45292.02083333334`，
  靠各自批准地区复算才得到相差一天的保留边界；在 `2027-01-01` 检查点，
  美西已 `DISPOSE_ELIGIBLE` 而上海仍 `RETAIN`。
- 回拨两行与缺证行在同一纪元内序列完全相同（`45599.0625`）；
  前两者靠批准偏移区分两个时刻，第三者无证据，强制留审。
- 6 条记录在旧表、1900 短表、1904 短表中的决定两两一致（C7 parity）。

## 接入真实迁移

1. 用审批/合规系统的导出替换 `inputs/migration_inputs.json` 的 `evidence`：
   每条记录绑定批准的 IANA 地区或显式偏移、批准单号与批准日期；
   无法取得可靠时区来源的记录置 `basis_type:"NONE"`（套件不会猜测）。
2. 把真实旧工作簿放入 `out/workbooks/`（或自定义 `--out` 目录），在 `artifacts`
   登记文件名、工作表名、纪元（1900/1904）与写入谱系
   （`utc_stripped_remove_timezone` 或 `naive_local_wall`）。
3. 调整 `task.audit_as_of` 与 `retention_policy.retention_years`。
4. 运行 `run_audit.py`；以 `reconciliation_report.md` / `reconciliation.json`
   作为迁移核对归档；任一 C 类检查失败即退出码 1，需人工排查后重跑。

## 设计边界

- 本套件不修改 `xlsxwriter/` 源码；它把仓库内 XlsxWriter 作为被核对的写入机制，
  读回与时间复算走独立标准库路径，并用测试证明两套纪元编码一致到浮点 ULP。
- 套件处理秒级精度的现代日期（2000–2026）；Excel 1900 系统虚构 1900-02-29 的
  早期日期怪癖不影响本场景，`timecore` 采用对现代日期与 Excel 一致的
  `1899-12-30 + 序列` 锚点。
- 证据包中的审批记录为任务夹具数据（明确标注为模拟批准单号）；真实使用时必须替换为
  实际审批凭证，套件只保证“证据→序列→决定”的对账逻辑与缺证拦截，不替代合规判断。
