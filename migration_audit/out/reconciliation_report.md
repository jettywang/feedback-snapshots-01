# 隐私归档保留策略迁移核对报告

- 任务：`FB-20261208-WORK-58657` / 记录 `reczz28fq9PnP1xs`
- 核对基准日（as-of）：`2026-12-08`；保留期限：3 个公历年，按业务地区本地事件日期起算、保留至边界日当天结束
- 检查结果：**126 项通过 / 0 项失败**；总判定：**全部核对通过，迁移前后决定一致**
- 计算环境：Python 3.12.11，XlsxWriter 3.3.5；时间复算使用 `auditkit.timecore（stdlib datetime/zoneinfo，独立于 XlsxWriter）`；读回使用 `auditkit.readback（stdlib zipfile + ElementTree 解析 XML）`

## 1. 核对方法与证据分层

核对链按“保存字节 → 序列 → 纪元 → 证据 → 决定”单向闭合：用 `zipfile`+XML 直接读回每个日期单元格的 `<v>` 原始序列与 `xl/workbook.xml` 的 `date1904` 纪元标志；用独立实现的纪元锚点把序列还原为无时区表面时间；再按记录绑定的**批准证据**（IANA 地区或显式偏移）解析真实瞬间与业务本地日期；最后独立复算保留边界与决定，并与工作簿内决定列、输入 oracle、旧表/两纪元短表三方 parity 比对。

三类依据严格分开，互不替代：
- **地区证据（3 条）**：批准的 IANA 时区（如 `Asia/Shanghai`、`America/Los_Angeles`、`Asia/Singapore`），由时区规则自动处理夏令时。
- **偏移证据（2 条）**：批准时显式登记的 UTC 偏移（回拨夜两条分别为 `-04:00`、`-05:00`），不依赖读表后猜测。
- **依据不足（1 条）**：`REC-LEGACY-NOTZ` 只有显示表面、无批准地区/偏移来源；任何纪元、任何产物中都只给 `HOLD_FOR_AUDIT`，保留日期留空，留给内审核对。

## 2. 短表一：Excel 1900 纪元（`retention_short_table_epoch1900.xlsx`）

| 记录编号 | 场景 | 依据类别 | 批准地区/偏移证据 | 显示表面时间（工作簿显示） | XML 实际序列 | 纪元 | 证据编号 | 复算本地日期 | 保留至 | 核对决定 |
|---|---|---|---|---|---:|---:|---|---|---|---|
| REC-CROSS-SH | 同一时刻·上海业务区（本地日期跨入新年） | 地区证据（IANA 时区） | 地区证据 `Asia/Shanghai`（事件偏移 UTC+08:00） | `2024-01-01 08:30:00` | `45292.35416666666` | 1900 | `APR-RET-2024-0091` | 2024-01-01 | 2027-01-01 | RETAIN 保留 |
| REC-CROSS-LA | 同一时刻·美西业务区（本地日期仍在上一年） | 地区证据（IANA 时区） | 地区证据 `America/Los_Angeles`（事件偏移 UTC-08:00） | `2023-12-31 16:30:00` | `45291.6875` | 1900 | `APR-RET-2024-0092` | 2023-12-31 | 2026-12-31 | RETAIN 保留 |
| REC-DST-NY-1 | 秋令回拨·表面 01:30 第一次（EDT -04:00） | 偏移证据（批准显式偏移） | 偏移证据 `UTC-04:00`；地区提示 `America/New_York`；回拨第 1 次出现 | `2024-11-03 01:30:00` | `45599.0625` | 1900 | `APR-RET-2024-0207-A` | 2024-11-03 | 2027-11-03 | RETAIN 保留 |
| REC-DST-NY-2 | 秋令回拨·表面 01:30 第二次（EST -05:00） | 偏移证据（批准显式偏移） | 偏移证据 `UTC-05:00`；地区提示 `America/New_York`；回拨第 2 次出现 | `2024-11-03 01:30:00` | `45599.0625` | 1900 | `APR-RET-2024-0207-B` | 2024-11-03 | 2027-11-03 | RETAIN 保留 |
| REC-LEGACY-NOTZ | 旧值·显示与回拨行相同但无时区来源 | 依据不足（无地区/偏移来源） | **依据不足**：无批准地区/偏移来源 | `2024-11-03 01:30:00` | `45599.0625` | 1900 | `EVID-MISSING-TZ-2024-07` | UNKNOWN（不猜测） | — | HOLD_FOR_AUDIT 留内审核对 |
| REC-EXPIRED-SG | 到期对照·新加坡（保留期满可处置） | 地区证据（IANA 时区） | 地区证据 `Asia/Singapore`（事件偏移 UTC+08:00） | `2021-06-15 09:00:00` | `44362.375` | 1900 | `APR-RET-2021-0330` | 2021-06-15 | 2024-06-15 | DISPOSE_ELIGIBLE 到期可处置 |

注：E 列日期单元格的数字格式为 `yyyy-mm-dd hh:mm:ss`，XML 中保存的 `<v>` 即上表序列；本表为 1900 纪元，其标志由 `xl/workbook.xml` 的 `workbookPr@date1904` 承载：`workbookPr` 无 `date1904` 属性（Excel 1900 系统）。

## 3. 短表二：Excel 1904 纪元（`retention_short_table_epoch1904.xlsx`）

| 记录编号 | 场景 | 依据类别 | 批准地区/偏移证据 | 显示表面时间（工作簿显示） | XML 实际序列 | 纪元 | 证据编号 | 复算本地日期 | 保留至 | 核对决定 |
|---|---|---|---|---|---:|---:|---|---|---|---|
| REC-CROSS-SH | 同一时刻·上海业务区（本地日期跨入新年） | 地区证据（IANA 时区） | 地区证据 `Asia/Shanghai`（事件偏移 UTC+08:00） | `2024-01-01 08:30:00` | `43830.35416666666` | 1904 | `APR-RET-2024-0091` | 2024-01-01 | 2027-01-01 | RETAIN 保留 |
| REC-CROSS-LA | 同一时刻·美西业务区（本地日期仍在上一年） | 地区证据（IANA 时区） | 地区证据 `America/Los_Angeles`（事件偏移 UTC-08:00） | `2023-12-31 16:30:00` | `43829.6875` | 1904 | `APR-RET-2024-0092` | 2023-12-31 | 2026-12-31 | RETAIN 保留 |
| REC-DST-NY-1 | 秋令回拨·表面 01:30 第一次（EDT -04:00） | 偏移证据（批准显式偏移） | 偏移证据 `UTC-04:00`；地区提示 `America/New_York`；回拨第 1 次出现 | `2024-11-03 01:30:00` | `44137.0625` | 1904 | `APR-RET-2024-0207-A` | 2024-11-03 | 2027-11-03 | RETAIN 保留 |
| REC-DST-NY-2 | 秋令回拨·表面 01:30 第二次（EST -05:00） | 偏移证据（批准显式偏移） | 偏移证据 `UTC-05:00`；地区提示 `America/New_York`；回拨第 2 次出现 | `2024-11-03 01:30:00` | `44137.0625` | 1904 | `APR-RET-2024-0207-B` | 2024-11-03 | 2027-11-03 | RETAIN 保留 |
| REC-LEGACY-NOTZ | 旧值·显示与回拨行相同但无时区来源 | 依据不足（无地区/偏移来源） | **依据不足**：无批准地区/偏移来源 | `2024-11-03 01:30:00` | `44137.0625` | 1904 | `EVID-MISSING-TZ-2024-07` | UNKNOWN（不猜测） | — | HOLD_FOR_AUDIT 留内审核对 |
| REC-EXPIRED-SG | 到期对照·新加坡（保留期满可处置） | 地区证据（IANA 时区） | 地区证据 `Asia/Singapore`（事件偏移 UTC+08:00） | `2021-06-15 09:00:00` | `42900.375` | 1904 | `APR-RET-2021-0330` | 2021-06-15 | 2024-06-15 | DISPOSE_ELIGIBLE 到期可处置 |

注：E 列日期单元格的数字格式为 `yyyy-mm-dd hh:mm:ss`，XML 中保存的 `<v>` 即上表序列；本表为 1904 纪元，其标志由 `xl/workbook.xml` 的 `workbookPr@date1904` 承载：`workbookPr date1904="1"`（Excel 1904 系统）。

两份短表的**显示表面时间逐行相同**（同一 `yyyy-mm-dd hh:mm:ss` 显示约定），底层序列对同一表面恰好相差 **1462**（1900 锚点 1899-12-30 与 1904 锚点 1904-01-01 的天数差）；因此纪元迁移本身不改变任何一行的本地日期与保留决定。

## 4. 迁移前旧工作簿读回（`legacy_privacy_archive_epoch1900.xlsx`）

| 记录编号 | 旧表自由地区标注（非权威） | XML 实际序列 | 独立解码表面 | 写入谱系 | 批准证据 | 迁移前复算本地日期 | 迁移前决定 |
|---|---|---:|---|---|---|---|---|
| REC-CROSS-SH | 华东业务区 | `45292.02083333334` | `2024-01-01 00:30:00` | `utc_stripped_remove_timezone` | `APR-RET-2024-0091`（IANA_REGION） | 2024-01-01 | RETAIN 保留 |
| REC-CROSS-LA | 美西业务区 | `45292.02083333334` | `2024-01-01 00:30:00` | `utc_stripped_remove_timezone` | `APR-RET-2024-0092`（IANA_REGION） | 2023-12-31 | RETAIN 保留 |
| REC-DST-NY-1 | 纽约 | `45599.0625` | `2024-11-03 01:30:00` | `naive_local_wall` | `APR-RET-2024-0207-A`（FIXED_OFFSET） | 2024-11-03 | RETAIN 保留 |
| REC-DST-NY-2 | 纽约 | `45599.0625` | `2024-11-03 01:30:00` | `naive_local_wall` | `APR-RET-2024-0207-B`（FIXED_OFFSET） | 2024-11-03 | RETAIN 保留 |
| REC-LEGACY-NOTZ | （空） | `45599.0625` | `2024-11-03 01:30:00` | `naive_local_wall` | `EVID-MISSING-TZ-2024-07`（NONE） | UNKNOWN | HOLD_FOR_AUDIT 留内审核对 |
| REC-EXPIRED-SG | 新加坡 | `44362.375` | `2021-06-15 09:00:00` | `naive_local_wall` | `APR-RET-2021-0330`（IANA_REGION） | 2021-06-15 | DISPOSE_ELIGIBLE 到期可处置 |

旧表中 `REC-CROSS-SH` 与 `REC-CROSS-LA` 的 C 列是**同一个序列** `45292.02083333334`（旧管线把 `2024-01-01T00:30Z` 在写入前剥离时区，只剩 UTC 分量），旧表自由标注分别为“华东业务区/美西业务区”——自由文本不是权威证据；按批准地区复算，两者的业务本地日期分别为 `2024-01-01` 与 `2023-12-31`，保留至分别为 `2027-01-01` 与 `2026-12-31`。

## 5. 迁移前后决定对照（独立时间计算核对）

| 记录编号 | 场景类别 | 迁移前·旧表 1900 | 迁移后·短表 1900 | 迁移后·短表 1904 | 输入 oracle |
|---|---|---|---|---|---|
| `REC-CROSS-SH` | cross_region_date_line | RETAIN | RETAIN | RETAIN | RETAIN |
| `REC-CROSS-LA` | cross_region_date_line | RETAIN | RETAIN | RETAIN | RETAIN |
| `REC-DST-NY-1` | dst_fallback_same_wall_twice | RETAIN | RETAIN | RETAIN | RETAIN |
| `REC-DST-NY-2` | dst_fallback_same_wall_twice | RETAIN | RETAIN | RETAIN | RETAIN |
| `REC-LEGACY-NOTZ` | no_reliable_timezone_source | HOLD_FOR_AUDIT | HOLD_FOR_AUDIT | HOLD_FOR_AUDIT | HOLD_FOR_AUDIT |
| `REC-EXPIRED-SG` | expiry_control | DISPOSE_ELIGIBLE | DISPOSE_ELIGIBLE | DISPOSE_ELIGIBLE | DISPOSE_ELIGIBLE |

6 条记录在旧表、1900 短表、1904 短表中的决定完全一致；其中到期对照 `REC-EXPIRED-SG` 被独立复算为 `DISPOSE_ELIGIBLE`，缺证行 `REC-LEGACY-NOTZ` 在三处均为 `HOLD_FOR_AUDIT`。

## 6. 关键场景的时间复算

### 6.1 同一时刻在不同地区落入不同本地日期

固定瞬间 `2024-01-01T00:30:00Z`：上海 `Asia/Shanghai`（UTC+8）本地为 **2024-01-01 08:30**（本地日期 2024-01-01，保留至 2027-01-01）；美西 `America/Los_Angeles`（PST，UTC-8）本地为 **2023-12-31 16:30**（本地日期 2023-12-31，保留至 2026-12-31）。同一 UTC 时刻、同一笔归档事实，仅因批准业务地区不同，保留边界相差一天。新短表分别按各自本地表面写出（序列 45292.35416666666 / 45291.6875）；旧表因 UTC 剥离把两行写成同一序列 45292.02083333334，正是“按显示补时区会误判”的反例。

### 6.2 当地时间回拨时同一表面时间对应两个时刻

纽约 2024 年秋令回拨发生在 `2024-11-03 02:00`（EDT）→ 时钟拨回 `01:00`（EST）。表面时间 **`2024-11-03 01:30:00`** 在当天出现两次：第一次按批准偏移 `-04:00` 对应 UTC `2024-11-03T05:30:00Z`（`REC-DST-NY-1`）；第二次按批准偏移 `-05:00` 对应 UTC `2024-11-03T06:30:00Z`（`REC-DST-NY-2`）。两行在任一纪元表中的日期单元格序列完全相同（1900：`45599.0625`；1904：`44137.0625`），必须靠批准的偏移证据（而非单元格显示）区分两个时刻；两行的业务本地日期同为 2024-11-03，保留至 2027-11-03。

### 6.3 没有可靠时区来源的旧值

`REC-LEGACY-NOTZ` 的显示表面同样是 `2024-11-03 01:30:00`（与 6.2 两行序列逐字节相同），但审批台账、地区/偏移登记与旧表自由标注中均无可用时区来源（证据 `EVID-MISSING-TZ-2024-07`，basis_type=NONE）。套件对它**不做**任何时区附加与保留日期推算：两种纪元短表与旧表中均登记为 `HOLD_FOR_AUDIT`，本地日期/保留至字段留空并标注“证据不足，不计算”，迁移后仍进入内审核对清单。

### 6.4 地区差异导致的边界分叉（敏感性）

| 核对基准日 | 上海侧 REC-CROSS-SH 决定（保留至 2027-01-01） | 美西侧 REC-CROSS-LA 决定（保留至 2026-12-31） |
|---|---|---|
| 2026-12-08 | RETAIN | RETAIN |
| 2026-12-31 | RETAIN | RETAIN |
| 2027-01-01 | RETAIN | DISPOSE_ELIGIBLE |
| 2027-01-02 | DISPOSE_ELIGIBLE | DISPOSE_ELIGIBLE |

在 `2027-01-01` 这个核对基准点上，美西侧记录已过保留边界（可处置），上海侧记录仍在保留期内——这说明地区本地日期的一天之差会改变处置结论；当前基准日 2026-12-08 两行均为 RETAIN，但美西侧距边界仅 23 天。

## 7. 自动核对清单（可复跑断言）

| 检查 | 结果 | 证据细节 |
|---|---|---|
| `C1-legacy` 纪元标志一致：legacy_privacy_archive_epoch1900.xlsx 应为 1900 纪元 | ✅ PASS | workbook.xml workbookPr@date1904=False（属性存在=False），清单纪元=1900 |
| `C1-table_1900` 纪元标志一致：retention_short_table_epoch1900.xlsx 应为 1900 纪元 | ✅ PASS | workbook.xml workbookPr@date1904=False（属性存在=False），清单纪元=1900 |
| `C1-table_1904` 纪元标志一致：retention_short_table_epoch1904.xlsx 应为 1904 纪元 | ✅ PASS | workbook.xml workbookPr@date1904=True（属性存在=True），清单纪元=1904 |
| `C2-FMT-legacy-REC-CROSS-SH` REC-CROSS-SH 日期单元格保留日期显示格式 | ✅ PASS | cell=C2 style=3 numFmtId=164 formatCode='yyyy-mm-dd hh:mm:ss' |
| `C3-SERIAL-legacy-REC-CROSS-SH` REC-CROSS-SH 读回序列可按 1900 纪元还原为预期表面时间 | ✅ PASS | XML <v>=45292.02083333334；独立解码=2024-01-01 00:30:00.000001（秒级对齐 2024-01-01 00:30:00，误差 0.000001s）；预期表面=2024-01-01 00:30:00；预期序列=45292.0208333333 |
| `C4-MIRROR-legacy-REC-CROSS-SH` REC-CROSS-SH 日期单元格序列与独立编码对照列一致 | ✅ PASS | 日期单元格序列=45292.02083333334；对照列=45292.02083333334 |
| `C2-FMT-legacy-REC-CROSS-LA` REC-CROSS-LA 日期单元格保留日期显示格式 | ✅ PASS | cell=C3 style=3 numFmtId=164 formatCode='yyyy-mm-dd hh:mm:ss' |
| `C3-SERIAL-legacy-REC-CROSS-LA` REC-CROSS-LA 读回序列可按 1900 纪元还原为预期表面时间 | ✅ PASS | XML <v>=45292.02083333334；独立解码=2024-01-01 00:30:00.000001（秒级对齐 2024-01-01 00:30:00，误差 0.000001s）；预期表面=2024-01-01 00:30:00；预期序列=45292.0208333333 |
| `C4-MIRROR-legacy-REC-CROSS-LA` REC-CROSS-LA 日期单元格序列与独立编码对照列一致 | ✅ PASS | 日期单元格序列=45292.02083333334；对照列=45292.02083333334 |
| `C2-FMT-legacy-REC-DST-NY-1` REC-DST-NY-1 日期单元格保留日期显示格式 | ✅ PASS | cell=C4 style=3 numFmtId=164 formatCode='yyyy-mm-dd hh:mm:ss' |
| `C3-SERIAL-legacy-REC-DST-NY-1` REC-DST-NY-1 读回序列可按 1900 纪元还原为预期表面时间 | ✅ PASS | XML <v>=45599.0625；独立解码=2024-11-03 01:30:00（秒级对齐 2024-11-03 01:30:00，误差 0.000000s）；预期表面=2024-11-03 01:30:00；预期序列=45599.0625000000 |
| `C4-MIRROR-legacy-REC-DST-NY-1` REC-DST-NY-1 日期单元格序列与独立编码对照列一致 | ✅ PASS | 日期单元格序列=45599.0625；对照列=45599.0625 |
| `C2-FMT-legacy-REC-DST-NY-2` REC-DST-NY-2 日期单元格保留日期显示格式 | ✅ PASS | cell=C5 style=3 numFmtId=164 formatCode='yyyy-mm-dd hh:mm:ss' |
| `C3-SERIAL-legacy-REC-DST-NY-2` REC-DST-NY-2 读回序列可按 1900 纪元还原为预期表面时间 | ✅ PASS | XML <v>=45599.0625；独立解码=2024-11-03 01:30:00（秒级对齐 2024-11-03 01:30:00，误差 0.000000s）；预期表面=2024-11-03 01:30:00；预期序列=45599.0625000000 |
| `C4-MIRROR-legacy-REC-DST-NY-2` REC-DST-NY-2 日期单元格序列与独立编码对照列一致 | ✅ PASS | 日期单元格序列=45599.0625；对照列=45599.0625 |
| `C2-FMT-legacy-REC-LEGACY-NOTZ` REC-LEGACY-NOTZ 日期单元格保留日期显示格式 | ✅ PASS | cell=C6 style=3 numFmtId=164 formatCode='yyyy-mm-dd hh:mm:ss' |
| `C3-SERIAL-legacy-REC-LEGACY-NOTZ` REC-LEGACY-NOTZ 读回序列可按 1900 纪元还原为预期表面时间 | ✅ PASS | XML <v>=45599.0625；独立解码=2024-11-03 01:30:00（秒级对齐 2024-11-03 01:30:00，误差 0.000000s）；预期表面=2024-11-03 01:30:00；预期序列=45599.0625000000 |
| `C4-MIRROR-legacy-REC-LEGACY-NOTZ` REC-LEGACY-NOTZ 日期单元格序列与独立编码对照列一致 | ✅ PASS | 日期单元格序列=45599.0625；对照列=45599.0625 |
| `C2-FMT-legacy-REC-EXPIRED-SG` REC-EXPIRED-SG 日期单元格保留日期显示格式 | ✅ PASS | cell=C7 style=3 numFmtId=164 formatCode='yyyy-mm-dd hh:mm:ss' |
| `C3-SERIAL-legacy-REC-EXPIRED-SG` REC-EXPIRED-SG 读回序列可按 1900 纪元还原为预期表面时间 | ✅ PASS | XML <v>=44362.375；独立解码=2021-06-15 09:00:00（秒级对齐 2021-06-15 09:00:00，误差 0.000000s）；预期表面=2021-06-15 09:00:00；预期序列=44362.3750000000 |
| `C4-MIRROR-legacy-REC-EXPIRED-SG` REC-EXPIRED-SG 日期单元格序列与独立编码对照列一致 | ✅ PASS | 日期单元格序列=44362.375；对照列=44362.375 |
| `C2-FMT-table_1900-REC-CROSS-SH` REC-CROSS-SH 日期单元格保留日期显示格式 | ✅ PASS | cell=E2 style=4 numFmtId=164 formatCode='yyyy-mm-dd hh:mm:ss' |
| `C3-SERIAL-table_1900-REC-CROSS-SH` REC-CROSS-SH 读回序列可按 1900 纪元还原为预期表面时间 | ✅ PASS | XML <v>=45292.35416666666；独立解码=2024-01-01 08:29:59.999999（秒级对齐 2024-01-01 08:30:00，误差 0.000001s）；预期表面=2024-01-01 08:30:00；预期序列=45292.3541666667 |
| `C4-MIRROR-table_1900-REC-CROSS-SH` REC-CROSS-SH 日期单元格序列与独立编码对照列一致 | ✅ PASS | 日期单元格序列=45292.35416666666；对照列=45292.35416666666 |
| `C8-DECCOL-table_1900-REC-CROSS-SH` REC-CROSS-SH 工作簿决定列与读回复算一致（table_1900） | ✅ PASS | 工作簿决定列='RETAIN 保留'；独立复算=RETAIN |
| `C8-DATES-table_1900-REC-CROSS-SH` REC-CROSS-SH 工作簿本地日期/保留至列与复算一致（table_1900） | ✅ PASS | 工作簿本地日期='2024-01-01'；保留至='2027-01-01'；复算本地=2024-01-01；复算至=2027-01-01 |
| `C2-FMT-table_1900-REC-CROSS-LA` REC-CROSS-LA 日期单元格保留日期显示格式 | ✅ PASS | cell=E3 style=4 numFmtId=164 formatCode='yyyy-mm-dd hh:mm:ss' |
| `C3-SERIAL-table_1900-REC-CROSS-LA` REC-CROSS-LA 读回序列可按 1900 纪元还原为预期表面时间 | ✅ PASS | XML <v>=45291.6875；独立解码=2023-12-31 16:30:00（秒级对齐 2023-12-31 16:30:00，误差 0.000000s）；预期表面=2023-12-31 16:30:00；预期序列=45291.6875000000 |
| `C4-MIRROR-table_1900-REC-CROSS-LA` REC-CROSS-LA 日期单元格序列与独立编码对照列一致 | ✅ PASS | 日期单元格序列=45291.6875；对照列=45291.6875 |
| `C8-DECCOL-table_1900-REC-CROSS-LA` REC-CROSS-LA 工作簿决定列与读回复算一致（table_1900） | ✅ PASS | 工作簿决定列='RETAIN 保留'；独立复算=RETAIN |
| `C8-DATES-table_1900-REC-CROSS-LA` REC-CROSS-LA 工作簿本地日期/保留至列与复算一致（table_1900） | ✅ PASS | 工作簿本地日期='2023-12-31'；保留至='2026-12-31'；复算本地=2023-12-31；复算至=2026-12-31 |
| `C2-FMT-table_1900-REC-DST-NY-1` REC-DST-NY-1 日期单元格保留日期显示格式 | ✅ PASS | cell=E4 style=4 numFmtId=164 formatCode='yyyy-mm-dd hh:mm:ss' |
| `C3-SERIAL-table_1900-REC-DST-NY-1` REC-DST-NY-1 读回序列可按 1900 纪元还原为预期表面时间 | ✅ PASS | XML <v>=45599.0625；独立解码=2024-11-03 01:30:00（秒级对齐 2024-11-03 01:30:00，误差 0.000000s）；预期表面=2024-11-03 01:30:00；预期序列=45599.0625000000 |
| `C4-MIRROR-table_1900-REC-DST-NY-1` REC-DST-NY-1 日期单元格序列与独立编码对照列一致 | ✅ PASS | 日期单元格序列=45599.0625；对照列=45599.0625 |
| `C8-DECCOL-table_1900-REC-DST-NY-1` REC-DST-NY-1 工作簿决定列与读回复算一致（table_1900） | ✅ PASS | 工作簿决定列='RETAIN 保留'；独立复算=RETAIN |
| `C8-DATES-table_1900-REC-DST-NY-1` REC-DST-NY-1 工作簿本地日期/保留至列与复算一致（table_1900） | ✅ PASS | 工作簿本地日期='2024-11-03'；保留至='2027-11-03'；复算本地=2024-11-03；复算至=2027-11-03 |
| `C2-FMT-table_1900-REC-DST-NY-2` REC-DST-NY-2 日期单元格保留日期显示格式 | ✅ PASS | cell=E5 style=4 numFmtId=164 formatCode='yyyy-mm-dd hh:mm:ss' |
| `C3-SERIAL-table_1900-REC-DST-NY-2` REC-DST-NY-2 读回序列可按 1900 纪元还原为预期表面时间 | ✅ PASS | XML <v>=45599.0625；独立解码=2024-11-03 01:30:00（秒级对齐 2024-11-03 01:30:00，误差 0.000000s）；预期表面=2024-11-03 01:30:00；预期序列=45599.0625000000 |
| `C4-MIRROR-table_1900-REC-DST-NY-2` REC-DST-NY-2 日期单元格序列与独立编码对照列一致 | ✅ PASS | 日期单元格序列=45599.0625；对照列=45599.0625 |
| `C8-DECCOL-table_1900-REC-DST-NY-2` REC-DST-NY-2 工作簿决定列与读回复算一致（table_1900） | ✅ PASS | 工作簿决定列='RETAIN 保留'；独立复算=RETAIN |
| `C8-DATES-table_1900-REC-DST-NY-2` REC-DST-NY-2 工作簿本地日期/保留至列与复算一致（table_1900） | ✅ PASS | 工作簿本地日期='2024-11-03'；保留至='2027-11-03'；复算本地=2024-11-03；复算至=2027-11-03 |
| `C2-FMT-table_1900-REC-LEGACY-NOTZ` REC-LEGACY-NOTZ 日期单元格保留日期显示格式 | ✅ PASS | cell=E6 style=4 numFmtId=164 formatCode='yyyy-mm-dd hh:mm:ss' |
| `C3-SERIAL-table_1900-REC-LEGACY-NOTZ` REC-LEGACY-NOTZ 读回序列可按 1900 纪元还原为预期表面时间 | ✅ PASS | XML <v>=45599.0625；独立解码=2024-11-03 01:30:00（秒级对齐 2024-11-03 01:30:00，误差 0.000000s）；预期表面=2024-11-03 01:30:00；预期序列=45599.0625000000 |
| `C4-MIRROR-table_1900-REC-LEGACY-NOTZ` REC-LEGACY-NOTZ 日期单元格序列与独立编码对照列一致 | ✅ PASS | 日期单元格序列=45599.0625；对照列=45599.0625 |
| `C8-DECCOL-table_1900-REC-LEGACY-NOTZ` REC-LEGACY-NOTZ 工作簿决定列与读回复算一致（table_1900） | ✅ PASS | 工作簿决定列='HOLD_FOR_AUDIT 留内审核对'；独立复算=HOLD_FOR_AUDIT |
| `C8-DATES-table_1900-REC-LEGACY-NOTZ` REC-LEGACY-NOTZ 工作簿本地日期/保留至列与复算一致（table_1900） | ✅ PASS | 工作簿本地日期='证据不足，不计算'；保留至='—'；复算本地=None；复算至=None |
| `C2-FMT-table_1900-REC-EXPIRED-SG` REC-EXPIRED-SG 日期单元格保留日期显示格式 | ✅ PASS | cell=E7 style=4 numFmtId=164 formatCode='yyyy-mm-dd hh:mm:ss' |
| `C3-SERIAL-table_1900-REC-EXPIRED-SG` REC-EXPIRED-SG 读回序列可按 1900 纪元还原为预期表面时间 | ✅ PASS | XML <v>=44362.375；独立解码=2021-06-15 09:00:00（秒级对齐 2021-06-15 09:00:00，误差 0.000000s）；预期表面=2021-06-15 09:00:00；预期序列=44362.3750000000 |
| `C4-MIRROR-table_1900-REC-EXPIRED-SG` REC-EXPIRED-SG 日期单元格序列与独立编码对照列一致 | ✅ PASS | 日期单元格序列=44362.375；对照列=44362.375 |
| `C8-DECCOL-table_1900-REC-EXPIRED-SG` REC-EXPIRED-SG 工作簿决定列与读回复算一致（table_1900） | ✅ PASS | 工作簿决定列='DISPOSE_ELIGIBLE 到期可处置'；独立复算=DISPOSE_ELIGIBLE |
| `C8-DATES-table_1900-REC-EXPIRED-SG` REC-EXPIRED-SG 工作簿本地日期/保留至列与复算一致（table_1900） | ✅ PASS | 工作簿本地日期='2021-06-15'；保留至='2024-06-15'；复算本地=2021-06-15；复算至=2024-06-15 |
| `C2-FMT-table_1904-REC-CROSS-SH` REC-CROSS-SH 日期单元格保留日期显示格式 | ✅ PASS | cell=E2 style=4 numFmtId=164 formatCode='yyyy-mm-dd hh:mm:ss' |
| `C3-SERIAL-table_1904-REC-CROSS-SH` REC-CROSS-SH 读回序列可按 1904 纪元还原为预期表面时间 | ✅ PASS | XML <v>=43830.35416666666；独立解码=2024-01-01 08:29:59.999999（秒级对齐 2024-01-01 08:30:00，误差 0.000001s）；预期表面=2024-01-01 08:30:00；预期序列=43830.3541666667 |
| `C4-MIRROR-table_1904-REC-CROSS-SH` REC-CROSS-SH 日期单元格序列与独立编码对照列一致 | ✅ PASS | 日期单元格序列=43830.35416666666；对照列=43830.35416666666 |
| `C8-DECCOL-table_1904-REC-CROSS-SH` REC-CROSS-SH 工作簿决定列与读回复算一致（table_1904） | ✅ PASS | 工作簿决定列='RETAIN 保留'；独立复算=RETAIN |
| `C8-DATES-table_1904-REC-CROSS-SH` REC-CROSS-SH 工作簿本地日期/保留至列与复算一致（table_1904） | ✅ PASS | 工作簿本地日期='2024-01-01'；保留至='2027-01-01'；复算本地=2024-01-01；复算至=2027-01-01 |
| `C2-FMT-table_1904-REC-CROSS-LA` REC-CROSS-LA 日期单元格保留日期显示格式 | ✅ PASS | cell=E3 style=4 numFmtId=164 formatCode='yyyy-mm-dd hh:mm:ss' |
| `C3-SERIAL-table_1904-REC-CROSS-LA` REC-CROSS-LA 读回序列可按 1904 纪元还原为预期表面时间 | ✅ PASS | XML <v>=43829.6875；独立解码=2023-12-31 16:30:00（秒级对齐 2023-12-31 16:30:00，误差 0.000000s）；预期表面=2023-12-31 16:30:00；预期序列=43829.6875000000 |
| `C4-MIRROR-table_1904-REC-CROSS-LA` REC-CROSS-LA 日期单元格序列与独立编码对照列一致 | ✅ PASS | 日期单元格序列=43829.6875；对照列=43829.6875 |
| `C8-DECCOL-table_1904-REC-CROSS-LA` REC-CROSS-LA 工作簿决定列与读回复算一致（table_1904） | ✅ PASS | 工作簿决定列='RETAIN 保留'；独立复算=RETAIN |
| `C8-DATES-table_1904-REC-CROSS-LA` REC-CROSS-LA 工作簿本地日期/保留至列与复算一致（table_1904） | ✅ PASS | 工作簿本地日期='2023-12-31'；保留至='2026-12-31'；复算本地=2023-12-31；复算至=2026-12-31 |
| `C2-FMT-table_1904-REC-DST-NY-1` REC-DST-NY-1 日期单元格保留日期显示格式 | ✅ PASS | cell=E4 style=4 numFmtId=164 formatCode='yyyy-mm-dd hh:mm:ss' |
| `C3-SERIAL-table_1904-REC-DST-NY-1` REC-DST-NY-1 读回序列可按 1904 纪元还原为预期表面时间 | ✅ PASS | XML <v>=44137.0625；独立解码=2024-11-03 01:30:00（秒级对齐 2024-11-03 01:30:00，误差 0.000000s）；预期表面=2024-11-03 01:30:00；预期序列=44137.0625000000 |
| `C4-MIRROR-table_1904-REC-DST-NY-1` REC-DST-NY-1 日期单元格序列与独立编码对照列一致 | ✅ PASS | 日期单元格序列=44137.0625；对照列=44137.0625 |
| `C8-DECCOL-table_1904-REC-DST-NY-1` REC-DST-NY-1 工作簿决定列与读回复算一致（table_1904） | ✅ PASS | 工作簿决定列='RETAIN 保留'；独立复算=RETAIN |
| `C8-DATES-table_1904-REC-DST-NY-1` REC-DST-NY-1 工作簿本地日期/保留至列与复算一致（table_1904） | ✅ PASS | 工作簿本地日期='2024-11-03'；保留至='2027-11-03'；复算本地=2024-11-03；复算至=2027-11-03 |
| `C2-FMT-table_1904-REC-DST-NY-2` REC-DST-NY-2 日期单元格保留日期显示格式 | ✅ PASS | cell=E5 style=4 numFmtId=164 formatCode='yyyy-mm-dd hh:mm:ss' |
| `C3-SERIAL-table_1904-REC-DST-NY-2` REC-DST-NY-2 读回序列可按 1904 纪元还原为预期表面时间 | ✅ PASS | XML <v>=44137.0625；独立解码=2024-11-03 01:30:00（秒级对齐 2024-11-03 01:30:00，误差 0.000000s）；预期表面=2024-11-03 01:30:00；预期序列=44137.0625000000 |
| `C4-MIRROR-table_1904-REC-DST-NY-2` REC-DST-NY-2 日期单元格序列与独立编码对照列一致 | ✅ PASS | 日期单元格序列=44137.0625；对照列=44137.0625 |
| `C8-DECCOL-table_1904-REC-DST-NY-2` REC-DST-NY-2 工作簿决定列与读回复算一致（table_1904） | ✅ PASS | 工作簿决定列='RETAIN 保留'；独立复算=RETAIN |
| `C8-DATES-table_1904-REC-DST-NY-2` REC-DST-NY-2 工作簿本地日期/保留至列与复算一致（table_1904） | ✅ PASS | 工作簿本地日期='2024-11-03'；保留至='2027-11-03'；复算本地=2024-11-03；复算至=2027-11-03 |
| `C2-FMT-table_1904-REC-LEGACY-NOTZ` REC-LEGACY-NOTZ 日期单元格保留日期显示格式 | ✅ PASS | cell=E6 style=4 numFmtId=164 formatCode='yyyy-mm-dd hh:mm:ss' |
| `C3-SERIAL-table_1904-REC-LEGACY-NOTZ` REC-LEGACY-NOTZ 读回序列可按 1904 纪元还原为预期表面时间 | ✅ PASS | XML <v>=44137.0625；独立解码=2024-11-03 01:30:00（秒级对齐 2024-11-03 01:30:00，误差 0.000000s）；预期表面=2024-11-03 01:30:00；预期序列=44137.0625000000 |
| `C4-MIRROR-table_1904-REC-LEGACY-NOTZ` REC-LEGACY-NOTZ 日期单元格序列与独立编码对照列一致 | ✅ PASS | 日期单元格序列=44137.0625；对照列=44137.0625 |
| `C8-DECCOL-table_1904-REC-LEGACY-NOTZ` REC-LEGACY-NOTZ 工作簿决定列与读回复算一致（table_1904） | ✅ PASS | 工作簿决定列='HOLD_FOR_AUDIT 留内审核对'；独立复算=HOLD_FOR_AUDIT |
| `C8-DATES-table_1904-REC-LEGACY-NOTZ` REC-LEGACY-NOTZ 工作簿本地日期/保留至列与复算一致（table_1904） | ✅ PASS | 工作簿本地日期='证据不足，不计算'；保留至='—'；复算本地=None；复算至=None |
| `C2-FMT-table_1904-REC-EXPIRED-SG` REC-EXPIRED-SG 日期单元格保留日期显示格式 | ✅ PASS | cell=E7 style=4 numFmtId=164 formatCode='yyyy-mm-dd hh:mm:ss' |
| `C3-SERIAL-table_1904-REC-EXPIRED-SG` REC-EXPIRED-SG 读回序列可按 1904 纪元还原为预期表面时间 | ✅ PASS | XML <v>=42900.375；独立解码=2021-06-15 09:00:00（秒级对齐 2021-06-15 09:00:00，误差 0.000000s）；预期表面=2021-06-15 09:00:00；预期序列=42900.3750000000 |
| `C4-MIRROR-table_1904-REC-EXPIRED-SG` REC-EXPIRED-SG 日期单元格序列与独立编码对照列一致 | ✅ PASS | 日期单元格序列=42900.375；对照列=42900.375 |
| `C8-DECCOL-table_1904-REC-EXPIRED-SG` REC-EXPIRED-SG 工作簿决定列与读回复算一致（table_1904） | ✅ PASS | 工作簿决定列='DISPOSE_ELIGIBLE 到期可处置'；独立复算=DISPOSE_ELIGIBLE |
| `C8-DATES-table_1904-REC-EXPIRED-SG` REC-EXPIRED-SG 工作簿本地日期/保留至列与复算一致（table_1904） | ✅ PASS | 工作簿本地日期='2021-06-15'；保留至='2024-06-15'；复算本地=2021-06-15；复算至=2024-06-15 |
| `C5-EPOCHDELTA-REC-CROSS-SH` REC-CROSS-SH 两纪元同表面序列差 = 1462 天 | ✅ PASS | 1900 序列=45292.35416666666；1904 序列=43830.35416666666；差值=1462.0 |
| `C5-EPOCHDELTA-REC-CROSS-LA` REC-CROSS-LA 两纪元同表面序列差 = 1462 天 | ✅ PASS | 1900 序列=45291.6875；1904 序列=43829.6875；差值=1462.0 |
| `C5-EPOCHDELTA-REC-DST-NY-1` REC-DST-NY-1 两纪元同表面序列差 = 1462 天 | ✅ PASS | 1900 序列=45599.0625；1904 序列=44137.0625；差值=1462.0 |
| `C5-EPOCHDELTA-REC-DST-NY-2` REC-DST-NY-2 两纪元同表面序列差 = 1462 天 | ✅ PASS | 1900 序列=45599.0625；1904 序列=44137.0625；差值=1462.0 |
| `C5-EPOCHDELTA-REC-LEGACY-NOTZ` REC-LEGACY-NOTZ 两纪元同表面序列差 = 1462 天 | ✅ PASS | 1900 序列=45599.0625；1904 序列=44137.0625；差值=1462.0 |
| `C5-EPOCHDELTA-REC-EXPIRED-SG` REC-EXPIRED-SG 两纪元同表面序列差 = 1462 天 | ✅ PASS | 1900 序列=44362.375；1904 序列=42900.375；差值=1462.0 |
| `C6-CANON-REC-CROSS-SH` REC-CROSS-SH 地区/偏移证据 + 读回序列复算的瞬间与规范瞬间一致 | ✅ PASS | 复算 UTC=2024-01-01T00:30:00+00:00；规范 UTC=2024-01-01T00:30:00+00:00 |
| `C6-ORACLE-REC-CROSS-SH` REC-CROSS-SH 复算本地日期/保留至/决定与独立 oracle 一致 | ✅ PASS | 本地 2024-01-01 vs 2024-01-01；保留至 2027-01-01 vs 2027-01-01；决定 RETAIN vs RETAIN |
| `C6-SERIALORACLE-REC-CROSS-SH-table_1900` REC-CROSS-SH table_1900 XML 序列与手算 oracle 锚点一致 | ✅ PASS | XML 读回=45292.35416666666；oracle=45292.3541666667 |
| `C6-SERIALORACLE-REC-CROSS-SH-table_1904` REC-CROSS-SH table_1904 XML 序列与手算 oracle 锚点一致 | ✅ PASS | XML 读回=43830.35416666666；oracle=43830.3541666667 |
| `C6-CANON-REC-CROSS-LA` REC-CROSS-LA 地区/偏移证据 + 读回序列复算的瞬间与规范瞬间一致 | ✅ PASS | 复算 UTC=2024-01-01T00:30:00+00:00；规范 UTC=2024-01-01T00:30:00+00:00 |
| `C6-ORACLE-REC-CROSS-LA` REC-CROSS-LA 复算本地日期/保留至/决定与独立 oracle 一致 | ✅ PASS | 本地 2023-12-31 vs 2023-12-31；保留至 2026-12-31 vs 2026-12-31；决定 RETAIN vs RETAIN |
| `C6-SERIALORACLE-REC-CROSS-LA-table_1900` REC-CROSS-LA table_1900 XML 序列与手算 oracle 锚点一致 | ✅ PASS | XML 读回=45291.6875；oracle=45291.6875 |
| `C6-SERIALORACLE-REC-CROSS-LA-table_1904` REC-CROSS-LA table_1904 XML 序列与手算 oracle 锚点一致 | ✅ PASS | XML 读回=43829.6875；oracle=43829.6875 |
| `C6-CANON-REC-DST-NY-1` REC-DST-NY-1 地区/偏移证据 + 读回序列复算的瞬间与规范瞬间一致 | ✅ PASS | 复算 UTC=2024-11-03T05:30:00+00:00；规范 UTC=2024-11-03T05:30:00+00:00 |
| `C6-ORACLE-REC-DST-NY-1` REC-DST-NY-1 复算本地日期/保留至/决定与独立 oracle 一致 | ✅ PASS | 本地 2024-11-03 vs 2024-11-03；保留至 2027-11-03 vs 2027-11-03；决定 RETAIN vs RETAIN |
| `C6-SERIALORACLE-REC-DST-NY-1-table_1900` REC-DST-NY-1 table_1900 XML 序列与手算 oracle 锚点一致 | ✅ PASS | XML 读回=45599.0625；oracle=45599.0625 |
| `C6-SERIALORACLE-REC-DST-NY-1-table_1904` REC-DST-NY-1 table_1904 XML 序列与手算 oracle 锚点一致 | ✅ PASS | XML 读回=44137.0625；oracle=44137.0625 |
| `C6-CANON-REC-DST-NY-2` REC-DST-NY-2 地区/偏移证据 + 读回序列复算的瞬间与规范瞬间一致 | ✅ PASS | 复算 UTC=2024-11-03T06:30:00+00:00；规范 UTC=2024-11-03T06:30:00+00:00 |
| `C6-ORACLE-REC-DST-NY-2` REC-DST-NY-2 复算本地日期/保留至/决定与独立 oracle 一致 | ✅ PASS | 本地 2024-11-03 vs 2024-11-03；保留至 2027-11-03 vs 2027-11-03；决定 RETAIN vs RETAIN |
| `C6-SERIALORACLE-REC-DST-NY-2-table_1900` REC-DST-NY-2 table_1900 XML 序列与手算 oracle 锚点一致 | ✅ PASS | XML 读回=45599.0625；oracle=45599.0625 |
| `C6-SERIALORACLE-REC-DST-NY-2-table_1904` REC-DST-NY-2 table_1904 XML 序列与手算 oracle 锚点一致 | ✅ PASS | XML 读回=44137.0625；oracle=44137.0625 |
| `C6-CANON-REC-LEGACY-NOTZ` REC-LEGACY-NOTZ 无规范瞬间（依据不足记录）保持不可解析 | ✅ PASS | 证据 basis_type=NONE，复算结果 resolved=null |
| `C6-CANON-REC-EXPIRED-SG` REC-EXPIRED-SG 地区/偏移证据 + 读回序列复算的瞬间与规范瞬间一致 | ✅ PASS | 复算 UTC=2021-06-15T01:00:00+00:00；规范 UTC=2021-06-15T01:00:00+00:00 |
| `C6-ORACLE-REC-EXPIRED-SG` REC-EXPIRED-SG 复算本地日期/保留至/决定与独立 oracle 一致 | ✅ PASS | 本地 2021-06-15 vs 2021-06-15；保留至 2024-06-15 vs 2024-06-15；决定 DISPOSE_ELIGIBLE vs DISPOSE_ELIGIBLE |
| `C6-SERIALORACLE-REC-EXPIRED-SG-table_1900` REC-EXPIRED-SG table_1900 XML 序列与手算 oracle 锚点一致 | ✅ PASS | XML 读回=44362.375；oracle=44362.375 |
| `C6-SERIALORACLE-REC-EXPIRED-SG-table_1904` REC-EXPIRED-SG table_1904 XML 序列与手算 oracle 锚点一致 | ✅ PASS | XML 读回=42900.375；oracle=42900.375 |
| `C7-PARITY-REC-CROSS-SH` REC-CROSS-SH 迁移前后三份产物的保留决定一致 | ✅ PASS | legacy=RETAIN / table_1900=RETAIN / table_1904=RETAIN |
| `C7-DATEPARITY-REC-CROSS-SH` REC-CROSS-SH 迁移前后复算的业务本地日期一致 | ✅ PASS | legacy=2024-01-01 / table_1900=2024-01-01 / table_1904=2024-01-01 |
| `C7-PARITY-REC-CROSS-LA` REC-CROSS-LA 迁移前后三份产物的保留决定一致 | ✅ PASS | legacy=RETAIN / table_1900=RETAIN / table_1904=RETAIN |
| `C7-DATEPARITY-REC-CROSS-LA` REC-CROSS-LA 迁移前后复算的业务本地日期一致 | ✅ PASS | legacy=2023-12-31 / table_1900=2023-12-31 / table_1904=2023-12-31 |
| `C7-PARITY-REC-DST-NY-1` REC-DST-NY-1 迁移前后三份产物的保留决定一致 | ✅ PASS | legacy=RETAIN / table_1900=RETAIN / table_1904=RETAIN |
| `C7-DATEPARITY-REC-DST-NY-1` REC-DST-NY-1 迁移前后复算的业务本地日期一致 | ✅ PASS | legacy=2024-11-03 / table_1900=2024-11-03 / table_1904=2024-11-03 |
| `C7-PARITY-REC-DST-NY-2` REC-DST-NY-2 迁移前后三份产物的保留决定一致 | ✅ PASS | legacy=RETAIN / table_1900=RETAIN / table_1904=RETAIN |
| `C7-DATEPARITY-REC-DST-NY-2` REC-DST-NY-2 迁移前后复算的业务本地日期一致 | ✅ PASS | legacy=2024-11-03 / table_1900=2024-11-03 / table_1904=2024-11-03 |
| `C7-PARITY-REC-LEGACY-NOTZ` REC-LEGACY-NOTZ 迁移前后三份产物的保留决定一致 | ✅ PASS | legacy=HOLD_FOR_AUDIT / table_1900=HOLD_FOR_AUDIT / table_1904=HOLD_FOR_AUDIT |
| `C7-DATEPARITY-REC-LEGACY-NOTZ` REC-LEGACY-NOTZ 迁移前后复算的业务本地日期一致 | ✅ PASS | legacy=None / table_1900=None / table_1904=None |
| `C7-PARITY-REC-EXPIRED-SG` REC-EXPIRED-SG 迁移前后三份产物的保留决定一致 | ✅ PASS | legacy=DISPOSE_ELIGIBLE / table_1900=DISPOSE_ELIGIBLE / table_1904=DISPOSE_ELIGIBLE |
| `C7-DATEPARITY-REC-EXPIRED-SG` REC-EXPIRED-SG 迁移前后复算的业务本地日期一致 | ✅ PASS | legacy=2021-06-15 / table_1900=2021-06-15 / table_1904=2021-06-15 |
| `C9-NOTZ-HOLD` 无可靠时区来源的旧值在三份产物中均为 HOLD 且无保留日期 | ✅ PASS | 核对行数=3；决定集合=['HOLD_FOR_AUDIT'] |
| `C9-SAMEDISPLAY-table_1900` table_1900 中回拨两行与缺证行显示表面/序列完全相同 | ✅ PASS | 三条记录的原始序列集合=[45599.0625] |
| `C9-SAMEDISPLAY-table_1904` table_1904 中回拨两行与缺证行显示表面/序列完全相同 | ✅ PASS | 三条记录的原始序列集合=[44137.0625] |
| `C9-SAMEDISPLAY-legacy` legacy 中回拨两行与缺证行显示表面/序列完全相同 | ✅ PASS | 三条记录的原始序列集合=[45599.0625] |
| `C11-BOUNDARY-DIVERGENCE` 边界敏感性：2027-01-01 上海侧仍保留、美西侧到期（地区本地日期相差一天） | ✅ PASS | {"check_date": "2027-01-01", "REC-CROSS-SH": {"decision": "RETAIN", "retention_until": "2027-01-01"}, "REC-CROSS-LA": {"decision": "DISPOSE_ELIGIBLE", "retention_until": "2026-12-31"}} |
| `C12-EVIDENCE-SEPARATION` 地区证据、偏移证据、依据不足三类可分开说明且均被 join | ✅ PASS | 证据计数={'IANA_REGION': 3, 'FIXED_OFFSET': 2, 'NONE': 1}；每条短表行均带 evidence_id 并完成 join |

## 8. 复跑方式与产物

```sh
# 在仓库根目录（本套件位于 migration_audit/）
.venv/bin/python migration_audit/run_audit.py            # 重新生成全部工作簿并核对、出报告
.venv/bin/python migration_audit/run_audit.py --check      # 不重建，仅读回现有产物复核
.venv/bin/python -m pytest migration_audit/tests -q       # 单元与端到端测试
```

- 输入证据：`migration_audit/inputs/migration_inputs.json`（审批地区/偏移证据、场景规范、oracle 锚点、产物清单）。
- 工作簿产物：`migration_audit/out/workbooks/` 下三份 `.xlsx`；读回 CSV：`migration_audit/out/short_table_epoch1900_readback.csv`、`short_table_epoch1904_readback.csv`、`legacy_readback.csv`；机器核对结果：`migration_audit/out/reconciliation.json`；本报告：`migration_audit/out/reconciliation_report.md`。
- 接入真实迁移时，用审批系统导出替换 `evidence`（每条记录绑定 IANA 地区或显式偏移及批准单号），把旧表放入 `out/workbooks/` 并在 `artifacts` 中登记纪元与谱系；证据不足的记录保持 `basis_type=NONE`，套件会强制输出 `HOLD_FOR_AUDIT` 且不以显示时间推断保留结论。

