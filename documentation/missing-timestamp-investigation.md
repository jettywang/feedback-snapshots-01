# 浏览记录缺失时间的读取、转换与导出调查

## 问题陈述

调查表里部分浏览记录没有时间，而导出文件中这些记录又显示为同一秒（`1970-01-01 00:00:00`）。
需要回答两个问题：

1. 哪些先后关系有证据支持，哪些无法排序？
2. 导出里那个相同的时间，是浏览器真实记录的访问时间，还是工具对“读不到时间”的输出表示？

结论先行：**导出里的 `1970-01-01 00:00:00` 是工具的默认填充，不是访问证据。** 修复后，
读不到时间的行保留为 `None`，在各导出中表示为“缺失/Not a time”，并排到时间线末尾，
不参与任何基于时间的先后判断。

## 三条路径的证据

### 1. 读取路径（浏览器文件 → 内存记录）

时间列在两种浏览器里的约束不同，因此“没有时间”在磁盘上的形态也不同：

| 浏览器 | 文件 / 列 | 列约束 | “无时间”的磁盘形态 |
|---|---|---|---|
| Chrome/Chromium | `History` :: `visits.visit_time`、`urls.last_visit_time` | `NOT NULL` | `0`（未设置哨兵；全 1 的 `UINT64_MAX` 是另一个哨兵） |
| Firefox | `places.sqlite` :: `moz_historyvisits.visit_date`、`moz_places.last_visit_date` | 可空 | SQL `NULL`；损坏恢复后也可能残留无法解析的 `TEXT` |

时间单位（来自 `pyhindsight/utils.py` 的 `to_datetime` 分支，按位数判定）：

- Chrome/WebKit：自 1601-01-01 起的**微秒**（17 位整数），常量 `WEBKIT_EPOCH_OFFSET_SECONDS = 11644473600`。
- Firefox PRTime：自 1970-01-01 起的**微秒**。
- 同一函数还处理 UNIX 秒、UNIX 毫秒、WebKit 毫秒等单位，并用
  `SecondsDatetime` / `MillisecondsDatetime` / `MicrosecondsDatetime` 给结果打上来源精度标记。

修复前，`chrome.py` 的 `get_history` 与 `firefox.py` 的 `get_history` 都以默认参数调用
`to_datetime`，于是 `None`、`0`、无法解析的值一律落到
`datetime.fromtimestamp(0, UTC)` = `1970-01-01 00:00:00+00:00`。该函数的文档字符串本身就指出：
epoch 是浏览器确实会记录的真实日期，拿它当“解析失败”标记，会让真实的 1970 时间戳与损坏值无法区分。

修复后读取路径改为显式选择保留缺失：

- Chrome：`to_datetime(..., none_if_unset=True)`，把 `0` 与全 1 哨兵映射为 `None`。
  WebKit 微秒单位下不可能出现真实的 epoch 值，因此该选择不会误伤真实访问。
- Firefox：`to_datetime(..., none_if_unset=True, none_on_failure=True)`，
  `NULL`/`0` 映射为 `None`，无法解析的损坏值同样映射为 `None`，但记录行本身保留。

### 2. 时间转换路径（`pyhindsight/utils.py :: to_datetime`）

两个独立开关，语义不同，均为默认关闭以保持向后兼容：

- `none_if_unset=True`：仅把“未设置”哨兵（`None`、`0`、`0xffffffffffffffff`）转为 `None`；
  一个能正常转换的 `0` 不受影响（由 `none_on_failure` 的测试锁定）。
- `none_on_failure=True`：仅把**完全无法转换**的值转为 `None`，而不是返回 epoch。

`None` 只表示“没有读到时间”，不携带任何关于实际访问时刻的信息；原始值由调用方的数据库行保留。

### 3. 导出路径（内存记录 → 报告文件）

| 导出 | 修复前（`None` 经默认填充变成 epoch 之后） | 修复后（时间戳保持 `None`） |
|---|---|---|
| XLSX Timeline | 日期列写入 `1970-01-01 00:00:00`，看起来像真实日期 | `friendly_date(None)` 返回 `''`，工作表写成**空单元格**（XML 中无值节点），不伪造日期 |
| SQLite `timeline.timestamp` | 写入文本 `'1970-01-01 00:00:00'`，会被 `ORDER BY`、`MIN()`、范围查询当作真实时间 | 写入 SQL `NULL`；`MIN()`/`COUNT(timestamp)` 自动忽略，可用 `ORDER BY ... NULLS LAST` 排到末尾 |
| JSONL `datetime` | 硬编码字符串 `'1970-01-01T00:00:00.000000+00:00'` | 不输出 `datetime` 键；URL 记录的 `timestamp_desc` 标为 `Not a time`（有真实时间时仍为 `Last Visited Time`） |

排序键 `timeline_sort_key`（`pyhindsight/browsers/webbrowser.py`）把
`timestamp is None` 的记录排在所有真实时间之后；真实的 1970 时间戳仍排在最前，
二者不再混淆。无时间记录之间没有可用的先后证据，保持稳定的插入顺序，不做进一步断言。

## 可复算时间线

`tools/reconstruct_missing_time_timeline.py` 在 `$TMPDIR` 下自建两个带缺失值的临时库，
调用真实读取器与全部导出路径并打印证据。运行方式：

```sh
.venv/bin/python tools/reconstruct_missing_time_timeline.py
```

一次实际运行的时间线（原始值、单位、来源文件均由脚本打印）：

| 顺序 | URL | 渲染时间 | 磁盘原始值 | 来源 / 单位 |
|---|---|---|---|---|
| 1 | `case-real-a.test` | `2024-06-01 00:00:00.000000` | `13361673600000000` | Chrome `History` / WebKit 微秒（1601 起） |
| 2 | `ff-real.test` | `2024-06-01 00:00:00.000000` | `1717200000000000` | Firefox `places.sqlite` / PRTime 微秒（1970 起） |
| 3 | `case-real-b.test` | `2024-06-01 00:00:00.250000` | `13361673600250000` | Chrome `History` / WebKit 微秒 |
| 4 | `case-real-c.test` | `2024-06-01 00:00:01.500000` | `13361673601500000` | Chrome `History` / WebKit 微秒 |
| 5 | `case-unset.test` | 无时间（不填日期） | `0` | Chrome `History` / 未设置哨兵 |
| 6 | `ff-null.test` | 无时间（不填日期） | `NULL` | Firefox `places.sqlite` / 可空列 |
| 7 | `ff-corrupt.test` | 无时间（不填日期） | `'garbage'` | Firefox `places.sqlite` / 损坏值 |

判断依据：

- 1–4 的先后有**来源证据**：原始整数可按各自单位确定性换算，微秒精度被
  `MicrosecondsDatetime` 标记保留到导出。
- 5–7 **无法排序**：没有任何可读时间，统一排到末尾；它们彼此之间的顺序只是插入顺序，
  不代表访问先后。

## “同一秒”两种性质的对照（核心示例）

A（`case-real-a`）与 B（`case-real-b`）的显示时间都落在 `2024-06-01 00:00:00` 这一秒：

- **A、B 是有来源的**：磁盘上分别是 `13361673600000000` 与 `13361673600250000`，
  差值 250,000（0.25 秒）。换算后的 `datetime` 仍保留微秒（`0` 与 `250000`），
  所以 `A < B` 的先后成立；秒级显示相同只是输出精度截断，不是时间相同。
- **D（`case-unset`）只是输出表示**：磁盘值 `0` 表示“未设置”。修复前它被填成
  `1970-01-01 00:00:00` 并在 `ORDER BY` 中排到最前，等于断言了一次从未发生的 1970 访问；
  修复后它没有 `datetime`/日期值，仅有“这是一条无时间记录”的表示，排到时间线末尾。

## 复算与回归

- 新增测试：`tests/test_missing_timestamp_evidence.py`（读取、同秒精度、三种导出、损坏值）。
- 既有的 `tests/test_untimestamped_sorting.py`、`tests/test_sqlite_date_nulls.py`、
  `tests/test_timestamp_conversion.py` 继续锁定排序与转换语义。
- 全套可运行测试通过（`410 passed`）；依赖 `openpyxl` 的 6 个 XLSX 测试因当前沙箱无法
  安装该可选依赖而未收集，XLSX 空单元格行为已通过直接检查工作表 XML 验证。
