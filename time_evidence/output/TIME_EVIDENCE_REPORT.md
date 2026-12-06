# 注册表三种时间来源的 python-registry 本地核对报告

- 生成时间（UTC）：`2026-12-06T17:11:27Z`
- 运行环境：Python `3.12.11` / macOS-26.5.2-arm64-arm-64bit / python-registry `1.3.1`
- 确定性锚点：`2026-12-07T00:37:00Z`（FILETIME tick `134410774200000000`）；机器时区 Bias=`-480` 分钟（UTC+8）
- 自动核对：**39/39 通过**；总结果：**PASS**
- 说明：工作区未随附原始两份 case hive；本检查按题意用真实 regf 结构生成确定性夹具，并用 python-registry 回读核对；另含随仓真实样本 issue22.hive 与 new_log_1/SYSTEM 旁证。

## 1. 三种时间来自何处、如何转成可比 UTC

| 时间类别 | 物理位置 / python-registry 接口 | 原始编码 | UTC 转换（保留精度） | 排序地位 |
| --- | --- | --- | --- | --- |
| ① 块头更新时间 | REGF 基块偏移 `0x0C`（`regf`@0x00、序号@0x04/0x08、校验和@0x1FC）；`reg._regf.unpack_qword(0x0C)` / `.modification_timestamp()` | 8 字节 LE FILETIME，100ns tick，1601-01-01 UTC | `ticks//10` 得微秒；精确到 100ns 应自行格式化为 7 位小数。库返回 naive、按 ROUND_HALF_EVEN 舍入到 µs 的 UTC 墙钟 | hive 级最后刷写点；任何写入都会更新，只能作上界/完整性旁证，不能给具体键写入排序 |
| ② 键最后写入 | 每个 NK 记录偏移 `0x04`（`nk` 单元格内）；`key._nkrecord.unpack_qword(0x4)` / `key.timestamp()` | 同上 FILETIME | 同上；原始 tick 保留 100ns，库 datetime 仅 µs 且可能进位 | 键级事件时间；同一完好机器时钟下可按原始 tick 在 hive 内/跨 hive 比较；秒级显示会合并同秒键 |
| ③ 应用设置值时间 | VK 值数据：`value.value_type()` + `value.raw_data()`；类型可能是 REG_QWORD(11)/REG_BINARY(3)/REG_SZ(1)/REG_DWORD(4) 等 | 编码由应用约定：FILETIME（QWORD 或 8 字节 BIN）、Unix 秒/毫秒、本地/ISO 字符串、SYSTEMTIME 16 字节等 | 按各自 epoch 与单位换算；本地时间必须借同机 `SYSTEM\CurrentControlSet\Control\TimeZoneInformation` 的 Bias/夏令时规则 | 记录应用事件（最近运行/同步等），与所在 NK 写入时刻不必相同；秒级源只能给窗口，零值/缺失/不可解析不能排序 |

## 2. 可跑检查与夹具

运行：

```sh
.venv/bin/python time_evidence_check.py
# 或：.venv/bin/python -m pytest -q tests/test_time_evidence.py
# 也可对真实两份 hive 追加：.venv/bin/python time_evidence_check.py /path/SOFTWARE /path/SYSTEM
```

检查用一个最小但结构真实的 hive 写入器（`time_evidence/hive_builder.py`）生成两份 regf 文件：
- `case_machine_SOFTWARE.hive`：内部名 `\REGISTRY\MACHINE\SOFTWARE`，20480 字节；9 键 / 14 值；校验和=True，序号=1/1，恢复状态=[False, False]
- `case_machine_SYSTEM.hive`：内部名 `\REGISTRY\MACHINE\SYSTEM`，12288 字节；6 键 / 9 值；校验和=True，序号=1/1，恢复状态=[False, False]
- 另生成 `fixture_dirty_sequence.hive`（序号不一致、校验和重算）与 `fixture_dirty_checksum.hive`（校验和破坏）两个完整性变体。
- 旁证使用仓库自带真实样本 `tests/reg_samples/issue22.hive`（含真实 Bias 与 16 字节 SYSTEMTIME）与 `testing/reg_samples/new_log_1/SYSTEM`（日志恢复状态）。

### 2.1 原始计数与类型直方图

| Hive | 键(NK) | NK 时间字段 | 值(VK) | 类型计数（python-registry `value_type_str`） | 完整性 |
| --- | --- | --- | --- | --- | --- |
| case_machine_SOFTWARE.hive | 9 | 9 | 14 | {"RegSZ": 4, "RegQWord": 3, "RegBin": 4, "RegDWord": 3} | cksum=True seq=True recovery=[False, False] |
| case_machine_SYSTEM.hive | 6 | 6 | 9 | {"RegSZ": 4, "RegDWord": 3, "RegBin": 1, "RegQWord": 1} | cksum=True seq=True recovery=[False, False] |

## 3. 同一秒内不同 FILETIME tick 的键（来源②）

| 键路径 | 原始 tick | 精确 UTC（100ns） | python-registry `.timestamp()`（naive, µs 舍入） | 资产秒显示(截断) | 秒四舍五入 |
| --- | --- | --- | --- | --- | --- |
| SOFTWARE\TimeLab | 134410774205000000 | 2026-12-07T00:37:00.5000000Z | 2026-12-07 00:37:00.500000 | 2026-12-07 00:37:00 UTC | 2026-12-07 00:37:00 UTC |
| TickSameSecA | 134410774200012345 | 2026-12-07T00:37:00.0012345Z | 2026-12-07 00:37:00.001234 | 2026-12-07 00:37:00 UTC | 2026-12-07 00:37:00 UTC |
| TickSameSecB | 134410774209876543 | 2026-12-07T00:37:00.9876543Z | 2026-12-07 00:37:00.987654 | 2026-12-07 00:37:00 UTC | 2026-12-07 00:37:01 UTC |
| TickCarryEdge | 134410774209999999 | 2026-12-07T00:37:00.9999999Z | 2026-12-07 00:37:01 | 2026-12-07 00:37:00 UTC | 2026-12-07 00:37:01 UTC |
| TickNextSec | 134410774210000000 | 2026-12-07T00:37:01.0000000Z | 2026-12-07 00:37:01 | 2026-12-07 00:37:01 UTC | 2026-12-07 00:37:01 UTC |
| KeyZeroNKTime | 0 | 1601-01-01T00:00:00.0000000Z | 1601-01-01 00:00:00 | 1601-01-01 00:00:00 UTC | 1601-01-01 00:00:00 UTC |
| AppSettings | 134410774204200000 | 2026-12-07T00:37:00.4200000Z | 2026-12-07 00:37:00.420000 | 2026-12-07 00:37:00 UTC | 2026-12-07 00:37:00 UTC |

核对结论：`TickSameSecA < TickSameSecB < TickCarryEdge` 的原始 tick 严格递增且秒级显示同为 `2026-12-07 00:37:00 UTC`；`TickCarryEdge` 精确到 `00:37:00.9999999`，与 `TickNextSec`（`00:37:01.0000000`）仅差 **1 个 tick（100 ns）**。python-registry 的微秒 ROUND_HALF_EVEN 把 CarryEdge 舍入成 `2026-12-07 00:37:01`，与 NextSec 的库返回值完全相同——**排序必须回到原始 qword tick，不能用库 datetime 或秒显示**。

## 4. 同显示秒、不同来源的应用设置时间（来源③）

| 值（hive::名称） | 磁盘类型 | 来源编码/约定 | 原始整数/hex | 换算后 UTC | 精度 | 状态 | 资产秒显示 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| SOFTWARE :: TimeFiletimeQ | RegQWord (0x000B) | filetime_qword | 134410774203500000 | 2026-12-07T00:37:00.3500000Z | 100ns (7 fractional digits) | OK | 2026-12-07 00:37:00 UTC |
| SOFTWARE :: TimeFiletimeBin | RegBin (0x0003) | filetime_binary | 50be9b12e385dd01 | 2026-12-07T00:37:00.7250000Z | 100ns (7 fractional digits) | OK | 2026-12-07 00:37:00 UTC |
| SOFTWARE :: TimeUnixSec | RegDWord (0x0004) | unix_seconds_dword | 1796603820 | 2026-12-07T00:37:00Z | 1s | OK | 2026-12-07 00:37:00 UTC |
| SOFTWARE :: TimeUnixMs | RegQWord (0x000B) | unix_millis_qword | 1796603820456 | 2026-12-07T00:37:00.456Z | 1ms | OK | 2026-12-07 00:37:00 UTC |
| SOFTWARE :: TimeStringLocal | RegSZ (0x0001) | local_string_naive | 2026-12-07 08:37:00 | 2026-12-07T00:37:00Z | 1s | OK | 2026-12-07 00:37:00 UTC |
| SOFTWARE :: TimeStringUtc | RegSZ (0x0001) | iso_utc_string | 2026-12-07T00:37:00Z | 2026-12-07T00:37:00Z | 1s | OK | 2026-12-07 00:37:00 UTC |
| SOFTWARE :: TimeSystemTimeBin | RegBin (0x0003) | systemtime_local_bin | ea070c00010007000800250000000000 | 2026-12-07T00:37:00.000Z | 1ms | OK | 2026-12-07 00:37:00 UTC |
| SOFTWARE :: TimeZeroQ | RegQWord (0x000B) | filetime_qword | 0 | 1601-01-01T00:00:00.0000000Z | 100ns (7 fractional digits) | ZERO_EPOCH_PRESENT | 1601-01-01 00:00:00 UTC |
| SOFTWARE :: TimeZeroBin | RegBin (0x0003) | filetime_binary | 0000000000000000 | 1601-01-01T00:00:00.0000000Z | 100ns (7 fractional digits) | ZERO_EPOCH_PRESENT | 1601-01-01 00:00:00 UTC |
| SOFTWARE :: TimeZeroUnix | RegDWord (0x0004) | unix_seconds_dword | 0 | 1970-01-01T00:00:00Z | 1s | ZERO_EPOCH_PRESENT | 1970-01-01 00:00:00 UTC |
| SOFTWARE :: TimeGarbage | RegSZ (0x0001) | unparseable_string | not-a-time | — | unknown | UNPARSEABLE_PRESENT | — |
| SOFTWARE :: TimeEmptyBin | RegBin (0x0003) | empty_binary |  | — | unknown | EMPTY_DATA | — |
| SYSTEM :: LastSyncTime | RegQWord (0x000B) | filetime_qword | 134410774206000000 | 2026-12-07T00:37:00.6000000Z | 100ns (7 fractional digits) | OK | 2026-12-07 00:37:00 UTC |
| SYSTEM :: SyncDisplayString | RegSZ (0x0001) | local_string_naive | 2026-12-07 08:37:00 | 2026-12-07T00:37:00Z | 1s | OK | 2026-12-07 00:37:00 UTC |

资产系统把以上 9 条可解码值都显示为 `2026-12-07 00:37:00`（UTC；本地视图为 `2026-12-07 08:37:00`），但它们来自 7 种编码（FILETIME-QWORD、FILETIME-BINARY、Unix 秒-DWORD、Unix 毫秒-QWORD、naive 本地字符串、带 Z 的 ISO 字符串、16 字节 SYSTEMTIME），精度从 100ns 到 1s 不等。类型字段只说明容器：同为 REG_QWORD，`TimeFiletimeQ` 是 1601 起 FILETIME，`TimeUnixMs` 是 1970 起毫秒，`LastSyncTime` 又是 FILETIME——**没有应用约定就不能跨来源排序**。本地字符串/SYSTEMTIME 的 UTC 换算使用 B 份 hive 中 `TimeZoneInformation\Bias = -480` 的同机时区证据。

## 5. 跨秒进位、缺失与真实零值：保留不同结论

| 情形 | 夹具对象 | 原始证据 | 解码/显示 | 保留的结论 |
| --- | --- | --- | --- | --- |
| 跨秒进位 | TickCarryEdge | tick=…9999999 | 截断显示 00:37:00；四舍五入/库 µs 舍入显示 00:37:01 | 同一原始记录的三种秒级结论并存，排序以 tick 为准 |
| 跨秒边界 | TickNextSec | tick=A0+10_000_000 | 精确 00:37:01.0000000 | 与 CarryEdge 相差 1 tick，tick 序明确 |
| 真实零值(FILETIME) | TimeZeroQ / TimeZeroBin / KeyZeroNKTime | qword/字段=0 或 8×00 | 1601-01-01T00:00:00Z | 状态 ZERO_EPOCH_PRESENT / ZERO_FIELD；是‘存在的零’，多为未设置哨兵 |
| 真实零值(Unix) | TimeZeroUnix | DWORD=0 | 1970-01-01T00:00:00Z | 与 FILETIME 零值纪元不同，不能混为一个日期 |
| 值缺失 | A 份 AppSettings\LastSyncTime | VK 不存在 | 无 | 状态 ABSENT；B 份同名值存在且可解码 |
| 时间类缺失 | SOFTWARE\NoTimeEvidence | 仅有 Enabled=1(DWORD) | 无时间字节 | 状态 NO_TIME_CLASS；该键没有任何时间证据 |
| 存在但空数据 | TimeEmptyBin | REG_BINARY raw_len=0 | 无 | 状态 EMPTY_DATA；记录在、数据空 |
| 存在但不可解析 | TimeGarbage | REG_SZ "not-a-time" | 无 | 状态 UNPARSEABLE_PRESENT；不能猜测为时间 |
| 时区缺失风险 | 本地时间字符串（若无机区证据） | naive 本地墙钟 | 无法唯一 UTC | 状态 TZ_UNKNOWN；需 TimeZoneInformation 或应用时区 |

## 6. 完整性、日志与不能据此排序的场景

| 对象 | 序号1/序号2 | 校验和 | recovery_required() | 取证含义 |
| --- | --- | --- | --- | --- |
| case A (SOFTWARE) | 1/1 | True | [False, False] | 干净主文件，时间字段可直接使用 |
| case B (SYSTEM) | 1/1 | True | [False, False] | 干净主文件；同时提供机器时区 |
| dirty_sequence 变体 | 2/1 | True | [False, True] | 校验和有效但序号不一致：更新中途状态，需日志恢复后再信时间 |
| dirty_checksum 变体 | 1/1 | False | [True, True] | 头校验和失效：块头本身不可信 |
| 随仓 new_log_1/SYSTEM | 179/178 | True | [False, True] | 真实脏 hive：主文件落后于 LOG1/LOG2；`Registry(path)` 不自动回放，python-registry 另有 RegistryLog.recover_hive() |

**不能直接按这些时间给写入排序的场景：**

- 资产界面只到秒：同秒内的 NK tick 差异、应用亚秒时间被显示合并；必须取原始 qword tick 比较（本报告第 3 节）。
- 用块头时间（来源①）排序具体键：它是整个 hive 文件的最后刷写时间，一次任意键值提交都会推进，且两份 hive 各有独立块头。
- hive 处于脏关闭/事务日志未回放状态（序号不等、校验和异常、存在 `.LOG1/.LOG2`）：主文件里的 NK/块头时间可能是旧值或中途状态，需先做日志恢复。
- 机器时钟曾被手动调整、NTP 跳变或时区变更：FILETIME 虽以 UTC 存储，但记录的是当时系统时钟读数；时钟回拨会让 tick 序与真实先后相反（时区切换本身不影响 UTC FILETIME）。
- 应用值时间来源未知或编码混用：QWORD 可能是 FILETIME/Unix 秒/Unix 毫秒；字符串可能是本地时间且无时区；不同应用事件与注册表写入并不同刻。
- 本地时间字符串/SYSTEMTIME 缺少机区证据或涉及夏令时：无法唯一映射 UTC（本夹具靠同机 SYSTEM hive 的 Bias 闭环）。
- 零值/哨兵、空数据、值缺失、不可解析内容：分别是 ZERO_EPOCH_PRESENT / EMPTY_DATA / ABSENT / UNPARSEABLE，均不能当作真实事件时刻参与排序。
- 注册表虚拟化/重定向（UAC VirtualStore）、配置单元从别处迁移或备份恢复、工具直接改写 hive：相关写入可能不在被检查的两份文件中，或时间字段被人为改动。
- 跨 hive 比较来源③与来源②时精度不对称：秒级/毫秒级应用时间只能给出时间窗，窗口重叠时不能定先后；100ns 的 NK tick 也只在同一时钟域内可信。

## 7. 自动核对结果

| ID | 核对项 | 结果 | 证据明细 |
| --- | --- | --- | --- |
| TZ-BIAS | 同机时区证据：SYSTEM hive 的 TimeZoneInformation\Bias 为 -480（UTC+8） | PASS | decoded signed Bias = -480 minutes |
| TYPE-TimeFiletimeQ | 类型/布局核对 case_machine_SOFTWARE.hive :: TimeFiletimeQ 期望 filetime_qword | PASS | actual=RegQWord raw_len=8 status=OK |
| TYPE-TimeFiletimeBin | 类型/布局核对 case_machine_SOFTWARE.hive :: TimeFiletimeBin 期望 filetime_binary | PASS | actual=RegBin raw_len=8 status=OK |
| TYPE-TimeUnixSec | 类型/布局核对 case_machine_SOFTWARE.hive :: TimeUnixSec 期望 unix_seconds_dword | PASS | actual=RegDWord raw_len=4 status=OK |
| TYPE-TimeUnixMs | 类型/布局核对 case_machine_SOFTWARE.hive :: TimeUnixMs 期望 unix_millis_qword | PASS | actual=RegQWord raw_len=8 status=OK |
| TYPE-TimeStringLocal | 类型/布局核对 case_machine_SOFTWARE.hive :: TimeStringLocal 期望 local_string_naive | PASS | actual=RegSZ raw_len=40 status=OK |
| TYPE-TimeStringUtc | 类型/布局核对 case_machine_SOFTWARE.hive :: TimeStringUtc 期望 iso_utc_string | PASS | actual=RegSZ raw_len=42 status=OK |
| TYPE-TimeSystemTimeBin | 类型/布局核对 case_machine_SOFTWARE.hive :: TimeSystemTimeBin 期望 systemtime_local_bin | PASS | actual=RegBin raw_len=16 status=OK |
| TYPE-TimeZeroQ | 类型/布局核对 case_machine_SOFTWARE.hive :: TimeZeroQ 期望 filetime_qword | PASS | actual=RegQWord raw_len=8 status=ZERO_EPOCH_PRESENT |
| TYPE-TimeZeroBin | 类型/布局核对 case_machine_SOFTWARE.hive :: TimeZeroBin 期望 filetime_binary | PASS | actual=RegBin raw_len=8 status=ZERO_EPOCH_PRESENT |
| TYPE-TimeZeroUnix | 类型/布局核对 case_machine_SOFTWARE.hive :: TimeZeroUnix 期望 unix_seconds_dword | PASS | actual=RegDWord raw_len=4 status=ZERO_EPOCH_PRESENT |
| TYPE-TimeGarbage | 类型/布局核对 case_machine_SOFTWARE.hive :: TimeGarbage 期望 unparseable_string | PASS | actual=RegSZ raw_len=22 status=UNPARSEABLE_PRESENT |
| TYPE-TimeEmptyBin | 类型/布局核对 case_machine_SOFTWARE.hive :: TimeEmptyBin 期望 empty_binary | PASS | actual=RegBin raw_len=0 status=EMPTY_DATA |
| TYPE-LastSyncTime | 类型/布局核对 case_machine_SYSTEM.hive :: LastSyncTime 期望 filetime_qword | PASS | actual=RegQWord raw_len=8 status=OK |
| TYPE-SyncDisplayString | 类型/布局核对 case_machine_SYSTEM.hive :: SyncDisplayString 期望 local_string_naive | PASS | actual=RegSZ raw_len=40 status=OK |
| A-COUNTS | A 份原始计数：9 个键、9 个 NK 时间字段、14 个值 | PASS | {"keys": 9, "values": 14, "nk_timestamp_fields": 9, "header_timestamp_fields": 1} |
| A-TYPES | A 份值类型直方图为 SZ=4 / BIN=4 / DWORD=3 / QWORD=3 | PASS | {"RegSZ": 4, "RegQWord": 3, "RegBin": 4, "RegDWord": 3} |
| B-COUNTS | B 份原始计数：6 个键、6 个 NK 时间字段、9 个值 | PASS | {"keys": 6, "values": 9, "nk_timestamp_fields": 6, "header_timestamp_fields": 1} |
| B-TYPES | B 份值类型直方图为 SZ=4 / DWORD=3 / BIN=1 / QWORD=1 | PASS | {"RegSZ": 4, "RegDWord": 3, "RegBin": 1, "RegQWord": 1} |
| INTEGRITY-A | A 份夹具通过 regf 签名/序号/校验和，无需恢复 | PASS | {"signature": true, "sequence1": 1, "sequence2": 1, "checksum_valid": true, "sequence_valid": true, "recovery": [false, false]} |
| INTEGRITY-B | B 份夹具通过 regf 签名/序号/校验和，无需恢复 | PASS | {"signature": true, "sequence1": 1, "sequence2": 1, "checksum_valid": true, "sequence_valid": true, "recovery": [false, false]} |
| MACHINE-ID | 两份 hive 的 MachineId 同为 OFFLINE-PC-01（同一台离线机器） | PASS | A='OFFLINE-PC-01' B='OFFLINE-PC-01' |
| SAMPLE-ISSUE22 | 随仓真实样本 issue22.hive 可被 python-registry 完整读取（1 键 10 值、校验和有效） | PASS | counts={'keys': 1, 'values': 10, 'nk_timestamp_fields': 1, 'header_timestamp_fields': 1} checksum=True |
| SAMPLE-LOG1 | 随仓 new_log_1/SYSTEM 序号不一致且校验和有效 -> recover_data=True（日志恢复旁证） | PASS | integrity={'signature': True, 'sequence1': 179, 'sequence2': 178, 'checksum_valid': True, 'sequence_valid': False, 'recovery': [False, True]} logs_present=True |
| DIRTY-SEQ | 变异副本：重算校验和但序号不一致 -> recover_header=False, recover_data=True | PASS | {"signature": true, "sequence1": 2, "sequence2": 1, "checksum_valid": true, "sequence_valid": false, "recovery": [false, true]} |
| DIRTY-CKSUM | 变异副本：破坏校验和 -> recover_header=True, recover_data=True | PASS | {"signature": true, "sequence1": 1, "sequence2": 1, "checksum_valid": false, "sequence_valid": true, "recovery": [true, true]} |
| TICK-ORDER | 同一秒内三个键的原始 FILETIME tick 严格递增且秒级显示相同 | PASS | ticks=134410774200012345 < 134410774209876543 < 134410774209999999; floor=2026-12-07T00:37:00Z |
| CARRY-EXACT | 跨秒边界：CarryEdge 精确为 .9999999（仍属 00:37:00 秒），NextSec 为下一秒首 tick | PASS | edge=2026-12-07T00:37:00.9999999Z next=2026-12-07T00:37:01.0000000Z delta=1 tick |
| CARRY-LIB-COLLAPSE | python-registry 的微秒四舍五入把 CarryEdge 进位成 00:37:01.000000，与 NextSec 的库时间完全相同（原始 tick 仍相差 1） | PASS | edge_lib=2026-12-07 00:37:01 next_lib=2026-12-07 00:37:01 a_lib=2026-12-07 00:37:00.001234 |
| CARRY-DISPLAY-RULES | 资产‘显示到秒’的两种规则给出不同结论：截断仍为 00:37:00，四舍五入进位为 00:37:01 | PASS | floor=2026-12-07 00:37:00 UTC round=2026-12-07 00:37:01 UTC |
| NK-ZERO | KeyZeroNKTime 的 NK 时间字段原始零值解码为 1601-01-01（真实零字段，不是缺失） | PASS | lib=1601-01-01 00:00:00 |
| APP-SAME-DISPLAY | 全部可解码应用时间（A 的 7 种来源 + B 的 2 条，共 9 条）在资产秒级视图中同为 2026-12-07 00:37:00 UTC | PASS | decoded_ok=9 displays=['2026-12-07 00:37:00 UTC'] |
| APP-UTC-ALIGNED | 各来源按自身规则换算后都落在锚点秒内（sub-second 偏差保留各自精度） | PASS | anchor_floor=2026-12-07T00:37:00Z; instants=[('TimeFiletimeQ', '2026-12-07T00:37:00.3500000Z'), ('TimeFiletimeBin', '2026-12-07T00:37:00.7250000Z'), ('TimeUnixSec', '2026-12-07T00:37:00Z'), ('TimeUnixMs', '2026-12-07T00:37:00.456Z'), ('TimeStringLocal', '2026-12-07T00:37:00Z'), ('TimeStringUtc', '2026-12-07T00:37:00Z'), ('TimeSystemTimeBin', '2026-12-07T00:37:00.000Z'), ('LastSyncTime', '2026-12-07T00:37:00.6000000Z'), ('SyncDisplayString', '2026-12-07T00:37:00Z')] |
| APP-LOCAL-TZ | 两个本地字符串/SYSTEMTIME 经 Bias=-480 换算后等于锚点 UTC | PASS | local_rows=[('TimeStringLocal', '2026-12-07 08:37:00', '2026-12-07T00:37:00Z', -480), ('SyncDisplayString', '2026-12-07 08:37:00', '2026-12-07T00:37:00Z', -480)] |
| ZERO-DISTINCT | 三类真实零值分别落在 1601 FILETIME 纪元与 1970 Unix 纪元，且状态为 ZERO_EPOCH_PRESENT | PASS | zeroQ=1601-01-01T00:00:00Z zeroBin=1601-01-01T00:00:00Z zeroUnix=1970-01-01T00:00:00Z |
| BAD-VALUE-DISTINCT | 不可解析字符串与零长度二进制分别保留 UNPARSEABLE_PRESENT / EMPTY_DATA 结论 | PASS | garbage=UNPARSEABLE_PRESENT empty=EMPTY_DATA |
| MISSING-DISTINCT | 资产期望的 LastSyncTime 在 A 份对应键下确实不存在（ABSENT），而 B 份存在并可解码 | PASS | [{"hive": "case_machine_SOFTWARE.hive", "path": "SOFTWARE\\TimeLab\\AppSettings", "name": "LastSyncTime", "note": "资产清单要求的 LastSyncTime 在 A 份 AppSettings 中不存在（B 份存在）", "key_found": true, "value_present": false}] |
| NO-TIME-CLASS | NoTimeEvidence 键只有 Enabled(DWORD=1)，没有任何时间类值 -> NO_TIME_CLASS 结论 | PASS | values=[('Enabled', 'RegDWord', 1)] |
| HEADER-TIMES | 两份夹具块头时间为独立 FILETIME（A=A0+1.025s 显示 00:37:01；B=A0+0.75s 显示 00:37:00） | PASS | A_hdr=2026-12-07T00:37:01.0250000Z B_hdr=2026-12-07T00:37:00.7500000Z |

完整机器可读结果见 `time_evidence/output/time_evidence_report.json`（含每个键/值的原始 hex、类型与候选解码）。
