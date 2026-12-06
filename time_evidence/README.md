# 注册表三种时间来源本地核对

用 python-registry 核对 Windows hive 中三类时间证据：

1. `REGF` 块头 `0x0C` 的最后写入 FILETIME（`Registry._regf.unpack_qword(0x0C)`）。
2. 每个 `NK` 键记录 `0x04` 的最后写入 FILETIME（`RegistryKey.timestamp()` / `key._nkrecord.unpack_qword(0x4)`）。
3. `VK` 值数据里由应用自定义编码的时间（REG_QWORD / REG_BINARY / REG_SZ / REG_DWORD 中的 FILETIME、Unix 秒/毫秒、本地/ISO 字符串、SYSTEMTIME）。

## 运行

```sh
# 生成两份确定性夹具 hive + 两个完整性变体，回读核对并写出报告
.venv/bin/python time_evidence_check.py

# 或只跑 pytest 回归
.venv/bin/python -m pytest -q tests/test_time_evidence.py

# 对真实两份 hive 追加通用提取（夹具核对仍会执行）
.venv/bin/python time_evidence_check.py /path/to/SOFTWARE /path/to/SYSTEM
```

## 产物（`time_evidence/output/`）

- `fixtures/case_machine_SOFTWARE.hive`、`fixtures/case_machine_SYSTEM.hive`：结构真实、校验和合法的最小夹具。
- `fixtures/fixture_dirty_sequence.hive`、`fixture_dirty_checksum.hive`：序号/校验和异常变体。
- `time_evidence_report.json`：全部键/值的原始 tick、hex、类型、候选/定案解码与 39 项核对。
- `TIME_EVIDENCE_REPORT.md`：面向审阅的最终报告（中文）。

## 模块

- `time_model.py`：FILETIME/Unix/SYSTEMTIME/本地字符串的**无精度损失**换算与秒显示/进位模拟。
- `hive_builder.py`：最小 regf/hbin/cell/NK/VK/LF 写入器（python-registry 只读，故夹具需自行构造真实结构）。
- `evidence.py`：python-registry 提取、来源画像（profiles）、断言、JSON/Markdown 报告与 CLI。
- `tests/test_time_evidence.py`：与 CLI 同套不变量的 pytest 版本。

关键结论：排序必须使用原始 FILETIME tick（100 ns）；python-registry 的
`.timestamp()` 返回 naive 且按 ROUND_HALF_EVEN 舍入到微秒，可能跨秒进位；
秒级资产显示会合并同秒键；块头时间是 hive 级刷写点而非键事件；应用值时间的
epoch/单位/时区由应用约定决定；缺失（ABSENT）、空数据（EMPTY_DATA）、
不可解析（UNPARSEABLE_PRESENT）与真实零值（ZERO_EPOCH_PRESENT / ZERO_FIELD）
必须分别留证。
