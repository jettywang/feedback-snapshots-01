# SS-261208-B06 验收记录：解包器缓冲总量与单值长度两类预算

- 题目：`SS-261208-B06`（系统与存储 / 畸形字节流对抗编解码，困难，Python + MessagePack）
- 基线：`msgpack/msgpack-python` 上游 `e3a7160bfa8b91591dd27d7b2fb1301001876360`，
  工作区种子提交 `ebb97d4`；本机 Python 3.12.11 + 已编译 `_cmsgpack`（Cython 3.3.2 / clang）。
- 正式运行：`bash archive_budget_lab/run_check.sh`（退出码 0），
  结果 **22/22 判据 PASS**（`evidence/criteria.json`，`overall_pass=true`）。
- 终端日志：`evidence/run-console.log`；34 格原始数据：`evidence/comparison.json`；
  对照表：`evidence/comparison.md`；自动核对表：`evidence/acceptance-report.md`。

## 复现命令

```sh
cd <workspace>
bash archive_budget_lab/run_check.sh          # 重新生成语料 + 34 格对照 + 22 项判据
.venv/bin/pytest test/test_archive_budget_lab.py test/test_limits.py -q
.venv/bin/pytest test/ -q                   # C 后端全量：192 passed, 1 skipped
MSGPACK_PUREPYTHON=1 .venv/bin/pytest test/ -q   # 纯 Python 后端全量：189 passed, 4 skipped
```

## 需求逐条核对

| 题面要求 | 实现与证据 | 结论 |
| --- | --- | --- |
| 对齐两类界限：当前真正占用多少输入内存、单条值在约定中是否允许 | `policy.py` 的 `ArchiveLimits(max_input_bytes=20MiB, max_value_bytes=16MiB)` 把两条预算显式化并强制 `value ≤ input` 不变量；接收器把它们分别传给 `Unpacker(max_buffer_size=...)` 与 `max_bin/str/ext_len=...`。worker 实测 C 解包器 `buf_size/buf_head/buf_tail`（本次把这三个计数改为 `readonly` 暴露），报告缓冲容量峰值 `bufcap` 与活输入峰值 `live` | PASS |
| 短读下没收到完整大值可以继续等到完整 | 合法流 `legal_large.mp`（8 MiB 大字段）分别用 4096B 段（feed=2050 次、65 批）与 257B 极短段（feed=32667 次、2042 批）及批间慢回调（sleep 0.13s）驱动；均交付 25/25 条、序号 `[0..11,100,101..112]` 全对、大字段 SHA-256 与清单一致；过程中 `OutOfData` 只触发继续喂段 | PASS |
| 确定超过约定的记录要明确报错 | 24 MiB 越约定样本在 C 与 fallback 上都抛 `archive_budget_lab.policy.RecordValueTooLarge`（包装 `ValueError: 25165824 exceeds max_bin_len(16777216)`），声明值/限额/字段入错误对象；0xFFFFFFFF 畸形声明同样在头部被拒（`declared=4294967295`） | PASS |
| 不能吞掉已经交付的小值 | 越界样本出错前已交付前缀 `seq=[0,1,2,3]`（4 条），畸形样本前缀 `[0,1,2]`（3 条）；错误携带 `records_delivered`，对照 JSON 中 `delivered_seqs` 完整保留 | PASS |
| 一个合法的大值 | `legal_large.mp`：12 小 + 1 个 8 MiB `bin` 记录（seq=100，确定性内容，SHA-256 `a40cbed8…cda7c`）+ 12 小；预算化接收完整收讫并校验哈希 | PASS |
| 几批短记录 | `short_batches.mp`：5 批 × 800 = 4000 条；4096B/64B 段、不同批分组下 C 与 py 均按序交付 4000/4000，字节数 1,110,416 与文件一致；原生 `Unpacker` 对照同样 4000/4000 | PASS |
| 两份长度异常合成样本 | 样本 1 `anom_value_over_cap.mp`：声明且实带 24 MiB（值预算越界，全实体便于对照 naive 路径内存）；样本 2 `anom_buffer_truncated.mp`：声明 12 MiB（约定内）但 2 MiB 后真实 EOF，预算化接收器抛 `ArchiveTruncated`（C pending=2,097,152B；py pending=2,097,199B）。另加 `anom_absurd_decl.mp` 4 GiB 声明探针 | PASS |
| 对照两种解包入口的读入字节、错误类型、内存 | 34 格矩阵：`unpackb` vs `Unpacker` × C/fallback × 5 样本 + 预算化路径与压力格；每格独立子进程测读入字节/读次数/交付序号/异常类型/tracemalloc 峰值/RSS/缓冲计数，见 `comparison.md` 与 `comparison.json` | PASS |
| 合法流额外内存上限 20 MiB | 默认 C 后端预算化合法流：tracemalloc 峰值 **16.56 MiB**（4096B 段）/ **16.10 MiB**（257B 段），缓冲容量峰值 8.49/8.03 MiB，活输入峰值 8.00 MiB，均 ≤ 20；判据 `legal_large_c_extra_memory_under_20mib` 等 3 项 PASS | PASS |
| 测试文件总量 64 MiB | 5 份样本合计 36,771,750 字节 = **35.068 MiB**（`criteria.json: corpus_total_within_64_mib`），≤ 64 MiB | PASS |

## 对照实验的关键读数（同一批正式运行）

| 单元格 | 读入字节 | 交付 | 错误类型 | tm 峰值 MiB | RSS MiB | 缓冲容量/live MiB |
| --- | ---: | --- | --- | ---: | ---: | --- |
| `legal_large / unpackb / C` | 8.01 MiB（整文件） | 1（首条小记录） | `ExtraData` | 16.02 | 39.95 | - |
| `legal_large / Unpacker / C` | 8.01 MiB（2051 次短读） | 25 | ok | 16.07 | 46.67 | - |
| `legal_large / Unpacker / fallback` | 8.01 MiB | 25 | ok | 24.33 | 49.86 | - |
| `legal_large / Budgeted / C` | 8.01 MiB（feed 2050） | 25 + 大字段哈希✓ | ok | **16.56** | 48.20 | 8.49 / 8.00 |
| `legal_large / Budgeted / C chunk257` | 8.01 MiB（feed 32667） | 25 + 哈希✓ | ok | **16.10** | 47.44 | 8.03 / 8.00 |
| `legal_large / Budgeted / fallback` | 8.01 MiB | 25 + 哈希✓ | ok | 24.34 | 50.25 | 8.00 / 8.00 |
| `short_batches / Budgeted / C chunk64` | 1.06 MiB（feed 17351） | 4000 按序 | ok | 2.75 | 28.31 | 0.06 / 0.00 |
| `anom_value_over_cap / unpackb / C` | 24.00 MiB（整文件） | 1 | `ExtraData`（尾部 ~24 MiB 被复制） | 48.01 | 71.66 | - |
| `anom_value_over_cap / Unpacker / C（默认 100MiB 上限）` | 24.00 MiB（6146 读） | 7（含 24MiB 越约定记录 seq=4） | ok | **56.17** | 102.78 | - |
| `anom_value_over_cap / Unpacker / fallback` | 24.00 MiB | 7 | ok | 74.89 | 97.69 | - |
| `anom_value_over_cap / Budgeted / C` | **4096 B（1 个分段）** | 4 前缀 | `RecordValueTooLarge` | 0.24 | 23.52 | 0.06 / 0 |
| `anom_value_over_cap / Budgeted / py` | 4096 B | 4 前缀 | `RecordValueTooLarge` | 0.22 | 23.72 | - |
| `anom_buffer_truncated / Unpacker / C` | 2.00 MiB | 3 | 迭代静默结束（`pending=2,097,152B`） | 3.06 | 26.30 | - |
| `anom_buffer_truncated / Budgeted / C` | 2.00 MiB（feed 513） | 3 前缀 | `ArchiveTruncated` | 3.36 | 27.89 | 2.12 / 2.00 |
| `anom_absurd_decl / Unpacker / C`（补丁后） | 806 B | 3 | `ValueError: 4294967295 exceeds max_bin_len(104857600)` | 1.05 | 23.31 | - |
| `anom_absurd_decl / Budgeted / C` | 806 B | 3 前缀 | `RecordValueTooLarge`（limit 16MiB） | 0.11 | 23.56 | 0.06 / 0 |

## 对照结论（机制层面）

1. **两种入口的边界行为不同**：`unpackb` 面向单个对象，对归档这种“多记录拼接流”
   只会解第一条并抛 `ExtraData`，且异常携带的 `extra` 会复制全部尾部
   （24 MiB 样本上 C 路径 tracemalloc 峰值 48 MiB、fallback 72 MiB）；
   归档接收必须用流式 `Unpacker` 逐条交付。
2. **两类预算触发时点不同**：值长度预算在头部声明处即可判定（补丁后 C 与
   fallback 一致）；输入缓存预算在分段累积/缓冲扩容时判定。只配默认
   `max_buffer_size=100MiB` 而不设业务约定，原生 `Unpacker` 会把 24 MiB
   越约定记录完整收下（C tm 56 MiB / py 75 MiB，RSS 最高 103 MiB）；
   对齐后的接收器在读完首个 4 KiB 分段、解析到 bin32 声明时即报错，
   该格 tracemalloc 峰值仅 0.24 MiB。
3. **短读与截断必须区分**：合法大值跨数千个短段时 `OutOfData` 是正常的
   “继续等”信号；但原生 `Unpacker` 迭代在真实 EOF 且值未完成时会静默
   `StopIteration`（对照格实测仍有 2 MiB 未解析字节）。接收器显式
   `finish()` 用缓冲待解析字节判定 `ArchiveTruncated`。
4. **后端差异**：默认 C 扩展对 bin 只做一次体拷贝，8 MiB 合法流端到端
   tracemalloc 峰值 16.56 MiB；纯 Python fallback 经 bytearray 缓冲 +
   切片 + `bytes()` 三次持有，同流 24.34 MiB（但其输入缓冲活峰值仍为
   8.00 MiB，预算语义与错误类型完全一致）。生产部署使用已编译 C 后端，
   满足 20 MiB 额外内存上限；若强制 `MSGPACK_PUREPYTHON=1`，可按
   `README.md` 建议下调合法大值或提高预算配置。
5. **库根因加固**：C 模板此前在值收齐后的回调里才检查 `max_*_len`，
   与 fallback 的头部即时检查不对称；本次在 `msgpack/unpack_template.h`
   为 bin/str/ext 的 8/16/32 位声明长度补齐头部检查（消息与既有约定一致，
   ext32 `0xFFFFFFFF` 守卫保留），并在 `msgpack/_unpacker.pyx` 暴露
   `buf_size/head/tail`。全量测试 C 192 passed/1 skipped、纯 Python
   189 passed/4 skipped；新增 13 个实验室/回归测试全部通过。

## 交付文件

- 新增实验室包：`archive_budget_lab/`（`policy.py`、`samples.py`、`source.py`、
  `receiver.py`、`worker.py`、`compare.py`、`criteria.py`、`verify.py`、
  `README.md`、`run_check.sh`、`samples/` 语料、`evidence/` 证据）。
- 库加固：`msgpack/unpack_template.h`（头部长度预算检查）、
  `msgpack/_unpacker.pyx`（缓冲计数只读暴露），并已用工具链重建
  `msgpack/_cmsgpack.cpython-312-darwin.so`。
- 测试：`test/test_archive_budget_lab.py`（9 项，C/py 双参数化）、
  `test/test_limits.py`（新增 4 个头部检查回归用例）。
