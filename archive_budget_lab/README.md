# archive_budget_lab — MessagePack 遥测归档的两类预算对齐实验

任务 `SS-261208-B06`：二进制遥测归档用 MessagePack，小记录很多、偶尔夹一个大
二进制字段；数据分段到达时单段很小，但接收器内存会因整值重组而跳高。本实验室
把两条必须对齐的界限做成显式策略，并用合成语料对照两种解包入口的**读入字节、
错误类型、内存**。

## 两类界限

| 界限 | 配置项 | 本实验取值 | 触发时点 | 越界表现 |
| --- | --- | --- | --- | --- |
| 输入缓存预算（当前真正占用多少输入内存） | `ArchiveLimits.max_input_bytes` → `Unpacker(max_buffer_size=...)` | `20 MiB` | 分段累积、缓冲扩容时 | `msgpack.BufferFull` → `InputBufferBudgetExceeded` |
| 单条值约定（一条记录里单个 bin/str/ext 允许多长） | `ArchiveLimits.max_value_bytes` → `Unpacker(max_bin_len/max_str_len/max_ext_len=...)` | `16 MiB` | 头部解出声明长度时（C 后端已补齐为头部即时检查） | `ValueError: N exceeds max_bin_len(...)` → `RecordValueTooLarge` |

对齐不变量：`max_value_bytes <= max_input_bytes`——约定允许的单值必须能放进
输入缓冲预算。合法大值取 `8 MiB`（小于两条界限），因此照常完整接收。

短读语义：`BudgetedArchiveReader` 用 feed/pump 驱动，`OutOfData` 只表示
“当前分段不够，继续喂下一段”；所有分段喂完后 `finish()` 检查未解析字节，
若声明值仍不完整则抛 `ArchiveTruncated`，而不是让迭代器静默 `StopIteration`。
任何记录出错前，已完成的记录都已通过 `drain()` 交付，错误对象带
`records_delivered` 与前缀 `seq` 列表，不会吞掉已交付小值。

## 语料（`samples/`，总计 35.068 MiB ≤ 64 MiB）

- `legal_large.mp`（8.006 MiB）：12 条小记录 + 1 条 8 MiB `payload` 大记录
  （seq=100，SHA-256 记入 `MANIFEST.json`）+ 12 条小记录，共 25 条。
- `short_batches.mp`（1.059 MiB）：5 批 × 800 条 = 4000 条短记录。
- `anom_value_over_cap.mp`（24.001 MiB，长度异常样本 1）：4 条已交付小记录后，
  一条 bin32 **声明且实带 24 MiB**（超过 16 MiB 约定、也超过 20 MiB 输入预算），
  其后还有 2 条小记录。
- `anom_buffer_truncated.mp`（2.001 MiB，长度异常样本 2）：3 条小记录后，
  bin32 声明 12 MiB（在约定内）但文件只给了 2 MiB 体即 EOF。
- `anom_absurd_decl.mp`（806 B，额外对抗探针）：bin32 声明 `0xFFFFFFFF`
  （4 GiB−1），仅 64 字节体。

## 对照的两种解包入口

1. `msgpack.unpackb(data)` —— 一次性入口：调用方已持有整份字节；对拼接的
   多记录归档只解第一条，随后 `ExtraData`（并复制全部尾部字节）。
2. `msgpack.Unpacker(...)` —— 流式入口：`feed()` 或 file-like + 迭代/`unpack()`，
   逐条交付，短读由内部 refill 循环处理。

每个矩阵单元格在**独立子进程**（`worker.py`）中运行，记录
`source_bytes_read` / `read_calls` / `feed_calls`、交付 `seq`、异常类型与
消息、`tracemalloc` 峰值、子进程 `ru_maxrss`，以及 C 解包器暴露的
`buf_size/buf_head/buf_tail`（缓冲容量与活输入峰值）。矩阵共 34 格：
5 样本 × 2 入口 × 2 后端（C 扩展 / 纯 Python fallback）+ 5 个预算化接收
单元格 × 2 后端 + 4 个短读/慢回调/极短段压力格。

## 复现

```sh
# 仓库根目录（.venv 已按 .feedback/install.sh 建好并编译 C 扩展）
bash archive_budget_lab/run_check.sh
# 或：
.venv/bin/python -m archive_budget_lab.verify
.venv/bin/pytest test/test_archive_budget_lab.py test/test_limits.py -q
```

产物：

- `samples/MANIFEST.json` —— 语料清单（大小、SHA-256、期望序号/错误）。
- `evidence/comparison.json` —— 34 格完整机器可读数据。
- `evidence/comparison.md` —— 对照表格与错误明细。
- `evidence/criteria.json` —— 22 项判据逐项 PASS/FAIL。
- `evidence/acceptance-report.md` —— 自动生成的判据核对表与关键指标。
- `evidence/ACCEPTANCE.md` —— 人工验收记录（需求→证据映射与结论）。
- `evidence/run-console.log` —— 正式运行终端日志。

## 在真实接收器中使用

```python
from archive_budget_lab import ArchiveLimits, run_feed_schedule

result = run_feed_schedule(
    "/var/spool/telemetry/archive.mp",
    backend="auto",            # 默认用已编译的 C 解包器
    limits=ArchiveLimits(
        max_value_bytes=16 * 1024**2,   # 单条值约定
        max_input_bytes=20 * 1024**2,   # 输入缓存预算
    ),
    chunk_size=4096,           # 与实际分段大小一致的短读模拟/喂入块
    batch_chunks=32,
)
if result.error is not None:
    # RecordValueTooLarge / InputBufferBudgetExceeded / ArchiveTruncated
    # result.error.records_delivered 条小值已在出错前交付
    raise result.error
for record in result.delivered:
    handle(record)
```

也可以直接用 `BudgetedArchiveReader` 对接网络循环：收到 segment 就
`reader.feed(seg)`，然后 `for record in reader.drain(): handle(record)`，
流结束调用 `reader.finish()`。

## 对 msgpack 库的根因加固

基线 `e3a7160` 中，纯 Python `Unpacker` 在头部解出 bin/str/ext 声明长度时
立即比对 `max_*_len`；C 扩展的长度回调却在**整值收完**后才比对，导致越界
声明会先把整值缓冲进内存（且 C `Unpacker` 的 `buf_size/head/tail` 未对
Python 暴露，预算化接收器无法直接观测输入占用）。本工作区附带两处最小加固：

- `msgpack/unpack_template.h`：bin8/16/32、str8/16/32、ext8/16/32 在解码
  声明长度后立即按 `user.max_*_len` 拒绝（错误消息与回调/fallback 一致），
  与纯 Python 路径对齐；ext32 `0xFFFFFFFF` 既有守卫保留。
- `msgpack/_unpacker.pyx`：`buf_size/buf_head/buf_tail` 改为 `readonly`
  暴露，供预算与观测使用。

回归测试见 `test/test_limits.py::test_bin_length_rejected_at_header_before_body`
与 `test/test_limits.py::test_bin_over_cap_full_body_still_rejected_without_delivering_record`；
实验室语义测试见 `test/test_archive_budget_lab.py`（C 与 fallback 双参数化）。
