# 递归扩展的内外输入作用域 — 验证记录

对应任务 SS-261208-B10。修复 `MessagePack` 递归扩展（`register_type(..., recursive: true)`）
解码时不遵守扩展载荷边界的问题：递归 unpacker 回调拿到同一个流式 `Unpacker` 读内层
MessagePack，旧实现只按“缓冲里还有字节”继续读，内层截断时会把紧随其后的外层消息字节
当成内层数组/对象的一部分（伪造完整数组，或把外层正常对象当成内层最后一项）。

## 修复要点

- `ext/msgpack/buffer.h` / `buffer.c`：在读缓冲上增加绝对作用域 `read_offset` /
  `read_limit`。递归扩展进入回调前，把 `read_limit` 设为“当前位置 + 扩展头声明的载荷
  长度”；所有读 1 字节、定长块、字符串/跳过、跨 chunk 读取都不能越过该边界，越界按
  `PRIMITIVE_EOF` 处理（与普通截断输入一致，抛 `EOFError`；载荷内非法字节仍抛
  `MessagePack::MalformedFormatError`）。
- `ext/msgpack/unpacker.h` / `unpacker.c`：为嵌套递归扩展维护保存/恢复的边界栈
  （容量与 `MSGPACK_UNPACKER_STACK_CAPACITY` 一致，不扩大栈条目）；回调返回（含异常
  展开）后把读指针精确对齐到本帧声明载荷的末尾（丢弃回调未读的残余），再恢复外层边界。
  异常路径同时清掉可能已缓存的头字节，保证同一 unpacker  rescue 后能从真正的下一条
  外层消息继续读。
- 流式（`Unpacker#read` / `#each` / 分段 `feed` / IO）与一次性（`Factory#load`、
  `MessagePack.unpack` 的 `feed_reference + full_unpack`）共用同一条 C 读路径，边界
  语义完全一致。
- 无边界时 `read_limit == (size_t)-1`，所有新增判断都是可预测分支；不新增任何按外层
  后续数据大小分配/拷贝的缓冲区。
- `spec/factory_spec.rb`：把一个故意用 1 字节 fixext 帧让 `u.skip` 读 2 字节数组的
  崩溃安全样本改成帧长匹配的 `fixext2`（旧样本本身就是越界读）；新增
  `spec/recursive_boundary_spec.rb`（12 个例子）锁定边界契约。

## 样本与实测记录

运行：

```sh
bash .feedback/ruby-env.sh task_verification/boundary_samples.rb
# 机器可读记录：task_verification/results.json
# 控制台完整记录：task_verification/sample-run.txt
```

11 个小样本 × 11 种驱动（one_shot、stream_read、stream_each、5 种分段 feed、3 种
分块 IO）= 121 条运行记录，全部通过内置不变量断言。分段方案：`whole`（一次喂入）、
`byte`（每字节一块）、`fixed3`、`fixed7`、`header_cuts`（按扩展头/帧边界切）；IO
驱动用每读 1/4/16 字节返回的 `ChunkedIO`。

`consumed` 由 `fed_bytes - unpacker.buffer.size` 得到（字节在缓冲链中已不可读的
数量），`rem` 为仍留在缓冲中的字节数。所有分段方案对同一样本得到完全相同的回调次数
与 consumed 范围。

### 健康样本（合法递归扩展，对象与修复前一致，外层第二条消息保留）

| 样本 | 深度 | 字节(hex) | 回调次数 | 首条读取 consumed/rem | 第二条外层消息恢复 |
|---|--:|---|--:|---|---|
| H1 数组 `[1,2,3]` + 外层 int 42 | 1 | `d640930102032a` (7) | 1 | `6 / 1`（恰为 ext 帧长） | `42`，再读 `7/0` |
| H2 `Box(Box([7,8]))` + 外层 map `{"ok"=>true}` | 2 | `c70640c7034092070881a26f6bc3` (14) | 2 | `9 / 5` | `{"ok"=>true}`，`14/0` |
| H3 三层 `Box(Box(Box("deep")))` + 外层 `[9,9]` | 3 | `c70a40d740c70540a464656570920909` (16) | 3 | `13 / 3` | `[9,9]`，`16/0` |
| H4 Point 回调内两次 `u.read`（x,y）+ 外层 `"Z"` | 1 | `d5410c22a15a` (6) | 1 | `4 / 2` | `"Z"`，`6/0` |

`stream_each` 对 H1–H4 都依次产出扩展对象和外层第二条对象；`Factory#load` 对“仅首条
扩展消息”的一次性读回对象与旧实现完全相同。

### 坏样本（内层截断/非法，边界必须生效）

| 样本 | 深度 | 字节(hex) | 异常 | 回调次数 | 失败时 consumed/rem（= 帧边界） | rescue 后继续读外层 |
|---|--:|---|---|--:|---|---|
| B1 数组声明 3 元素、帧内只有 2 个；尾接 int 42 | 1 | `c703409301022a` (7) | `EOFError` | 1 | `6 / 1` | `42` |
| B2 同上，尾接正常字符串 `"Z"`（曾被当成内层最后一项） | 1 | `c70340930102a15a` (8) | `EOFError` | 1 | `6 / 2` | `"Z"` |
| B3 array16 头只到第一个长度字节 `dc 00` | 1 | `d540dc002a` (5) | `EOFError` | 1 | `4 / 1` | `42` |
| B4 载荷内非法字节 `0xc1` | 1 | `d440c12a` (4) | `MessagePack::MalformedFormatError` | 1 | `3 / 1` | `42` |
| B5 第二层内层截断 | 2 | `c70640c703409301022a` (10) | `EOFError` | 2 | `9 / 1` | `42` |
| B6 第三层内层截断 | 3 | `c70640d640d54093012a` (10) | `EOFError` | 3 | `9 / 1` | `42` |
| B7 fixext1 声明 1 载荷字节但流已结束 | 1 | `d440` (2) | `EOFError` | 1 | `2 / 0` | 流末再读 `EOFError` |

修复前（用任务基线 `bbac2e4`/`e4e6389` 源码编译的 bundle，完整前后对比见
`task_verification/baseline-bug.txt`）同一 B1 样本：一次性读出
`[1, 2, 42]` 且不报错（外层 `0x2a` 被吞成数组第三项），流式首读同样伪造
`[1,2,42]`、`consumed=7/rem=0`，第二条消息再读得到 `EOFError`。修复后如上表。

## 异常分支内存不随外层后续数据增长

`task_verification/memory_probe.rb` 构造 B1 坏前缀，外层第二条消息是一个超大 bin
字符串，由 `TailIO` 按块现场生成（不物化成整串），解码器只缓冲约一个 IO 块。
`task_verification/memory_rss.py` 用 `fork + wait4` 取每个子进程的 `ru_maxrss`：

| 外层尾大小 | 峰值 RSS (MiB) | Ruby 堆页 (`GC.stat[:heap_allocated_pages]`) | 累计分配对象数 | 解码结果 |
|---:|---:|---:|---:|---|
| 1 MiB | 17.25 | 32 | 70,981 | `EOFError` |
| 8 MiB | 16.84 | 32 | 70,983 | `EOFError` |
| 32 MiB | 17.38 | 32 | 70,982 | `EOFError` |
| 64 MiB | 17.08 | 32 | 70,982 | `EOFError` |

尾数据增长 64 倍，峰值 RSS 波动 < 0.6 MiB；错误在扩展帧边界即抛出，不会读入或缓存
外层后续数据。原始数据：`memory-rss.json` / `memory-rss.txt`。

## 健康样例吞吐保留 ≥ 90%

`task_verification/throughput.rb` 测两类健康负载（`Unpacker#each` 流式解码，
200k/300k 条、多轮取中位数）：`recursive` = 深度 2 递归 Box 流（边界全程生效），
`plain` = 普通 map 流（边界判断空闲）。A/B 用同一基线源码（`HEAD`=e4e6389，即
bbac2e4 树）与补丁后源码分别编译的 bundle，通过
`task_verification/bench_ab_interleaved.sh` 交替配对运行抵消机况漂移。

8 对、300k 条、25 轮的长测（`bench-interleaved-long.log`）：

- recursive 中位吞吐：基线 2,491.6k msg/s vs 补丁 2,418.8k msg/s → **97.1%**
  （best 口径 97.5%）。
- plain 中位吞吐：基线 2,805.4k vs 补丁 2,698.8k → **96.2%**（best 口径 96.1%）。

短测（6 对、200k、15 轮）结果为 96.5% / 96.2%。共享机器上有并行任务造成的
~15% 双峰噪声，但所有配对中位数口径均显著高于 90% 线。复现：

```sh
N=8 MESSAGES=300000 ROUNDS=25 bash task_verification/bench_ab_interleaved.sh
```

## 测试

```sh
bash .feedback/ruby-env.sh .feedback/smoke.rb
bash .feedback/ruby-env.sh -S rspec -P 'spec/{,cruby/}*_spec.rb' --format progress
# 480 examples, 0 failures, 1 pending（该 pending 是上游既有的 skip）
bash .feedback/ruby-env.sh -S rspec spec/recursive_boundary_spec.rb --format documentation
# 12 examples, 0 failures
```

C 扩展用 `ext/msgpack/extconf.rb` + `make` 干净编译，`-Wall` 无警告；补丁后的
bundle 已安装到 `lib/msgpack/msgpack.bundle`，因此按 `.feedback/ruby-env.sh`
（`-I lib`）运行任何验证脚本都会加载本修复。
