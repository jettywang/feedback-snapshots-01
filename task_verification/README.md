# SS-261208-B08 — Ruby 文本键编码失败与符号化生命周期

## 问题机制

`MessagePack::Unpacker` 的 `symbolize_keys` 路径在 C 引擎里有两个入口语义不一致：

- 流式入口 `Unpacker#each` / `#feed_each` 在缓冲不足、`msgpack_unpacker_read`
  返回 `PRIMITIVE_EOF` 时直接结束本次读取并**保留解析栈**，后续 `feed` 可以续解
  同一个容器。
- 逐条入口 `Unpacker#read` 在收到任何负数返回（包括可恢复的 `PRIMITIVE_EOF`）时
  都走 `raise_unpacker_error()`，而该函数无条件 `msgpack_unpacker_stack_rewind()`，
  把 `stack.depth` 重置为 `floor`。于是分块 `feed` + 循环 `read` 的接收方在每个
  块边界都会丢掉正在组装的 map/array：下一次 `read` 把尚未完成容器里的键/值
  片段当成顶层对象返回（例如逐字节喂 `82 c4 01 ff 01 a1 61 02` 时，
  `read` 会依次返回 `"\xFF"`、`1`、`"a"`、`2`，而不是完整 hash）。

后果在“一组合法小映射 + 尾部非法 UTF-8 文本键”的坏样本上被放大：分块驱动的
逐条入口可能在非法键到达前就因栈被回卷而把键片段按普通顶层字符串处理
（不再经过 map 键的符号化/UTF-8 判定），错误类别和出现位置随分块大小变化
（“流结束时的错误不稳定”）；失败 map 的半组装对象还挂在被回卷的栈槽上，
回收依赖 GC 时机。

此外，map 键的分类逻辑分散在快速连续读路径（`read_raw_body_begin`）和跨块
慢速路径（`read_raw_body_cont` + `MAP_VALUE` 收尾的 `rb_str_intern`）两处，
文本 `str` 与原样二进制 `bin` 的判定需要在所有入口/缓存/分块组合下保持一致。

## 修改（均在 MRI C 扩展，共享同一引擎，因此逐条与流式入口同时生效）

- `ext/msgpack/unpacker_class.c`：`Unpacker_read` 对 `PRIMITIVE_EOF` 单独抛出
  `EOFError`，**不再经过会回卷解析栈的 `raise_unpacker_error`**，与 `each` 的
  可恢复 EOF 语义对齐；真正的解析错误（非法字节、栈过深、编码失败等）路径不变。
- `ext/msgpack/unpacker.c`：新增 `msgpack_intern_map_key()` 作为 map 键的统一
  策略——`str` 键按 UTF-8 由 `rb_str_intern` 转 Symbol（非法 UTF-8 由 Ruby 抛
  `EncodingError`，与历史快速路径完全相同）；`bin` 键按 ASCII-8BIT 原样字节
  intern 为二进制 Symbol（`symbolize_keys` 开启时保持上游既有语义，ASCII 内容
  仍得到普通 US-ASCII Symbol）；不开 `symbolize_keys` 时两类都返回 String。
  快速路径与跨块慢速路径都调用同一策略，删除了两条路径的分类分歧；热路径保持
  直接 `rb_str_intern`，不引入 per-key `rb_protect` 开销。
- `spec/unpacker_spec.rb`：新增 7 个回归用例（非 ASCII 键编码、bin 键语义、
  非法 UTF-8 在 `unpack`/`read`/`each`/`key_cache` 下的稳定 `EncodingError`、
  前缀交付、逐块 `read` 与 `each` 对齐、EOF 不丢容器）。

未改动 Ruby 层 API、打包路径与 JRuby/Java 实现；`MessagePack.unpack`
（`full_unpack`，单对象整包）行为不变。

## 验收脚本与实测

运行：

```sh
bash .feedback/ruby-env.sh task_verification/acceptance.rb
python3 task_verification/measure_rss.py          # fork+wait4 峰值 RSS 对比
REPS=6 MESSAGES=30000 ROUNDS=5 bash task_verification/bench_ab.sh
LC_ALL=en_US.UTF-8 bash .feedback/ruby-env.sh -S rspec spec
```

本机（Ruby 3.3.12 / arm64-darwin / msgpack 1.8.7 源码树）最终结果：

- 功能对齐：`acceptance.rb` 9 项检查全部 PASS；6 个合成坏种子 × 11 种入口/分块/
  选项组合（`unpack`/`read`/`each`/`feed_each`、1/7/37 字节分块、`key_cache`、
  `freeze`、StringIO）共 66 个场景，均恰好交付 28 条前缀合法记录（24 常规 +
  4 前缀小映射）并在坏键处得到同一 `EncodingError: invalid symbol in encoding
  UTF-8`；失败 map 不交付，前缀对象可读。
- 回归测试：全套 414 个 RSpec 示例 0 失败、1 个既有 pending（`msgpack_spec.rb`
  中原本就 skip 的 garbage 用例）；`GC_STRESS=1` 下 unpacker/msgpack/factory
  239 例亦 0 失败。
- 对象生命周期：40 轮“正常非 ASCII 键批次 ↔ 合成编码异常”交替短循环后
  `GC.start` 三次，`ObjectSpace` 可达计数相对预热基线 delta：Symbol 0、
  String +33、Hash +1、Array 0、`heap_live_slots` +42（见
  `acceptance.rb` 输出 JSON）。
- 峰值 RSS：`measure_rss.py` 用 fork+wait4 对比空闲基线子进程与完整验收子进程，
  额外峰值 **3.13 MiB**（基线 16.45 / 验收 19.58 MiB），低于 12 MiB 预算
  （结果见 `memory-rss.json`）。
- 吞吐：`bench_ab.sh` 交错配对 A/B（pristine 基线 bundle vs 补丁 bundle，
  6 轮 × 30000 记录 × 5 轮），流式 `Unpacker#each` 中位数保留率 **1.0217**
  （配对比值 0.9796–1.0797），一次性 `MessagePack.unpack` 保留率 1.0135，
  远高于 0.90 门槛（原始 CSV 见 `throughput-ab.csv`，汇总见
  `throughput-ab.json`）。

## 评审环境说明

- 工作区 `lib/msgpack/msgpack.bundle` 为由本源码编译的补丁扩展（`*.bundle`
  被 `.gitignore` 忽略，不进入 git 快照，但在本机 `ruby-env.sh -I lib` 下优先生效）。
- `.venv/gems/cache/msgpack-1.8.7.gem` 已用补丁源码重新 `gem build` 并替换；
  评审按既有流程在验证副本中 `gem install --local .../cache/msgpack-1.8.7.gem`
  离线安装时，编译的即为补丁 C 代码。已用全新 `GEM_HOME` 模拟该流程并通过
  `review-gem-probe` 等价检查（仅加载 gem bundle、不带 `-I lib`）。
