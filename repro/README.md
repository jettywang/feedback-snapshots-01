# R092 验证探针：帧输出批次缩短时的写出队列自恢复

对应题面 `feedback-20261210-system-storage-400-R092`，锚点
`uvloop/loop.pyx` 的 `Loop._exec_queued_writes`（check 句柄回调）与
`uvloop/handles/stream.pyx` 的 `UVStream` 写路径。

## 根因

服务在短峰把帧批次调小后，大量小写已经进入 uvloop 的两级写出队列：

1. `UVStream._buffer`（Python 侧片段）经 `_exec_write()` 聚合成
   `uv_write`/`uv_try_write` 的 writev；
2. 已提交给 libuv 的 `uv_write` 请求按 FIFO 排队，每个请求在可写时
   各触发一次真实 `write/writev` 与完成回调。

`Loop._exec_queued_writes()` 原来每个 check 唤醒只做一次集合交换与单遍
冲刷。冲刷过程中 `_on_write()` → `_maybe_resume_protocol()` →
`protocol.resume_writing()` 可能同步再写、或其它流在回调里入队，这些新波次
被集合交换路由到另一个集合，要等下一次 loop 迭代的 check 阶段才会冲刷。
批次策略恢复默认、慢读者随后加速时，这些“已排在 loop 中”的旧粒度波次会
逐拍传播，额外写出队列的收敛被拉长，并与健康短流争抢同一个 loop。

## 修复

`uvloop/loop.pyx` `_exec_queued_writes()`：保持原有双集合交换、
`finally: streams.clear()` 与 check 句柄启停语义不变，改为在同一次唤醒内
有界地排空“冲刷期间新入队”的波次（最多 32 波）；仍有残余波次时保持 check
句柄运行，下一迭代继续。每一流的写顺序、libuv FIFO 与回压水位
（`UVBaseTransport._maybe_pause/_resume_protocol`，64 KiB/16 KiB）均未改变，
因此慢流的字节摘要与取消终态语义不变。

## 产物

- `r092_scenario.py`：完整验收场景（单进程 loopback TCP）。
  一个全程不变 PID/连接的慢长流（确定性 128B 帧 + SHA-256 摘要，先限速读、
  后全速），24 个健康短流持续请求/应答并分阶段统计首字节 P99 与吞吐，
  另有一个中途 abort 的取消流，校验唯一 `connection_lost` 终态。
  末行 `R092_RESULT <json>` 给出全部指标与 `checks`，全部满足时退出码 0。
  关键阈值可用环境变量覆盖：`R092_TTFB_RATIO`(1.2)、
  `R092_QUEUE_LIMIT`(2.0s)、`R092_TP_RATIO`(0.9) 等。
- `diag_slow.py`：隔离慢流排水速率（读块大小/TCP_NODELAY 对照）。
- `lab_build.sh` / `lab_validate_test.sh` / `lab_validate_subset.sh` /
  `lab_heavy.sh`：在隔离 Linux lab 容器内用 `--cython-always` 重建
  `uvloop.loop`（容器内存 760 MiB，大生成 C 用 `UVLOOP_OPT_CFLAGS='-O0 -g0'`
  编译）并运行回归。

## 已执行验证（Linux lab，Python 3.13 / aarch64，重建后的扩展）

- 新增回归
  `tests/test_tcp.py::Test_UV_TCP.test_queued_small_writes_recover_with_digest_and_cancel_terminal`
  通过（256 KiB 多小帧完整摘要、队列归零、abort 唯一终态）。
- 同批 6 个相关测试全部 OK：新增回归、
  `test_resume_writing_write_different_transport`、`test_transport_shutdown`、
  `test_create_connection_sock_cancel_detaches`、
  `test_create_connection_sock_cancel_fd_leak`、`test_create_server_buffered_1`。
- `tests/test_tcp.py::Test_UV_TCP.test_many_small_writes` 重压通过。

macOS 评审副本按 `question.json` 的 install_commands 重建扩展后，可直接：

```bash
.venv/bin/python -m unittest \
  tests.test_tcp.Test_UV_TCP.test_queued_small_writes_recover_with_digest_and_cancel_terminal -v
.venv/bin/python repro/r092_scenario.py
```
