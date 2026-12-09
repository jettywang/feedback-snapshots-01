# 卡住设备采集器的隔离与恢复 — 端到端验收

本目录是任务 **FB-20261209-SS-R06（隔离卡住的自定义采集器和健康抓取）** 的
可执行验收包，包含三部分：

- `prometheus_client/guarded.py`（仓库核心新增模块）：`GuardedCollectorGroup` /
  `GuardedCollector`，在库层面提供“超时隔离 + 独立状态 + 末次好值缓存 +
  有界采集线程”机制。
- `device_exporter.py`：故事中的参考 exporter。普通 registry 上有持续递增的
  健康计数器；`GuardedCollectorGroup` 监管 `dev0`、`dev1` 两个本机设备项。
  每个设备由 `<state-dir>/locks/<name>.lock` 模拟：外部进程持有
  `flock(2)` 排他锁时，设备 worker 阻塞在 `fcntl.flock`，等价于采集器卡在
  本机设备等待；释放锁后同一个 worker 继续，设备项原地恢复（PID/端口不变）。
- `acceptance.py`：把题目六条终态判据全部自动化，输出逐项 `PASS/FAIL` 与
  `evidence/acceptance-report.json`，全部通过时退出码为 0。

## 背景：为什么一次卡住会拖垮所有抓取

`CollectorRegistry.collect()` 先在锁内复制采集器集合，再顺序
`yield from collector.collect()`（`prometheus_client/registry.py`）；
`generate_latest()` 要遍历完所有 Metric 才拼出完整响应
（`prometheus_client/exposition.py`）。一个设备采集器阻塞时，本次抓取的
响应永远不会发出；`start_wsgi_server` 使用 `ThreadingWSGIServer`，监听
socket 仍在 accept，所以 TCP 探针能连上，但并发抓取线程逐个堵在同一个
设备调用上，其他采集器的计数始终拿不到。

另有一个并发尾延迟根因：`ThreadingWSGIServer` 原来沿用 socketserver 的
`request_queue_size = 5`。20 路同时新建连接时完成队列溢出，Linux 丢弃
SYN 后约 1 秒重传，表现为个别抓取 P99 跳到 ~1000ms（实测 p50 仅 6ms）。
本次已把 `ThreadingWSGIServer.request_queue_size` 提高到 128
（`prometheus_client/exposition.py`），20 路新建连接突发的 P99 从
~1020ms 降到 ~8ms。

## 机制设计

`GuardedCollectorGroup` 为每个设备项维护**唯一的常驻守护线程**：

1. worker 循环调用真实采集器的 `collect()`，成功后深拷贝快照并原子替换
   “末次好值”；调用可能永久阻塞，但一个设备项永远只有这一条采集线程，
   反复挂死/恢复复用同一线程，不会按抓取次数累积线程。
2. 抓取路径（`collect()`）绝不等待设备：只读取最新快照并渲染。健康抓取
   因此只承担文本格式化开销，20 路并发 P99 约 10ms（限值 80ms）。
3. 当末次成功时间超过 `timeout`，或当前尝试已运行超过 `timeout`，该项的
   独立状态族 `device_collector_up{device="..."}` 输出 `0`；同时输出
   `device_collector_last_success_timestamp_seconds` 与
   `device_collector_timeouts_total`。状态族由 guard 自己产生，即使所有
   设备都卡住也始终可读。
4. 卡住期间继续输出该设备**上一代完整快照**：累计计数器保持单调、不会
   消失；每次抓取每个设备族只出现一组样本，恢复时新快照整体替换旧快照，
   不会把两代样本合并进同一次输出（避免同名样本重复）。
5. 设备解锁后 worker 的阻塞调用返回并发布新快照，状态自动回到 `1`，
   无需重启 exporter，PID 与监听端口不变。

Python 无法安全杀死阻塞在内核调用里的线程；本方案用“每项单 worker +
单飞快照”把滞留线程数硬限制为设备项数量（本验收为 2），而不是每次超时
都新建线程并遗留。

## 用法（库 API）

```python
from prometheus_client import CollectorRegistry, Counter, GuardedCollectorGroup, start_http_server

registry = CollectorRegistry()
health = Counter('site_health_events', 'healthy collectors', registry=registry)
registry.register(health)

group = GuardedCollectorGroup(
    {'dev0': DeviceCollector('/dev/device0'),
     'dev1': DeviceCollector('/dev/device1')},
    status_name='device_collector_up',   # -> device_collector_up{device=...}
    status_label='device',
    timeout=0.5,        # 超过该秒数无成功快照即判定不可用
    poll_interval=0.05,  # 同一设备两次尝试的最小间隔
)
registry.register(group)
start_http_server(9108, registry=registry)   # 原有 PID/端口，卡住也不影响 /metrics
```

单设备场景可用 `GuardedCollector(collector, name='dev0')`
（默认状态族 `collector_up{collector="dev0"}`）。运行期 introspection：
`group.states()`、`group.diagnostics()`（JSON 可序列化，含每条
`pgdev-<name>` 线程的存活状态与 `stuck` 标志）、`group.worker_thread_count()`、
`group.stuck_thread_count()`；退出时 `group.close()`。

## 运行验收

在本仓库根目录（需要 Python 3.10+ 与已安装的 `prometheus_client`；验收
脚本只用标准库 + 本仓库）：

```sh
# 方式一：通过本任务的 Linux 实验室夹具（容器内可绑定端口，与评分环境一致）
python3 .feedback/lab.py --seconds 220 -- \
  python verification/device_collector_isolation/acceptance.py --cycles 10

# 方式二：在任意能绑定本地端口的 Linux/macOS 环境直接运行
python verification/device_collector_isolation/acceptance.py --cycles 10
```

本地 macOS 沙箱若禁止 `bind()`（EPERM），请在 Linux 容器或放开
`sandbox.network.allowLocalBinding` 后运行；库逻辑测试不需要端口：

```sh
.venv/bin/python -m pytest tests/test_guarded.py -q
```

验收脚本会：启动 `device_exporter.py` 子进程并记录 PID → 基线确认 →
5 轮 × 20 路并发健康抓取 P99 → 持锁楔住 `dev0` 并检查独立状态/单调/
冻结/唯一/并发返回/TCP 可连 → 释放恢复 → 10 轮挂死-恢复循环并逐轮核对
线程预算 → 恢复后再做 2 轮 × 20 路 P99 → 核对 PID 不变。报告写入
`evidence/acceptance-report.json`，stdout 打印 `ACCEPTANCE_REPORT`。

手动注入故障也可以直接用 flock：

```sh
STATE=$(mktemp -d)
python verification/device_collector_isolation/device_exporter.py --state-dir "$STATE" --port 19108 &
# 楔住 dev0 30 秒（等价设备挂死）
flock "$STATE/locks/dev0.lock" -c 'sleep 30'
curl -s 127.0.0.1:19108/metrics | grep -E 'device_collector_up|device_reads'
curl -s 127.0.0.1:19108/guard/status
```

## 最近一次实验室结果（`evidence/acceptance-report.json`）

- 16 项检查全部 `PASS`，退出码 0；lab 端到端约 12 秒（容器内 Python 3.13）。
- 健康 20 路并发（100 样本，5 轮）：P99 **14.71 ms**，P50 8.40 ms，最大 14.73 ms
  （门限 80 ms；修复 backlog 前同一场景 P99 约 1024 ms）。
- 楔住期间 20 路突发（20 样本）：P99 9.99 ms，全部 200。
- 10 轮挂死/恢复后健康负载（40 样本，2 轮）：P99 **15.22 ms**。
- 每轮循环 guard 采集线程恒为 2（`pgdev-dev0`、`pgdev-dev1`）；楔住时
  `stuck_threads=1`，恢复后 `stuck_threads=0`；服务进程 `/proc/<pid>/task`
  任务数稳定为 5。
- 健康计数器在楔住窗口单调递增（如 `[32,38,45,51,57,64]`）；`dev0` 末次
  好值在 6 次抓取中冻结为同一代样本（`frozen=3.0`，与加锁前 `pre_hang=3.0`
  一致）且每次仅一行；`dev1` 持续计数。
- exporter 子进程 PID 全程不变（容器内 pid=7），`/healthz` 始终返回 200。

## 仓库测试

- 新增 `tests/test_guarded.py`（9 个用例，覆盖状态族、楔住隔离、缓存
  单调与去重、双设备单卡、12 轮循环线程预算、异常降级、单设备 API、
  参数校验、20 线程并发 `generate_latest` 与 WSGI 调用）。
- Linux 实验室完整套件：`499 passed, 16 skipped`（含原有
  `tests/test_exposition.py` 端口/TLS 用例；本机 Seatbelt 禁止绑定端口时
  这些用例会因 `PermissionError` 失败，属沙箱限制而非代码问题）。
