# batch_service — 带确认握手与代际隔离的批处理启动链路

这个包给出题目要求的“可用接入方式”：批处理服务先用 AnyIO 的任务组启动一个
**权限配置控制任务**，控制任务核对权限、申请消费资源，**只有在资源申请成功后**
才通过 `TaskGroup.start` 的 `task_status.started(lease)` 向父任务确认；父任务拿到
与本次启动（generation）绑定的资源租约后，才启动这一代的消费任务开始接单。

它专门处理两类在真实启动里会出事的时序：

- **确认与取消挨得很近**：取消可能落在“资源已申请、确认尚未发出”的窗口，也可能
  落在“确认已发出、消费方还没认领”的窗口。
- **失败/取消后立即重启**：旧一代的清理、延迟到达的旧结果不能关闭或认领新一代
  的资源；每一代有独立的 `CancelScope` 与内层 `TaskGroup`，代际令牌（epoch）贯穿
  资源、租约、日志和共享登记处。

实现只使用 AnyIO 的公开 API（`create_task_group` / `TaskGroup.start` /
`start_soon` / `Event` / `CancelScope` / `run`），asyncio 与 Trio 行为一致；
没有修改 `src/anyio` 本体。普通、无需确认的任务仍然直接用 `TaskGroup.start_soon`，
包内 `plain-start-soon-coexistence` 用例证明两条路径可以并存。

## 运行验收矩阵

在仓库根目录（本文件的上一级）执行：

```sh
# 一次性在 asyncio 和 Trio 上跑完 4 个场景、42 项断言，退出码 0 表示全绿
.venv/bin/python run_batch_acceptance.py
# 等价入口：
.venv/bin/python -m batch_service            # 会打印完整时间线
.venv/bin/python -m batch_service.demo
```

输出包含每个后端每个场景的逐项 `ok/FAIL` 检查和带序号、相对毫秒、阶段、代际、
资源 id、执行者的有序时间线；机器可读 JSON 写到
`$TMPDIR/batch_service_acceptance_report.json`。

pytest 回归（同步测试内部用 `anyio.run` 分别跑两个后端，不依赖 anyio 的 pytest
后端夹具；仓库默认 addopts 引用了反馈环境里未安装的插件，因此加 `-o addopts=`）：

```sh
.venv/bin/python -m pytest -o addopts= batch_service/tests -q
# 19 passed：4 个场景 × 2 后端 + 全量矩阵 + 4 个取消点 × 6 轮竞态 × 2 后端 + 旧结果拒绝
```

实测结果（本机 Python 3.12 / anyio 工作区可编辑安装 / trio 0.35）：

```
asyncio: 42/42 checks passed; cases=4/4
trio:    42/42 checks passed; cases=4/4
OVERALL: ALL ACCEPTANCE CHECKS PASSED on asyncio and Trio
pytest:  19 passed（重复运行稳定）
```

## 两个内存事件与时点

`LaunchSignals` 用 AnyIO 事件把链路切成可确定性驱动的时点（全程不用 `sleep` 协调）：

| 事件 | 含义 |
| --- | --- |
| `config_waiting` / `config_release` | 控制任务到达“等待权限配置”时点并阻塞；服务加载好配置后 `set(config_release)` |
| `resource_ready` | 资源已申请、租约已发布到 `GenerationHandle.lease`（尚未确认） |
| `confirm_waiting` / `confirm_release` | 可选确认屏障：资源到手后、`task_status.started()` 之前的确定性窗口（取消点 A） |
| `confirmed` | 父任务的 `tg.start(...)` 已返回租约，确认握手完成 |
| `consumer_waiting` / `claim_release` | 消费任务已启动、在认领资源前阻塞（取消点 B） |
| `claimed` / `available` | 消费方已认领租约、第一次消费开始（“服务已可用，可以接单”） |

矩阵里“两个作业一个成功、一个提前结束”分别由：取消场景（A/B 第一代被取消、
第二代成功）和 `permission-failure-immediate-restart`（配置拒绝 → 控制任务抛
`PermissionDeniedError` 提前结束 → 立即用修好的配置重启成功）覆盖。

## 所有权与清理协议（核心保证）

1. **每一代一个 `Generation(epoch, label)`**，由 `GenerationRegistry.begin()` 单调
   发放；资源 id 形如 `resource-e<epoch>-<n>`，租约、日志记录、回调都带 epoch。
2. 控制任务在 `tg.start(control_task, ...)` 内执行：等配置 → 校验
   `PermissionConfig` → `ResourceBroker.acquire()` → 构造 `ResourceLease` 并
   `handle.publish_lease()` →（可选屏障）→ `task_status.started(lease)`。
3. **确认前**：租约由控制任务持有；若在 `started()` 之前被取消/失败，控制任务的
   `finally` 在 shielded 清理中调用 `lease.close()`，即“申请到的资源由启动方收回”。
4. **确认即移交**：`started(lease)` 是所有权原子移交点；父任务拿到 lease 后先经
   `GenerationRegistry.accept()` 把结果绑定到当前 epoch，再 `start_soon` 本代消费
   任务。消费任务在 `finally` 中关闭租约（`closed_by` 含
   `consumer:<case>:gen<epoch>:lease-owner`）。
5. **幂等与兜底**：`ConsumptionResource.aclose()` 同步置位关闭守卫、`close_count`
   至多为 1，重复关闭只记 `resource_close_duplicate`；`BatchLauncher.run_generation`
   的 finally 还有一代一次的 reaper（shielded），覆盖“取消恰好打在握手边界、消费方
   尚未 spawn”的窄窗口，保证任何已发布租约都恰好关闭一次。
6. **代际隔离**：每代 `run_generation` 自建 `anyio.CancelScope()` +
   `create_task_group()`；`GenerationHandle.cancel()` 只取消本代 scope。重启必须在
   `await handle.finished`（旧代清理完成）后创建新 handle；旧代延迟到达的结果走
   `registry.accept(old_generation, old_lease)` 会抛 `StaleGenerationError` 并记
   `stale_result_rejected`，不可能被新一代认领；旧代的迟到 close 是 no-op，不触碰
   新代资源。

## 最小接入方式

```python
import anyio
from batch_service import (
    BatchLauncher,
    Environment,  # 组装 journal/broker/registry/launcher 的便捷工厂
    LaunchOptions,
    PermissionConfig,
)

async def serve() -> None:
    env = Environment.create()
    launcher = env.launcher

    async with anyio.create_task_group() as supervisor_tg:
        # 第一代启动；生产中不需要 barriers，链路会一路走到消费
        handle = launcher.new_handle("batch-primary")
        supervisor_tg.start_soon(
            launcher.run_generation,
            handle,
            PermissionConfig(allowed=True, version="config-42"),
            LaunchOptions(consume_items=100),
        )

        # 控制任务在等权限配置；真实服务在配置加载完成时释放
        await handle.signals.config_waiting.wait()
        handle.signals.config_release.set()

        # 只有真正第一次消费开始后，父任务才把服务标记为可接单
        await handle.signals.available.wait()
        print("batch service is accepting orders:", handle.lease.resource_id)

        # 需要停止/重启这一代时：只取消本代，不影响 supervisor 与其他代
        handle.cancel()
        await handle.finished.wait()
        assert handle.outcome == "cancelled"
        assert handle.lease.resource.close_count == 1

        # 立即重启新一代
        next_handle = launcher.new_handle("batch-restart")
        supervisor_tg.start_soon(
            launcher.run_generation, next_handle,
            PermissionConfig(allowed=True, version="config-43"),
            LaunchOptions(consume_items=100),
        )
        await next_handle.signals.available.wait()
        # ... 服务继续运行，直到 supervisor 关闭

anyio.run(serve)              # asyncio
anyio.run(serve, backend="trio")  # Trio
```

要**确定性地复现题目要求的两个取消时点**，使用 `batch_service.acceptance` 里现成的
屏障（它们把取消点卡在事件上，而不是靠 sleep 猜时序）：

```python
from batch_service.acceptance import claim_barrier, confirm_barrier

options = LaunchOptions(
    confirm_barrier=confirm_barrier,  # 控制任务在确认前停在 confirm_waiting
    claim_barrier=claim_barrier,      # 消费任务在认领前停在 consumer_waiting
)
```

- 取消点 A（确认前）：驱动到 `await handle.signals.confirm_waiting.wait()` 后
  `handle.cancel()`，不要 `set(confirm_release)`。
- 取消点 B（确认已发出、消费方未接单）：`set(confirm_release)` →
  `await handle.signals.confirmed.wait()` → `await handle.signals.consumer_waiting.wait()`
  后 `handle.cancel()`，不要 `set(claim_release)`。

可直接复用的场景探针（返回带逐项断言的 `CaseReport`，`.ok` 即结论）：

```python
from batch_service.acceptance import (
    Environment,
    case_cancel_before_confirm,          # A + 立即重启 + 旧结果拒绝/迟到清理
    case_cancel_after_confirm,           # B + 立即重启 + 同上
    case_permission_failure_restart,     # 控制任务提前结束 + 立即重启成功
    case_plain_start_soon,               # 原始 start_soon 路径并存
)

report = await case_cancel_before_confirm(Environment.create())
assert report.ok, [(c.name, c.detail) for c in report.failed_checks]
```

外部验收脚本也可以直接调用 `run_matrix()`（两个后端）或
`run_backend_with_journal("asyncio" | "trio")` 拿到 `AcceptanceReport` 与时间线。

## 核对点与证据位置

| 题目要求核对的内容 | 代码/日志位置 | 断言 |
| --- | --- | --- |
| 实际拿到资源的任务 | `journal` 的 `resource_acquired`/`consumer_claim`（actor 含代际与任务名） | 两代资源 id 不同；确认后 `closed_by`/claim actor 都是本代 consumer |
| 关闭次数 | `ConsumptionResource.close_count` | 每个资源恰好 1；重复关闭只产生 `resource_close_duplicate` |
| 第一次开始消费的时点 | `consume_start` 的 `seq`/`elapsed_ms` | `旧资源 close_seq < 新一代 generation_begin_seq < 新代 consume_start_seq` |
| 旧启动清理不打断新启动 | 每代独立 scope/TG；`GenerationRegistry.accept`；reaper | 旧代取消后新代 `outcome=="completed"`、新资源 `close_count==1`、旧结果抛 `StaleGenerationError` |
| 普通任务原启动方式 | `case_plain_start_soon` | 直接 `tg.start_soon(plain_worker)` 的记录正常完成，与门禁代并存 |

## 模块一览

- `batch_service/journal.py`：带序号与单调时间戳的有序事件日志。
- `batch_service/resources.py`：`ConsumptionResource`（恰好一次关闭计数）与
  `ResourceBroker`（按代申请资源）。
- `batch_service/launch.py`：`Generation`/`GenerationRegistry`、`LaunchSignals`、
  `LaunchOptions`、`ResourceLease`、`GenerationHandle`、`BatchLauncher` 以及
  `control_task`/`consumer_task`——接入链路的核心。
- `batch_service/acceptance.py`：四个场景、检查记录器、双后端矩阵与文本/JSON 报告。
- `batch_service/demo.py` / `__main__.py`：`python -m batch_service` 入口。
- `batch_service/tests/test_launch_gate.py`：pytest 回归（含 4 取消点 × 6 轮竞态）。
- 仓库根 `run_batch_acceptance.py`：不依赖 cwd 的独立验收入口。
