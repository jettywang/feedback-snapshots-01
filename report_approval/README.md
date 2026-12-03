# 报告批准范围（AnyIO `RunVar` 参考样例）

对应任务 `FB-20261204-WORK-58381`：长期进程反复启动 AnyIO 循环处理内部报告与外发报告，
用 `anyio.lowlevel.RunVar` 保存“批准范围”，并保证临时收窄退出或失败后三方（基础配置、
请求实际采用范围、发送可保留范围）仍可对账。

## 三层范围的生存期

- **基础配置**：`scope.py` 中的 `BASE_CONFIG` 定义内部/外发通道的默认 `ApprovalScope`；
  模块级 `approval_scope_var = RunVar("report_approval_scope", default=EXTERNAL_SCOPE_V1)`
  是跨循环复用的同名 RunVar。每个 `anyio.run` 开始时存储为空（RunVar 按事件循环分槽，
  见 `src/anyio/lowlevel.py` 的 `_run_vars`），循环内用
  `outer_token = approval_scope_var.set(external_base)` 安装本循环的外层基础范围，
  结束时 `approval_scope_var.reset(outer_token)` 显式重置。
- **请求实际采用的范围**：`approve_report(...)` 按
  `请求临时覆盖 > 循环外层 RunVar 当前值 > 通道基础默认` 解析。外发报告的内层收窄用
  `with approval_scope_var.set(narrowed):` 安装；token 本身是上下文管理器，正常退出和
  抛异常都会 `reset` 回外层值。失败的内层覆盖不会被提交为发送授权，外发结果在恢复后的
  外层范围上重新批准。没有覆盖的内部调用沿用 `INTERNAL_SCOPE` 默认值。
- **发送可保留的范围**：批准时把投影后的字段与 `frozen_fields` 冻结进不可变的
  `ApprovedPublication`；稍后执行的发送任务只使用该记录（`RecordingSender.send`），
  **不再回读共享 RunVar**。同一循环内所有任务共享 RunVar 的单个槽位，交错的
  `set/reset` 会互相覆盖（已用探针确认），所以异步发送必须持有请求时刻冻结的权能。

## 验收场景（`pipeline.run_interleaved_cycle`）

一个循环内用 `anyio.Event` 做确定性交错（无 sleep 协调）：

1. 循环启动，RunVar 取构造默认 `external-base-v1`，随后安装外层 `external-base-v1`。
2. 内部报告批准 `internal-base`（7 个字段，含 `internal_notes`、`customer_email`、
   `body`），冻结发送记录，发送任务排队等待 `send_gate`。
3. 外发报告等内部报告冻结后进入内层收窄 `external-base-v1#narrow`
   （仅 `report_id`、`title`），记录实际观察值，随后抛出
   `InterleavedNarrowingFailed`；token 上下文管理器把槽位恢复为外层
   `external-base-v1`。
4. 外发报告按恢复后的外层范围重新批准（恰好 4 个字段
   `report_id/title/summary/author`，不含任何内部字段），其发送任务排队。
5. 协调者确认恢复后才 `send_gate.set()`；两个发送任务随后完成，顺序标记写入 `trace`。
6. 循环结束显式 reset 外层 token，RunVar 回到构造默认 `external-base-v1`。
7. 第二个 `anyio.run`（同一 RunVar 实例/同名）以新的外层 `external-base-v2`
   （多批准 `category`）运行：启动值仍是构造默认 v1，本循环外发真正公布 v2 字段；
   第一循环已冻结的记录保持 v1 字段不变。

断言集中在 `acceptance.py`（`verify_lifecycle_facts`、
`verify_cycle_one_acceptance`、`verify_cycle_two_independence`），
pytest 入口为 `tests/test_report_approval_scope.py`，在仓库配置的
asyncio(debug/eager) 与 trio 后端上各跑一遍。

## 运行方式

在仓库根目录、使用 `.feedback/requirements.txt` 准备的环境：

```sh
# 验收测试（与 .feedback/README.md 的基线命令同样使用 -o addopts=，
# 因为锁定依赖不含 pytest-mock）
.venv/bin/python -m pytest -q -o addopts= tests/test_report_approval_scope.py

# 独立探针：在所有可用后端上跑完整契约并打印对账 JSON
.venv/bin/python -m report_approval.demo
```

预期：pytest `9 passed, 3 skipped`（3 个 skip 为未安装 uvloop 的参数化项）；
demo 输出 `ACCEPTANCE CHECKS PASSED on backends: asyncio, trio`，退出码 0。
