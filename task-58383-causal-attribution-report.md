# 任务组取消清理同类异常的因果归因 — 实测回归报告（工单 58383）

本报告由 `tests/test_taskgroup_causal_attribution.py` 中的同一夹具与投影函数生成，数据来自本机真实运行（Python 3.12.11 / 工作区 AnyIO 源码 / trio 0.35.0 / pytest 9.2.0）。

复现：

```sh
.venv/bin/python -m pytest -q -o addopts= -p anyio tests/test_taskgroup_causal_attribution.py
```

anyio pytest 插件把每个异步用例放到 `asyncio`（debug）、`asyncio+eager`、`trio` （本机未安装 uvloop，对应参数跳过）上各跑一遍；该文件当前为 18 passed / 6 skipped，连续 15 次重复运行结果一致。

## 夹具结构

两层任务组嵌套；最初失败与清理失败使用同一异常类型 `CausalKindError`，来自不同任务；事件固定时序：`C-CLEAN` 停在门事件上、`T-TIMEOUT` 的即时超时被内层作用域处理后，`P-ORIGIN` 才释放并抛出原始错误；随后外层组取消级联，`C-CLEAN` 在 shielded 清理中抛出同类错误。

## 实测树与拆分 — asyncio

### 阶段/退出日志

```text
 1  P-ORIGIN     start                      -
 2  B-BRANCH     enter-inner-group          -
 3  C-CLEAN      start                      -
 4  C-CLEAN      parked-on-gate             -
 5  T-TIMEOUT    start                      -
 6  T-TIMEOUT    timeout-contained          MoveOnAfterTimeout
 7  T-TIMEOUT    exit-clean                 -
 8  P-ORIGIN     original-failure           CausalKindError
 9  P-ORIGIN     exit                       -
10  C-CLEAN      cancel-cleanup             CausalKindError
11  C-CLEAN      cleanup-failure            CausalKindError
12  C-CLEAN      exit                       -
13  B-BRANCH     exit-branch                -
```

### 调用者收到的原始异常树

```text
ExceptionGroup('unhandled errors in a TaskGroup')
  CausalKindError: P-ORIGIN original-failure: private detail: the primary task failed first [codename='P-ORIGIN', phase='original-failure']
  ExceptionGroup('unhandled errors in a TaskGroup')
    CausalKindError: C-CLEAN cancel-cleanup: private detail: cancellation cleanup failed identically [codename='C-CLEAN', phase='cancel-cleanup']
```

### 按类型拆分结果

- `split(CausalKindError)` 匹配叶子：`[((0,), 'P-ORIGIN'), ((1, 0), 'C-CLEAN')]`；unmatched is None: `True`
- `split(TimeoutError)` 匹配为 None: `True`；剩余组叶子代号：`['P-ORIGIN', 'C-CLEAN']`

### TaskHandle 身份核对

- `P-ORIGIN`: status=FAILED name='P-ORIGIN'
- `B-BRANCH`: status=FAILED name='B-BRANCH'
- `C-CLEAN`: status=FAILED name='C-CLEAN'
- `T-TIMEOUT`: status=FINISHED name='T-TIMEOUT'

### 测试内生成的公开摘要（`format_duty_summary` 输出）

```text
Duty excerpt (public fields only: codename / phase / category)
- codename=P-ORIGIN phase=original-failure category=CausalKindError branch=P-ORIGIN path=(0,)
- codename=C-CLEAN phase=cancel-cleanup category=CausalKindError branch=B-BRANCH path=(1, 0)
category-only merge counts: {'CausalKindError': 2}
- self-handled timeout excluded from tree: codename=T-TIMEOUT phase=timeout-contained category=MoveOnAfterTimeout
merge-miss: merging the two CausalKindError leaves by category reports two peer failures and erases the P-ORIGIN original-failure -> cancellation -> C-CLEAN cancel-cleanup chain inside B-BRANCH's inner group
```

## 值班摘要示例（由实测异常树生成）

后端：`asyncio`（独立事件循环实测；同一夹具另在 asyncio+eager 下回归通过）

公开字段仅限任务代号、阶段、类别；私有异常文字只保留在内部原异常组中。

| 任务分支 | 任务代号 | 阶段 | 类别 | 树路径 | 归因 |
|---|---|---|---|---|---|
| 外层组直接分支 | `P-ORIGIN` | `original-failure` | `CausalKindError` | `(0,)` | 最初失败（首发）：外层任务组的直接叶子 |
| B-BRANCH → 内层任务组 | `C-CLEAN` | `cancel-cleanup` | `CausalKindError` | `(1, 0)` | 取消触发的清理失败：B-BRANCH 所拥有内层任务组的叶子 |
| B-BRANCH → 内层作用域 | `T-TIMEOUT` | `timeout-contained` | `MoveOnAfterTimeout` | 不在树中 | 内层 `move_on_after(0)` 自行吸收超时（`cancelled_caught=True`），任务正常退出 |

实测退出/阶段顺序（受控事件固定，取一次运行）：

```text
 1  P-ORIGIN     start                      -
 2  B-BRANCH     enter-inner-group          -
 3  C-CLEAN      start                      -
 4  C-CLEAN      parked-on-gate             -
 5  T-TIMEOUT    start                      -
 6  T-TIMEOUT    timeout-contained          MoveOnAfterTimeout
 7  T-TIMEOUT    exit-clean                 -
 8  P-ORIGIN     original-failure           CausalKindError
 9  P-ORIGIN     exit                       -
10  C-CLEAN      cancel-cleanup             CausalKindError
11  C-CLEAN      cleanup-failure            CausalKindError
12  C-CLEAN      exit                       -
13  B-BRANCH     exit-branch                -
```

按类别拆分（调用者视角）：

- `group.split(CausalKindError)` → 匹配组叶子路径 `[((0,), 'P-ORIGIN'), ((1, 0), 'C-CLEAN')]`；剩余组为 `None`（两条同类叶子都在匹配组内，嵌套分支结构保留）。
- `group.split(TimeoutError)` → 匹配 `None`，剩余组仍含 `['P-ORIGIN', 'C-CLEAN']`（自行处理的超时不在原异常树内）。

**为什么按类别合并会漏掉结论**：把两个 `CausalKindError` 叶子按类别合并，只会得到 `CausalKindError × 2` 两个平级故障。它无法表达实测树中的分支与次序——`P-ORIGIN` 的 `original-failure` 是第一起普通任务失败，外层任务组因此取消兄弟分支；`C-CLEAN` 在被取消后的屏蔽清理阶段以**同一类别**退出 （`cancel-cleanup`），是补偿/清理失败而非第二起原发故障。类别合并把“原发 → 取消 → 清理失败”的因果链和“外层直接分支 / B-BRANCH 内层组”的所属分支压成了两个同名计数，正好漏掉主次关系与责任分支；而遍历原异常组（或 `except*` / `pytest.RaisesGroup`）仍能逐叶子核对路径与任务身份。

**原异常组保留**：调用者拿到的原始 `ExceptionGroup`（本后端消息为 `'unhandled errors in a TaskGroup'`）不被拆分结果替换，现有调试入口（打印异常树、`except*`、`pytest.RaisesGroup`、`TaskHandle.exception`）继续可用；摘要只是其上的公开投影。

## 实测树与拆分 — trio

### 阶段/退出日志

```text
 1  P-ORIGIN     start                      -
 2  B-BRANCH     enter-inner-group          -
 3  T-TIMEOUT    start                      -
 4  C-CLEAN      start                      -
 5  C-CLEAN      parked-on-gate             -
 6  T-TIMEOUT    timeout-contained          MoveOnAfterTimeout
 7  T-TIMEOUT    exit-clean                 -
 8  P-ORIGIN     original-failure           CausalKindError
 9  P-ORIGIN     exit                       -
10  C-CLEAN      cancel-cleanup             CausalKindError
11  C-CLEAN      cleanup-failure            CausalKindError
12  C-CLEAN      exit                       -
13  B-BRANCH     exit-branch                -
```

### 调用者收到的原始异常树

```text
ExceptionGroup('Exceptions from Trio nursery')
  CausalKindError: P-ORIGIN original-failure: private detail: the primary task failed first [codename='P-ORIGIN', phase='original-failure']
  ExceptionGroup('Exceptions from Trio nursery')
    CausalKindError: C-CLEAN cancel-cleanup: private detail: cancellation cleanup failed identically [codename='C-CLEAN', phase='cancel-cleanup']
```

### 按类型拆分结果

- `split(CausalKindError)` 匹配叶子：`[((0,), 'P-ORIGIN'), ((1, 0), 'C-CLEAN')]`；unmatched is None: `True`
- `split(TimeoutError)` 匹配为 None: `True`；剩余组叶子代号：`['P-ORIGIN', 'C-CLEAN']`

### TaskHandle 身份核对

- `P-ORIGIN`: status=FAILED name='P-ORIGIN'
- `B-BRANCH`: status=FAILED name='B-BRANCH'
- `C-CLEAN`: status=FAILED name='C-CLEAN'
- `T-TIMEOUT`: status=FINISHED name='T-TIMEOUT'

### 测试内生成的公开摘要（`format_duty_summary` 输出）

```text
Duty excerpt (public fields only: codename / phase / category)
- codename=P-ORIGIN phase=original-failure category=CausalKindError branch=P-ORIGIN path=(0,)
- codename=C-CLEAN phase=cancel-cleanup category=CausalKindError branch=B-BRANCH path=(1, 0)
category-only merge counts: {'CausalKindError': 2}
- self-handled timeout excluded from tree: codename=T-TIMEOUT phase=timeout-contained category=MoveOnAfterTimeout
merge-miss: merging the two CausalKindError leaves by category reports two peer failures and erases the P-ORIGIN original-failure -> cancellation -> C-CLEAN cancel-cleanup chain inside B-BRANCH's inner group
```

## 值班摘要示例（由实测异常树生成）

后端：`trio`（独立事件循环实测；同一夹具另在 asyncio+eager 下回归通过）

公开字段仅限任务代号、阶段、类别；私有异常文字只保留在内部原异常组中。

| 任务分支 | 任务代号 | 阶段 | 类别 | 树路径 | 归因 |
|---|---|---|---|---|---|
| 外层组直接分支 | `P-ORIGIN` | `original-failure` | `CausalKindError` | `(0,)` | 最初失败（首发）：外层任务组的直接叶子 |
| B-BRANCH → 内层任务组 | `C-CLEAN` | `cancel-cleanup` | `CausalKindError` | `(1, 0)` | 取消触发的清理失败：B-BRANCH 所拥有内层任务组的叶子 |
| B-BRANCH → 内层作用域 | `T-TIMEOUT` | `timeout-contained` | `MoveOnAfterTimeout` | 不在树中 | 内层 `move_on_after(0)` 自行吸收超时（`cancelled_caught=True`），任务正常退出 |

实测退出/阶段顺序（受控事件固定，取一次运行）：

```text
 1  P-ORIGIN     start                      -
 2  B-BRANCH     enter-inner-group          -
 3  T-TIMEOUT    start                      -
 4  C-CLEAN      start                      -
 5  C-CLEAN      parked-on-gate             -
 6  T-TIMEOUT    timeout-contained          MoveOnAfterTimeout
 7  T-TIMEOUT    exit-clean                 -
 8  P-ORIGIN     original-failure           CausalKindError
 9  P-ORIGIN     exit                       -
10  C-CLEAN      cancel-cleanup             CausalKindError
11  C-CLEAN      cleanup-failure            CausalKindError
12  C-CLEAN      exit                       -
13  B-BRANCH     exit-branch                -
```

按类别拆分（调用者视角）：

- `group.split(CausalKindError)` → 匹配组叶子路径 `[((0,), 'P-ORIGIN'), ((1, 0), 'C-CLEAN')]`；剩余组为 `None`（两条同类叶子都在匹配组内，嵌套分支结构保留）。
- `group.split(TimeoutError)` → 匹配 `None`，剩余组仍含 `['P-ORIGIN', 'C-CLEAN']`（自行处理的超时不在原异常树内）。

**为什么按类别合并会漏掉结论**：把两个 `CausalKindError` 叶子按类别合并，只会得到 `CausalKindError × 2` 两个平级故障。它无法表达实测树中的分支与次序——`P-ORIGIN` 的 `original-failure` 是第一起普通任务失败，外层任务组因此取消兄弟分支；`C-CLEAN` 在被取消后的屏蔽清理阶段以**同一类别**退出 （`cancel-cleanup`），是补偿/清理失败而非第二起原发故障。类别合并把“原发 → 取消 → 清理失败”的因果链和“外层直接分支 / B-BRANCH 内层组”的所属分支压成了两个同名计数，正好漏掉主次关系与责任分支；而遍历原异常组（或 `except*` / `pytest.RaisesGroup`）仍能逐叶子核对路径与任务身份。

**原异常组保留**：调用者拿到的原始 `ExceptionGroup`（本后端消息为 `'Exceptions from Trio nursery'`）不被拆分结果替换，现有调试入口（打印异常树、`except*`、`pytest.RaisesGroup`、`TaskHandle.exception`）继续可用；摘要只是其上的公开投影。

**Trio 包装对象说明**：本次实测中，`B-BRANCH` 句柄记录的内层组与外层树的嵌套组不是同一包装对象（Trio 取消作用域退出时对异常组做 split/derive 归一化），但两者共享同一个 `C-CLEAN` 叶子对象，分支与类别归属不变。

## 两后端一致性与已知对象身份差异

- 树结构在 asyncio 与 Trio 上同构：外层组 2 个元素 = `P-ORIGIN` 同类叶子（路径 `(0,)`）+ 内层组（顶层路径 `(1,)`），内层组唯一叶子为 `C-CLEAN` 同类错误（路径 `(1, 0)`）；`T-TIMEOUT` 不出现。
- 两个同类叶子与各自 `TaskHandle.exception` 是同一异常对象；`C-CLEAN` 叶子的 `__context__` 是后端取消异常类（`asyncio.CancelledError` / `trio.Cancelled`），证明清理失败由取消触发（回归测试断言）。
- 差异仅在包装组对象身份：asyncio 的 AnyIO 任务组直接汇聚异常，调用者树中的内层组与 `B-BRANCH` 句柄记录的异常是同一对象；Trio 的取消作用域退出会对异常组执行 `split(Cancelled)` + derive 归一化，`B-BRANCH` 句柄记录的内层组与外层树中的嵌套组可能是两个包装对象，但二者共享同一个 `C-CLEAN` 叶子对象，层级、类别与分支归属不变。回归测试按此区分断言。

## 回归用例与结论映射

- `test_nested_group_tree_attributes_each_leaf_to_its_branch`：树形状、同类型不同任务、句柄身份、取消上下文、受控顺序。
- `test_type_split_keeps_branch_paths_for_same_category`：按类型拆分保留分支路径；类别合并只能得到两个平级记录。
- `test_except_star_caller_receives_both_branches`：语言级 `except*` 拆分入口。
- `test_pytest_raises_group_matches_nested_branch_tree`：既有调试匹配入口仍可核对嵌套树。
- `test_inner_timeout_handled_by_inner_scope_never_reaches_caller`：内层 `fail_after(0)` + `except TimeoutError` 自行处理超时，两层组均正常退出。
- `test_duty_summary_is_generated_from_measured_tree`：公开摘要只含代号/阶段/类别，私有细节不外泄，并固定“类别合并漏掉因果链”的结论。
