# 试验：文件锁「正常上下文离开 → 注册式退出清理」的交接

这是一个可复跑、可核验的质量保障试验，针对 `filelock` 后端关停时处理未释放文件锁的交接语义。
它在**一个短本地子进程**里按顺序上演四个动作，并用真实 `filelock` 实现承担所有真实锁的释放，
仅用一个释放替身制造受控错误；驱动进程在子进程退出后从外部独立探测 OS 锁状态并复核全部不变量。

- 自动化闸门：`tests/core/test_shutdown_handoff_ledger.py`（pytest，约 0.2s）
- 试验脚本：`experiment.py`（标准库 + 已安装的 `filelock`，无子进程之外的依赖）
- 最近一次留档证据：`evidence/`（`report.md` 是机器生成的完整报告）

## 要复核的交接问题

后端有两条释放路径：

1. **正常离开上下文**：`with lock:` 退出时 `LockRelease.__exit__` → `release()` → 后端物理释放
   （Unix 上是 `fcntl.flock(LOCK_UN)` + `os.close`），该持有代次的描述符状态清空。
2. **注册式退出清理**：`src/filelock/_core/_shutdown.py:102` 在模块导入时
   `atexit.register(_release_live_locks)`；解释器退出时遍历 `LIVE_LOCKS`
   （`src/filelock/_core/_shutdown.py:71`，以 `id(lock)` 为键的弱值字典），
   对每个同进程、符合线程条件的对象调用 `BaseFileLock._release_abandoned_holds(exited_only=True)`
   （`src/filelock/_core/_lock.py:226`）。

两条路径交接时最容易出错的三个反例，正是本试验逐项钉死的断言：

- **路径复用 / ABA**：H1 正常释放后，同一路径可能被新对象 H2 再次取得（本试验中 H1、H2 连
  `st_ino` 相同、fd 编号都可能复用为 `4`）。退出诊断必须按**真实持有身份**
  （对象 `_holder_id`、当前 `lock_file_fd` 与 `(st_dev, st_ino)` 描述符身份）判断，
  而不能按路径名去重或释放。库本身的身份闸口在 `src/filelock/_core/_release.py:92`
  （无活描述符直接返回）与 `src/filelock/_core/_release.py:119`
  （路径注册表仅在 `registry[key] == self._holder_id` 时摘除）。
- **原对象不得再清理**：H1 对象仍被名册强引用、仍留在 `LIVE_LOCKS` 中，退出清扫会再次访问它；
  但它已无活描述符，因此全进程内 H1 的物理后端释放（`UnixFileLock._release` + `LOCK_UN`）
  必须恰好发生一次（上下文退出时），atexit 访问只能是 no-op。
- **单项错误不得拖垮其余清理，且失败项要留账**：一个释放替身报错时，清扫必须隔离该错误、
  继续处理名册中排在其后的其他在持锁（H3），并把报错对象登记为 `unconfirmed`，
  附带资源标识、错误类型/消息/堆栈和人工处置要求——不得静默吞掉，也不得谎报已释放。

## 编排（worker 子进程内严格按序）

| 阶段 | 动作 | 对象与真实资源标识 |
| --- | --- | --- |
| `1-normal-context-exit` | `with FileLock('locks/same-path.lock')` 取得 H1，离开 `with` 正常释放 | `holder_id=id(H1)`、`generation_token=gen-old-h1-…`、`fd`、`(st_dev, st_ino)`、pid/tid |
| `2-reacquire-same-path` | 新建 `FileLock` 取**同一路径** H2 并保持；另在 `locks/sibling-other.lock` 取得 H3 保持 | H2 新 `holder_id`/token/fd 身份；H3 独立路径与 inode |
| `3-controlled-error` | 注册释放替身 `failing-double-d1`，其 `release()` 记录调用后抛 `ControlledReleaseError`（码 `CONTROLLED_RELEASE_DOUBLE_FAILURE`） | 资源引用 `double://release-target/controlled-double.lock?id=ctrl-…` |
| `4-registered-sweep` | `HandoffLedger` 作为 `atexit` 注册的清理例程执行（显式跑一次保证短进程确定性，atexit 再做幂等兜底）：逐目标快照真实持有状态 → 调同一个后端退出入口 `_release_abandoned_holds(exited_only=True)` → 单项 try/except 隔离 → 写确认账 | 每目标 `before/after` 身份快照与状态 |

名册顺序刻意为 `[H1 旧对象, H2 同路径新持有, 报错替身 D1, H3 另一路径]`，
因此 trace 中可直接看到 `D1 报错(seq 52)` 早于 `H3 开始处理(seq 54)` 且 H3 最终
`confirmed-released(seq 65)`。

埋点是透明的：包装 `LockRelease.__exit__`、`LockRelease.release`、
`BaseFileLock._release_abandoned_holds`、`UnixFileLock._release` 四个真实方法并标注调用方
actor（`normal-context-exit` / `handoff-ledger` / `backend-exit-cleanup`）；
同时记录 `fcntl.flock` 与 `os.close` 原始调用及当时的 fd `(st_dev, st_ino)`。
所有记录带单调 `seq`、相对毫秒、时间戳、pid/tid，逐行写入 `trace.jsonl`。

## 运行与复核

```sh
# 仓库根目录；.venv 已以 editable 模式安装本仓库 filelock
.venv/bin/python experiments/lock_shutdown_handoff/experiment.py run

# 或只跑自动化复核闸门（等价断言，产物落在 pytest tmp_path）
.venv/bin/python -m pytest -q -o addopts= tests/core/test_shutdown_handoff_ledger.py
```

`run` 模式由驱动进程完成：启动 worker → 保存完整 stdout 为 `transcript.txt` →
读取全部产物 → 用 stdlib `fcntl` 在**独立进程视角**对两条真实锁路径做非阻塞抢锁探针 →
复算 18 项不变量 → 写 `verification.json` 与 `report.md`。退出码 0 表示试验约定的
交接语义全部成立（注意：其中 1 条受控替身项按设计就是 `unconfirmed` 人工遗留项）。

产物（`evidence/`，每次运行覆盖刷新）：

- `trace.jsonl`：实际方法/系统调用流水与资源标识（99 条左右）。
- `ledger.json`：确认账；`counts = {already-released-before-sweep: 1, confirmed-released: 2, unconfirmed: 1}`，
  `human_unconfirmed` 是交给人工的真正未确认项。
- `worker_result.json`：worker 进程内自检结果。
- `verification.json`：驱动外部核验的 18 项检查与 OS 探针结果。
- `transcript.txt`：人类可读的 staged 记录。
- `report.md`：机器生成的完整中文报告（含目标身份表、检查表、调用时间线）。
- `locks/same-path.lock`、`locks/sibling-other.lock`：真实锁文件（Unix native flock 释放后保留路径与 inode）。

## 最近留档运行的关键证据（worker PID 88524，详见 `evidence/report.md`）

> holder id / PID / 随机令牌每次运行都会变；不变的是下列调用顺序与身份对应关系，
> 它们由 `verification.json` 的 18 项检查机器判定，复跑 `experiment.py run` 会刷新 `evidence/`。

- H1（holder `4388715408`，token `gen-old-h1-e770f028`）：`__exit__` seq 9 → `UnixFileLock._release` seq 11
  （actor `normal-context-exit`）→ `flock(LOCK_UN)` seq 12，fd 4 / inode `628949121`；
  全 trace 中该 holder 的物理释放仅这一次。
- H2（holder `4376434144`，token `gen-new-h2-adcaa0ec`；与 H1 同路径、同 inode `628949121`、fd 再次为 4）：
  台账清理 `_release_abandoned_holds` seq 39 → `_release` seq 41（actor `handoff-ledger`）
  → `LOCK_UN` seq 42；台账状态 `confirmed-released`。
- 替身 D1（资源 `double://release-target/controlled-double.lock?id=ctrl-0315db50`）：
  `double-release-call` seq 51 → `sweep-target-unconfirmed` seq 52，
  错误码 `CONTROLLED_RELEASE_DOUBLE_FAILURE`，台账状态 `unconfirmed` 并带 `human_action`。
- H3（holder `4390518560`，token `gen-sibling-h3-3b5f34f7`，路径 `sibling-other.lock`，inode `628949123`，fd 5）：
  seq 55 → 57 → `LOCK_UN` seq 58 → `confirmed-released` seq 65；驱动退出后独立探针 `free=true`。
- 进程退出时**后端自带**的 `atexit` 清扫真实执行：seq 87/91/95 以 actor
  `backend-exit-cleanup` 访问 H1/H2/H3，三个快照均为 `fd=null / held=false`，
  没有产生任何新的 `UnixFileLock._release`；seq 99 的退出后观察者确认 `LIVE_LOCKS`
  中三个对象全部 `held=false`，worker stderr 为 0 字节、退出码 0；驱动 18 项检查全过。

## 复核者可以这样挑刺

- 改 `experiment.py` 中名册顺序（把替身放到最前/最后）或把 H2 换成 `is_singleton=True`，
  观察检查是否仍精确区分身份；断言集中在 `evaluate_evidence()`，可直接复用。
- 单独复现后端真实 atexit 行为可对照仓库既有测试
  `tests/core/test_shutdown.py::test_lock_held_at_exit_is_released_silently`
  （子进程持锁退出，父进程抢锁验证）；本试验在其基础上增加了身份复用、故障隔离与确认账。
- 本试验不修改 `src/`：它验证并示范的是后端现有身份/状态闸口 + 一个符合该交接契约的
  隔离式清理台账；受控错误来自显式替身，不注入到库的 `LIVE_LOCKS`，因此不会污染真实
  atexit 回调或产生意外 traceback。
