# pytest 回归作业的临时空间保留方案（共享构建机）

目标：共享构建机上只保留**真正需要排查**的 pytest 测试临时空间，并把失败证据
明确归属到**当前作业持有人**；多个回归作业并发跑同一棵保留根目录时，互不误删
对方仍活跃的目录，同时历史目录数量上限始终生效。

本目录是一套可直接接入 pytest 作业的插件 + 一个独立临时树中的双进程演示。
演示已在本机（macOS + Python 3.12 + 仓库 `.venv` 中的 pytest）实跑通过：
**45 项自动核对全部 PASS**，结果见 `artifacts/demo-report.json`。

## 一键运行演示

```sh
# 从仓库根目录（工作区根）执行；脚本优先使用 .venv/bin/python
bash retention_demo/run_demo.sh

# 可选：自定义独立临时树 / 上限 / 播种历史数
bash retention_demo/run_demo.sh --tree "$TMPDIR/my-demo" --max-sessions 4 --seed-history 6
```

入口脚本 `demo/run_demo.py` 会：

1. 在 `$TMPDIR/pytest-retention-demo/run-<时间戳>-<pid>/` 下建**独立临时树**
   （`retention-root/`、`sync/`、`logs/`），不污染仓库和系统 `pytest-of-user`；
2. 播种 6 个“已结束的历史 session 目录”（带 `owner.json` + `manifest.json`，
   无持锁），并启动一个长期持有 `flock` 的第三方活跃作业进程
   （`demo/active_holder.py`）模拟机器上另一个在跑的任务；
3. 用**测试标记**同步拉起两个本地 pytest 收集进程：
   - `demo_project/test_job_owner.py`（进程 A，作业持有人）：
     setup / call / teardown 三阶段各一个注入失败的用例、一个正常通过用例、
     一个 `@pytest.mark.sync_point("owner_observes_peer_active")` 同步用例；
   - `demo_project/test_job_peer.py`（进程 B，另一个收集进程）：
     `@pytest.mark.sync_point("peer_holds_active_directory")` 用例创建证据与
     哨兵文件后发布 `b.active`，阻塞等待 A 在 session 退出修剪后发布的
     `a.prune-done`，再校验自己的证据字节未变并发布 `b.survived`；
4. 自动核对三类见证目录的**最终状态**并打印中文报告，把报告与 pytest 日志
   复制到 `artifacts/`；全部通过时退出码为 0。

同步协议（纯文件屏障，无端口/无共享内存）：

```
B 测试体内写证据 + 哨兵 sha256
  └─ signal b.active.json {session_dir, case_dir, sha256, pid}
A 的同步测试 wait_for("b.active")
  └─ 打开 B 的 session.lock 尝试非阻塞 flock，确认 EWOULDBLOCK（B 仍活跃）
  └─ signal a.observed.json
A 跑完所有用例 → pytest_sessionfinish：
  ├─ 三阶段失败用例写 decision.json / KEEP.txt / failure-<phase>.txt（保留）
  ├─ 正常用例目录删除
  └─ 全局 prune 锁内执行历史上限修剪 → 写 a.prune-done.json（含 prune 报告）
B 收到 a.prune-done
  └─ 复核哨兵 sha256 不变、自己的 session 在 A 报告 protected 列表中
  └─ signal b.survived.json → B 用例通过 → B session 收尾（无保留项，整目录自删）
编排器最后核对 A 的 teardown 失败目录、A 的正常目录（已消失）、
第三方活跃持有目录（原样保留）与历史上限淘汰结果。
```

## 保留判定规则

### 1. 三个测试阶段（按 `pytest_runtest_logreport` 的 `when` 记录）

| 阶段 | 报告来源 | 失败时的处理（默认策略 `failed`） |
| --- | --- | --- |
| `setup` | 夹具/建置阶段 `report.when == "setup"` 且 outcome 为 `failed`/`error` | 保留该用例 `evidence_dir`，写 `failure-setup.txt` 与归属说明 |
| `call` | 测试体 `report.when == "call"` 失败/报错 | 保留，写 `failure-call.txt` |
| `teardown` | 夹具终结器 `report.when == "teardown"` 失败 | 保留（即使 call 已通过），写 `failure-teardown.txt` |

判定集中在 `src/pytest_retention/core.py::decide_case`：任一阶段失败即
`keep`，`reason = failure_in_<最先失败的阶段>`，`failed_phases` 列出全部
失败阶段。策略可选：

- `failed`（默认，符合“只留真需要排查的”）：仅保留有阶段失败的用例目录；
- `all`：所有用例目录都保留（调试期）；
- `none`：全部回收（只留审计日志）。

### 2. session 退出时的目录状态（`pytest_sessionfinish`）

每个 pytest 进程对应 `sessions/<UTC时间戳>-<pid>-<随机>/`：

- 启动即写 `owner.json`（`job_id`、`holder`、`os_user`、`uid`、`pid`、
  `hostname`、启动时间、相关 CI 环境变量），并对 `session.lock` 加
  进程生命周期内的排他 `flock`；
- 测试通过插件夹具 `evidence_dir` 获得独立用例目录
  `sessions/<sid>/cases/<nodeid  slug>/`；
- 退出收尾 `core.finalize_session`：
  - 保留的用例目录写入 `decision.json`（决策、阶段结果、持有人、时间）、
    `KEEP.txt`（给当前作业持有人的人工交接说明）和各阶段 traceback；
  - 正常用例目录 `shutil.rmtree` 回收；若删除失败则保守保留并记录
    `case_cleanup_failed`；
  - 写 `manifest.json`（全量用例决策汇总）并向 `session-log.jsonl` 追加审计行；
  - 一个 session 没有任何保留用例时，释放锁并删除整个 session 目录；
    有保留证据时 session 目录整体留下。

### 3. 并发：所有权 + 活跃状态决定能否清理

跨进程修剪 `RetentionRoot.prune_sessions` 在全局锁 `.prune.lock`
（阻塞式 `flock`）内重新扫描，保证两个作业同时退出时上限决策一致。
对每个 session 目录分类（`classify_session`）：

- **活跃**：`session.lock` 上仍能被别的进程持有的排他锁挡住
  （`flock LOCK_EX|LOCK_NB` 返回 EAGAIN/EWOULDBLOCK）——内核在进程
  退出/被 kill 时自动释放，崩溃也安全；或对**未完成**（无
  `manifest.json`）目录的 owner PID 探测存活（`os.kill(pid,0)`，
  `EPERM` 视为存在）；
- **所有权**：目录 `stat.st_uid` 必须等于当前 `os.getuid()`；
  属主是其他用户的目录标记 `foreign_owner_uid`，永不删除；
- 当前 session 额外标记 `current_session`；
- 只有“非活跃 + 当前用户所有”的目录进入可淘汰集合。

### 4. 历史目录数量上限

- 配置 `retention_max_sessions`（默认 `5`，演示用 `4`）为 `sessions/` 下
  允许存在的 session 目录硬上限；
- 每次 session 退出修剪时，按 `owner.started_epoch`（回退目录 mtime）
  升序，从最老的合格目录开始删除，直到总数 ≤ 上限；
- 活跃/外属/当前 session 受保护不计入可删集合；若受保护目录本身已超过
  上限导致无法达标，报告 `cap_reachable=false` 并如实记录，绝不强删活跃
  目录；
- 每次删除写 `prune-log.jsonl`，最新报告写 `last-prune-report.json`，
  编排器的完成信号 `a.prune-done.json` 内也携带完整 prune 报告。

演示默认参数下的数量账（6 个播种历史 + A + B + 第三方持有 = 9，cap=4）：
A 修剪时 3 个受保护（A 自身持锁、B 持锁等待、第三方持锁），需淘汰 5 个，
于是最老的 `hist-000..hist-004` 被删、`hist-005` 保留，修剪后恰好 4 个；
B 干净退出自删后最终剩 A（含三份失败证据）、第三方活跃目录、`hist-005`。

## 配置项

| 来源 | 配置 | 默认 | 说明 |
| --- | --- | --- | --- |
| CLI | `--retention-root PATH` | `$TMPDIR/pytest-evidence-retention` | 保留根目录 |
| CLI | `--retention-max-sessions N` | `5` | 历史 session 目录上限 |
| CLI | `--retention-policy {failed,all,none}` | `failed` | 保留策略 |
| env | `PYTEST_RETENTION_ROOT` | 同上 | 根目录 |
| env | `PYTEST_RETENTION_MAX_SESSIONS` | `5` | 上限 |
| env | `PYTEST_RETENTION_POLICY` | `failed` | 策略 |
| env | `PYTEST_RETENTION_SYNC_DIR` | `<root>/sync` | 标记屏障目录（演示用） |
| env | `PYTEST_RETENTION_FINISH_SIGNAL` | 无 | 收尾+修剪完成后写入的 JSON 信号 |
| env | `RETENTION_JOB_ID` / `BUILD_JOB_ID` / `CI_JOB_ID` / `BUILD_ID` / `JOB_ID` | `local-job-<pid>` | 作业 ID（归属） |
| env | `RETENTION_HOLDER` / `BUILD_HOLDER` / `CI_JOB_OWNER` / `BUILD_USER` / `USER` | 当前用户 | 持有人 |
| ini | `retention_root` / `retention_max_sessions` / `retention_policy` | 同上 | 写入 `pytest.ini`/`pyproject.toml` |

优先级：CLI > 环境变量 > ini > 默认。

## 接入真实回归作业

把 `src/pytest_retention/` 随作业仓库分发（或 `PYTHONPATH` 指向它），在
作业的 `conftest.py` 中启用插件即可，测试里把需要临时空间的夹具/用例改用
`evidence_dir`（`pathlib.Path`）：

```python
# conftest.py
pytest_plugins = ["pytest_retention.plugin"]
```

```python
# 回归测试示例
def test_regression(evidence_dir):
    work = evidence_dir / "output"
    work.mkdir()
    (work / "artifact.log").write_text("...")
    assert check(work)
```

CI/构建机建议（以 Jenkins/GitLab 为例，变量名按平台调整）：

```sh
export PYTEST_RETENTION_ROOT=/data/build/pytest-retention   # 共享、磁盘充足
export PYTEST_RETENTION_MAX_SESSIONS=10
export PYTEST_RETENTION_POLICY=failed
export BUILD_JOB_ID="${CI_JOB_ID:-${BUILD_NUMBER:-local}}"
export RETENTION_HOLDER="${BUILD_USER:-${USER}}"
pytest --retention-root "$PYTEST_RETENTION_ROOT"
# 失败时日志中的 [retention] 行与 KEEP.txt 已指明证据目录和持有人；
# 作业持有人按 KEEP.txt / decision.json 取走 evidence 后再清理对应 session。
```

插件不依赖 pytest 内部 `tmp_path` 的保留逻辑，二者互不干扰；它只管理自己
根目录下的 session/case 树，因此并发修剪和上限语义完全可控。

## 单元测试

```sh
# 从工作区根目录
.venv/bin/python -m pytest retention_demo/tests -q
# 9 passed：覆盖归属信息、持锁活跃判定、cap 最老优先、活跃/外属保护、
# 三阶段决策、teardown 证据保留与干净 session 自删、删除路径安全守卫。
```

## 目录清单

```
retention_demo/
  README.md                         本说明
  run_demo.sh                       一键演示入口（自动选用 .venv）
  pytest.ini                        单元测试独立配置
  src/pytest_retention/
    __init__.py
    core.py                         保留引擎：布局/分类/决策/cap 修剪
    sync.py                         文件屏障 SyncGate
    plugin.py                       pytest 插件：钩子、evidence_dir/sync 夹具
  demo_project/                     双进程演示的 pytest 工程
    pytest.ini                      独立配置（不继承仓库 pyproject）
    conftest.py                     启用插件的接入示例
    test_job_owner.py               进程 A：三阶段失败 + 正常 + 同步观察
    test_job_peer.py                进程 B：标记同步的活跃目录持有
  demo/
    run_demo.py                     编排器 + 45 项核对器
    active_holder.py                第三方长期活跃进程（持锁目录见证）
  tests/test_retention_core.py      引擎单元测试
  artifacts/                        最近一次演示的报告/日志/树清单（实跑产物）
```

最近一次标准运行：`artifacts/demo-report.json`（`success=true`，45/45），
完整控制台输出见 `artifacts/console-final.txt`，两个 pytest 进程日志见
`artifacts/owner.log`、`artifacts/peer.log`。
