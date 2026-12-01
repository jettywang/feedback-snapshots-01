# ci-sync-trace — `pipenv sync` 跨项目归属可重跑诊断

发布 CI 在同一工作目录先检查项目 A、再用显式环境变量切到项目 B 时，失败日志里的
“Found virtualenv” 只是**第一次定位**的证据，不能回答 `pipenv sync` 实际用了哪个解释器、
哪个工作目录、哪份锁。本工具沿仓库内真实的 pipenv 调用链
（`Project` → `VenvLocator` → `ensure_project` → `do_sync` →
`do_init`/`do_install_dependencies` → `pipenv.utils.pip.pip_install_deps` →
pip 子进程边界）做一套可重跑、带逐事件台账的诊断。

**不安装任何真实包**：只把最终 pip 子进程调用
`pipenv.utils.pip.subprocess_run` 替换为记录型假实现；锁解析、需求行生成、marker
过滤、批次编排全部跑真实代码。实际交给安装调用的解释器（pip argv[0]）和依赖来源
（`-r` 需求文件里的 `pkg==版本 --hash=...`）都原样记录。

## 一键重跑

```sh
# 仓库根目录已有 .venv（含可编辑 pipenv）时直接：
diagnostics/ci-sync-trace/run_diagnostic.sh

# 等价于（在本目录下）：
../../.venv/bin/python -m ci_sync_diag.cli
```

常用参数：

```sh
diagnostics/ci-sync-trace/run_diagnostic.sh --orders both          # 默认：A→B 与 B→A 两套顺序
diagnostics/ci-sync-trace/run_diagnostic.sh --orders beta-first    # 只跑调换顺序
diagnostics/ci-sync-trace/run_diagnostic.sh \
  --scenarios env-hint-switch,lock-input-swap,partial-install      # 只跑三个注入
diagnostics/ci-sync-trace/run_diagnostic.sh --out "$TMPDIR/ci-diag" --strict
```

`--strict` 在任一用例判定与注入预期不符、或事件归属不完整时以非零退出。

每次运行产物在 `runs/<run_id>/`：

- `report.md` — 值班直接可读的**诊断总表 + 逐案证据卡 + 顺序复核命令 + 手册**。
- `diagnostic-table.csv` — 同一张表的 CSV，可贴入工单/表格。
- `report.json` — 结构化判定与全部事实（三阶段路径、sha、argv、归属、轴检查）。
- `events.jsonl` — 逐事件台账；每行带 `run_id/order/scenario/case_id/seq/phase/data`。
- `cases/<case_id>/` — 每个用例独立复制的两份临时项目、假 venv、假安装回执。
- `LATEST_REPORT.md` 与 `latest-run.json`（工具目录根）指向最近一次运行。
- `runs/latest-console.log` — 最近一次控制台全量输出（由包装脚本 tee）。

## 夹具设计

两份临时项目包名完全相同（`diag-kit`、`diag-utils`、`diag-core`），锁内容不同：

| 项目 | 环境配置 | 锁版本（alpha / beta） | 定位方式 |
|---|---|---|---|
| `alpha` | 项目内环境 `projects/alpha/.venv`（含 `bin/activate`、转发型 `bin/python`） | 1.0.0 / 1.2.0 / 0.9.0 | 初始无 `VIRTUAL_ENV`，`PIPENV_VENV_IN_PROJECT=1` → `VenvLocator.get_location()` 返回 `<alpha>/.venv` 并缓存 |
| `beta` | 外部活动环境 `envs/beta-external-venv` | 2.4.1 / 3.0.7 / 1.8.2 | 初始 `VIRTUAL_ENV=<beta-external-venv>`、无 `PIPENV_ACTIVE` → `VenvLocator.location` 每次动态返回该提示 |

两份锁的 `_meta.hash.sha256`、包版本与 `sha256` 哈希均不同，且带
`_meta.x-diag-variant` 标记；因此同包名也能把实际需求来源归属到具体锁。

## 四个情形与判定口径

每个顺序都跑 4 个用例（`case_id = <order>--<scenario>`）：

| 情形 | 注入时机与手法 | 以实际调用为准的预期判定 |
|---|---|---|
| `baseline-consistent` | 无注入，假安装返回成功 | `consistent`：① 首次选择、② 安装前确认、③ 安装 argv[0] 与 `-r` 来源全部指向原项目，rc=0 且三包完成 |
| `env-hint-switch` | 包装 `pipenv.routines.sync.ensure_project`：真实定位完成、记录 `location_completed` 后，把 `VIRTUAL_ENV` 改指另一项目的活动环境 | `switched-environment`：阶段一解释器是原项目；阶段二实时定位与阶段三 argv[0] 已是闯入项目解释器；锁来源仍为原锁（原锁+错解释器的跨项目错配） |
| `lock-input-swap` | 包装 `pipenv.routines.sync.do_init`：`any_exists` 锁检查与 `ensure_project` 之后、`do_install_dependencies` 读取锁之前，把被检查路径上的 `Pipfile.lock` 字节整体替换为另一份锁 | `switched-lock`：`lock_check` 证据是原锁；安装 `-r` 需求行的版本/哈希归属闯入锁；解释器仍是原项目 |
| `partial-install` | 记录型 pip 边界按脚本只写 1 个包回执后返回 rc=1；真实 `_cleanup_procs` 抛 `InstallError`，`do_sync` 中断 | `sync-unconfirmed`：三阶段输入一致指向原项目，但 `install_result` rc=1、`completed=1/3`、链 `raised`，没有成功收尾证据 |

判定**只由台账证据计算**（`ci_sync_diag/diagnose.py`），不看场景名；
报告里每条结论都带 `phase#seq`，可回到 `events.jsonl` 逐行复核。

## 三阶段证据模型（对真实 CI 日志同样适用）

1. **第一次选择 `first_selection`**：`Project` 构造后、任何 sync 动作前快照
   `PIPENV_PIPFILE`、`PIPENV_*`/`VIRTUAL_ENV` 提示、`pipfile.location`、
   `project_directory`、`lockfile.location` + 锁 sha/载荷、
   `venv_locator.location`、`venv_locator._which("python")`。
   对应 CI 日志里 “Found virtualenv …” 那条。
2. **安装前确认 `pre_install`**：安装边界被调用的最后一刻，重新读取
   `venv_locator.location` / `_which("python")` 与锁文件 sha；与 argv[0]
   并列记录。关键源码事实：`VenvLocator.location`（`pipenv/utils/venv_locator.py:254`）
   在 `VIRTUAL_ENV` 存在且 `PIPENV_ACTIVE` 未设置时**每次访问都动态返回**
   `$VIRTUAL_ENV`（不走 `_location` 缓存）；而 `ensure_project` 末尾还会把
   `PIP_PYTHON_PATH` 设为当时解析的解释器。
3. **实际安装调用 `install_call` / `install_result`**：`pipenv/utils/pip.py`
   构造的 `[project_python(project), <runnable-pip>, "install", ..., "-r", <req>]`
   完整 argv、argv[0] 解释器、需求文件路径与全部需求行（含哈希）、pip 环境
   （`PIP_INDEX_URL` 等）、脚本化返回码与回执。真实事故里这就是 verbose 日志中
   的 `$ <python> -m pip install ... -r ...` 那一行及其结果。

注意 pipenv 的需求文件分组可能让一次 sync 产生**不止一个** pip 边界调用
（全哈希依赖时会额外出现一个空 `-reqs.txt` 空调用）；诊断会配对全部
`pre/install_call/install_result`，并以携带共享包的**材料调用**锚定判定，
其余调用在报告中列出。

## 调换顺序后的归属复核

`--orders both`（默认）依次运行 `alpha-first`（原=Alpha 项目内环境，闯入=Beta
外部环境）与 `beta-first`（原=Beta 外部环境，闯入=Alpha 项目内环境）。每个用例
使用独立复制的夹具目录，锁替换只影响自己的 `cases/<case_id>/`。每条事件都带
`order` 与 `case_id`，例如：

```sh
RUN_DIR=diagnostics/ci-sync-trace/runs/<run_id>
grep '"order": "beta-first"' "$RUN_DIR/events.jsonl" | jq -r '.case_id' | sort | uniq -c
grep '"case_id": "alpha-first--env-hint-switch"' "$RUN_DIR/events.jsonl" \
  | jq -r '[.seq,.phase] | @tsv'
jq -r 'select(.phase=="install_call") | [.case_id,.data.interpreter,.data.requirements_file] | @tsv' \
  "$RUN_DIR/events.jsonl"
```

`report.json -> attribution.per_case` 校验每个用例的事件是否只携带自己的
`order/case_id`；`expectation_summary` 给出 8/8 预期吻合情况。

## 代码结构

- `ci_sync_diag/fixtures.py` — 两份同包名异内容锁、两类假 venv、指纹与逐用例复制。
- `ci_sync_diag/ledger.py` — JSONL 事件台账与 run_id/seq 归属。
- `ci_sync_diag/instrument.py` — 安装边界记录器、脚本化成功/部分失败、补丁上下文。
- `ci_sync_diag/runner.py` — 受控环境、三个注入钩子、驱动真实 `do_sync` 全链。
- `ci_sync_diag/diagnose.py` — 调用配对、来源归属、三阶段对齐与判定分类。
- `ci_sync_diag/report.py` — `report.md` / `diagnostic-table.csv` / `report.json`。
- `ci_sync_diag/cli.py` — 参数与编排入口；`run_diagnostic.sh` — 可重跑包装。

## 扩展到真实事故

把 `runner.run_case` 的夹具/环境换成事故现场的两个检出目录（或直接在 CI 容器里
用 `PIPENV_PIPFILE`/`VIRTUAL_ENV` 复现切换序列），保留 `install_boundary` 记录器
（或在真实运行中用 `PIPENV_VERBOSITY=2` 抓取 `$ ... pip install ... -r ...` 行），
按 `diagnose.diagnose_case` 的三阶段字段对齐即可得到同样的归属表。本工具默认不触网、
不装包，可在离线值班机上重复执行。
