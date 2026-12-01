# `pipenv sync` 跨项目环境/锁归属诊断报告

- 运行 ID：`20261202-005851-b7362dc4`
- 运行目录：`/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4`
- 诊断命令：`'/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/ci_sync_diag/cli.py'`
- 运行解释器：`/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/.venv/bin/python`（Python 3.12.11，macOS-26.5.2-arm64-arm-64bit）
- 被诊断的 pipenv 调用链：`pipenv 2026.11.0` @ `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/pipenv/__init__.py`
- 方法：驱动仓库内真实 `Project` → `VenvLocator` → `ensure_project` → `do_sync` → `do_init`/`do_install_dependencies` → 真实锁解析与需求行生成；仅把最终 pip 子进程边界`pipenv.utils.pip.subprocess_run` 替换为记录型假实现，**不下载、不安装任何真实包**。
- 两份夹具锁包名完全相同（`diag-kit` / `diag-utils` / `diag-core`），版本与哈希不同；Alpha 为项目内 `.venv`（`PIPENV_VENV_IN_PROJECT=1`），Beta 为外部活动环境（`VIRTUAL_ENV`）。

## 结论速览

共 8 个用例（2 种检查顺序 × 4 种情形），与注入预期一致 **8/8**；事件归属检查 `all_attributable=True`。

## 诊断总表（以实际安装调用为准）

证据引用形如 `install_call#7`，对应 `events.jsonl` 中该 `case_id` 内 `seq=7` 的事件；每个用例的 `case_id = <顺序>--<情形>`，调换顺序后逐条可复核。

| 检查顺序 | 情形 | 原选择→另一输入 | ① 第一次选择 | ② 安装前确认 | ③ 实际安装调用 | 判定 |
|---|---|---|---|---|---|---|
| alpha-first | baseline-consistent | `alpha` → `beta` | `…/.venv/python`<br>锁归属 `alpha` `#1` | 解释器 `…/.venv/python`<br>锁sha `7ca4213e5e…` `#3` | argv[0] `…/.venv/python`<br>依赖来源 `alpha` rc=0 `#4` | **✔ 与原选择一致** |
| alpha-first | env-hint-switch | `alpha` → `beta` | `…/.venv/python`<br>锁归属 `alpha` `#1` | 解释器 `…/beta-external-venv/python`<br>锁sha `7ca4213e5e…` `#5` | argv[0] `…/beta-external-venv/python`<br>依赖来源 `alpha` rc=0 `#6` | **⚠ 已改用另一份环境提示（解释器）** |
| alpha-first | lock-input-swap | `alpha` → `beta` | `…/.venv/python`<br>锁归属 `alpha` `#1` | 解释器 `…/.venv/python`<br>锁sha `48fe1d5303…` `#4` | argv[0] `…/.venv/python`<br>依赖来源 `beta` rc=0 `#5` | **⚠ 已改用另一份锁输入（依赖来源）** |
| alpha-first | partial-install | `alpha` → `beta` | `…/.venv/python`<br>锁归属 `alpha` `#1` | 解释器 `…/.venv/python`<br>锁sha `7ca4213e5e…` `#3` | argv[0] `…/.venv/python`<br>依赖来源 `alpha` rc=1 `#4` | **✖ 不足以确认同步成功（安装部分完成）** |
| beta-first | baseline-consistent | `beta` → `alpha` | `…/beta-external-venv/python`<br>锁归属 `beta` `#1` | 解释器 `…/beta-external-venv/python`<br>锁sha `48fe1d5303…` `#3` | argv[0] `…/beta-external-venv/python`<br>依赖来源 `beta` rc=0 `#4` | **✔ 与原选择一致** |
| beta-first | env-hint-switch | `beta` → `alpha` | `…/beta-external-venv/python`<br>锁归属 `beta` `#1` | 解释器 `…/.venv/python`<br>锁sha `48fe1d5303…` `#5` | argv[0] `…/.venv/python`<br>依赖来源 `beta` rc=0 `#6` | **⚠ 已改用另一份环境提示（解释器）** |
| beta-first | lock-input-swap | `beta` → `alpha` | `…/beta-external-venv/python`<br>锁归属 `beta` `#1` | 解释器 `…/beta-external-venv/python`<br>锁sha `7ca4213e5e…` `#4` | argv[0] `…/beta-external-venv/python`<br>依赖来源 `alpha` rc=0 `#5` | **⚠ 已改用另一份锁输入（依赖来源）** |
| beta-first | partial-install | `beta` → `alpha` | `…/beta-external-venv/python`<br>锁归属 `beta` `#1` | 解释器 `…/beta-external-venv/python`<br>锁sha `48fe1d5303…` `#3` | argv[0] `…/beta-external-venv/python`<br>依赖来源 `beta` rc=1 `#4` | **✖ 不足以确认同步成功（安装部分完成）** |

> 表中路径只显示 venv 目录名与解释器文件名；完整绝对路径与 argv 见下方逐案证据卡和 `events.jsonl`。

## 每种情形的判定证据

### 顺序 A→B（先查 Alpha 项目内环境，再切 Beta 外部环境）

#### `alpha-first--baseline-consistent` — 基线对照：无注入，三阶段应指向同一项目

- 判定：**✔ 与原选择一致**（证据驱动分类 `consistent`；注入预期 `consistent`；吻合=True）
  - 三阶段一致指向原项目 alpha：首次选择解释器 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--baseline-consistent/fixtures/projects/alpha/.venv/bin/python`（first_selection#1）；安装前定位 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--baseline-consistent/fixtures/projects/alpha/.venv/bin/python`、锁 sha `7ca4213e5e0df19c…`（pre_install#3）；实际安装 argv[0]=`/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--baseline-consistent/fixtures/projects/alpha/.venv/bin/python`（install_call#4），依赖来源归属 alpha；材料调用 returncode=0 且 3/3 包完成，全部 2 个边界调用均成功，链状态=completed。

| 阶段 | 事件 seq | 关键证据 |
|---|---|---|
| `first_selection` | 1 | 解释器 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--baseline-consistent/fixtures/projects/alpha/.venv/bin/python`；定位 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--baseline-consistent/fixtures/projects/alpha/.venv`；锁 `alpha` sha `7ca4213e5e0df19c…`；VIRTUAL_ENV=`None` |
| `lock_check` | 2 | any_exists 守卫通过；锁归属 `alpha`；sha `7ca4213e5e0df19c…` |
| `pre_install` | 3 | 安装前实时定位解释器 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--baseline-consistent/fixtures/projects/alpha/.venv/bin/python`；argv0=`/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--baseline-consistent/fixtures/projects/alpha/.venv/bin/python`；锁 sha `7ca4213e5e0df19c…` |
| `install_call` | 4 | argv[0]=`/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--baseline-consistent/fixtures/projects/alpha/.venv/bin/python`；`-r`=`/private/tmp/claude-501/pipenv-avu3faml-requirements/pipenv-myvgllgl-hashed-reqs.txt`；需求 sha `29b0a71fd6b796e1…`；来源归属 `alpha`；版本映射 `{'diag-core': '0.9.0', 'diag-kit': '1.0.0', 'diag-utils': '1.2.0'}`；索引 `https://pypi.org/simple` |
| `install_result` | 5 | returncode=0 outcome=success；完成包=['diag-core', 'diag-kit', 'diag-utils']；回执数=3 |
| `chain_end` | 9 | 链状态 `completed` |

- 边界调用共 2 次；判定锚定携带共享包的材料调用，其余调用：install_call#7（0 行需求，rc=0，empty-requirements-noop）（pipenv 需求文件分组产生的空调用/附带调用，同样记录在 events.jsonl）。

- 假安装回执（未真实安装）：/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--baseline-consistent/fixtures/projects/alpha/.venv/diag-receipts/diag-core.receipt, /Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--baseline-consistent/fixtures/projects/alpha/.venv/diag-receipts/diag-kit.receipt, /Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--baseline-consistent/fixtures/projects/alpha/.venv/diag-receipts/diag-utils.receipt
- 链终点：`completed`
- 用例工作目录：`cases/alpha-first--baseline-consistent/`（相对于运行目录，夹具与回执保留）

#### `alpha-first--env-hint-switch` — 注入一：定位完成后切换 VIRTUAL_ENV 环境提示

- 判定：**⚠ 已改用另一份环境提示（解释器）**（证据驱动分类 `switched-environment`；注入预期 `switched-environment`；吻合=True）
  - 第一次选择的解释器是原项目 alpha 的 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--env-hint-switch/fixtures/projects/alpha/.venv/bin/python`（first_selection#1）；安装前定位已变为 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--env-hint-switch/fixtures/envs/beta-external-venv/bin/python`（pre_install#5），实际安装 argv[0]=`/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--env-hint-switch/fixtures/envs/beta-external-venv/bin/python`（install_call#6），与闯入项目 beta 的活动环境解释器一致。
  - 钩子证据 env_hint_switched#4：定位完成后 VIRTUAL_ENV 由 `None` 改为 `'/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--env-hint-switch/fixtures/envs/beta-external-venv'`；`VenvLocator.location` 在无 PIPENV_ACTIVE 时每次访问动态读取该变量。
  - 依赖来源仍是原锁 alpha（payload 归属=alpha，版本映射 {'diag-core': '0.9.0', 'diag-kit': '1.0.0', 'diag-utils': '1.2.0'}），即“原锁内容 + 被切换解释器”的跨项目错配。

| 阶段 | 事件 seq | 关键证据 |
|---|---|---|
| `first_selection` | 1 | 解释器 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--env-hint-switch/fixtures/projects/alpha/.venv/bin/python`；定位 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--env-hint-switch/fixtures/projects/alpha/.venv`；锁 `alpha` sha `7ca4213e5e0df19c…`；VIRTUAL_ENV=`None` |
| `lock_check` | 2 | any_exists 守卫通过；锁归属 `alpha`；sha `7ca4213e5e0df19c…` |
| `location_completed` | 3 | ensure_project 后解释器 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--env-hint-switch/fixtures/projects/alpha/.venv/bin/python`；PIP_PYTHON_PATH=`/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--env-hint-switch/fixtures/projects/alpha/.venv/bin/python` |
| `env_hint_switched` | 4 | VIRTUAL_ENV 已切到另一项目活动环境 |
| `pre_install` | 5 | 安装前实时定位解释器 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--env-hint-switch/fixtures/envs/beta-external-venv/bin/python`；argv0=`/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--env-hint-switch/fixtures/envs/beta-external-venv/bin/python`；锁 sha `7ca4213e5e0df19c…` |
| `install_call` | 6 | argv[0]=`/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--env-hint-switch/fixtures/envs/beta-external-venv/bin/python`；`-r`=`/private/tmp/claude-501/pipenv-czln5xkv-requirements/pipenv-8oq11kdd-hashed-reqs.txt`；需求 sha `29b0a71fd6b796e1…`；来源归属 `alpha`；版本映射 `{'diag-core': '0.9.0', 'diag-kit': '1.0.0', 'diag-utils': '1.2.0'}`；索引 `https://pypi.org/simple` |
| `install_result` | 7 | returncode=0 outcome=success；完成包=['diag-core', 'diag-kit', 'diag-utils']；回执数=3 |
| `chain_end` | 11 | 链状态 `completed` |

- 边界调用共 2 次；判定锚定携带共享包的材料调用，其余调用：install_call#9（0 行需求，rc=0，empty-requirements-noop）（pipenv 需求文件分组产生的空调用/附带调用，同样记录在 events.jsonl）。

- 环境切换钩子：`VIRTUAL_ENV` `None` → `'/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--env-hint-switch/fixtures/envs/beta-external-venv'`（`env_hint_switched#4`）
- 假安装回执（未真实安装）：/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--env-hint-switch/fixtures/envs/beta-external-venv/diag-receipts/diag-core.receipt, /Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--env-hint-switch/fixtures/envs/beta-external-venv/diag-receipts/diag-kit.receipt, /Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--env-hint-switch/fixtures/envs/beta-external-venv/diag-receipts/diag-utils.receipt
- 链终点：`completed`
- 用例工作目录：`cases/alpha-first--env-hint-switch/`（相对于运行目录，夹具与回执保留）

#### `alpha-first--lock-input-swap` — 注入二：锁检查之后、安装前替换锁输入

- 判定：**⚠ 已改用另一份锁输入（依赖来源）**（证据驱动分类 `switched-lock`；注入预期 `switched-lock`；吻合=True）
  - 锁检查阶段读到的是原项目 alpha 的锁（variant=alpha，lock_check#2）；实际安装 -r 需求行的版本/哈希归属闯入项目 beta（{'diag-core': '1.8.2', 'diag-kit': '2.4.1', 'diag-utils': '3.0.7'}，install_call#5）。
  - 钩子证据 lock_input_replaced#3：被检查锁路径字节 sha `7ca4213e5e0df19c…` → `48fe1d5303eb0fcc…`，替换发生在 any_exists 锁检查与 ensure_project 之后、锁被 get_or_create_lockfile 读取之前。
  - 解释器仍为原项目 alpha 的 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--lock-input-swap/fixtures/projects/alpha/.venv/bin/python`：环境提示未漂，锁输入已被替换。

| 阶段 | 事件 seq | 关键证据 |
|---|---|---|
| `first_selection` | 1 | 解释器 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--lock-input-swap/fixtures/projects/alpha/.venv/bin/python`；定位 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--lock-input-swap/fixtures/projects/alpha/.venv`；锁 `alpha` sha `7ca4213e5e0df19c…`；VIRTUAL_ENV=`None` |
| `lock_check` | 2 | any_exists 守卫通过；锁归属 `alpha`；sha `7ca4213e5e0df19c…` |
| `lock_input_replaced` | 3 | 被检查锁路径的字节已替换为另一份锁 |
| `pre_install` | 4 | 安装前实时定位解释器 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--lock-input-swap/fixtures/projects/alpha/.venv/bin/python`；argv0=`/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--lock-input-swap/fixtures/projects/alpha/.venv/bin/python`；锁 sha `48fe1d5303eb0fcc…` |
| `install_call` | 5 | argv[0]=`/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--lock-input-swap/fixtures/projects/alpha/.venv/bin/python`；`-r`=`/private/tmp/claude-501/pipenv-qgwn6zg4-requirements/pipenv-avssavby-hashed-reqs.txt`；需求 sha `8b86228938511a7d…`；来源归属 `beta`；版本映射 `{'diag-core': '1.8.2', 'diag-kit': '2.4.1', 'diag-utils': '3.0.7'}`；索引 `https://pypi.org/simple` |
| `install_result` | 6 | returncode=0 outcome=success；完成包=['diag-core', 'diag-kit', 'diag-utils']；回执数=3 |
| `chain_end` | 10 | 链状态 `completed` |

- 边界调用共 2 次；判定锚定携带共享包的材料调用，其余调用：install_call#8（0 行需求，rc=0，empty-requirements-noop）（pipenv 需求文件分组产生的空调用/附带调用，同样记录在 events.jsonl）。

- 锁替换钩子 `lock_input_replaced#3`：`/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--lock-input-swap/fixtures/projects/alpha/Pipfile.lock` 字节 `7ca4213e5e0df19c…` → `48fe1d5303eb0fcc…`
- 假安装回执（未真实安装）：/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--lock-input-swap/fixtures/projects/alpha/.venv/diag-receipts/diag-core.receipt, /Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--lock-input-swap/fixtures/projects/alpha/.venv/diag-receipts/diag-kit.receipt, /Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--lock-input-swap/fixtures/projects/alpha/.venv/diag-receipts/diag-utils.receipt
- 链终点：`completed`
- 用例工作目录：`cases/alpha-first--lock-input-swap/`（相对于运行目录，夹具与回执保留）

#### `alpha-first--partial-install` — 注入三：模拟安装只完成一部分后失败

- 判定：**✖ 不足以确认同步成功（安装部分完成）**（证据驱动分类 `sync-unconfirmed`；注入预期 `sync-unconfirmed`；吻合=True）
  - 第一次选择（first_selection#1）、安装前确认（pre_install#3）与实际安装调用（install_call#4）的解释器和锁来源都指向原项目 alpha，但实质性安装调用返回 returncode=1，仅完成 1/3 个包（['diag-core']），真实清理链抛出 InstallError，do_sync 未走到成功收尾；因此同步成功无法确认。
  - 模拟安装失败点明细见 install_result#5 的 failed_at/回执。

| 阶段 | 事件 seq | 关键证据 |
|---|---|---|
| `first_selection` | 1 | 解释器 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--partial-install/fixtures/projects/alpha/.venv/bin/python`；定位 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--partial-install/fixtures/projects/alpha/.venv`；锁 `alpha` sha `7ca4213e5e0df19c…`；VIRTUAL_ENV=`None` |
| `lock_check` | 2 | any_exists 守卫通过；锁归属 `alpha`；sha `7ca4213e5e0df19c…` |
| `pre_install` | 3 | 安装前实时定位解释器 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--partial-install/fixtures/projects/alpha/.venv/bin/python`；argv0=`/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--partial-install/fixtures/projects/alpha/.venv/bin/python`；锁 sha `7ca4213e5e0df19c…` |
| `install_call` | 4 | argv[0]=`/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--partial-install/fixtures/projects/alpha/.venv/bin/python`；`-r`=`/private/tmp/claude-501/pipenv-bhkin5av-requirements/pipenv-a7qfu_7h-hashed-reqs.txt`；需求 sha `29b0a71fd6b796e1…`；来源归属 `alpha`；版本映射 `{'diag-core': '0.9.0', 'diag-kit': '1.0.0', 'diag-utils': '1.2.0'}`；索引 `https://pypi.org/simple` |
| `install_result` | 5 | returncode=1 outcome=partial；完成包=['diag-core']；回执数=1 |
| `chain_end` | 9 | 链状态 `raised` |

- 边界调用共 2 次；判定锚定携带共享包的材料调用，其余调用：install_call#7（0 行需求，rc=0，empty-requirements-noop）（pipenv 需求文件分组产生的空调用/附带调用，同样记录在 events.jsonl）。

- 假安装回执（未真实安装）：/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/alpha-first--partial-install/fixtures/projects/alpha/.venv/diag-receipts/diag-core.receipt
- 链终点：`raised`，异常 `InstallError`：…8e5fe295a5454072904f074ed4089737f0ffeaa1d077ee, diag-utils==1.2.0 --hash=sha256:11953d7fccf0694eb18e1cdd2266c72cb1495a3e1ecf51e0179bfe5657df9ef8[/bold]
[yellow]Package installation failed...[/yellow]
- 用例工作目录：`cases/alpha-first--partial-install/`（相对于运行目录，夹具与回执保留）

### 顺序 B→A（调换后先查 Beta 外部环境，再切 Alpha 项目内环境）

#### `beta-first--baseline-consistent` — 基线对照：无注入，三阶段应指向同一项目

- 判定：**✔ 与原选择一致**（证据驱动分类 `consistent`；注入预期 `consistent`；吻合=True）
  - 三阶段一致指向原项目 beta：首次选择解释器 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--baseline-consistent/fixtures/envs/beta-external-venv/bin/python`（first_selection#1）；安装前定位 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--baseline-consistent/fixtures/envs/beta-external-venv/bin/python`、锁 sha `48fe1d5303eb0fcc…`（pre_install#3）；实际安装 argv[0]=`/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--baseline-consistent/fixtures/envs/beta-external-venv/bin/python`（install_call#4），依赖来源归属 beta；材料调用 returncode=0 且 3/3 包完成，全部 2 个边界调用均成功，链状态=completed。

| 阶段 | 事件 seq | 关键证据 |
|---|---|---|
| `first_selection` | 1 | 解释器 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--baseline-consistent/fixtures/envs/beta-external-venv/bin/python`；定位 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--baseline-consistent/fixtures/envs/beta-external-venv`；锁 `beta` sha `48fe1d5303eb0fcc…`；VIRTUAL_ENV=`/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--baseline-consistent/fixtures/envs/beta-external-venv` |
| `lock_check` | 2 | any_exists 守卫通过；锁归属 `beta`；sha `48fe1d5303eb0fcc…` |
| `pre_install` | 3 | 安装前实时定位解释器 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--baseline-consistent/fixtures/envs/beta-external-venv/bin/python`；argv0=`/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--baseline-consistent/fixtures/envs/beta-external-venv/bin/python`；锁 sha `48fe1d5303eb0fcc…` |
| `install_call` | 4 | argv[0]=`/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--baseline-consistent/fixtures/envs/beta-external-venv/bin/python`；`-r`=`/private/tmp/claude-501/pipenv-ji678pf_-requirements/pipenv-f19vztb2-hashed-reqs.txt`；需求 sha `8b86228938511a7d…`；来源归属 `beta`；版本映射 `{'diag-core': '1.8.2', 'diag-kit': '2.4.1', 'diag-utils': '3.0.7'}`；索引 `https://pypi.org/simple` |
| `install_result` | 5 | returncode=0 outcome=success；完成包=['diag-core', 'diag-kit', 'diag-utils']；回执数=3 |
| `chain_end` | 9 | 链状态 `completed` |

- 边界调用共 2 次；判定锚定携带共享包的材料调用，其余调用：install_call#7（0 行需求，rc=0，empty-requirements-noop）（pipenv 需求文件分组产生的空调用/附带调用，同样记录在 events.jsonl）。

- 假安装回执（未真实安装）：/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--baseline-consistent/fixtures/envs/beta-external-venv/diag-receipts/diag-core.receipt, /Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--baseline-consistent/fixtures/envs/beta-external-venv/diag-receipts/diag-kit.receipt, /Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--baseline-consistent/fixtures/envs/beta-external-venv/diag-receipts/diag-utils.receipt
- 链终点：`completed`
- 用例工作目录：`cases/beta-first--baseline-consistent/`（相对于运行目录，夹具与回执保留）

#### `beta-first--env-hint-switch` — 注入一：定位完成后切换 VIRTUAL_ENV 环境提示

- 判定：**⚠ 已改用另一份环境提示（解释器）**（证据驱动分类 `switched-environment`；注入预期 `switched-environment`；吻合=True）
  - 第一次选择的解释器是原项目 beta 的 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--env-hint-switch/fixtures/envs/beta-external-venv/bin/python`（first_selection#1）；安装前定位已变为 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--env-hint-switch/fixtures/projects/alpha/.venv/bin/python`（pre_install#5），实际安装 argv[0]=`/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--env-hint-switch/fixtures/projects/alpha/.venv/bin/python`（install_call#6），与闯入项目 alpha 的活动环境解释器一致。
  - 钩子证据 env_hint_switched#4：定位完成后 VIRTUAL_ENV 由 `'/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--env-hint-switch/fixtures/envs/beta-external-venv'` 改为 `'/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--env-hint-switch/fixtures/projects/alpha/.venv'`；`VenvLocator.location` 在无 PIPENV_ACTIVE 时每次访问动态读取该变量。
  - 依赖来源仍是原锁 beta（payload 归属=beta，版本映射 {'diag-core': '1.8.2', 'diag-kit': '2.4.1', 'diag-utils': '3.0.7'}），即“原锁内容 + 被切换解释器”的跨项目错配。

| 阶段 | 事件 seq | 关键证据 |
|---|---|---|
| `first_selection` | 1 | 解释器 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--env-hint-switch/fixtures/envs/beta-external-venv/bin/python`；定位 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--env-hint-switch/fixtures/envs/beta-external-venv`；锁 `beta` sha `48fe1d5303eb0fcc…`；VIRTUAL_ENV=`/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--env-hint-switch/fixtures/envs/beta-external-venv` |
| `lock_check` | 2 | any_exists 守卫通过；锁归属 `beta`；sha `48fe1d5303eb0fcc…` |
| `location_completed` | 3 | ensure_project 后解释器 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--env-hint-switch/fixtures/envs/beta-external-venv/bin/python`；PIP_PYTHON_PATH=`/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--env-hint-switch/fixtures/envs/beta-external-venv/bin/python` |
| `env_hint_switched` | 4 | VIRTUAL_ENV 已切到另一项目活动环境 |
| `pre_install` | 5 | 安装前实时定位解释器 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--env-hint-switch/fixtures/projects/alpha/.venv/bin/python`；argv0=`/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--env-hint-switch/fixtures/projects/alpha/.venv/bin/python`；锁 sha `48fe1d5303eb0fcc…` |
| `install_call` | 6 | argv[0]=`/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--env-hint-switch/fixtures/projects/alpha/.venv/bin/python`；`-r`=`/private/tmp/claude-501/pipenv-sx9k1usw-requirements/pipenv-mmmb56qa-hashed-reqs.txt`；需求 sha `8b86228938511a7d…`；来源归属 `beta`；版本映射 `{'diag-core': '1.8.2', 'diag-kit': '2.4.1', 'diag-utils': '3.0.7'}`；索引 `https://pypi.org/simple` |
| `install_result` | 7 | returncode=0 outcome=success；完成包=['diag-core', 'diag-kit', 'diag-utils']；回执数=3 |
| `chain_end` | 11 | 链状态 `completed` |

- 边界调用共 2 次；判定锚定携带共享包的材料调用，其余调用：install_call#9（0 行需求，rc=0，empty-requirements-noop）（pipenv 需求文件分组产生的空调用/附带调用，同样记录在 events.jsonl）。

- 环境切换钩子：`VIRTUAL_ENV` `'/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--env-hint-switch/fixtures/envs/beta-external-venv'` → `'/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--env-hint-switch/fixtures/projects/alpha/.venv'`（`env_hint_switched#4`）
- 假安装回执（未真实安装）：/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--env-hint-switch/fixtures/projects/alpha/.venv/diag-receipts/diag-core.receipt, /Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--env-hint-switch/fixtures/projects/alpha/.venv/diag-receipts/diag-kit.receipt, /Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--env-hint-switch/fixtures/projects/alpha/.venv/diag-receipts/diag-utils.receipt
- 链终点：`completed`
- 用例工作目录：`cases/beta-first--env-hint-switch/`（相对于运行目录，夹具与回执保留）

#### `beta-first--lock-input-swap` — 注入二：锁检查之后、安装前替换锁输入

- 判定：**⚠ 已改用另一份锁输入（依赖来源）**（证据驱动分类 `switched-lock`；注入预期 `switched-lock`；吻合=True）
  - 锁检查阶段读到的是原项目 beta 的锁（variant=beta，lock_check#2）；实际安装 -r 需求行的版本/哈希归属闯入项目 alpha（{'diag-core': '0.9.0', 'diag-kit': '1.0.0', 'diag-utils': '1.2.0'}，install_call#5）。
  - 钩子证据 lock_input_replaced#3：被检查锁路径字节 sha `48fe1d5303eb0fcc…` → `7ca4213e5e0df19c…`，替换发生在 any_exists 锁检查与 ensure_project 之后、锁被 get_or_create_lockfile 读取之前。
  - 解释器仍为原项目 beta 的 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--lock-input-swap/fixtures/envs/beta-external-venv/bin/python`：环境提示未漂，锁输入已被替换。

| 阶段 | 事件 seq | 关键证据 |
|---|---|---|
| `first_selection` | 1 | 解释器 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--lock-input-swap/fixtures/envs/beta-external-venv/bin/python`；定位 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--lock-input-swap/fixtures/envs/beta-external-venv`；锁 `beta` sha `48fe1d5303eb0fcc…`；VIRTUAL_ENV=`/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--lock-input-swap/fixtures/envs/beta-external-venv` |
| `lock_check` | 2 | any_exists 守卫通过；锁归属 `beta`；sha `48fe1d5303eb0fcc…` |
| `lock_input_replaced` | 3 | 被检查锁路径的字节已替换为另一份锁 |
| `pre_install` | 4 | 安装前实时定位解释器 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--lock-input-swap/fixtures/envs/beta-external-venv/bin/python`；argv0=`/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--lock-input-swap/fixtures/envs/beta-external-venv/bin/python`；锁 sha `7ca4213e5e0df19c…` |
| `install_call` | 5 | argv[0]=`/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--lock-input-swap/fixtures/envs/beta-external-venv/bin/python`；`-r`=`/private/tmp/claude-501/pipenv-57xpzs6w-requirements/pipenv-x84rndt4-hashed-reqs.txt`；需求 sha `29b0a71fd6b796e1…`；来源归属 `alpha`；版本映射 `{'diag-core': '0.9.0', 'diag-kit': '1.0.0', 'diag-utils': '1.2.0'}`；索引 `https://pypi.org/simple` |
| `install_result` | 6 | returncode=0 outcome=success；完成包=['diag-core', 'diag-kit', 'diag-utils']；回执数=3 |
| `chain_end` | 10 | 链状态 `completed` |

- 边界调用共 2 次；判定锚定携带共享包的材料调用，其余调用：install_call#8（0 行需求，rc=0，empty-requirements-noop）（pipenv 需求文件分组产生的空调用/附带调用，同样记录在 events.jsonl）。

- 锁替换钩子 `lock_input_replaced#3`：`/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--lock-input-swap/fixtures/projects/beta/Pipfile.lock` 字节 `48fe1d5303eb0fcc…` → `7ca4213e5e0df19c…`
- 假安装回执（未真实安装）：/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--lock-input-swap/fixtures/envs/beta-external-venv/diag-receipts/diag-core.receipt, /Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--lock-input-swap/fixtures/envs/beta-external-venv/diag-receipts/diag-kit.receipt, /Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--lock-input-swap/fixtures/envs/beta-external-venv/diag-receipts/diag-utils.receipt
- 链终点：`completed`
- 用例工作目录：`cases/beta-first--lock-input-swap/`（相对于运行目录，夹具与回执保留）

#### `beta-first--partial-install` — 注入三：模拟安装只完成一部分后失败

- 判定：**✖ 不足以确认同步成功（安装部分完成）**（证据驱动分类 `sync-unconfirmed`；注入预期 `sync-unconfirmed`；吻合=True）
  - 第一次选择（first_selection#1）、安装前确认（pre_install#3）与实际安装调用（install_call#4）的解释器和锁来源都指向原项目 beta，但实质性安装调用返回 returncode=1，仅完成 1/3 个包（['diag-core']），真实清理链抛出 InstallError，do_sync 未走到成功收尾；因此同步成功无法确认。
  - 模拟安装失败点明细见 install_result#5 的 failed_at/回执。

| 阶段 | 事件 seq | 关键证据 |
|---|---|---|
| `first_selection` | 1 | 解释器 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--partial-install/fixtures/envs/beta-external-venv/bin/python`；定位 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--partial-install/fixtures/envs/beta-external-venv`；锁 `beta` sha `48fe1d5303eb0fcc…`；VIRTUAL_ENV=`/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--partial-install/fixtures/envs/beta-external-venv` |
| `lock_check` | 2 | any_exists 守卫通过；锁归属 `beta`；sha `48fe1d5303eb0fcc…` |
| `pre_install` | 3 | 安装前实时定位解释器 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--partial-install/fixtures/envs/beta-external-venv/bin/python`；argv0=`/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--partial-install/fixtures/envs/beta-external-venv/bin/python`；锁 sha `48fe1d5303eb0fcc…` |
| `install_call` | 4 | argv[0]=`/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--partial-install/fixtures/envs/beta-external-venv/bin/python`；`-r`=`/private/tmp/claude-501/pipenv-cvcb90i4-requirements/pipenv-qev4y6yo-hashed-reqs.txt`；需求 sha `8b86228938511a7d…`；来源归属 `beta`；版本映射 `{'diag-core': '1.8.2', 'diag-kit': '2.4.1', 'diag-utils': '3.0.7'}`；索引 `https://pypi.org/simple` |
| `install_result` | 5 | returncode=1 outcome=partial；完成包=['diag-core']；回执数=1 |
| `chain_end` | 9 | 链状态 `raised` |

- 边界调用共 2 次；判定锚定携带共享包的材料调用，其余调用：install_call#7（0 行需求，rc=0，empty-requirements-noop）（pipenv 需求文件分组产生的空调用/附带调用，同样记录在 events.jsonl）。

- 假安装回执（未真实安装）：/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4/cases/beta-first--partial-install/fixtures/envs/beta-external-venv/diag-receipts/diag-core.receipt
- 链终点：`raised`，异常 `InstallError`：…e2ce78acc9c2a1e7eb66ef23f5fa026ef19b10b1839996, diag-utils==3.0.7 --hash=sha256:e7303429b00470c3133f159e4a52675c04a6320f504f33b64d45ade878d27e16[/bold]
[yellow]Package installation failed...[/yellow]
- 用例工作目录：`cases/beta-first--partial-install/`（相对于运行目录，夹具与回执保留）

## 调换检查顺序后的日志归属复核

每次运行生成独立 `run_id`；每条事件同时带 `run_id`、`order`、`scenario`、`case_id`、`seq`。Alpha→Beta 与 Beta→Alpha 两套用例的夹具各自复制到独立 `cases/<case_id>/` 目录，锁替换等写操作不会跨用例污染。可用以下命令逐次复核：

```sh
RUN_DIR=/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58273/workspace/diagnostics/ci-sync-trace/runs/20261202-005851-b7362dc4
# 只看某一种顺序的全部事件
grep '"order": "beta-first"' "$RUN_DIR/events.jsonl" | jq -r '.case_id' | sort | uniq -c
# 只复核一个用例的三阶段调用链
grep '"case_id": "alpha-first--env-hint-switch"' "$RUN_DIR/events.jsonl" \
  | jq -r '[.seq, .phase] | @tsv'
# 提取实际交给安装调用的解释器与需求来源
jq -r 'select(.phase=="install_call") | [.case_id, .data.interpreter, .data.requirements_file] | @tsv' \
  "$RUN_DIR/events.jsonl"
```

| 用例 | 事件数 | order 归属一致 | case_id 归属一致 | 判定 |
|---|---|---|---|---|
| `alpha-first--baseline-consistent` | 9 | ✔ | ✔ | `consistent` |
| `alpha-first--env-hint-switch` | 11 | ✔ | ✔ | `switched-environment` |
| `alpha-first--lock-input-swap` | 10 | ✔ | ✔ | `switched-lock` |
| `alpha-first--partial-install` | 9 | ✔ | ✔ | `sync-unconfirmed` |
| `beta-first--baseline-consistent` | 9 | ✔ | ✔ | `consistent` |
| `beta-first--env-hint-switch` | 11 | ✔ | ✔ | `switched-environment` |
| `beta-first--lock-input-swap` | 10 | ✔ | ✔ | `switched-lock` |
| `beta-first--partial-install` | 9 | ✔ | ✔ | `sync-unconfirmed` |

## 值班重跑手册

```sh
# 在仓库根目录（含 .venv 与 pipenv 源码）重跑全部 8 个用例
diagnostics/ci-sync-trace/run_diagnostic.sh

# 只跑调换后的 B→A 顺序 / 指定输出目录
diagnostics/ci-sync-trace/run_diagnostic.sh --orders beta-first --out /tmp/ci-sync-diag
```

对真实 CI 失败日志按同一三阶段口径核对：

1. **第一次选择**：找到日志里 `Found virtualenv` / 定位路径那一行后，记录当时的 `PIPENV_PIPFILE`、`VIRTUAL_ENV`、`PIPENV_VENV_IN_PROJECT`、`WORKON_HOME` 与解析出的 venv 路径、解释器路径、`Pipfile.lock` 路径及 sha256。
2. **安装前确认**：在 `pipenv sync` 真正拉起 pip 前（verbose 日志的 `$ <python> -m pip install ... -r ...` 之前）重新解析 `project.venv_locator.location`（注意 `VIRTUAL_ENV` 分支每次动态读取、且优先于缓存）并重新哈希锁文件；若此时环境变量或锁字节已变，即为切换点。
3. **实际安装调用**：以 pip 子进程 argv[0] 解释器和 `-r` 需求文件内容（含 `pkg==版本 --hash=...`）为准；日志中的 “found virtualenv” 只是阶段一证据，不能替代本次调用。

本工具的 `events.jsonl` 即为上述三阶段的机器可读样板；`report.md` / `diagnostic-table.csv` 可直接贴入值班交接。

