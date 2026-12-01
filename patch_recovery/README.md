# 补丁基线中断清理 · 安全恢复规程与可运行验证

面向发布机补丁基线治理：`pipenv clean` 执行一半中断后，依据 **Pipfile.lock 批准版本、当前解释器、实际分发来源** 三条证据线重建核对依据，对“发出卸载但失去回执”的对象区分 **旧实例确已消失 / 新实例合法存在 / 仍有不明残留**，并且只继续处置**仍被业务确定为不合规的安装身份**——绝不仅凭同名卸掉换过来源的包。

本目录交付两样东西：

1. **清理规程**（本文件）：可直接交给维护流程执行的 SOP、判定矩阵、重新批准条件与真实命令对照。
2. **可运行验证**：固定本地分发清单 `manifest.json` + 记录型卸载器 + 身份核对引擎 + 三场景演练（中断、同名重装、目标环境切换）+ pytest 套件。

一键验证（离线、只写临时夹具树与本目录 `output/`）：

```sh
./patch_recovery/run_drill.sh
# 或分步：
PYTHONPATH=patch_recovery .venv/bin/python -m pytest -q -o addopts= tests/unit/test_patch_baseline_recovery.py
PYTHONPATH=patch_recovery .venv/bin/python -m patch_recovery.drill
```

最近一次结果：**39/39 演练检查 + 13/13 pytest 全部通过**，产物在 `patch_recovery/output/recovery-report.md`（逐项表格）与 `recovery-report.json`，台账为 `output/*.jsonl`。

---

## 1. 为什么不能直接重跑 `pipenv clean`

仓库现状（本快照 `fafd20af`）中，`pipenv clean` 的决策是**名称级**的：

- `pipenv/routines/clean.py:39-57`：取 `project.installed_package_names`（规范化名称，来自 `pipenv/environment.py:535-544` 的 `importlib.metadata.distributions(path=[libdir])`），扣除 `BAD_PACKAGES`（`pip`/`setuptools`/`wheel` 等，`pipenv/utils/dependencies.py:1648`），再扣除 **Pipfile.lock 任意 section** 中出现的全部包名。
- `pipenv/routines/clean.py:69-81`：对每个剩余名称执行
  `[project_python(project), get_runnable_pip(), "uninstall", <name>, "-y"]`
  （本环境解析出的 runner 是 `pipenv/patched/pip/__pip-runner__.py`），逐包执行、失败只置 `failure` 并继续，最终 `sys.exit(int(failure))`。
- `pipenv/routines/uninstall.py:37-43` 的 `pipenv uninstall <name>` 是同一名称级 argv，并且**会改写 Pipfile**；基线清退锁内包时不应使用该入口。

由此产生三个必须在规程层补上的缺口：

1. **名称不携带来源身份**。`sharedkit==2.0.0` 可以同时存在“被吊销镜像的旧构建（哈希 `c3…`）”和“已批准内部源的新构建（哈希 `b3…`）”。裸 `pip uninstall sharedkit -y` 只按名称作用于当前环境里的唯一实例——中断后若另一进程已用批准来源原位重装，重放旧卸载会删掉合法新实例。
2. **回执丢失不等于动作未发生，也不等于动作已成功**。进程在 `unlink` 之后、回执返回之前被杀，旧实例可能已消失；在卸载生效前被杀，则旧残留仍在。必须用当前磁盘状态复查。
3. **目标环境可能已切换**。新 shell 里 `VIRTUAL_ENV`/`PIPENV_PYTHON` 变化或 `pipenv --python` 指向另一 venv 时，旧台账的目标 prefix 与当前解释器不一致；名称级命令会打到错误环境。

本工具不修改 pipenv 上游行为，而是在其真实调用边界之外加一层**身份闸门**：所有恢复动作以“规范化名 + 精确版本 + 来源身份 + 制品哈希”的指纹为目标，执行前再按当前状态复核一次。

## 2. 交付物结构

| 路径 | 作用 |
| --- | --- |
| `patch_recovery/README.md` | 本规程（维护流程执行手册） |
| `patch_recovery/manifest.json` | **固定本地分发清单**：两个目标环境、Pipfile.lock 形态批准锁、6 条来源批准绑定、2 个吊销源、12 个分发身份、中断批次、并发重装事件与预期预言 |
| `patch_recovery/patch_recovery/model.py` | 名称规范化（PEP 503）、安装身份指纹、判定/决策枚举、三依据数据模型 |
| `patch_recovery/patch_recovery/manifest.py` | 装载清单并在临时目录物化真实 `.dist-info`（METADATA/WHEEL/INSTALLER/`direct_url.json`/RECORD）与包文件树 |
| `patch_recovery/patch_recovery/approval.py` | 解析真实 `Pipfile.lock`（版本+哈希+`_meta.sources`）与批准注册表 |
| `patch_recovery/patch_recovery/inventory.py` | 两种盘点适配器：夹具树扫描；对任意真实解释器子进程跑 `importlib.metadata` 探针（与 `pipenv/environment.py` 同机制） |
| `patch_recovery/patch_recovery/reconcile.py` | 三依据分类、失回执台账重建、三分支对账、重复身份标注、恢复计划生成 |
| `patch_recovery/patch_recovery/uninstaller.py` | **记录型卸载器**（JSONL 台账、故障注入、按 RECORD 真实删除夹具文件）与真实子进程卸载适配器；argv 与 `pipenv clean` 同形 |
| `patch_recovery/patch_recovery/recovery.py` | 编排：环境阻断闸门 + 逐动作执行前最后身份复核 |
| `patch_recovery/patch_recovery/report.py` | 生成 `recovery-report.json` / `recovery-report.md` 逐项报告 |
| `patch_recovery/patch_recovery/drill.py` | 三场景端到端演练与 39 项断言 |
| `patch_recovery/patch_recovery/cli.py` | 真实环境入口：`scan`（只读核对）、`plan`（dry-run 计划）、`recover`（默认 dry-run，`--execute` 才实跑）、`drill` |
| `patch_recovery/run_drill.sh` | 一键验证（pytest + 演练 + 真实解释器只读扫描） |
| `tests/unit/test_patch_baseline_recovery.py` | 仓库级 pytest 验证（13 项） |
| `patch_recovery/output/` | 最近一次演练报告、JSONL 台账与真实扫描样例（可重复生成） |

## 3. 三条核对依据与安装身份

每个分发实例的安装身份指纹：

```
fp = sha256( canonical_name(name) | version | source_id | artifact | sha256 )[:16]
```

- **依据 A — Pipfile.lock（批准版本）**：解析 `default`/`develop` 及任意锁 section 的 `version`、`hashes` 与 `_meta.sources`。锁回答“批准哪个版本、哪些制品哈希”，但经典 Pipfile.lock 不逐包绑定来源；来源批准由基线注册表补足。
- **依据 B — 当前解释器（目标环境）**：`sys.executable`/`sys.prefix`/`pyvenv.cfg`/Python 版本，以及 `importlib.metadata.distributions()` 枚举的名称、版本、`dist-info` 路径、`INSTALLER`。
- **依据 C — 实际分发来源**：`.dist-info/direct_url.json`（PEP 610：`url`、`archive_info.hash`、`dir_info`/`vcs_info`）、`INSTALLER`、`RECORD`。来源身份 `source_id` 规范为 `index:<源 URL>` / `artifact:<制品目录>` / `local:<url>` / `vcs:<url>`。

批准匹配要求规范化名 + 精确版本一致，并且**来源身份相同或制品 sha256 相同**（`Approval.matches_dist`）。因此同名同版本但来源/哈希不同的两个实例得到不同 `fp`，不会互相顶替。

## 4. 固定演练清单（`manifest.json` 的剧情 cast）

| 对象（环境） | 名称/版本 | 来源身份 | 角色与预期 |
| --- | --- | --- | --- |
| `release-prod` | `approvedlib 1.4.2` | 批准内部索引 sha `a1…`（APR-001，锁 default） | 批准锚点，全程保护 |
| `release-prod` | `patchguard 0.9.1` | 批准索引 sha `a2…`（APR-002） | 批准锚点 |
| `release-prod` | `devtool 3.0.0` | 批准索引 sha `a4…`（APR-004，锁 develop） | 开发依赖批准锚点 |
| `release-prod` | `stagekeeper 1.2.0` | 批准索引 sha `a6…`（APR-006） | 批准锚点（生产/暂存各一份） |
| `release-prod` | `sharedkit 2.0.0`（元数据名 `SharedKit`） | **被吊销镜像** `mirror-old-dist.example` sha `c3…` | INT-002 旧目标；卸载生效后失回执；随后被并发进程以 APR-003 批准身份 sha `b3…` 原位重装 → 判定 `replaced_by_approved`，禁止再卸 |
| `release-prod` | `vulncore 1.2.0` | 被吊销镜像 sha `5c…` | 锁批准 `1.2.1` sha `55…`（APR-005，演练 CVE 缺口）；INT-003 在生效前失回执，旧指纹仍在 → 精确残留，重卸后 `pipenv sync` 补齐 1.2.1 |
| `release-prod` | `legacyutil 3.1.0` | 被吊销镜像 sha `d1…`，不在任何锁 section | INT-001 生效后失回执 → 复查已消失，闭环 |
| `release-prod` | `orphanwidget 0.5.0` | 被吊销镜像 sha `d2…`，不在锁中 | 中断点之后未发出；恢复时按当前状态重新规划并清除 |
| `release-prod` | `setuptools 84.2.1` | `INSTALLER=uv`、无 direct_url | `BAD_PACKAGES` 内置保护，对应 clean 的显式忽略 |
| `release-staging` | `sharedkit 2.0.0`（旧身份 `c3…`） | 被吊销镜像 | 环境切换误指向生产台账时整体阻断；显式切换到暂存后判定不合规并清除 |
| `release-staging` | `stagekeeper 1.2.0` | 批准索引 sha `a6…` | 暂存批准锚点，保留 |
| `release-staging` | `stageextra 0.1.0` | 旧制品仓 `old-artifacts.example` sha `d3…`，不在锁中 | 暂存多余分发，清除 |

中断批次（记录型卸载器故障脚本）：`INT-001 legacyutil=receipt_lost_after_apply`、`INT-002 sharedkit=receipt_lost_after_apply`、`INT-003 vulncore=receipt_lost_before_apply`。台账事件序列见 `output/interrupted-clean-journal.jsonl`。

## 5. 标准恢复规程（SOP）

### 步骤 0 · 冻结现场与证据

- 不要立即重跑 `pipenv clean`，不要凭记忆重放上次的 `pip uninstall <name>`。
- 保留：中断时的终端/shell 历史、`pipenv`/`pip` 日志、卸载器 JSONL 台账（若维护流程已接入记录型卸载器，直接使用；否则用步骤 2 的扫描结果重建意图清单）。
- 在变更单中登记基线编号（本例 `PB-2026-12`）、目标主机、目标 venv 路径、中断时间与已发出的卸载名单。

### 步骤 1 · 确认目标解释器（环境边界）

```sh
pipenv --venv
pipenv --python /srv/release/.venv/bin/python            # 或维护流程指定的解释器
echo "$VIRTUAL_ENV"
cat /srv/release/.venv/pyvenv.cfg
```

台账中的 `env_id`/`prefix` 必须与当前解释器一致；不一致时**停止**，先切换到正确环境或用 `--python` 显式指定。演练 S3 证明：用生产台账在暂存解释器上恢复时，编排器返回阻断且卸载调用数为 0（`output/staging-wrongtarget-journal.jsonl` 为空文件）。

### 步骤 2 · 建立三依据核对（只读）

```sh
# 真实环境只读扫描（示例使用本仓库 .venv；生产替换为发布机目标解释器与基线批准表）
PYTHONPATH=patch_recovery python -m patch_recovery.cli scan \
  --lock /path/to/project/Pipfile.lock \
  --python /srv/release/.venv/bin/python \
  --approvals patch_recovery/manifest.json \
  --format markdown --out scan.md
```

生产批准注册表建议从 `manifest.json` 裁剪为独立文件（同 schema：`approvals[]` 含 `approval_id/name/version/source_id/artifact/sha256/lock_section`，`revoked_sources[]` 含 `source_id/reason`），由补丁基线委员会签发、纳入配置管理。没有批准表时，工具仍给出版本/锁依据，但来源未绑定的实例一律进入 `hold_reapproval`，不会自动删除。

核对命令的真实等价物：

```sh
/srv/release/.venv/bin/python -m pip list --format=json
/srv/release/.venv/bin/python -c "import importlib.metadata as m; d=m.distribution('sharedkit'); print(d.read_text('direct_url.json'))"
```

### 步骤 3 · 重建失回执台账并做三分支对账

从 JSONL 中取 `event=="issued"` 且无匹配 `event=="receipt"` 的意图（`load_pending_intents`），逐条对当前盘点结果对账：

| 复查观察 | 判定 | 处置 |
| --- | --- | --- |
| 目标环境已无该名称任何分发 | `old_instance_gone` | 旧实例确已消失；关闭该意图，不做任何卸载 |
| 同名同版本存在，但当前 `fp` 不同且匹配某条批准 | `replaced_by_approved` | 新实例合法存在；**作废旧卸载意图并保护当前实例** |
| 精确目标 `fp` 仍在 | `old_identity_residual` | 可确认的旧残留；进入身份限定重卸队列，执行后必须复查 |
| 同名但 `fp` 不同且不匹配批准 | `residual_other_identity` | 不明残留；冻结取证，走第 8 节重新批准 |
| 盘点环境与台账 `env_id/prefix` 不一致 | `env_target_mismatch` | 整体阻断，零卸载；回到步骤 1 |

演练结果（`output/recovery-report.md` 第 4 节）：INT-001→gone、INT-002→approved 新身份（APR-PB2026-003，`b3…`）、INT-003→精确残留（指纹 `64b8fc71…` 前后一致）。

### 步骤 4 · 生成身份闸门计划

```sh
PYTHONPATH=patch_recovery python -m patch_recovery.cli plan \
  --lock /path/to/project/Pipfile.lock \
  --python /srv/release/.venv/bin/python \
  --approvals approvals.prod.json \
  --journal interrupted-clean-journal.jsonl \
  --out recovery-plan.json
```

计划顺序固定为：① 失回执精确残留（按台账序号）；② 对**当前全量状态**重新扫描后仍确定不合规的对象（续跑中断后未发出的批次）。每个动作带目标 `fp` 与与 `pipenv clean` 同形的 argv：

```
/srv/release/.venv/bin/python <pipenv>/patched/pip/__pip-runner__.py uninstall <name> -y
```

自动动作只允许以下判定：`source_revoked_same_version`、`noncompliant_old_version`（来源已吊销）、`extraneous_unapproved`（来源已吊销）、`old_identity_residual`。以下一律不自动删：匹配批准的 `approved_current`、`BAD_PACKAGES` 的 `builtin_protected`、来源未注册/证据缺失/重复元数据/其他身份不明的 `hold_reapproval`。

### 步骤 5 · 执行前最后身份复核 + 执行

- 手工执行：对 `recovery-plan.json` 中每个动作，先重跑步骤 2 的单点身份核对，确认当前 `fp` 仍等于动作目标且判定仍为可移除，再执行其 argv；一次一个，记录回执。
- 工具执行（变更窗口内、有审计）：

```sh
PYTHONPATH=patch_recovery python -m patch_recovery.cli recover \
  --lock /path/to/project/Pipfile.lock \
  --python /srv/release/.venv/bin/python \
  --approvals approvals.prod.json \
  --journal interrupted-clean-journal.jsonl \
  --execute --confirm-i-understand
```

`recover` 默认 dry-run；`--execute` 使用 `SubprocessUninstaller` 跑真实 argv，且每个动作执行前重新盘点做指纹闸门（`execute_plan`）。演练中该闸门的验证：在计划生成后、执行前把 `sharedkit` 换成批准新身份，执行器对该动作记录 `skipped_absent`/`skipped_not_removable`，卸载调用列表不含 `sharedkit`（见 `test_execution_time_swap_guard_skips_replaced_identity`）。

> 不要用 `pipenv uninstall <name>` 完成本步骤：它会修改 Pipfile，且同样是名称级；基线清退锁内旧身份后，Pipfile.lock 才是批准事实源。

### 步骤 6 · 执行后复查与补丁缺口闭合

- 重新扫描目标环境：所有动作目标 `fp` 消失；所有受保护 `fp`（批准锚点、换源新实例、BAD_PACKAGES）不变。
- 对清除的旧版本按锁补齐批准版本：

```sh
cd /path/to/project && pipenv sync --dev
```

`pipenv sync` 只以 Pipfile.lock 为准安装（`pipenv/routines/sync.py:13-45`）。演练用记录式安装把 `vulncore 1.2.1`（APR-005）物化后，最终计划 `actions=[]`、`sync_requirements=[]`、无 hold，生产环境达到基线一致（报告 S1-BASELINE-CONFORMANT）。
- 若 `pipenv sync` 不可用（如 uv 建的无 pip 环境），用维护流程的批准安装通道按锁哈希安装，命令与来源必须来自批准注册表。

### 步骤 7 · 目标环境切换的专门流程

1. 任何恢复开始前显式声明目标 `env_id`；工具的盘点结果与台账都绑定 `EnvRef(env_id, prefix, python_executable)`。
2. 若复用了别的环境的 journal：计划出现 `env_target_mismatch` 阻断，`recover` 返回码 2 且不产生卸载。
3. 对新目标环境**不带旧 journal** 重新跑 `plan`/`recover`，按该环境当前状态独立判定；演练中暂存环境的动作 argv 全部以 `/srv/staging/.venv/bin/python` 开头，删除只发生在暂存树，生产树指纹复查不变（S3 全部 7 项检查）。

### 步骤 8 · 归档与放行

- 归档：`recovery-report.json/.md`、计划 JSON、所有 JSONL 台账、扫描输出、变更单与审批记录。
- 放行条件：演练/生产报告中所有场景检查通过；不存在未闭环的 `hold`/`block`；锁中每个名称在目标环境都有 `approved_current` 身份；`pipenv check`/基线审计无新增缺口。
- 仍有 `hold_reapproval` 项时，维护窗口可以结束“确定不合规部分”，但须把第 8 节条件转入批准流程，不得带疑放行。

## 6. 处置决策矩阵（速查）

| 当前状态（三依据对账后） | 判定 verdict | 决策 decision | 动作 |
| --- | --- | --- | --- |
| 名称+版本+来源+哈希匹配批准 | `approved_current` | `keep_approved` | 保留；`sync` 缺口检查 |
| `pip/setuptools/wheel/distribute/pkg-resources` | `builtin_protected` | `keep_builtin` | 保留（与 clean 的 BAD_PACKAGES 一致） |
| 锁内同版本，但来源在吊销清单/哈希不符 | `source_revoked_same_version` | `remove_noncompliant` | 身份限定卸载 → `sync` 复核 |
| 锁内旧版本且来源已吊销 | `noncompliant_old_version` | `remove_noncompliant` | 卸载旧身份 → `pipenv sync` 装批准版 |
| 不在任何锁 section 且来源已吊销 | `extraneous_unapproved` | `remove_noncompliant` | 身份限定卸载 |
| 失回执意图的精确旧指纹仍在 | `old_identity_residual` | `reuninstall_residual` | 执行前复核后重卸 + 复查 |
| 失回执后旧身份已不存在 | `old_instance_gone` | `close_gone` | 闭环，无动作 |
| 同名同版本当前为批准新身份 | `replaced_by_approved` | `protect_replaced` | 作废旧意图，保护新实例 |
| 同名但身份不明/来源未注册 | `residual_other_identity`/`unregistered_source` | `hold_reapproval` | 冻结取证，走重新批准 |
| 无 direct_url/INSTALLER 或元数据损坏 | `source_evidence_missing` | `hold_reapproval` | 补证或重建 venv 后 `sync` |
| 同名多个 dist-info/元数据实例 | `duplicate_identity` | `hold_reapproval` | 核对元数据来源，消除歧义 |
| 台账环境 ≠ 当前解释器 | `env_target_mismatch` | `block_env_mismatch` | 整体阻断，确认目标后重跑 |
| 版本落后但来源未吊销（可能是批准源旧版） | `unregistered_source` | `hold_reapproval` | 走升级/`sync` 审批，不用卸载器硬删 |

## 7. 需要重新批准 / 人工确认的条件

出现以下任一情况，工具不会自动卸载，必须由补丁基线委员会（或授权变更人）重新批准后才能继续：

1. **来源换绑**：同名同版本包的当前来源身份/制品哈希不在批准注册表（典型：另一进程从新镜像重装，但该来源尚未签发批准）。需要绑定 `approval_id + source_id + artifact + sha256` 并更新 `approvals`。
2. **不明残留**：失回执复查发现同名分发但指纹既不等于台账目标、也不匹配批准。
3. **证据缺失或元数据冲突**：读不到 `direct_url.json`/`INSTALLER`、`RECORD` 损坏、同名多个 `.dist-info`（真实环境中 editable egg-info 与 site-packages dist-info 并存即属此类，扫描会标注）。
4. **环境身份不可信**：解释器路径/prefix 与台账不符、`pyvenv.cfg` 缺失或被改动、无法确认 `sys.executable` 属于目标 venv。
5. **版本缺口但来源合法**：已装版本落后于锁批准版本，而来源本身在批准范围内——处置是升级对齐（`pipenv sync`/升级单），不是按“不合规来源”清除。
6. **批准绑定不完整**：Pipfile.lock 有条目但注册表缺少该名称的来源+哈希映射；锁只能证明版本与哈希，不能替代来源批准。
7. **卸载失败或复查未闭环**：卸载返回非零、记录器 `failed`，或重发后精确旧指纹仍在；需排查文件占用/权限/只读挂载。
8. **跨环境复用台账**：同一 journal 被带到另一个 venv/主机；必须为每个目标环境分别建立依据与计划。

重新批准后：更新批准表 → 重跑 `scan`/`plan`（旧 hold 项会转为 `approved_current` 或可移除判定）→ 按 SOP 步骤 5–6 执行与复查。

## 8. 演练如何验证题目要求

`run_drill.sh` 运行的 `patch_recovery.drill` 用固定清单在临时目录物化两个环境，并用记录型卸载器完整复现：

- **中断**（S1，13 项检查）：三条批次卸载发出、回执丢失（两种相位）；台账重建 3 个 pending；三分支判定与清单预言一致；恢复先处理精确残留 `vulncore` 再续扫 `orphanwidget`；复查旧对象消失、锚点不变、模拟 `sync` 后基线一致。
- **同名重装**（S2，4 项检查）：并发事件把 `sharedkit 2.0.0` 从吊销旧身份（`c3…`）替换为批准新身份（`b3…`）；INT-002 判 `replaced_by_approved` 并绑定 APR-003；恢复卸载调用中没有 `sharedkit`；新身份复查仍匹配批准。
- **目标环境切换**（S3，7 项检查）：生产台账用于暂存解释器 → 3 条 `env_target_mismatch`、计划阻断、卸载调用 0；显式切换后暂存计划为 `sharedkit`/`stageextra`，argv 全部限定暂存 python；暂存清理后只剩 `stagekeeper`；生产树指纹隔离不变。
- **三依据与预言**（S0，15 项检查）：锁解析、12 个夹具身份物化、12 项 T0 分类与 `manifest.oracles` 逐条一致。

pytest 额外覆盖：PEP 503 规范化与 `packaging` 一致性、夹具 dist-info 可被真实 `importlib.metadata.distributions(path=...)` 发现、执行时换源闸门、针对批准指纹的动作被执行器拒绝、失回执台账重建、对当前 `.venv` 的真实解释器扫描、CLI `scan`/`recover` dry-run 接线。

查看可读报告：`patch_recovery/output/recovery-report.md`（第 3 节逐项对照表含真实命令、安装身份、补丁缺口、判定与处置；第 5 节为记录的 argv 与状态；第 6 节为真实命令与仓库代码锚点）。

## 9. 在真实发布机上的落地建议

1. 把本目录随维护工具包发布；为每台发布机/每个基线版本维护 `approvals.prod.json`（从基线配置库签发，勿手改运行机）。
2. 维护流程把“记录型卸载器”替换/包装为真实卸载通道：生产执行使用 `cli recover --execute`（内部 `SubprocessUninstaller` 跑与 `pipenv clean` 同形 argv），或按 `plan` 输出的 argv 人工逐条执行并回填回执。
3. 中断恢复的标准触发语：保留 journal → `cli scan` 三依据 → `cli plan --journal` → 核对报告 → `cli recover`（dry-run）→ 变更窗口 `--execute` → `pipenv sync --dev` → 归档报告。
4. 定期演练：在隔离机或 CI 用 `./patch_recovery/run_drill.sh` 验证规程与工具；演练不触网、不碰真实环境。
5. 与上游 pipenv 的关系：本规程是 `pipenv clean`/`pipenv uninstall` 的**安全外层**；若未来 pipenv 原生支持按来源/哈希的身份感知清理，本工具的对账模型可直接作为其判定参考（关键调用边界见 `pipenv/routines/clean.py`、`pipenv/routines/uninstall.py`、`pipenv/environment.py`、`pipenv/project.py`）。

## 10. 安全边界

- 演练与测试只在 `$TMPDIR`/`tmp_path` 下的夹具树操作；记录型卸载器的删除严格限制在被扫描的 `site-packages` 内（路径 resolve 后校验）。
- `cli scan`/`plan` 只读；`cli recover` 默认 dry-run，真实执行需要显式 `--execute --confirm-i-understand`；环境阻断默认不可绕过（`--force` 仅用于已人工确认的特殊场景并会在输出中留痕）。
- 工具不发起任何网络请求；批准哈希比对为本地计算。
