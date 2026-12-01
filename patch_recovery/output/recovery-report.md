# 补丁基线中断清理 · 恢复核对报告

- 生成时间：2026-12-02T00:56:44+08:00
- 固定清单：`FIXTURE-PB-2026-12-58270`
- 补丁基线：`PB-2026-12`
- 工具：`patch_recovery`（身份优先的中断恢复核对）
- 演练总判定：**全部通过 ✅** （检查 39/39）

## 1. 演练场景结论

| 场景 | 结果 | 关键验证 |
| --- | --- | --- |
| S0 三依据建立与固定清单预言 | 通过 | ✓ Pipfile.lock 六个批准名称（default+develop）可解析；✓ 固定清单 12 个分发身份全部物化为可扫描 dist-info；✓ 固定清单预言 D-PROD-APPROVEDLIB → approved_current；✓ 固定清单预言 D-PROD-PATCHGUARD → approved_current；✓ 固定清单预言 D-PROD-DEVTOOL → approved_current；✓ 固定清单预言 D-PROD-STAGEKEEPER → approved_current；✓ 固定清单预言 D-PROD-SHAREDKIT-OLD → source_revoked_same_version；✓ 固定清单预言 D-PROD-VULNCORE-OLD → noncompliant_old_version；✓ 固定清单预言 D-PROD-LEGACYUTIL → extraneous_unapproved；✓ 固定清单预言 D-PROD-ORPHANWIDGET → extraneous_unapproved；✓ 固定清单预言 D-PROD-SETUPTOOLS → builtin_protected；✓ 固定清单预言 D-STAGING-SHAREDKIT-OLD → source_revoked_same_version；✓ 固定清单预言 D-STAGING-STAGEKEEPER → approved_current；✓ 固定清单预言 D-STAGING-STAGEEXTRA → extraneous_unapproved；✓ T0 全部 12 项分类与清单预言一致 |
| S1 中断、失回执与三分支恢复 | 通过 | ✓ 中断台账保留 3 条已发出无回执意图；✓ 故障脚本复现：INT-001/002 生效后失回执，INT-003 生效前失回执；✓ 失回执三分支 INT-001 → old_instance_gone；✓ 失回执三分支 INT-002 → replaced_by_approved；✓ 失回执三分支 INT-003 → old_identity_residual；✓ 恢复执行顺序与对象 = ['vulncore', 'orphanwidget']（先精确残留后全新扫描）；✓ 每条记录命令与 pipenv clean 同形：<python> <pip入口> uninstall <name> -y；✓ INT-001 旧实例复查确认已消失；✓ 中断后未发出的 orphanwidget 已在续跑中清除；✓ INT-003 精确旧残留重卸后消失；✓ 批准锚点与 BAD_PACKAGE(setuptools) 指纹全部未被触动；✓ 按 `pipenv sync --dev` 模拟补齐 vulncore==1.2.1 批准身份；✓ 最终生产环境：无动作、无同步缺口、全部锁条目为批准身份 |
| S2 同名同版本换来源保护闸门 | 通过 | ✓ 并发进程后：旧 sharedkit 指纹消失、批准新指纹 b3 就位（同名同版本不同身份）；✓ INT-002 新实例绑定批准 APR-PB2026-003，处置为保护；✓ 恢复卸载调用绝不触及批准/换来源同名包（含 sharedkit 新实例）；✓ 批准新 sharedkit 身份在恢复后原样存在且仍匹配批准 |
| S3 目标环境切换与隔离 | 通过 | ✓ 用生产台账在暂存解释器上恢复 → 三个意图全部 env_target_mismatch 且计划阻断；✓ 阻断时编排器不调用卸载器：错误目标环境卸载调用数为 0；✓ 显式切换到暂存环境后重新规划：['sharedkit', 'stageextra']；✓ 暂存环境身份限定卸载实际执行且顺序正确；✓ 暂存卸载 argv 全部使用暂存解释器路径，绝不指向生产 prefix；✓ 暂存环境最终只剩批准锚点 stagekeeper；✓ 暂存卸载只影响暂存树：生产批准 sharedkit/vulncore-1.2.1 指纹仍在 |

- 生产环境恢复实际发出的卸载（记录型卸载器）：`vulncore, orphanwidget`
- 生产环境受保护未卸载：`approvedlib, patchguard, devtool, sharedkit, setuptools`
- 暂存环境切换后卸载：`sharedkit, stageextra`
- 错误目标环境阻断时卸载调用数：`0`

## 2. 三条核对依据

### 2.1 Pipfile.lock 批准依据

- 锁文件：`/tmp/claude-501/pb-recovery-drill-80v0bpa4/project/Pipfile.lock`
- `_meta.sources`：`approved-internal` → `https://pypi.approved.internal/simple`
- 批准版本（按 section）：
  - `approvedlib` ['1.4.2'] （sections: default；锁哈希 aaaaaaaaaaaa…）
  - `devtool` ['3.0.0'] （sections: develop；锁哈希 444444444444…）
  - `patchguard` ['0.9.1'] （sections: default；锁哈希 222222222222…）
  - `sharedkit` ['2.0.0'] （sections: default；锁哈希 bbbbbbbbbbbb…）
  - `stagekeeper` ['1.2.0'] （sections: default；锁哈希 666666666666…）
  - `vulncore` ['1.2.1'] （sections: default；锁哈希 555555555555…）
- 来源批准注册表：6 条绑定（名称+版本+来源身份+制品哈希）
  - `APR-PB2026-001` `approvedlib==1.4.2` ← `index:https://pypi.approved.internal/simple` sha=`aaaaaaaaaaaa…`
  - `APR-PB2026-002` `patchguard==0.9.1` ← `index:https://pypi.approved.internal/simple` sha=`222222222222…`
  - `APR-PB2026-003` `sharedkit==2.0.0` ← `index:https://pypi.approved.internal/simple` sha=`bbbbbbbbbbbb…`
  - `APR-PB2026-004` `devtool==3.0.0` ← `index:https://pypi.approved.internal/simple` sha=`444444444444…`
  - `APR-PB2026-005` `vulncore==1.2.1` ← `index:https://pypi.approved.internal/simple` sha=`555555555555…`
  - `APR-PB2026-006` `stagekeeper==1.2.0` ← `index:https://pypi.approved.internal/simple` sha=`666666666666…`

### 2.2 当前解释器 / 目标环境依据

| 环境 | 角色 | 解释器 | prefix | Python | 分发数 |
| --- | --- | --- | --- | --- | --- |
| `release-prod` | 发布机生产虚拟环境（中断现场） | `/srv/release/.venv/bin/python` | `/srv/release/.venv` | 3.12.11 | 9 |
| `release-staging` | 发布机暂存虚拟环境（恢复时易误指向） | `/srv/staging/.venv/bin/python` | `/srv/staging/.venv` | 3.12.11 | 3 |

### 2.3 实际分发来源依据

每个分发实例读取 `.dist-info/direct_url.json`（PEP 610）、`INSTALLER`、`RECORD` 与 `METADATA`，生成安装身份指纹；无来源证据的实例不允许按名称处置。

## 3. 逐项核对：安装身份、补丁缺口与判定

| 对象（环境 / 规范化名） | 锁批准 | 当前安装身份（版本 @ 来源 / 哈希） | 判定 | 处置 | 补丁缺口与原因 |
| --- | --- | --- | --- | --- | --- |
| `release-prod` / `approvedlib` （T0-中断前） | 1.4.2 [default] | 1.4.2 @ `index:https://pypi.approved.internal/simple` sha=aaaaaaaaaaaa… | `approved_current` | `keep_approved` | 当前安装身份与批准 APR-PB2026-001 完全一致（规范化名称+精确版本+来源身份+制品哈希） |
| `release-prod` / `devtool` （T0-中断前） | 3.0.0 [develop] | 3.0.0 @ `index:https://pypi.approved.internal/simple` sha=444444444444… | `approved_current` | `keep_approved` | 当前安装身份与批准 APR-PB2026-004 完全一致（规范化名称+精确版本+来源身份+制品哈希） |
| `release-prod` / `legacyutil` （T0-中断前） | 不在锁中 | 3.1.0 @ `index:https://mirror-old-dist.example/simple` sha=d1d1d1d1d1d1… | `extraneous_unapproved` | `remove_noncompliant` | not-in-lock；source-revoked: index:https://mirror-old-dist.example/simple；不在 Pipfile.lock 中（多余分发）且来源已被补丁基线吊销，业务上确定不合规，可执行身份限定卸载 |
| `release-prod` / `orphanwidget` （T0-中断前） | 不在锁中 | 0.5.0 @ `index:https://mirror-old-dist.example/simple` sha=d2d2d2d2d2d2… | `extraneous_unapproved` | `remove_noncompliant` | not-in-lock；source-revoked: index:https://mirror-old-dist.example/simple；不在 Pipfile.lock 中（多余分发）且来源已被补丁基线吊销，业务上确定不合规，可执行身份限定卸载 |
| `release-prod` / `patchguard` （T0-中断前） | 0.9.1 [default] | 0.9.1 @ `index:https://pypi.approved.internal/simple` sha=222222222222… | `approved_current` | `keep_approved` | 当前安装身份与批准 APR-PB2026-002 完全一致（规范化名称+精确版本+来源身份+制品哈希） |
| `release-prod` / `setuptools` （T0-中断前） | 不在锁中 | 84.2.1 @ `来源未知` sha=- | `builtin_protected` | `keep_builtin` | pipenv clean 在名称差集阶段显式忽略 BAD_PACKAGES（pipenv/utils/dependencies.py: BAD_PACKAGES；pipenv/routines/clean.py:41-45） |
| `release-prod` / `sharedkit` （T0-中断前） | 2.0.0 [default] | 2.0.0 @ `index:https://mirror-old-dist.example/simple` sha=cccccccccccc… | `source_revoked_same_version` | `remove_noncompliant` | source-binding-gap: 版本 2.0.0 虽与锁一致，但当前来源身份/哈希不匹配任何批准绑定；同名同版本，但实际来源属于已吊销源（index:https://mirror-old-dist.example/simple）；制品哈希与 Pipfile.lock 批准哈希不同；这是与批准新构建不同的安装身份，仍确定不合规 |
| `release-prod` / `stagekeeper` （T0-中断前） | 1.2.0 [default] | 1.2.0 @ `index:https://pypi.approved.internal/simple` sha=666666666666… | `approved_current` | `keep_approved` | 当前安装身份与批准 APR-PB2026-006 完全一致（规范化名称+精确版本+来源身份+制品哈希） |
| `release-prod` / `vulncore` （T0-中断前） | 1.2.1 [default] | 1.2.0 @ `index:https://mirror-old-dist.example/simple` sha=5c5c5c5c5c5c… | `noncompliant_old_version` | `remove_noncompliant` | version-gap: observed 1.2.0 / approved ['1.2.1']；patch-gap: 当前版本不含锁批准补丁基线；版本 1.2.0 不在锁批准版本 ['1.2.1'] 内，且来源 index:https://mirror-old-dist.example/simple 已被补丁基线吊销 |
| `release-staging` / `sharedkit` （T0-中断前） | 2.0.0 [default] | 2.0.0 @ `index:https://mirror-old-dist.example/simple` sha=cccccccccccc… | `source_revoked_same_version` | `remove_noncompliant` | source-binding-gap: 版本 2.0.0 虽与锁一致，但当前来源身份/哈希不匹配任何批准绑定；同名同版本，但实际来源属于已吊销源（index:https://mirror-old-dist.example/simple）；制品哈希与 Pipfile.lock 批准哈希不同；这是与批准新构建不同的安装身份，仍确定不合规 |
| `release-staging` / `stageextra` （T0-中断前） | 不在锁中 | 0.1.0 @ `artifact:https://old-artifacts.example/wheels` sha=d3d3d3d3d3d3… | `extraneous_unapproved` | `remove_noncompliant` | not-in-lock；source-revoked: artifact:https://old-artifacts.example/wheels；不在 Pipfile.lock 中（多余分发）且来源已被补丁基线吊销，业务上确定不合规，可执行身份限定卸载 |
| `release-staging` / `stagekeeper` （T0-中断前） | 1.2.0 [default] | 1.2.0 @ `index:https://pypi.approved.internal/simple` sha=666666666666… | `approved_current` | `keep_approved` | 当前安装身份与批准 APR-PB2026-006 完全一致（规范化名称+精确版本+来源身份+制品哈希） |
| `release-prod` / `approvedlib` （T2-恢复并sync后） | 1.4.2 [default] | 1.4.2 @ `index:https://pypi.approved.internal/simple` sha=aaaaaaaaaaaa… | `approved_current` | `keep_approved` | 当前安装身份与批准 APR-PB2026-001 完全一致（规范化名称+精确版本+来源身份+制品哈希） |
| `release-prod` / `devtool` （T2-恢复并sync后） | 3.0.0 [develop] | 3.0.0 @ `index:https://pypi.approved.internal/simple` sha=444444444444… | `approved_current` | `keep_approved` | 当前安装身份与批准 APR-PB2026-004 完全一致（规范化名称+精确版本+来源身份+制品哈希） |
| `release-prod` / `patchguard` （T2-恢复并sync后） | 0.9.1 [default] | 0.9.1 @ `index:https://pypi.approved.internal/simple` sha=222222222222… | `approved_current` | `keep_approved` | 当前安装身份与批准 APR-PB2026-002 完全一致（规范化名称+精确版本+来源身份+制品哈希） |
| `release-prod` / `setuptools` （T2-恢复并sync后） | 不在锁中 | 84.2.1 @ `来源未知` sha=- | `builtin_protected` | `keep_builtin` | pipenv clean 在名称差集阶段显式忽略 BAD_PACKAGES（pipenv/utils/dependencies.py: BAD_PACKAGES；pipenv/routines/clean.py:41-45） |
| `release-prod` / `sharedkit` （T2-恢复并sync后） | 2.0.0 [default] | 2.0.0 @ `index:https://pypi.approved.internal/simple` sha=bbbbbbbbbbbb… | `approved_current` | `keep_approved` | 当前安装身份与批准 APR-PB2026-003 完全一致（规范化名称+精确版本+来源身份+制品哈希） |
| `release-prod` / `stagekeeper` （T2-恢复并sync后） | 1.2.0 [default] | 1.2.0 @ `index:https://pypi.approved.internal/simple` sha=666666666666… | `approved_current` | `keep_approved` | 当前安装身份与批准 APR-PB2026-006 完全一致（规范化名称+精确版本+来源身份+制品哈希） |
| `release-prod` / `vulncore` （T2-恢复并sync后） | 1.2.1 [default] | 1.2.1 @ `index:https://pypi.approved.internal/simple` sha=555555555555… | `approved_current` | `keep_approved` | 当前安装身份与批准 APR-PB2026-005 完全一致（规范化名称+精确版本+来源身份+制品哈希） |

## 4. 失回执卸载的三分支判定

| 台账意图 | 目标身份指纹 | 复查结果 | 判定 | 处置 | 依据 |
| --- | --- | --- | --- | --- | --- |
| `INT-001` `legacyutil` | `c4b5c993b9baeb5d` | 当前 `-` | `old_instance_gone` | `close_gone` | 复查目标环境中已无 legacyutil 任何分发：旧实例确已消失，失回执仅为回执丢失，处置闭环 |
| `INT-002` `sharedkit` | `c45aac6481ab5e88` | 当前 `eed589fd293a6b28` / 批准 APR-PB2026-003 | `replaced_by_approved` | `protect_replaced` | 同名 sharedkit==2.0.0 当前实例身份匹配批准 APR-PB2026-003（来源 index:https://pypi.approved.internal/simple，哈希 bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb）；旧实例已被另一进程从已批准来源原位替换，旧卸载意图必须作废，禁止再按名称卸载 |
| `INT-003` `vulncore` | `64b8fc712d753a3f` | 当前 `64b8fc712d753a3f` | `old_identity_residual` | `reuninstall_residual` | 精确身份指纹仍在：旧实例未被卸载（或卸载未生效），属于仍有不明残留中的‘可确认旧残留’，可按身份重新发出卸载并复查 |

分支口径：`old_instance_gone`=旧实例确已消失（闭环）；`replaced_by_approved`=同名同版本新实例来自批准来源（保护，禁止再卸）；`old_identity_residual`=精确旧身份仍在（可身份限定重卸并复查）；`residual_other_identity`/`env_target_mismatch`=不明残留或环境错配（冻结/阻断）。

## 5. 记录型卸载器的真实命令对照与执行记录

| 动作 | 类型 | 对象 / 指纹 | 真实 argv（与 pipenv clean 同形） | 记录状态 |
| --- | --- | --- | --- | --- |
| `ACT-RESIDUAL-001-INT-003` | reuninstall_residual | `vulncore` `64b8fc712d753a3f` | `/srv/release/.venv/bin/python /Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58270/workspace/pipenv/patched/pip/__pip-runner__.py uninstall vulncore -y` | `executed` |
| `ACT-SWEEP-001-orphanwidget` | remove_noncompliant | `orphanwidget` `94a401be894cd3b1` | `/srv/release/.venv/bin/python /Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58270/workspace/pipenv/patched/pip/__pip-runner__.py uninstall orphanwidget -y` | `executed` |
| `ACT-SWEEP-001-sharedkit` | remove_noncompliant | `sharedkit` `c45aac6481ab5e88` | `/srv/staging/.venv/bin/python /Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58270/workspace/pipenv/patched/pip/__pip-runner__.py uninstall sharedkit -y` | `executed` |
| `ACT-SWEEP-002-stageextra` | remove_noncompliant | `stageextra` `e651557f26c36516` | `/srv/staging/.venv/bin/python /Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58270/workspace/pipenv/patched/pip/__pip-runner__.py uninstall stageextra -y` | `executed` |

## 6. 真实命令与仓库调用边界对照

| 核对/处置目的 | 真实命令或入口 | 代码依据 |
| --- | --- | --- |
| 建立锁批准依据：查看 Pipfile.lock 中各 section 的批准版本与哈希 | `python -m json.tool Pipfile.lock   # 工具内由 load_lock_basis 直接解析` | pipenv/routines/clean.py:49-54（锁内全部 section 的包名集合） |
| 预演名称级清理（只打印将卸载的名称，不执行） | `pipenv clean --dry-run` | pipenv/routines/clean.py:60-62（dry_run 分支只输出名称） |
| 确认当前目标解释器/虚拟环境，防止切换环境后误用旧台账 | `pipenv --venv && pipenv --python /srv/release/.venv/bin/python` | pipenv/cli/command.py:cmd_clean；pipenv/utils/shell.py:project_python |
| 盘点当前解释器实际分发（名称/版本/路径） | `<venv>/bin/python -c "import importlib.metadata as m; print([(d.metadata['Name'], d.version) for d in m.distributions()])"` | pipenv/environment.py:488-544（importlib.metadata.distributions(path=[libdir])） |
| 核对实际分发来源身份（PEP 610 direct_url / INSTALLER / RECORD） | `<venv>/bin/python -c "import importlib.metadata as m; print(m.distribution('sharedkit').read_text('direct_url.json'))"` | pipenv/environment.py:4（importlib.metadata）；PEP 610 direct_url.json |
| 中断清理发出的真实卸载命令（pipenv clean 内部逐包执行的同形 argv） | `<venv>/bin/python <pipenv>/patched/pip/__pip-runner__.py uninstall <name> -y` | pipenv/routines/clean.py:69-81（cmd=[project_python, get_runnable_pip(), 'uninstall', name, '-y']） |
| 单包卸载入口（注意：会同时编辑 Pipfile，基线清退锁内包时不要用它） | `pipenv uninstall <name>` | pipenv/routines/uninstall.py:31-57（_uninstall_from_environment） |
| 清除旧实例后按锁补齐批准版本、闭合补丁缺口 | `pipenv sync --dev` | pipenv/routines/sync.py:13-45（只以 Pipfile.lock 为准安装） |
| 对真实发布环境运行身份核对扫描（本交付工具） | `PYTHONPATH=patch_recovery python -m patch_recovery.cli scan --lock Pipfile.lock --python <venv>/bin/python --approvals patch_recovery/manifest.json` | patch_recovery/patch_recovery/inventory.py + reconcile.py |

## 7. 安全恢复规程（本次演练验证的顺序）

1. 冻结现场：保留中断时的 shell 历史、pipenv/pip 日志和记录型卸载器 JSONL 台账，不再直接重跑 `pipenv clean`。
2. 确认目标：用 `pipenv --venv`、`pipenv --python` 与 pyvenv.cfg 核对当前解释器就是台账目标环境；不一致先切换，禁止跨环境沿用台账。
3. 建立三依据：解析 Pipfile.lock 批准版本与哈希；用 importlib.metadata 盘点目标解释器；逐个读取 direct_url.json/INSTALLER/RECORD 形成安装身份指纹。
4. 重建失回执台账：从 JSONL 中找出 `issued` 无 `receipt` 的意图，逐条用当前状态对账，归入旧实例消失 / 新批准实例存在 / 精确旧残留 / 其他不明残留 / 环境错配。
5. 生成身份闸门计划：只把‘来源已吊销或不在锁中且证据完整’以及‘精确旧指纹仍在’的对象列为动作；匹配批准的当前实例一律保护；证据不足或来源未注册转重新批准。
6. 执行前最后复核：每个动作执行前按目标指纹重新扫描，若身份已被并发进程替换为批准实例则跳过；argv 固定为与 `pipenv clean` 同形的 `python <pip-runner> uninstall <name> -y`。
7. 执行后复查：重新盘点确认目标指纹消失、受保护实例指纹不变；对清除的旧版本按 `pipenv sync --dev` 补齐锁批准版本，闭合补丁缺口。
8. 归档与放行：输出 JSON/Markdown 逐项报告与检查结果；所有 hold/block 项按重新批准条件流转，全部检查通过且基线一致后结束维护窗口。

## 8. 必须重新批准 / 人工确认的条件

| 触发条件 | 系统判定 | 恢复动作 |
| --- | --- | --- |
| 同名同版本但当前来源身份/制品哈希不匹配任何批准绑定（换过来源的包） | `replaced_by_approved / unregistered_source` | 作废针对旧身份的卸载意图；若当前实例匹配批准则保护保留，否则冻结取证并提交基线委员会绑定新 approval_id 后再恢复
| 失回执复查发现同名分发但指纹与台账目标不同，且不匹配批准 | `residual_other_identity` | 标记为不明残留，禁止按名称重放；比对 direct_url/RECORD/安装日志后决定清除或补批准
| 缺少 direct_url.json / INSTALLER，或 METADATA、RECORD 损坏、同名多个 dist-info | `source_evidence_missing / duplicate_identity` | 在目标环境补齐来源证据（pip 事务日志、制品仓哈希记录）；无法补证时重建该虚拟环境并 `pipenv sync --dev`
| 台账记录的目标环境/prefix 与当前解释器不一致（shell 切换、PIPENV_PYTHON 变更） | `env_target_mismatch` | 编排器整体阻断且零卸载；用 `pipenv --venv` 确认后以显式 `--python`/目标 env 重新运行
| 锁版本与已装版本不一致，但来源不在吊销清单（可能是批准源上的旧版） | `unregistered_source / noncompliant_old_version(非吊销源)` | 不使用卸载器直接删；走 `pipenv sync --dev` 或升级审批把版本对齐到锁批准版本
| Pipfile.lock 有条目但批准注册表缺少该名称的来源+哈希绑定 | `approval-binding-missing` | 锁只证明版本与哈希；需维护流程补充来源批准映射后，工具才把该身份判为 approved_current
| 卸载返回非零、记录器出现 failed，或复查后精确旧指纹仍在 | `old_identity_residual / uninstall-failed` | 保留 journal 与现场，按 clean 的逐包继续策略处理其余确定项；失败项修正权限/占用后单独重发并复查
| 拟执行 argv 的解释器路径不是已确认的目标 venv（路径不存在或指向其他环境） | `env_target_mismatch` | 停止执行，核对 `sys.executable`/pyvenv.cfg 与台账 target，修正后重跑演练或生产恢复

---
本报告由 `patch_recovery` 工具基于固定清单与记录型卸载器演练生成；所有夹具分发均位于临时本地树，未访问网络、未触碰真实发布环境。
