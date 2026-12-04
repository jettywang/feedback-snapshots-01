# 兼容标签迁移 · 本机重放核对报告

> 本报告由 `migration_check/replay.py run` 依据 `migration_check/data/` 下的两版清单、两版目标目录和补丁台账确定性生成；选包评分来自仓库内 `dep_logic.tags.EnvSpec.wheel_compatibility` 的真实计算，不是手写结论。

- 发行版本（合成）：`kestrel_runtime` 2.4.1
- 标签引擎：`dep_logic`（`/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/58433/workspace-002/src/dep_logic/__init__.py`），Python 3.12.11，packaging 26.4
- 重放命令：`.venv/bin/python migration_check/replay.py run`（退出码 0 表示全部核对断言通过）
- 配套机器产物：`replay-matrix.json`（全量候选/排除/评分）、`selection-matrix.csv`（采用矩阵）、`candidate-ranking.csv`（候选排序）、`rollback-result.json`、`ROLLBACK_FOR_ONCALL.md`

## 1. 结论速览

| 目标 | 目录变化类别 | 切换前采用 | 并行期采用 | 提交后采用 | 补丁覆盖延续判断 |
| --- | --- | --- | --- | --- | --- |
| T1-linux-x64-cp312-label | display-name-only | `ART-KR241-CP312-ML217`<br>`cp312-cp312-manylinux_2_17_x86_64`<br>补丁覆盖 | `ART-KR241-CP312-ML217`<br>`cp312-cp312-manylinux_2_17_x86_64`<br>补丁覆盖 | `ART-KR241-CP312-ML217`<br>`cp312-cp312-manylinux_2_17_x86_64`<br>补丁覆盖 | 延续：同一已补丁构建件 |
| T2-linux-x64-cp312-glibc228 | platform-baseline-bump | `ART-KR241-CP312-ML217`<br>`cp312-cp312-manylinux_2_17_x86_64`<br>补丁覆盖 | `ART-KR241-CP312-ML217`<br>`cp312-cp312-manylinux_2_17_x86_64`<br>补丁覆盖 | `ART-KR241-CP312-ML228-NEW`<br>`cp312-cp312-manylinux_2_28_x86_64`<br>无补丁登记 | 不延续：换成未核对新件 |
| T3-linux-x64-cp310-legacyabi | unchanged-legacy | `ART-KR241-CP310-OLDABI`<br>`cp310-cp310-manylinux_2_17_x86_64`<br>无补丁登记 | `ART-KR241-CP310-OLDABI`<br>`cp310-cp310-manylinux_2_17_x86_64`<br>无补丁登记 | `ART-KR241-CP310-OLDABI`<br>`cp310-cp310-manylinux_2_17_x86_64`<br>无补丁登记 | 未变：本就无补丁登记 |
| T4-linux-x64-cp311-abi-scope | abi-scope-narrow | `ART-KR241-CP311-ML217`<br>`cp311-cp311-manylinux_2_17_x86_64`<br>补丁覆盖 | `ART-KR241-CP311-ML217`<br>`cp311-cp311-manylinux_2_17_x86_64`<br>补丁覆盖 | `ART-KR241-CP311-ML217`<br>`cp311-cp311-manylinux_2_17_x86_64`<br>补丁覆盖 | 延续：同一已补丁构建件 |
| T5-macos-arm64-cp312 | unchanged | `ART-KR241-CP312-MACOS-ARM64`<br>`cp312-cp312-macosx_14_0_arm64`<br>补丁覆盖 | `ART-KR241-CP312-MACOS-ARM64`<br>`cp312-cp312-macosx_14_0_arm64`<br>补丁覆盖 | `ART-KR241-CP312-MACOS-ARM64`<br>`cp312-cp312-macosx_14_0_arm64`<br>补丁覆盖 | 延续：同一已补丁构建件 |
| T6-windows-amd64-cp312 | unchanged | `ART-KR241-CP312-WINAMD64`<br>`cp312-cp312-win_amd64`<br>补丁覆盖 | `ART-KR241-CP312-WINAMD64`<br>`cp312-cp312-win_amd64`<br>补丁覆盖 | `ART-KR241-CP312-WINAMD64`<br>`cp312-cp312-win_amd64`<br>补丁覆盖 | 延续：同一已补丁构建件 |

四个规定情节全部由断言 C02–C05、C07 锁定，结果见第 9 节。关键事实：

- **仅改显示名**：`T1-linux-x64-cp312-label` 的目标 spec 在两版目录中逐字段相同，显示名从 `manylinux2014 兼容基线（旧文案）` 改为 `manylinux_2_17 基线（PEP 600 规范文案）`；切换前、并行期、提交后、回退四次计算都采用同一文件 `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_17_x86_64.whl`（`ART-KR241-CP312-ML217`）。
- **改用更高优先级但未经核对的 wheel**：`T2-linux-x64-cp312-glibc228` 基线从 `manylinux_2_17_x86_64` 抬到 `manylinux_2_28_x86_64` 后，新件 `ART-KR241-CP312-ML228-NEW` 以评分 `(3,12,2,29)`（平台标签位于兼容序列第 1/29 位）压过原补丁件 `ART-KR241-CP312-ML217` 的 `(3,12,2,18)`（第 12/29 位）；该新件不在补丁台账，覆盖不延续。并行期旧目录下它因平台标签不在 2.17 序列而被排除，T2 仍采用原补丁件。
- **旧 ABI 退出另一个目标**：`T4-linux-x64-cp311-abi-scope` 的 `requires_python` 从 `>=3.10,<3.12` 收窄为 `==3.11.*` 后，旧 ABI 件 `ART-KR241-CP310-OLDABI`（`cp310-cp310-manylinux_2_17_x86_64`）与目标区间交集为空，退出 T4 支持范围；T4 实际采用始终是 `ART-KR241-CP311-ML217`。
- **回退后仍未覆盖的目标**：`T3-linux-x64-cp310-legacyabi` 在所有阶段（含旧清单回退）都采用旧 ABI 件 `ART-KR241-CP310-OLDABI`，而补丁台账只登记了 cp311/cp312-linux、macOS arm64、Windows 四个构建件；回退不会自动给 T3 恢复补丁覆盖，必须人工复核。

## 2. 两版小清单与独立发行件标识

每份清单条目同时持有独立发行件标识 `artifact_id`（台账与报告的追溯键）和合成普通 wheel 文件名（标签解析与实际采用文件）。`fingerprint` 为 `sha256(artifact_id|filename)` 的确定性指纹。

| artifact_id | 文件名（合成） | 类型 | 构建端 | 清单 v1 | 清单 v2 | 补丁台账 |
| --- | --- | --- | --- | --- | --- | --- |
| ART-KR241-CP310-OLDABI | `kestrel_runtime-2.4.1-cp310-cp310-manylinux_2_17_x86_64.whl` | old-abi | old-builder | 是 | 是 | 未登记 |
| ART-KR241-CP311-ML217 | `kestrel_runtime-2.4.1-cp311-cp311-manylinux_2_17_x86_64.whl` | implementation-abi | old-builder | 是 | 是 | KR-PATCH-241-01 |
| ART-KR241-CP312-ML217 | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_17_x86_64.whl` | implementation-abi | old-builder | 是 | 是 | KR-PATCH-241-01 |
| ART-KR241-PY3-ML217 | `kestrel_runtime-2.4.1-py3-none-manylinux_2_17_x86_64.whl` | generic-platform | old-builder | 是 | 是 | 未登记 |
| ART-KR241-PY3-ANY | `kestrel_runtime-2.4.1-py3-none-any.whl` | universal | old-builder | 是 | 是 | 未登记 |
| ART-KR241-CP312-MACOS-ARM64 | `kestrel_runtime-2.4.1-cp312-cp312-macosx_14_0_arm64.whl` | implementation-abi | old-builder | 是 | 是 | KR-PATCH-241-01 |
| ART-KR241-CP312-WINAMD64 | `kestrel_runtime-2.4.1-cp312-cp312-win_amd64.whl` | implementation-abi | old-builder | 是 | 是 | KR-PATCH-241-01 |
| ART-KR241-CP312-ML228-NEW | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_28_x86_64.whl` | new-target | new-builder | — | 是 | 未登记 |
| ART-KR241-CP313-ML228-NEW | `kestrel_runtime-2.4.1-cp313-cp313-manylinux_2_28_x86_64.whl` | new-target | new-builder | — | 是 | 未登记 |

## 3. 两版目标标签目录差异

| 目标 | 变化类别 | 旧显示名 | 新显示名 | spec | 新 spec 摘要 |
| --- | --- | --- | --- | --- | --- |
| T1-linux-x64-cp312-label | display-name-only | Linux x86_64 / CPython 3.12 · manylinux2014 兼容基线（旧文案） | Linux x86_64 / CPython 3.12 · manylinux_2_17 基线（PEP 600 规范文案） | 不变 | spec 逐字段相同 |
| T2-linux-x64-cp312-glibc228 | platform-baseline-bump | Linux x86_64 / CPython 3.12 · glibc 2.17 基线 | Linux x86_64 / CPython 3.12 · glibc 2.28 基线（新目标标签） | 变化 | requires_python===3.12.*；platform=manylinux_2_28_x86_64；implementation=cpython；gil_disabled=False |
| T3-linux-x64-cp310-legacyabi | unchanged-legacy | Linux x86_64 / CPython 3.10 · 旧 ABI 通道 | Linux x86_64 / CPython 3.10 · 旧 ABI 通道 | 不变 | spec 逐字段相同 |
| T4-linux-x64-cp311-abi-scope | abi-scope-narrow | Linux x86_64 / CPython 3.10–3.11 宽限范围（含旧 ABI） | Linux x86_64 / CPython 3.11 · 标准 ABI 范围 | 变化 | requires_python===3.11.*；platform=manylinux_2_17_x86_64；implementation=cpython；gil_disabled=False |
| T5-macos-arm64-cp312 | unchanged | macOS arm64 / CPython 3.12 · macosx_14_0 | macOS arm64 / CPython 3.12 · macosx_14_0 | 不变 | spec 逐字段相同 |
| T6-windows-amd64-cp312 | unchanged | Windows x86_64 / CPython 3.12 · win_amd64 | Windows x86_64 / CPython 3.12 · win_amd64 | 不变 | spec 逐字段相同 |

## 4. 三阶段实际采用候选与标签依据

下表每个目标-阶段只列**实际采用（rank=1）**的候选；完整排序见第 5 节与 `candidate-ranking.csv`。评分四元组为 dep-logic 的 `(python_major, python_minor, abi_kind, platform_score)`，越大越优先；`abi_kind` 2=实现专属 ABI、1=abi3、0=py/none 通用。

| 阶段 | 目标 | 实际采用文件 | 发行件标识 | dep-logic 评分 | 标签依据（命中标签/优先级） | 补丁覆盖 |
| --- | --- | --- | --- | --- | --- | --- |
| 切换前 | T1-linux-x64-cp312-label | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_17_x86_64.whl` | `ART-KR241-CP312-ML217` | (3,12,2,18) | cp312/cp312 → py3.12·实现专属 ABI（cp/pp/pt）；平台 manylinux_2_17_x86_64 第 1/18 位（分 18） | patched（KR-PATCH-241-01） |
| 切换前 | T2-linux-x64-cp312-glibc228 | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_17_x86_64.whl` | `ART-KR241-CP312-ML217` | (3,12,2,18) | cp312/cp312 → py3.12·实现专属 ABI（cp/pp/pt）；平台 manylinux_2_17_x86_64 第 1/18 位（分 18） | patched（KR-PATCH-241-01） |
| 切换前 | T3-linux-x64-cp310-legacyabi | `kestrel_runtime-2.4.1-cp310-cp310-manylinux_2_17_x86_64.whl` | `ART-KR241-CP310-OLDABI` | (3,10,2,18) | cp310/cp310 → py3.10·实现专属 ABI（cp/pp/pt）；平台 manylinux_2_17_x86_64 第 1/18 位（分 18） | unpatched |
| 切换前 | T4-linux-x64-cp311-abi-scope | `kestrel_runtime-2.4.1-cp311-cp311-manylinux_2_17_x86_64.whl` | `ART-KR241-CP311-ML217` | (3,11,2,18) | cp311/cp311 → py3.11·实现专属 ABI（cp/pp/pt）；平台 manylinux_2_17_x86_64 第 1/18 位（分 18） | patched（KR-PATCH-241-01） |
| 切换前 | T5-macos-arm64-cp312 | `kestrel_runtime-2.4.1-cp312-cp312-macosx_14_0_arm64.whl` | `ART-KR241-CP312-MACOS-ARM64` | (3,12,2,22) | cp312/cp312 → py3.12·实现专属 ABI（cp/pp/pt）；平台 macosx_14_0_arm64 第 1/22 位（分 22） | patched（KR-PATCH-241-01） |
| 切换前 | T6-windows-amd64-cp312 | `kestrel_runtime-2.4.1-cp312-cp312-win_amd64.whl` | `ART-KR241-CP312-WINAMD64` | (3,12,2,2) | cp312/cp312 → py3.12·实现专属 ABI（cp/pp/pt）；平台 win_amd64 第 1/2 位（分 2） | patched（KR-PATCH-241-01） |
| 并行期 | T1-linux-x64-cp312-label | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_17_x86_64.whl` | `ART-KR241-CP312-ML217` | (3,12,2,18) | cp312/cp312 → py3.12·实现专属 ABI（cp/pp/pt）；平台 manylinux_2_17_x86_64 第 1/18 位（分 18） | patched（KR-PATCH-241-01） |
| 并行期 | T2-linux-x64-cp312-glibc228 | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_17_x86_64.whl` | `ART-KR241-CP312-ML217` | (3,12,2,18) | cp312/cp312 → py3.12·实现专属 ABI（cp/pp/pt）；平台 manylinux_2_17_x86_64 第 1/18 位（分 18） | patched（KR-PATCH-241-01） |
| 并行期 | T3-linux-x64-cp310-legacyabi | `kestrel_runtime-2.4.1-cp310-cp310-manylinux_2_17_x86_64.whl` | `ART-KR241-CP310-OLDABI` | (3,10,2,18) | cp310/cp310 → py3.10·实现专属 ABI（cp/pp/pt）；平台 manylinux_2_17_x86_64 第 1/18 位（分 18） | unpatched |
| 并行期 | T4-linux-x64-cp311-abi-scope | `kestrel_runtime-2.4.1-cp311-cp311-manylinux_2_17_x86_64.whl` | `ART-KR241-CP311-ML217` | (3,11,2,18) | cp311/cp311 → py3.11·实现专属 ABI（cp/pp/pt）；平台 manylinux_2_17_x86_64 第 1/18 位（分 18） | patched（KR-PATCH-241-01） |
| 并行期 | T5-macos-arm64-cp312 | `kestrel_runtime-2.4.1-cp312-cp312-macosx_14_0_arm64.whl` | `ART-KR241-CP312-MACOS-ARM64` | (3,12,2,22) | cp312/cp312 → py3.12·实现专属 ABI（cp/pp/pt）；平台 macosx_14_0_arm64 第 1/22 位（分 22） | patched（KR-PATCH-241-01） |
| 并行期 | T6-windows-amd64-cp312 | `kestrel_runtime-2.4.1-cp312-cp312-win_amd64.whl` | `ART-KR241-CP312-WINAMD64` | (3,12,2,2) | cp312/cp312 → py3.12·实现专属 ABI（cp/pp/pt）；平台 win_amd64 第 1/2 位（分 2） | patched（KR-PATCH-241-01） |
| 提交之后 | T1-linux-x64-cp312-label | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_17_x86_64.whl` | `ART-KR241-CP312-ML217` | (3,12,2,18) | cp312/cp312 → py3.12·实现专属 ABI（cp/pp/pt）；平台 manylinux_2_17_x86_64 第 1/18 位（分 18） | patched（KR-PATCH-241-01） |
| 提交之后 | T2-linux-x64-cp312-glibc228 | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_28_x86_64.whl` | `ART-KR241-CP312-ML228-NEW` | (3,12,2,29) | cp312/cp312 → py3.12·实现专属 ABI（cp/pp/pt）；平台 manylinux_2_28_x86_64 第 1/29 位（分 29） | unpatched |
| 提交之后 | T3-linux-x64-cp310-legacyabi | `kestrel_runtime-2.4.1-cp310-cp310-manylinux_2_17_x86_64.whl` | `ART-KR241-CP310-OLDABI` | (3,10,2,18) | cp310/cp310 → py3.10·实现专属 ABI（cp/pp/pt）；平台 manylinux_2_17_x86_64 第 1/18 位（分 18） | unpatched |
| 提交之后 | T4-linux-x64-cp311-abi-scope | `kestrel_runtime-2.4.1-cp311-cp311-manylinux_2_17_x86_64.whl` | `ART-KR241-CP311-ML217` | (3,11,2,18) | cp311/cp311 → py3.11·实现专属 ABI（cp/pp/pt）；平台 manylinux_2_17_x86_64 第 1/18 位（分 18） | patched（KR-PATCH-241-01） |
| 提交之后 | T5-macos-arm64-cp312 | `kestrel_runtime-2.4.1-cp312-cp312-macosx_14_0_arm64.whl` | `ART-KR241-CP312-MACOS-ARM64` | (3,12,2,22) | cp312/cp312 → py3.12·实现专属 ABI（cp/pp/pt）；平台 macosx_14_0_arm64 第 1/22 位（分 22） | patched（KR-PATCH-241-01） |
| 提交之后 | T6-windows-amd64-cp312 | `kestrel_runtime-2.4.1-cp312-cp312-win_amd64.whl` | `ART-KR241-CP312-WINAMD64` | (3,12,2,2) | cp312/cp312 → py3.12·实现专属 ABI（cp/pp/pt）；平台 win_amd64 第 1/2 位（分 2） | patched（KR-PATCH-241-01） |

## 5. 各阶段完整候选排序（每个目标还能使用哪个发行件）

### 5.1 切换前（`targets-v1-old.json` + `manifest-v1-old.json`）

| 目标 | rank | artifact_id | 文件名 | 评分 | 标签依据 | 补丁 |
| --- | --- | --- | --- | --- | --- | --- |
| T1-linux-x64-cp312-label | 1 | `ART-KR241-CP312-ML217` | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_17_x86_64.whl` | (3,12,2,18) | cp312/cp312 → py3.12·实现专属 ABI（cp/pp/pt）；平台 manylinux_2_17_x86_64 第 1/18 位（分 18） | patched |
| T1-linux-x64-cp312-label | 2 | `ART-KR241-PY3-ML217` | `kestrel_runtime-2.4.1-py3-none-manylinux_2_17_x86_64.whl` | (3,0,0,18) | py3/none → py3.0·py 标签/none ABI（通用）；平台 manylinux_2_17_x86_64 第 1/18 位（分 18） | unpatched |
| T1-linux-x64-cp312-label | 3 | `ART-KR241-PY3-ANY` | `kestrel_runtime-2.4.1-py3-none-any.whl` | (3,0,0,1) | py3/none → py3.0·py 标签/none ABI（通用）；平台 any 第 18/18 位（分 1） | unpatched |
| T2-linux-x64-cp312-glibc228 | 1 | `ART-KR241-CP312-ML217` | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_17_x86_64.whl` | (3,12,2,18) | cp312/cp312 → py3.12·实现专属 ABI（cp/pp/pt）；平台 manylinux_2_17_x86_64 第 1/18 位（分 18） | patched |
| T2-linux-x64-cp312-glibc228 | 2 | `ART-KR241-PY3-ML217` | `kestrel_runtime-2.4.1-py3-none-manylinux_2_17_x86_64.whl` | (3,0,0,18) | py3/none → py3.0·py 标签/none ABI（通用）；平台 manylinux_2_17_x86_64 第 1/18 位（分 18） | unpatched |
| T2-linux-x64-cp312-glibc228 | 3 | `ART-KR241-PY3-ANY` | `kestrel_runtime-2.4.1-py3-none-any.whl` | (3,0,0,1) | py3/none → py3.0·py 标签/none ABI（通用）；平台 any 第 18/18 位（分 1） | unpatched |
| T3-linux-x64-cp310-legacyabi | 1 | `ART-KR241-CP310-OLDABI` | `kestrel_runtime-2.4.1-cp310-cp310-manylinux_2_17_x86_64.whl` | (3,10,2,18) | cp310/cp310 → py3.10·实现专属 ABI（cp/pp/pt）；平台 manylinux_2_17_x86_64 第 1/18 位（分 18） | unpatched |
| T3-linux-x64-cp310-legacyabi | 2 | `ART-KR241-PY3-ML217` | `kestrel_runtime-2.4.1-py3-none-manylinux_2_17_x86_64.whl` | (3,0,0,18) | py3/none → py3.0·py 标签/none ABI（通用）；平台 manylinux_2_17_x86_64 第 1/18 位（分 18） | unpatched |
| T3-linux-x64-cp310-legacyabi | 3 | `ART-KR241-PY3-ANY` | `kestrel_runtime-2.4.1-py3-none-any.whl` | (3,0,0,1) | py3/none → py3.0·py 标签/none ABI（通用）；平台 any 第 18/18 位（分 1） | unpatched |
| T4-linux-x64-cp311-abi-scope | 1 | `ART-KR241-CP311-ML217` | `kestrel_runtime-2.4.1-cp311-cp311-manylinux_2_17_x86_64.whl` | (3,11,2,18) | cp311/cp311 → py3.11·实现专属 ABI（cp/pp/pt）；平台 manylinux_2_17_x86_64 第 1/18 位（分 18） | patched |
| T4-linux-x64-cp311-abi-scope | 2 | `ART-KR241-CP310-OLDABI` | `kestrel_runtime-2.4.1-cp310-cp310-manylinux_2_17_x86_64.whl` | (3,10,2,18) | cp310/cp310 → py3.10·实现专属 ABI（cp/pp/pt）；平台 manylinux_2_17_x86_64 第 1/18 位（分 18） | unpatched |
| T4-linux-x64-cp311-abi-scope | 3 | `ART-KR241-PY3-ML217` | `kestrel_runtime-2.4.1-py3-none-manylinux_2_17_x86_64.whl` | (3,0,0,18) | py3/none → py3.0·py 标签/none ABI（通用）；平台 manylinux_2_17_x86_64 第 1/18 位（分 18） | unpatched |
| T4-linux-x64-cp311-abi-scope | 4 | `ART-KR241-PY3-ANY` | `kestrel_runtime-2.4.1-py3-none-any.whl` | (3,0,0,1) | py3/none → py3.0·py 标签/none ABI（通用）；平台 any 第 18/18 位（分 1） | unpatched |
| T5-macos-arm64-cp312 | 1 | `ART-KR241-CP312-MACOS-ARM64` | `kestrel_runtime-2.4.1-cp312-cp312-macosx_14_0_arm64.whl` | (3,12,2,22) | cp312/cp312 → py3.12·实现专属 ABI（cp/pp/pt）；平台 macosx_14_0_arm64 第 1/22 位（分 22） | patched |
| T5-macos-arm64-cp312 | 2 | `ART-KR241-PY3-ANY` | `kestrel_runtime-2.4.1-py3-none-any.whl` | (3,0,0,1) | py3/none → py3.0·py 标签/none ABI（通用）；平台 any 第 22/22 位（分 1） | unpatched |
| T6-windows-amd64-cp312 | 1 | `ART-KR241-CP312-WINAMD64` | `kestrel_runtime-2.4.1-cp312-cp312-win_amd64.whl` | (3,12,2,2) | cp312/cp312 → py3.12·实现专属 ABI（cp/pp/pt）；平台 win_amd64 第 1/2 位（分 2） | patched |
| T6-windows-amd64-cp312 | 2 | `ART-KR241-PY3-ANY` | `kestrel_runtime-2.4.1-py3-none-any.whl` | (3,0,0,1) | py3/none → py3.0·py 标签/none ABI（通用）；平台 any 第 2/2 位（分 1） | unpatched |

<details><summary>本阶段全部排除项与原因（25 条，点击展开）</summary>

| 目标 | artifact_id | 文件名 | 排除原因（dep-logic 评估诊断） |
| --- | --- | --- | --- |
| T1-linux-x64-cp312-label | `ART-KR241-CP310-OLDABI` | `kestrel_runtime-2.4.1-cp310-cp310-manylinux_2_17_x86_64.whl` | Python/ABI 不兼容：Python 版本区间无交集：wheel 标签 cp310/cp310 对应 ==3.10.*，目标 requires_python===3.12.* |
| T1-linux-x64-cp312-label | `ART-KR241-CP311-ML217` | `kestrel_runtime-2.4.1-cp311-cp311-manylinux_2_17_x86_64.whl` | Python/ABI 不兼容：Python 版本区间无交集：wheel 标签 cp311/cp311 对应 ==3.11.*，目标 requires_python===3.12.* |
| T1-linux-x64-cp312-label | `ART-KR241-CP312-MACOS-ARM64` | `kestrel_runtime-2.4.1-cp312-cp312-macosx_14_0_arm64.whl` | 平台标签 ['macosx_14_0_arm64'] 不在目标平台 manylinux_2_17_x86_64 的兼容标签序列内（序列共 18 项，按优先级从高到低） |
| T1-linux-x64-cp312-label | `ART-KR241-CP312-WINAMD64` | `kestrel_runtime-2.4.1-cp312-cp312-win_amd64.whl` | 平台标签 ['win_amd64'] 不在目标平台 manylinux_2_17_x86_64 的兼容标签序列内（序列共 18 项，按优先级从高到低） |
| T2-linux-x64-cp312-glibc228 | `ART-KR241-CP310-OLDABI` | `kestrel_runtime-2.4.1-cp310-cp310-manylinux_2_17_x86_64.whl` | Python/ABI 不兼容：Python 版本区间无交集：wheel 标签 cp310/cp310 对应 ==3.10.*，目标 requires_python===3.12.* |
| T2-linux-x64-cp312-glibc228 | `ART-KR241-CP311-ML217` | `kestrel_runtime-2.4.1-cp311-cp311-manylinux_2_17_x86_64.whl` | Python/ABI 不兼容：Python 版本区间无交集：wheel 标签 cp311/cp311 对应 ==3.11.*，目标 requires_python===3.12.* |
| T2-linux-x64-cp312-glibc228 | `ART-KR241-CP312-MACOS-ARM64` | `kestrel_runtime-2.4.1-cp312-cp312-macosx_14_0_arm64.whl` | 平台标签 ['macosx_14_0_arm64'] 不在目标平台 manylinux_2_17_x86_64 的兼容标签序列内（序列共 18 项，按优先级从高到低） |
| T2-linux-x64-cp312-glibc228 | `ART-KR241-CP312-WINAMD64` | `kestrel_runtime-2.4.1-cp312-cp312-win_amd64.whl` | 平台标签 ['win_amd64'] 不在目标平台 manylinux_2_17_x86_64 的兼容标签序列内（序列共 18 项，按优先级从高到低） |
| T3-linux-x64-cp310-legacyabi | `ART-KR241-CP311-ML217` | `kestrel_runtime-2.4.1-cp311-cp311-manylinux_2_17_x86_64.whl` | Python/ABI 不兼容：Python 版本区间无交集：wheel 标签 cp311/cp311 对应 ==3.11.*，目标 requires_python===3.10.* |
| T3-linux-x64-cp310-legacyabi | `ART-KR241-CP312-ML217` | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_17_x86_64.whl` | Python/ABI 不兼容：Python 版本区间无交集：wheel 标签 cp312/cp312 对应 ==3.12.*，目标 requires_python===3.10.* |
| T3-linux-x64-cp310-legacyabi | `ART-KR241-CP312-MACOS-ARM64` | `kestrel_runtime-2.4.1-cp312-cp312-macosx_14_0_arm64.whl` | 平台标签 ['macosx_14_0_arm64'] 不在目标平台 manylinux_2_17_x86_64 的兼容标签序列内（序列共 18 项，按优先级从高到低） |
| T3-linux-x64-cp310-legacyabi | `ART-KR241-CP312-WINAMD64` | `kestrel_runtime-2.4.1-cp312-cp312-win_amd64.whl` | 平台标签 ['win_amd64'] 不在目标平台 manylinux_2_17_x86_64 的兼容标签序列内（序列共 18 项，按优先级从高到低） |
| T4-linux-x64-cp311-abi-scope | `ART-KR241-CP312-ML217` | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_17_x86_64.whl` | Python/ABI 不兼容：Python 版本区间无交集：wheel 标签 cp312/cp312 对应 ==3.12.*，目标 requires_python=>=3.10,<3.12 |
| T4-linux-x64-cp311-abi-scope | `ART-KR241-CP312-MACOS-ARM64` | `kestrel_runtime-2.4.1-cp312-cp312-macosx_14_0_arm64.whl` | 平台标签 ['macosx_14_0_arm64'] 不在目标平台 manylinux_2_17_x86_64 的兼容标签序列内（序列共 18 项，按优先级从高到低） |
| T4-linux-x64-cp311-abi-scope | `ART-KR241-CP312-WINAMD64` | `kestrel_runtime-2.4.1-cp312-cp312-win_amd64.whl` | 平台标签 ['win_amd64'] 不在目标平台 manylinux_2_17_x86_64 的兼容标签序列内（序列共 18 项，按优先级从高到低） |
| T5-macos-arm64-cp312 | `ART-KR241-CP310-OLDABI` | `kestrel_runtime-2.4.1-cp310-cp310-manylinux_2_17_x86_64.whl` | 平台标签 ['manylinux_2_17_x86_64'] 不在目标平台 macos_14_0_arm64 的兼容标签序列内（序列共 22 项，按优先级从高到低） |
| T5-macos-arm64-cp312 | `ART-KR241-CP311-ML217` | `kestrel_runtime-2.4.1-cp311-cp311-manylinux_2_17_x86_64.whl` | 平台标签 ['manylinux_2_17_x86_64'] 不在目标平台 macos_14_0_arm64 的兼容标签序列内（序列共 22 项，按优先级从高到低） |
| T5-macos-arm64-cp312 | `ART-KR241-CP312-ML217` | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_17_x86_64.whl` | 平台标签 ['manylinux_2_17_x86_64'] 不在目标平台 macos_14_0_arm64 的兼容标签序列内（序列共 22 项，按优先级从高到低） |
| T5-macos-arm64-cp312 | `ART-KR241-PY3-ML217` | `kestrel_runtime-2.4.1-py3-none-manylinux_2_17_x86_64.whl` | 平台标签 ['manylinux_2_17_x86_64'] 不在目标平台 macos_14_0_arm64 的兼容标签序列内（序列共 22 项，按优先级从高到低） |
| T5-macos-arm64-cp312 | `ART-KR241-CP312-WINAMD64` | `kestrel_runtime-2.4.1-cp312-cp312-win_amd64.whl` | 平台标签 ['win_amd64'] 不在目标平台 macos_14_0_arm64 的兼容标签序列内（序列共 22 项，按优先级从高到低） |
| T6-windows-amd64-cp312 | `ART-KR241-CP310-OLDABI` | `kestrel_runtime-2.4.1-cp310-cp310-manylinux_2_17_x86_64.whl` | 平台标签 ['manylinux_2_17_x86_64'] 不在目标平台 windows_amd64 的兼容标签序列内（序列共 2 项，按优先级从高到低） |
| T6-windows-amd64-cp312 | `ART-KR241-CP311-ML217` | `kestrel_runtime-2.4.1-cp311-cp311-manylinux_2_17_x86_64.whl` | 平台标签 ['manylinux_2_17_x86_64'] 不在目标平台 windows_amd64 的兼容标签序列内（序列共 2 项，按优先级从高到低） |
| T6-windows-amd64-cp312 | `ART-KR241-CP312-ML217` | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_17_x86_64.whl` | 平台标签 ['manylinux_2_17_x86_64'] 不在目标平台 windows_amd64 的兼容标签序列内（序列共 2 项，按优先级从高到低） |
| T6-windows-amd64-cp312 | `ART-KR241-PY3-ML217` | `kestrel_runtime-2.4.1-py3-none-manylinux_2_17_x86_64.whl` | 平台标签 ['manylinux_2_17_x86_64'] 不在目标平台 windows_amd64 的兼容标签序列内（序列共 2 项，按优先级从高到低） |
| T6-windows-amd64-cp312 | `ART-KR241-CP312-MACOS-ARM64` | `kestrel_runtime-2.4.1-cp312-cp312-macosx_14_0_arm64.whl` | 平台标签 ['macosx_14_0_arm64'] 不在目标平台 windows_amd64 的兼容标签序列内（序列共 2 项，按优先级从高到低） |

</details>

### 5.2 并行期（`targets-v1-old.json` + `manifest-v2-parallel.json`）

| 目标 | rank | artifact_id | 文件名 | 评分 | 标签依据 | 补丁 |
| --- | --- | --- | --- | --- | --- | --- |
| T1-linux-x64-cp312-label | 1 | `ART-KR241-CP312-ML217` | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_17_x86_64.whl` | (3,12,2,18) | cp312/cp312 → py3.12·实现专属 ABI（cp/pp/pt）；平台 manylinux_2_17_x86_64 第 1/18 位（分 18） | patched |
| T1-linux-x64-cp312-label | 2 | `ART-KR241-PY3-ML217` | `kestrel_runtime-2.4.1-py3-none-manylinux_2_17_x86_64.whl` | (3,0,0,18) | py3/none → py3.0·py 标签/none ABI（通用）；平台 manylinux_2_17_x86_64 第 1/18 位（分 18） | unpatched |
| T1-linux-x64-cp312-label | 3 | `ART-KR241-PY3-ANY` | `kestrel_runtime-2.4.1-py3-none-any.whl` | (3,0,0,1) | py3/none → py3.0·py 标签/none ABI（通用）；平台 any 第 18/18 位（分 1） | unpatched |
| T2-linux-x64-cp312-glibc228 | 1 | `ART-KR241-CP312-ML217` | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_17_x86_64.whl` | (3,12,2,18) | cp312/cp312 → py3.12·实现专属 ABI（cp/pp/pt）；平台 manylinux_2_17_x86_64 第 1/18 位（分 18） | patched |
| T2-linux-x64-cp312-glibc228 | 2 | `ART-KR241-PY3-ML217` | `kestrel_runtime-2.4.1-py3-none-manylinux_2_17_x86_64.whl` | (3,0,0,18) | py3/none → py3.0·py 标签/none ABI（通用）；平台 manylinux_2_17_x86_64 第 1/18 位（分 18） | unpatched |
| T2-linux-x64-cp312-glibc228 | 3 | `ART-KR241-PY3-ANY` | `kestrel_runtime-2.4.1-py3-none-any.whl` | (3,0,0,1) | py3/none → py3.0·py 标签/none ABI（通用）；平台 any 第 18/18 位（分 1） | unpatched |
| T3-linux-x64-cp310-legacyabi | 1 | `ART-KR241-CP310-OLDABI` | `kestrel_runtime-2.4.1-cp310-cp310-manylinux_2_17_x86_64.whl` | (3,10,2,18) | cp310/cp310 → py3.10·实现专属 ABI（cp/pp/pt）；平台 manylinux_2_17_x86_64 第 1/18 位（分 18） | unpatched |
| T3-linux-x64-cp310-legacyabi | 2 | `ART-KR241-PY3-ML217` | `kestrel_runtime-2.4.1-py3-none-manylinux_2_17_x86_64.whl` | (3,0,0,18) | py3/none → py3.0·py 标签/none ABI（通用）；平台 manylinux_2_17_x86_64 第 1/18 位（分 18） | unpatched |
| T3-linux-x64-cp310-legacyabi | 3 | `ART-KR241-PY3-ANY` | `kestrel_runtime-2.4.1-py3-none-any.whl` | (3,0,0,1) | py3/none → py3.0·py 标签/none ABI（通用）；平台 any 第 18/18 位（分 1） | unpatched |
| T4-linux-x64-cp311-abi-scope | 1 | `ART-KR241-CP311-ML217` | `kestrel_runtime-2.4.1-cp311-cp311-manylinux_2_17_x86_64.whl` | (3,11,2,18) | cp311/cp311 → py3.11·实现专属 ABI（cp/pp/pt）；平台 manylinux_2_17_x86_64 第 1/18 位（分 18） | patched |
| T4-linux-x64-cp311-abi-scope | 2 | `ART-KR241-CP310-OLDABI` | `kestrel_runtime-2.4.1-cp310-cp310-manylinux_2_17_x86_64.whl` | (3,10,2,18) | cp310/cp310 → py3.10·实现专属 ABI（cp/pp/pt）；平台 manylinux_2_17_x86_64 第 1/18 位（分 18） | unpatched |
| T4-linux-x64-cp311-abi-scope | 3 | `ART-KR241-PY3-ML217` | `kestrel_runtime-2.4.1-py3-none-manylinux_2_17_x86_64.whl` | (3,0,0,18) | py3/none → py3.0·py 标签/none ABI（通用）；平台 manylinux_2_17_x86_64 第 1/18 位（分 18） | unpatched |
| T4-linux-x64-cp311-abi-scope | 4 | `ART-KR241-PY3-ANY` | `kestrel_runtime-2.4.1-py3-none-any.whl` | (3,0,0,1) | py3/none → py3.0·py 标签/none ABI（通用）；平台 any 第 18/18 位（分 1） | unpatched |
| T5-macos-arm64-cp312 | 1 | `ART-KR241-CP312-MACOS-ARM64` | `kestrel_runtime-2.4.1-cp312-cp312-macosx_14_0_arm64.whl` | (3,12,2,22) | cp312/cp312 → py3.12·实现专属 ABI（cp/pp/pt）；平台 macosx_14_0_arm64 第 1/22 位（分 22） | patched |
| T5-macos-arm64-cp312 | 2 | `ART-KR241-PY3-ANY` | `kestrel_runtime-2.4.1-py3-none-any.whl` | (3,0,0,1) | py3/none → py3.0·py 标签/none ABI（通用）；平台 any 第 22/22 位（分 1） | unpatched |
| T6-windows-amd64-cp312 | 1 | `ART-KR241-CP312-WINAMD64` | `kestrel_runtime-2.4.1-cp312-cp312-win_amd64.whl` | (3,12,2,2) | cp312/cp312 → py3.12·实现专属 ABI（cp/pp/pt）；平台 win_amd64 第 1/2 位（分 2） | patched |
| T6-windows-amd64-cp312 | 2 | `ART-KR241-PY3-ANY` | `kestrel_runtime-2.4.1-py3-none-any.whl` | (3,0,0,1) | py3/none → py3.0·py 标签/none ABI（通用）；平台 any 第 2/2 位（分 1） | unpatched |

<details><summary>本阶段全部排除项与原因（37 条，点击展开）</summary>

| 目标 | artifact_id | 文件名 | 排除原因（dep-logic 评估诊断） |
| --- | --- | --- | --- |
| T1-linux-x64-cp312-label | `ART-KR241-CP310-OLDABI` | `kestrel_runtime-2.4.1-cp310-cp310-manylinux_2_17_x86_64.whl` | Python/ABI 不兼容：Python 版本区间无交集：wheel 标签 cp310/cp310 对应 ==3.10.*，目标 requires_python===3.12.* |
| T1-linux-x64-cp312-label | `ART-KR241-CP311-ML217` | `kestrel_runtime-2.4.1-cp311-cp311-manylinux_2_17_x86_64.whl` | Python/ABI 不兼容：Python 版本区间无交集：wheel 标签 cp311/cp311 对应 ==3.11.*，目标 requires_python===3.12.* |
| T1-linux-x64-cp312-label | `ART-KR241-CP312-MACOS-ARM64` | `kestrel_runtime-2.4.1-cp312-cp312-macosx_14_0_arm64.whl` | 平台标签 ['macosx_14_0_arm64'] 不在目标平台 manylinux_2_17_x86_64 的兼容标签序列内（序列共 18 项，按优先级从高到低） |
| T1-linux-x64-cp312-label | `ART-KR241-CP312-WINAMD64` | `kestrel_runtime-2.4.1-cp312-cp312-win_amd64.whl` | 平台标签 ['win_amd64'] 不在目标平台 manylinux_2_17_x86_64 的兼容标签序列内（序列共 18 项，按优先级从高到低） |
| T1-linux-x64-cp312-label | `ART-KR241-CP312-ML228-NEW` | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_28_x86_64.whl` | 平台标签 ['manylinux_2_28_x86_64'] 不在目标平台 manylinux_2_17_x86_64 的兼容标签序列内（序列共 18 项，按优先级从高到低） |
| T1-linux-x64-cp312-label | `ART-KR241-CP313-ML228-NEW` | `kestrel_runtime-2.4.1-cp313-cp313-manylinux_2_28_x86_64.whl` | 平台标签 ['manylinux_2_28_x86_64'] 不在目标平台 manylinux_2_17_x86_64 的兼容标签序列内（序列共 18 项，按优先级从高到低） |
| T2-linux-x64-cp312-glibc228 | `ART-KR241-CP310-OLDABI` | `kestrel_runtime-2.4.1-cp310-cp310-manylinux_2_17_x86_64.whl` | Python/ABI 不兼容：Python 版本区间无交集：wheel 标签 cp310/cp310 对应 ==3.10.*，目标 requires_python===3.12.* |
| T2-linux-x64-cp312-glibc228 | `ART-KR241-CP311-ML217` | `kestrel_runtime-2.4.1-cp311-cp311-manylinux_2_17_x86_64.whl` | Python/ABI 不兼容：Python 版本区间无交集：wheel 标签 cp311/cp311 对应 ==3.11.*，目标 requires_python===3.12.* |
| T2-linux-x64-cp312-glibc228 | `ART-KR241-CP312-MACOS-ARM64` | `kestrel_runtime-2.4.1-cp312-cp312-macosx_14_0_arm64.whl` | 平台标签 ['macosx_14_0_arm64'] 不在目标平台 manylinux_2_17_x86_64 的兼容标签序列内（序列共 18 项，按优先级从高到低） |
| T2-linux-x64-cp312-glibc228 | `ART-KR241-CP312-WINAMD64` | `kestrel_runtime-2.4.1-cp312-cp312-win_amd64.whl` | 平台标签 ['win_amd64'] 不在目标平台 manylinux_2_17_x86_64 的兼容标签序列内（序列共 18 项，按优先级从高到低） |
| T2-linux-x64-cp312-glibc228 | `ART-KR241-CP312-ML228-NEW` | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_28_x86_64.whl` | 平台标签 ['manylinux_2_28_x86_64'] 不在目标平台 manylinux_2_17_x86_64 的兼容标签序列内（序列共 18 项，按优先级从高到低） |
| T2-linux-x64-cp312-glibc228 | `ART-KR241-CP313-ML228-NEW` | `kestrel_runtime-2.4.1-cp313-cp313-manylinux_2_28_x86_64.whl` | 平台标签 ['manylinux_2_28_x86_64'] 不在目标平台 manylinux_2_17_x86_64 的兼容标签序列内（序列共 18 项，按优先级从高到低） |
| T3-linux-x64-cp310-legacyabi | `ART-KR241-CP311-ML217` | `kestrel_runtime-2.4.1-cp311-cp311-manylinux_2_17_x86_64.whl` | Python/ABI 不兼容：Python 版本区间无交集：wheel 标签 cp311/cp311 对应 ==3.11.*，目标 requires_python===3.10.* |
| T3-linux-x64-cp310-legacyabi | `ART-KR241-CP312-ML217` | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_17_x86_64.whl` | Python/ABI 不兼容：Python 版本区间无交集：wheel 标签 cp312/cp312 对应 ==3.12.*，目标 requires_python===3.10.* |
| T3-linux-x64-cp310-legacyabi | `ART-KR241-CP312-MACOS-ARM64` | `kestrel_runtime-2.4.1-cp312-cp312-macosx_14_0_arm64.whl` | 平台标签 ['macosx_14_0_arm64'] 不在目标平台 manylinux_2_17_x86_64 的兼容标签序列内（序列共 18 项，按优先级从高到低） |
| T3-linux-x64-cp310-legacyabi | `ART-KR241-CP312-WINAMD64` | `kestrel_runtime-2.4.1-cp312-cp312-win_amd64.whl` | 平台标签 ['win_amd64'] 不在目标平台 manylinux_2_17_x86_64 的兼容标签序列内（序列共 18 项，按优先级从高到低） |
| T3-linux-x64-cp310-legacyabi | `ART-KR241-CP312-ML228-NEW` | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_28_x86_64.whl` | 平台标签 ['manylinux_2_28_x86_64'] 不在目标平台 manylinux_2_17_x86_64 的兼容标签序列内（序列共 18 项，按优先级从高到低） |
| T3-linux-x64-cp310-legacyabi | `ART-KR241-CP313-ML228-NEW` | `kestrel_runtime-2.4.1-cp313-cp313-manylinux_2_28_x86_64.whl` | 平台标签 ['manylinux_2_28_x86_64'] 不在目标平台 manylinux_2_17_x86_64 的兼容标签序列内（序列共 18 项，按优先级从高到低） |
| T4-linux-x64-cp311-abi-scope | `ART-KR241-CP312-ML217` | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_17_x86_64.whl` | Python/ABI 不兼容：Python 版本区间无交集：wheel 标签 cp312/cp312 对应 ==3.12.*，目标 requires_python=>=3.10,<3.12 |
| T4-linux-x64-cp311-abi-scope | `ART-KR241-CP312-MACOS-ARM64` | `kestrel_runtime-2.4.1-cp312-cp312-macosx_14_0_arm64.whl` | 平台标签 ['macosx_14_0_arm64'] 不在目标平台 manylinux_2_17_x86_64 的兼容标签序列内（序列共 18 项，按优先级从高到低） |
| T4-linux-x64-cp311-abi-scope | `ART-KR241-CP312-WINAMD64` | `kestrel_runtime-2.4.1-cp312-cp312-win_amd64.whl` | 平台标签 ['win_amd64'] 不在目标平台 manylinux_2_17_x86_64 的兼容标签序列内（序列共 18 项，按优先级从高到低） |
| T4-linux-x64-cp311-abi-scope | `ART-KR241-CP312-ML228-NEW` | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_28_x86_64.whl` | 平台标签 ['manylinux_2_28_x86_64'] 不在目标平台 manylinux_2_17_x86_64 的兼容标签序列内（序列共 18 项，按优先级从高到低） |
| T4-linux-x64-cp311-abi-scope | `ART-KR241-CP313-ML228-NEW` | `kestrel_runtime-2.4.1-cp313-cp313-manylinux_2_28_x86_64.whl` | 平台标签 ['manylinux_2_28_x86_64'] 不在目标平台 manylinux_2_17_x86_64 的兼容标签序列内（序列共 18 项，按优先级从高到低） |
| T5-macos-arm64-cp312 | `ART-KR241-CP310-OLDABI` | `kestrel_runtime-2.4.1-cp310-cp310-manylinux_2_17_x86_64.whl` | 平台标签 ['manylinux_2_17_x86_64'] 不在目标平台 macos_14_0_arm64 的兼容标签序列内（序列共 22 项，按优先级从高到低） |
| T5-macos-arm64-cp312 | `ART-KR241-CP311-ML217` | `kestrel_runtime-2.4.1-cp311-cp311-manylinux_2_17_x86_64.whl` | 平台标签 ['manylinux_2_17_x86_64'] 不在目标平台 macos_14_0_arm64 的兼容标签序列内（序列共 22 项，按优先级从高到低） |
| T5-macos-arm64-cp312 | `ART-KR241-CP312-ML217` | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_17_x86_64.whl` | 平台标签 ['manylinux_2_17_x86_64'] 不在目标平台 macos_14_0_arm64 的兼容标签序列内（序列共 22 项，按优先级从高到低） |
| T5-macos-arm64-cp312 | `ART-KR241-PY3-ML217` | `kestrel_runtime-2.4.1-py3-none-manylinux_2_17_x86_64.whl` | 平台标签 ['manylinux_2_17_x86_64'] 不在目标平台 macos_14_0_arm64 的兼容标签序列内（序列共 22 项，按优先级从高到低） |
| T5-macos-arm64-cp312 | `ART-KR241-CP312-WINAMD64` | `kestrel_runtime-2.4.1-cp312-cp312-win_amd64.whl` | 平台标签 ['win_amd64'] 不在目标平台 macos_14_0_arm64 的兼容标签序列内（序列共 22 项，按优先级从高到低） |
| T5-macos-arm64-cp312 | `ART-KR241-CP312-ML228-NEW` | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_28_x86_64.whl` | 平台标签 ['manylinux_2_28_x86_64'] 不在目标平台 macos_14_0_arm64 的兼容标签序列内（序列共 22 项，按优先级从高到低） |
| T5-macos-arm64-cp312 | `ART-KR241-CP313-ML228-NEW` | `kestrel_runtime-2.4.1-cp313-cp313-manylinux_2_28_x86_64.whl` | 平台标签 ['manylinux_2_28_x86_64'] 不在目标平台 macos_14_0_arm64 的兼容标签序列内（序列共 22 项，按优先级从高到低） |
| T6-windows-amd64-cp312 | `ART-KR241-CP310-OLDABI` | `kestrel_runtime-2.4.1-cp310-cp310-manylinux_2_17_x86_64.whl` | 平台标签 ['manylinux_2_17_x86_64'] 不在目标平台 windows_amd64 的兼容标签序列内（序列共 2 项，按优先级从高到低） |
| T6-windows-amd64-cp312 | `ART-KR241-CP311-ML217` | `kestrel_runtime-2.4.1-cp311-cp311-manylinux_2_17_x86_64.whl` | 平台标签 ['manylinux_2_17_x86_64'] 不在目标平台 windows_amd64 的兼容标签序列内（序列共 2 项，按优先级从高到低） |
| T6-windows-amd64-cp312 | `ART-KR241-CP312-ML217` | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_17_x86_64.whl` | 平台标签 ['manylinux_2_17_x86_64'] 不在目标平台 windows_amd64 的兼容标签序列内（序列共 2 项，按优先级从高到低） |
| T6-windows-amd64-cp312 | `ART-KR241-PY3-ML217` | `kestrel_runtime-2.4.1-py3-none-manylinux_2_17_x86_64.whl` | 平台标签 ['manylinux_2_17_x86_64'] 不在目标平台 windows_amd64 的兼容标签序列内（序列共 2 项，按优先级从高到低） |
| T6-windows-amd64-cp312 | `ART-KR241-CP312-MACOS-ARM64` | `kestrel_runtime-2.4.1-cp312-cp312-macosx_14_0_arm64.whl` | 平台标签 ['macosx_14_0_arm64'] 不在目标平台 windows_amd64 的兼容标签序列内（序列共 2 项，按优先级从高到低） |
| T6-windows-amd64-cp312 | `ART-KR241-CP312-ML228-NEW` | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_28_x86_64.whl` | 平台标签 ['manylinux_2_28_x86_64'] 不在目标平台 windows_amd64 的兼容标签序列内（序列共 2 项，按优先级从高到低） |
| T6-windows-amd64-cp312 | `ART-KR241-CP313-ML228-NEW` | `kestrel_runtime-2.4.1-cp313-cp313-manylinux_2_28_x86_64.whl` | 平台标签 ['manylinux_2_28_x86_64'] 不在目标平台 windows_amd64 的兼容标签序列内（序列共 2 项，按优先级从高到低） |

</details>

### 5.3 提交之后（`targets-v2-new.json` + `manifest-v2-parallel.json`）

| 目标 | rank | artifact_id | 文件名 | 评分 | 标签依据 | 补丁 |
| --- | --- | --- | --- | --- | --- | --- |
| T1-linux-x64-cp312-label | 1 | `ART-KR241-CP312-ML217` | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_17_x86_64.whl` | (3,12,2,18) | cp312/cp312 → py3.12·实现专属 ABI（cp/pp/pt）；平台 manylinux_2_17_x86_64 第 1/18 位（分 18） | patched |
| T1-linux-x64-cp312-label | 2 | `ART-KR241-PY3-ML217` | `kestrel_runtime-2.4.1-py3-none-manylinux_2_17_x86_64.whl` | (3,0,0,18) | py3/none → py3.0·py 标签/none ABI（通用）；平台 manylinux_2_17_x86_64 第 1/18 位（分 18） | unpatched |
| T1-linux-x64-cp312-label | 3 | `ART-KR241-PY3-ANY` | `kestrel_runtime-2.4.1-py3-none-any.whl` | (3,0,0,1) | py3/none → py3.0·py 标签/none ABI（通用）；平台 any 第 18/18 位（分 1） | unpatched |
| T2-linux-x64-cp312-glibc228 | 1 | `ART-KR241-CP312-ML228-NEW` | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_28_x86_64.whl` | (3,12,2,29) | cp312/cp312 → py3.12·实现专属 ABI（cp/pp/pt）；平台 manylinux_2_28_x86_64 第 1/29 位（分 29） | unpatched |
| T2-linux-x64-cp312-glibc228 | 2 | `ART-KR241-CP312-ML217` | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_17_x86_64.whl` | (3,12,2,18) | cp312/cp312 → py3.12·实现专属 ABI（cp/pp/pt）；平台 manylinux_2_17_x86_64 第 12/29 位（分 18） | patched |
| T2-linux-x64-cp312-glibc228 | 3 | `ART-KR241-PY3-ML217` | `kestrel_runtime-2.4.1-py3-none-manylinux_2_17_x86_64.whl` | (3,0,0,18) | py3/none → py3.0·py 标签/none ABI（通用）；平台 manylinux_2_17_x86_64 第 12/29 位（分 18） | unpatched |
| T2-linux-x64-cp312-glibc228 | 4 | `ART-KR241-PY3-ANY` | `kestrel_runtime-2.4.1-py3-none-any.whl` | (3,0,0,1) | py3/none → py3.0·py 标签/none ABI（通用）；平台 any 第 29/29 位（分 1） | unpatched |
| T3-linux-x64-cp310-legacyabi | 1 | `ART-KR241-CP310-OLDABI` | `kestrel_runtime-2.4.1-cp310-cp310-manylinux_2_17_x86_64.whl` | (3,10,2,18) | cp310/cp310 → py3.10·实现专属 ABI（cp/pp/pt）；平台 manylinux_2_17_x86_64 第 1/18 位（分 18） | unpatched |
| T3-linux-x64-cp310-legacyabi | 2 | `ART-KR241-PY3-ML217` | `kestrel_runtime-2.4.1-py3-none-manylinux_2_17_x86_64.whl` | (3,0,0,18) | py3/none → py3.0·py 标签/none ABI（通用）；平台 manylinux_2_17_x86_64 第 1/18 位（分 18） | unpatched |
| T3-linux-x64-cp310-legacyabi | 3 | `ART-KR241-PY3-ANY` | `kestrel_runtime-2.4.1-py3-none-any.whl` | (3,0,0,1) | py3/none → py3.0·py 标签/none ABI（通用）；平台 any 第 18/18 位（分 1） | unpatched |
| T4-linux-x64-cp311-abi-scope | 1 | `ART-KR241-CP311-ML217` | `kestrel_runtime-2.4.1-cp311-cp311-manylinux_2_17_x86_64.whl` | (3,11,2,18) | cp311/cp311 → py3.11·实现专属 ABI（cp/pp/pt）；平台 manylinux_2_17_x86_64 第 1/18 位（分 18） | patched |
| T4-linux-x64-cp311-abi-scope | 2 | `ART-KR241-PY3-ML217` | `kestrel_runtime-2.4.1-py3-none-manylinux_2_17_x86_64.whl` | (3,0,0,18) | py3/none → py3.0·py 标签/none ABI（通用）；平台 manylinux_2_17_x86_64 第 1/18 位（分 18） | unpatched |
| T4-linux-x64-cp311-abi-scope | 3 | `ART-KR241-PY3-ANY` | `kestrel_runtime-2.4.1-py3-none-any.whl` | (3,0,0,1) | py3/none → py3.0·py 标签/none ABI（通用）；平台 any 第 18/18 位（分 1） | unpatched |
| T5-macos-arm64-cp312 | 1 | `ART-KR241-CP312-MACOS-ARM64` | `kestrel_runtime-2.4.1-cp312-cp312-macosx_14_0_arm64.whl` | (3,12,2,22) | cp312/cp312 → py3.12·实现专属 ABI（cp/pp/pt）；平台 macosx_14_0_arm64 第 1/22 位（分 22） | patched |
| T5-macos-arm64-cp312 | 2 | `ART-KR241-PY3-ANY` | `kestrel_runtime-2.4.1-py3-none-any.whl` | (3,0,0,1) | py3/none → py3.0·py 标签/none ABI（通用）；平台 any 第 22/22 位（分 1） | unpatched |
| T6-windows-amd64-cp312 | 1 | `ART-KR241-CP312-WINAMD64` | `kestrel_runtime-2.4.1-cp312-cp312-win_amd64.whl` | (3,12,2,2) | cp312/cp312 → py3.12·实现专属 ABI（cp/pp/pt）；平台 win_amd64 第 1/2 位（分 2） | patched |
| T6-windows-amd64-cp312 | 2 | `ART-KR241-PY3-ANY` | `kestrel_runtime-2.4.1-py3-none-any.whl` | (3,0,0,1) | py3/none → py3.0·py 标签/none ABI（通用）；平台 any 第 2/2 位（分 1） | unpatched |

<details><summary>本阶段全部排除项与原因（37 条，点击展开）</summary>

| 目标 | artifact_id | 文件名 | 排除原因（dep-logic 评估诊断） |
| --- | --- | --- | --- |
| T1-linux-x64-cp312-label | `ART-KR241-CP310-OLDABI` | `kestrel_runtime-2.4.1-cp310-cp310-manylinux_2_17_x86_64.whl` | Python/ABI 不兼容：Python 版本区间无交集：wheel 标签 cp310/cp310 对应 ==3.10.*，目标 requires_python===3.12.* |
| T1-linux-x64-cp312-label | `ART-KR241-CP311-ML217` | `kestrel_runtime-2.4.1-cp311-cp311-manylinux_2_17_x86_64.whl` | Python/ABI 不兼容：Python 版本区间无交集：wheel 标签 cp311/cp311 对应 ==3.11.*，目标 requires_python===3.12.* |
| T1-linux-x64-cp312-label | `ART-KR241-CP312-MACOS-ARM64` | `kestrel_runtime-2.4.1-cp312-cp312-macosx_14_0_arm64.whl` | 平台标签 ['macosx_14_0_arm64'] 不在目标平台 manylinux_2_17_x86_64 的兼容标签序列内（序列共 18 项，按优先级从高到低） |
| T1-linux-x64-cp312-label | `ART-KR241-CP312-WINAMD64` | `kestrel_runtime-2.4.1-cp312-cp312-win_amd64.whl` | 平台标签 ['win_amd64'] 不在目标平台 manylinux_2_17_x86_64 的兼容标签序列内（序列共 18 项，按优先级从高到低） |
| T1-linux-x64-cp312-label | `ART-KR241-CP312-ML228-NEW` | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_28_x86_64.whl` | 平台标签 ['manylinux_2_28_x86_64'] 不在目标平台 manylinux_2_17_x86_64 的兼容标签序列内（序列共 18 项，按优先级从高到低） |
| T1-linux-x64-cp312-label | `ART-KR241-CP313-ML228-NEW` | `kestrel_runtime-2.4.1-cp313-cp313-manylinux_2_28_x86_64.whl` | 平台标签 ['manylinux_2_28_x86_64'] 不在目标平台 manylinux_2_17_x86_64 的兼容标签序列内（序列共 18 项，按优先级从高到低） |
| T2-linux-x64-cp312-glibc228 | `ART-KR241-CP310-OLDABI` | `kestrel_runtime-2.4.1-cp310-cp310-manylinux_2_17_x86_64.whl` | Python/ABI 不兼容：Python 版本区间无交集：wheel 标签 cp310/cp310 对应 ==3.10.*，目标 requires_python===3.12.* |
| T2-linux-x64-cp312-glibc228 | `ART-KR241-CP311-ML217` | `kestrel_runtime-2.4.1-cp311-cp311-manylinux_2_17_x86_64.whl` | Python/ABI 不兼容：Python 版本区间无交集：wheel 标签 cp311/cp311 对应 ==3.11.*，目标 requires_python===3.12.* |
| T2-linux-x64-cp312-glibc228 | `ART-KR241-CP312-MACOS-ARM64` | `kestrel_runtime-2.4.1-cp312-cp312-macosx_14_0_arm64.whl` | 平台标签 ['macosx_14_0_arm64'] 不在目标平台 manylinux_2_28_x86_64 的兼容标签序列内（序列共 29 项，按优先级从高到低） |
| T2-linux-x64-cp312-glibc228 | `ART-KR241-CP312-WINAMD64` | `kestrel_runtime-2.4.1-cp312-cp312-win_amd64.whl` | 平台标签 ['win_amd64'] 不在目标平台 manylinux_2_28_x86_64 的兼容标签序列内（序列共 29 项，按优先级从高到低） |
| T2-linux-x64-cp312-glibc228 | `ART-KR241-CP313-ML228-NEW` | `kestrel_runtime-2.4.1-cp313-cp313-manylinux_2_28_x86_64.whl` | Python/ABI 不兼容：Python 版本区间无交集：wheel 标签 cp313/cp313 对应 ==3.13.*，目标 requires_python===3.12.* |
| T3-linux-x64-cp310-legacyabi | `ART-KR241-CP311-ML217` | `kestrel_runtime-2.4.1-cp311-cp311-manylinux_2_17_x86_64.whl` | Python/ABI 不兼容：Python 版本区间无交集：wheel 标签 cp311/cp311 对应 ==3.11.*，目标 requires_python===3.10.* |
| T3-linux-x64-cp310-legacyabi | `ART-KR241-CP312-ML217` | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_17_x86_64.whl` | Python/ABI 不兼容：Python 版本区间无交集：wheel 标签 cp312/cp312 对应 ==3.12.*，目标 requires_python===3.10.* |
| T3-linux-x64-cp310-legacyabi | `ART-KR241-CP312-MACOS-ARM64` | `kestrel_runtime-2.4.1-cp312-cp312-macosx_14_0_arm64.whl` | 平台标签 ['macosx_14_0_arm64'] 不在目标平台 manylinux_2_17_x86_64 的兼容标签序列内（序列共 18 项，按优先级从高到低） |
| T3-linux-x64-cp310-legacyabi | `ART-KR241-CP312-WINAMD64` | `kestrel_runtime-2.4.1-cp312-cp312-win_amd64.whl` | 平台标签 ['win_amd64'] 不在目标平台 manylinux_2_17_x86_64 的兼容标签序列内（序列共 18 项，按优先级从高到低） |
| T3-linux-x64-cp310-legacyabi | `ART-KR241-CP312-ML228-NEW` | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_28_x86_64.whl` | 平台标签 ['manylinux_2_28_x86_64'] 不在目标平台 manylinux_2_17_x86_64 的兼容标签序列内（序列共 18 项，按优先级从高到低） |
| T3-linux-x64-cp310-legacyabi | `ART-KR241-CP313-ML228-NEW` | `kestrel_runtime-2.4.1-cp313-cp313-manylinux_2_28_x86_64.whl` | 平台标签 ['manylinux_2_28_x86_64'] 不在目标平台 manylinux_2_17_x86_64 的兼容标签序列内（序列共 18 项，按优先级从高到低） |
| T4-linux-x64-cp311-abi-scope | `ART-KR241-CP310-OLDABI` | `kestrel_runtime-2.4.1-cp310-cp310-manylinux_2_17_x86_64.whl` | Python/ABI 不兼容：Python 版本区间无交集：wheel 标签 cp310/cp310 对应 ==3.10.*，目标 requires_python===3.11.* |
| T4-linux-x64-cp311-abi-scope | `ART-KR241-CP312-ML217` | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_17_x86_64.whl` | Python/ABI 不兼容：Python 版本区间无交集：wheel 标签 cp312/cp312 对应 ==3.12.*，目标 requires_python===3.11.* |
| T4-linux-x64-cp311-abi-scope | `ART-KR241-CP312-MACOS-ARM64` | `kestrel_runtime-2.4.1-cp312-cp312-macosx_14_0_arm64.whl` | 平台标签 ['macosx_14_0_arm64'] 不在目标平台 manylinux_2_17_x86_64 的兼容标签序列内（序列共 18 项，按优先级从高到低） |
| T4-linux-x64-cp311-abi-scope | `ART-KR241-CP312-WINAMD64` | `kestrel_runtime-2.4.1-cp312-cp312-win_amd64.whl` | 平台标签 ['win_amd64'] 不在目标平台 manylinux_2_17_x86_64 的兼容标签序列内（序列共 18 项，按优先级从高到低） |
| T4-linux-x64-cp311-abi-scope | `ART-KR241-CP312-ML228-NEW` | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_28_x86_64.whl` | 平台标签 ['manylinux_2_28_x86_64'] 不在目标平台 manylinux_2_17_x86_64 的兼容标签序列内（序列共 18 项，按优先级从高到低） |
| T4-linux-x64-cp311-abi-scope | `ART-KR241-CP313-ML228-NEW` | `kestrel_runtime-2.4.1-cp313-cp313-manylinux_2_28_x86_64.whl` | 平台标签 ['manylinux_2_28_x86_64'] 不在目标平台 manylinux_2_17_x86_64 的兼容标签序列内（序列共 18 项，按优先级从高到低） |
| T5-macos-arm64-cp312 | `ART-KR241-CP310-OLDABI` | `kestrel_runtime-2.4.1-cp310-cp310-manylinux_2_17_x86_64.whl` | 平台标签 ['manylinux_2_17_x86_64'] 不在目标平台 macos_14_0_arm64 的兼容标签序列内（序列共 22 项，按优先级从高到低） |
| T5-macos-arm64-cp312 | `ART-KR241-CP311-ML217` | `kestrel_runtime-2.4.1-cp311-cp311-manylinux_2_17_x86_64.whl` | 平台标签 ['manylinux_2_17_x86_64'] 不在目标平台 macos_14_0_arm64 的兼容标签序列内（序列共 22 项，按优先级从高到低） |
| T5-macos-arm64-cp312 | `ART-KR241-CP312-ML217` | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_17_x86_64.whl` | 平台标签 ['manylinux_2_17_x86_64'] 不在目标平台 macos_14_0_arm64 的兼容标签序列内（序列共 22 项，按优先级从高到低） |
| T5-macos-arm64-cp312 | `ART-KR241-PY3-ML217` | `kestrel_runtime-2.4.1-py3-none-manylinux_2_17_x86_64.whl` | 平台标签 ['manylinux_2_17_x86_64'] 不在目标平台 macos_14_0_arm64 的兼容标签序列内（序列共 22 项，按优先级从高到低） |
| T5-macos-arm64-cp312 | `ART-KR241-CP312-WINAMD64` | `kestrel_runtime-2.4.1-cp312-cp312-win_amd64.whl` | 平台标签 ['win_amd64'] 不在目标平台 macos_14_0_arm64 的兼容标签序列内（序列共 22 项，按优先级从高到低） |
| T5-macos-arm64-cp312 | `ART-KR241-CP312-ML228-NEW` | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_28_x86_64.whl` | 平台标签 ['manylinux_2_28_x86_64'] 不在目标平台 macos_14_0_arm64 的兼容标签序列内（序列共 22 项，按优先级从高到低） |
| T5-macos-arm64-cp312 | `ART-KR241-CP313-ML228-NEW` | `kestrel_runtime-2.4.1-cp313-cp313-manylinux_2_28_x86_64.whl` | 平台标签 ['manylinux_2_28_x86_64'] 不在目标平台 macos_14_0_arm64 的兼容标签序列内（序列共 22 项，按优先级从高到低） |
| T6-windows-amd64-cp312 | `ART-KR241-CP310-OLDABI` | `kestrel_runtime-2.4.1-cp310-cp310-manylinux_2_17_x86_64.whl` | 平台标签 ['manylinux_2_17_x86_64'] 不在目标平台 windows_amd64 的兼容标签序列内（序列共 2 项，按优先级从高到低） |
| T6-windows-amd64-cp312 | `ART-KR241-CP311-ML217` | `kestrel_runtime-2.4.1-cp311-cp311-manylinux_2_17_x86_64.whl` | 平台标签 ['manylinux_2_17_x86_64'] 不在目标平台 windows_amd64 的兼容标签序列内（序列共 2 项，按优先级从高到低） |
| T6-windows-amd64-cp312 | `ART-KR241-CP312-ML217` | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_17_x86_64.whl` | 平台标签 ['manylinux_2_17_x86_64'] 不在目标平台 windows_amd64 的兼容标签序列内（序列共 2 项，按优先级从高到低） |
| T6-windows-amd64-cp312 | `ART-KR241-PY3-ML217` | `kestrel_runtime-2.4.1-py3-none-manylinux_2_17_x86_64.whl` | 平台标签 ['manylinux_2_17_x86_64'] 不在目标平台 windows_amd64 的兼容标签序列内（序列共 2 项，按优先级从高到低） |
| T6-windows-amd64-cp312 | `ART-KR241-CP312-MACOS-ARM64` | `kestrel_runtime-2.4.1-cp312-cp312-macosx_14_0_arm64.whl` | 平台标签 ['macosx_14_0_arm64'] 不在目标平台 windows_amd64 的兼容标签序列内（序列共 2 项，按优先级从高到低） |
| T6-windows-amd64-cp312 | `ART-KR241-CP312-ML228-NEW` | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_28_x86_64.whl` | 平台标签 ['manylinux_2_28_x86_64'] 不在目标平台 windows_amd64 的兼容标签序列内（序列共 2 项，按优先级从高到低） |
| T6-windows-amd64-cp312 | `ART-KR241-CP313-ML228-NEW` | `kestrel_runtime-2.4.1-cp313-cp313-manylinux_2_28_x86_64.whl` | 平台标签 ['manylinux_2_28_x86_64'] 不在目标平台 windows_amd64 的兼容标签序列内（序列共 2 项，按优先级从高到低） |

</details>

## 6. 选件变化时补丁覆盖能否延续

| 目标 | 切换前采用与覆盖 | 并行期采用与覆盖 | 提交后采用与覆盖 | 覆盖延续结论 |
| --- | --- | --- | --- | --- |
| T1-linux-x64-cp312-label | `ART-KR241-CP312-ML217`（kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_17_x86_64.whl）[patched] | `ART-KR241-CP312-ML217`（kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_17_x86_64.whl）[patched] | `ART-KR241-CP312-ML217`（kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_17_x86_64.whl）[patched] | 延续：三阶段同一 artifact_id 且台账已验证 |
| T2-linux-x64-cp312-glibc228 | `ART-KR241-CP312-ML217`（kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_17_x86_64.whl）[patched] | `ART-KR241-CP312-ML217`（kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_17_x86_64.whl）[patched] | `ART-KR241-CP312-ML228-NEW`（kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_28_x86_64.whl）[unpatched] | **不能延续**：提交后改采未登记的新 artifact_id，补丁只覆盖旧构建件 |
| T3-linux-x64-cp310-legacyabi | `ART-KR241-CP310-OLDABI`（kestrel_runtime-2.4.1-cp310-cp310-manylinux_2_17_x86_64.whl）[unpatched] | `ART-KR241-CP310-OLDABI`（kestrel_runtime-2.4.1-cp310-cp310-manylinux_2_17_x86_64.whl）[unpatched] | `ART-KR241-CP310-OLDABI`（kestrel_runtime-2.4.1-cp310-cp310-manylinux_2_17_x86_64.whl）[unpatched] | 不涉及切换：采用件始终无补丁登记 |
| T4-linux-x64-cp311-abi-scope | `ART-KR241-CP311-ML217`（kestrel_runtime-2.4.1-cp311-cp311-manylinux_2_17_x86_64.whl）[patched] | `ART-KR241-CP311-ML217`（kestrel_runtime-2.4.1-cp311-cp311-manylinux_2_17_x86_64.whl）[patched] | `ART-KR241-CP311-ML217`（kestrel_runtime-2.4.1-cp311-cp311-manylinux_2_17_x86_64.whl）[patched] | 延续：三阶段同一 artifact_id 且台账已验证 |
| T5-macos-arm64-cp312 | `ART-KR241-CP312-MACOS-ARM64`（kestrel_runtime-2.4.1-cp312-cp312-macosx_14_0_arm64.whl）[patched] | `ART-KR241-CP312-MACOS-ARM64`（kestrel_runtime-2.4.1-cp312-cp312-macosx_14_0_arm64.whl）[patched] | `ART-KR241-CP312-MACOS-ARM64`（kestrel_runtime-2.4.1-cp312-cp312-macosx_14_0_arm64.whl）[patched] | 延续：三阶段同一 artifact_id 且台账已验证 |
| T6-windows-amd64-cp312 | `ART-KR241-CP312-WINAMD64`（kestrel_runtime-2.4.1-cp312-cp312-win_amd64.whl）[patched] | `ART-KR241-CP312-WINAMD64`（kestrel_runtime-2.4.1-cp312-cp312-win_amd64.whl）[patched] | `ART-KR241-CP312-WINAMD64`（kestrel_runtime-2.4.1-cp312-cp312-win_amd64.whl）[patched] | 延续：三阶段同一 artifact_id 且台账已验证 |

覆盖判定只认 `patch-coverage.json` 中逐 `artifact_id` 的验证登记；即使新旧件文件名同属 `kestrel_runtime-2.4.1`、标签同族，也不视为同一发行件。

## 7. 回退结果（可由旧清单复算）

值班回退产物见 `migration_check/output/ROLLBACK_FOR_ONCALL.md` 与 `rollback-result.json`；复算命令：

```bash
.venv/bin/python migration_check/replay.py rollback
```

回退只读取 `data/targets-v1-old.json` 与 `data/manifest-v1-old.json`（加补丁台账做覆盖标注），不读取 v2 清单。分组复核结果：

| 复核分组 | 目标 | 回退后实际采用 artifact_id | 真正采用过的文件 | 恢复/持有补丁 |
| --- | --- | --- | --- | --- |
| 已恢复覆盖 | T2-linux-x64-cp312-glibc228 | `ART-KR241-CP312-ML217` | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_17_x86_64.whl` | KR-PATCH-241-01 |
| 回退后仍未覆盖 | T3-linux-x64-cp310-legacyabi | `ART-KR241-CP310-OLDABI` | `kestrel_runtime-2.4.1-cp310-cp310-manylinux_2_17_x86_64.whl` | 无 |
| 持续覆盖 | T1-linux-x64-cp312-label | `ART-KR241-CP312-ML217` | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_17_x86_64.whl` | KR-PATCH-241-01 |
| 持续覆盖 | T4-linux-x64-cp311-abi-scope | `ART-KR241-CP311-ML217` | `kestrel_runtime-2.4.1-cp311-cp311-manylinux_2_17_x86_64.whl` | KR-PATCH-241-01 |
| 持续覆盖 | T5-macos-arm64-cp312 | `ART-KR241-CP312-MACOS-ARM64` | `kestrel_runtime-2.4.1-cp312-cp312-macosx_14_0_arm64.whl` | KR-PATCH-241-01 |
| 持续覆盖 | T6-windows-amd64-cp312 | `ART-KR241-CP312-WINAMD64` | `kestrel_runtime-2.4.1-cp312-cp312-win_amd64.whl` | KR-PATCH-241-01 |

其中 `restored_coverage` 与 `still_uncovered_after_rollback` 两组必须分别开复核：前者（T2）回退后选件回到已验证的 `ART-KR241-CP312-ML217`，补丁覆盖恢复；后者（T3）回退到 `ART-KR241-CP310-OLDABI`，台账中没有该件的补丁验证记录，需要值班决定补验证或临时绕行。

## 8. 本机重放方法

```bash
# 一条命令完成三阶段重放 + 回退复算 + 全部断言，并刷新 output/ 下产物
.venv/bin/python migration_check/replay.py run

# 只跑核对断言（不写报告也可，退出码 0/1）
.venv/bin/python migration_check/replay.py verify

# 值班用：仅由旧清单复算回退结果
.venv/bin/python migration_check/replay.py rollback

# 或使用包装脚本 / pytest 回归
./migration_check/replay.sh run
.venv/bin/python -m pytest tests/migration -q
```

产物均为确定性生成（不含时间戳）；连续运行两次后 `migration_check/output/` 内文件应逐字节一致，可用 `shasum -a 256 migration_check/output/*` 比对。

## 9. 自动核对断言结果

| 断言 | 结果 | 核对内容 | 证据明细 |
| --- | --- | --- | --- |
| C01-manifest-integrity | ✅ PASS | 两版清单可被 dep-logic 解析、标签登记一致且 v2 为 v1 超集 | 9/7 个发行件文件名标签与登记一致，v2 包含 v1 全部 7 件 |
| C02-T1-display-only-keeps-artifact | ✅ PASS | T1 只改显示名：目标 spec 不变，切换前/并行/提交后/回退均采用同一原构建件 | spec_changed=False, display_name_changed=True; 四阶段采用 artifact_id=['ART-KR241-CP312-ML217', 'ART-KR241-CP312-ML217', 'ART-KR241-CP312-ML217', 'ART-KR241-CP312-ML217'] |
| C03-T2-switches-to-higher-priority-unverified-wheel | ✅ PASS | T2 提交后改用优先级更高但未核对的 manylinux_2_28 新 wheel | 切换前/并行采用 ART-KR241-CP312-ML217(score [3,12,2,18], patched)；并行期新件因平台标签不在 manylinux_2_17 序列被排除；提交后新件 ART-KR241-CP312-ML228-NEW score=[3, 12, 2, 29]（平台第 1/29 位）压过旧件 score=[3, 12, 2, 18]（平台第 12/29 位），且不在补丁台账 |
| C04-T4-old-abi-exits-support-scope | ✅ PASS | 旧 cp310 ABI 从 T4 的支持范围退出（区间收窄），T4 实际仍采用 cp311 构建件 | 旧目录候选含 ART-KR241-CP310-OLDABI（before 第 2/4、parallel 第 2/4）；新目录排除原因：Python/ABI 不兼容：Python 版本区间无交集：wheel 标签 cp310/cp310 对应 ==3.10.*，目标 requires_python===3.11.*；T4 四阶段采用 ['ART-KR241-CP311-ML217', 'ART-KR241-CP311-ML217', 'ART-KR241-CP311-ML217', 'ART-KR241-CP311-ML217'] |
| C05-T3-still-uncovered-after-rollback | ✅ PASS | T3 回退后仍采用未登记补丁的旧 ABI 件（需人工复核，不能随回退自动恢复覆盖） | 回退采用 ART-KR241-CP310-OLDABI / kestrel_runtime-2.4.1-cp310-cp310-manylinux_2_17_x86_64.whl，coverage=unpatched；提交后同为该件 |
| C06-rollback-recomputes-old-baseline | ✅ PASS | 回退结果可由旧清单复算：与切换前矩阵逐目标同文件、同评分 | 不一致目标: 无；6/6 目标回退选件与 before 完全一致 |
| C07-rollback-review-groups | ✅ PASS | 回退后分组可分别复核：已恢复覆盖={T2}，仍未覆盖={T3}，持续覆盖={T1,T4,T5,T6} | restored=['T2-linux-x64-cp312-glibc228']; still_uncovered=['T3-linux-x64-cp310-legacyabi']; continuously_covered=['T1-linux-x64-cp312-label', 'T4-linux-x64-cp311-abi-scope', 'T5-macos-arm64-cp312', 'T6-windows-amd64-cp312'] |
| C08-future-cp313-wheel-never-selected | ✅ PASS | CPython 3.13 新构建件在本批 6 个目标下均不被采用（无 py3.13 目标，且不扰动现有选件） | 全部阶段实际采用过的 artifact_id 集合=['ART-KR241-CP310-OLDABI', 'ART-KR241-CP311-ML217', 'ART-KR241-CP312-MACOS-ARM64', 'ART-KR241-CP312-ML217', 'ART-KR241-CP312-ML228-NEW', 'ART-KR241-CP312-WINAMD64'] |
| C09-selection-traceable-to-tag-basis | ✅ PASS | 每个实际采用结论都带 dep-logic 评分与命中的 python/ABI/平台标签依据 | 全部 24 个目标-阶段选件（含回退 6 个）均有标签依据且评分自洽 |
| C10-conclusions-trace-to-adopted-files | ✅ PASS | 每项结论可追到真正采用过的文件：artifact_id 与 filename 在候选记录中成对闭环 | 24 条采用记录均同时持有独立发行件标识与 wheel 文件名 |

**总体结果：全部断言通过 ✅**
