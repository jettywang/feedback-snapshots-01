# 值班回退手册 · kestrel_runtime 2.4.1 兼容标签迁移

这份结果可以**只由旧清单复算**：输入固定为 `migration_check/data/manifest-v1-old.json`、`migration_check/data/targets-v1-old.json` 和 `migration_check/data/patch-coverage.json`；复算命令：

```bash
.venv/bin/python migration_check/replay.py rollback
```

回退语义：把标签目录切回 `targets-v1-old`、选包输入回到旧清单 `manifest-v1-old`（7 个发行件，不含新构建端的 2 个新件）。复算结果与迁移核对报告中“切换前”矩阵逐目标同文件、同评分（断言 C06）。

## A. 回退后已恢复补丁覆盖（需确认关闭迁移变更）

| 目标 | 回退后采用 artifact_id | 回退后真正采用的文件 | 补丁 | 提交后偏离件 |
| --- | --- | --- | --- | --- |
| T2-linux-x64-cp312-glibc228 | `ART-KR241-CP312-ML217` | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_17_x86_64.whl` | KR-PATCH-241-01 | `ART-KR241-CP312-ML228-NEW`（提交后误采的未核对件） |

这一组目标在提交后被新标签规则带到了未核对的高优先级 wheel；回退后选件回到台账已验证的构建件，补丁覆盖随之恢复。

## B. 回退后仍未覆盖补丁（必须单独人工复核）

| 目标 | 回退后采用 artifact_id | 回退后真正采用的文件 | 补丁状态 | 台账备注 |
| --- | --- | --- | --- | --- |
| T3-linux-x64-cp310-legacyabi | `ART-KR241-CP310-OLDABI` | `kestrel_runtime-2.4.1-cp310-cp310-manylinux_2_17_x86_64.whl` | 无（台账未登记） | 旧 ABI 构建件：补丁系列未在该件上重放验证，回退选回它之后仍需人工复核补丁。 |

**注意：这一组不能因为执行了回退就标记为“补丁已覆盖”。** 回退只是把选件恢复到旧清单上的实际文件；该文件本身从未进入补丁验证台账，值班需对该件补做补丁重放/回归，或为该目标维持临时规避。

## C. 回退后覆盖持续有效（无需动作，留档）

| 目标 | 回退后采用 artifact_id | 真正采用过的文件 | 补丁 |
| --- | --- | --- | --- |
| T1-linux-x64-cp312-label | `ART-KR241-CP312-ML217` | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_17_x86_64.whl` | KR-PATCH-241-01 |
| T4-linux-x64-cp311-abi-scope | `ART-KR241-CP311-ML217` | `kestrel_runtime-2.4.1-cp311-cp311-manylinux_2_17_x86_64.whl` | KR-PATCH-241-01 |
| T5-macos-arm64-cp312 | `ART-KR241-CP312-MACOS-ARM64` | `kestrel_runtime-2.4.1-cp312-cp312-macosx_14_0_arm64.whl` | KR-PATCH-241-01 |
| T6-windows-amd64-cp312 | `ART-KR241-CP312-WINAMD64` | `kestrel_runtime-2.4.1-cp312-cp312-win_amd64.whl` | KR-PATCH-241-01 |

## D. 逐目标追溯明细（含标签依据与评分）

| 目标 | artifact_id | 采用文件 | 评分 | 标签依据与覆盖 |
| --- | --- | --- | --- | --- |
| T1-linux-x64-cp312-label | `ART-KR241-CP312-ML217` | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_17_x86_64.whl` | (3,12,2,18) | cp312/cp312 → py3.12·实现专属 ABI（cp/pp/pt）；平台 manylinux_2_17_x86_64 第 1/18 位（分 18）；覆盖=patched/KR-PATCH-241-01 |
| T2-linux-x64-cp312-glibc228 | `ART-KR241-CP312-ML217` | `kestrel_runtime-2.4.1-cp312-cp312-manylinux_2_17_x86_64.whl` | (3,12,2,18) | cp312/cp312 → py3.12·实现专属 ABI（cp/pp/pt）；平台 manylinux_2_17_x86_64 第 1/18 位（分 18）；覆盖=patched/KR-PATCH-241-01 |
| T3-linux-x64-cp310-legacyabi | `ART-KR241-CP310-OLDABI` | `kestrel_runtime-2.4.1-cp310-cp310-manylinux_2_17_x86_64.whl` | (3,10,2,18) | cp310/cp310 → py3.10·实现专属 ABI（cp/pp/pt）；平台 manylinux_2_17_x86_64 第 1/18 位（分 18）；覆盖=unpatched |
| T4-linux-x64-cp311-abi-scope | `ART-KR241-CP311-ML217` | `kestrel_runtime-2.4.1-cp311-cp311-manylinux_2_17_x86_64.whl` | (3,11,2,18) | cp311/cp311 → py3.11·实现专属 ABI（cp/pp/pt）；平台 manylinux_2_17_x86_64 第 1/18 位（分 18）；覆盖=patched/KR-PATCH-241-01 |
| T5-macos-arm64-cp312 | `ART-KR241-CP312-MACOS-ARM64` | `kestrel_runtime-2.4.1-cp312-cp312-macosx_14_0_arm64.whl` | (3,12,2,22) | cp312/cp312 → py3.12·实现专属 ABI（cp/pp/pt）；平台 macosx_14_0_arm64 第 1/22 位（分 22）；覆盖=patched/KR-PATCH-241-01 |
| T6-windows-amd64-cp312 | `ART-KR241-CP312-WINAMD64` | `kestrel_runtime-2.4.1-cp312-cp312-win_amd64.whl` | (3,12,2,2) | cp312/cp312 → py3.12·实现专属 ABI（cp/pp/pt）；平台 win_amd64 第 1/2 位（分 2）；覆盖=patched/KR-PATCH-241-01 |

## E. 复核清单

- ✅ `C01-manifest-integrity` 两版清单可被 dep-logic 解析、标签登记一致且 v2 为 v1 超集
- ✅ `C02-T1-display-only-keeps-artifact` T1 只改显示名：目标 spec 不变，切换前/并行/提交后/回退均采用同一原构建件
- ✅ `C03-T2-switches-to-higher-priority-unverified-wheel` T2 提交后改用优先级更高但未核对的 manylinux_2_28 新 wheel
- ✅ `C04-T4-old-abi-exits-support-scope` 旧 cp310 ABI 从 T4 的支持范围退出（区间收窄），T4 实际仍采用 cp311 构建件
- ✅ `C05-T3-still-uncovered-after-rollback` T3 回退后仍采用未登记补丁的旧 ABI 件（需人工复核，不能随回退自动恢复覆盖）
- ✅ `C06-rollback-recomputes-old-baseline` 回退结果可由旧清单复算：与切换前矩阵逐目标同文件、同评分
- ✅ `C07-rollback-review-groups` 回退后分组可分别复核：已恢复覆盖={T2}，仍未覆盖={T3}，持续覆盖={T1,T4,T5,T6}
- ✅ `C08-future-cp313-wheel-never-selected` CPython 3.13 新构建件在本批 6 个目标下均不被采用（无 py3.13 目标，且不扰动现有选件）
- ✅ `C09-selection-traceable-to-tag-basis` 每个实际采用结论都带 dep-logic 评分与命中的 python/ABI/平台标签依据
- ✅ `C10-conclusions-trace-to-adopted-files` 每项结论可追到真正采用过的文件：artifact_id 与 filename 在候选记录中成对闭环

机器可读结果：`migration_check/output/rollback-result.json`（含完整候选排序、排除原因与分组）。
