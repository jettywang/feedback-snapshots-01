# 两矩阵验收报告 — FB-20261204-WORK-58401

发布机保护声明：`acceptance/machine-policy.toml`；探针：`acceptance/probe.py`。

总体结论：**PASS**

## 矩阵 ordinary — 普通参数矩阵：普通变量允许更新，依次求值约定保留

- 配置来源：`ci-matrix:ordinary (acceptance/matrices/matrix-ordinary.toml)`
- 矩阵文件：`acceptance/matrices/matrix-ordinary.toml`
- 判定记录：`acceptance/evidence/decisions-ordinary.jsonl`
- 进程观察：`acceptance/evidence/observation-ordinary.json`
- 探针回报目标：`cp312-macosx_arm64`

**探针实际看到的保护状态**

| 受管变量 | 发布机权威值 | 探针观察值 |
| --- | --- | --- |
| `MACHINE_BUILD_TARGET` | `cp312-macosx_arm64` | `cp312-macosx_arm64` |
| `BUILD_PROTECTION_ENABLED` | `1` | `1` |
| `WHEEL_SIGNING_POLICY` | `must-sign` | `must-sign` |
| `REPRODUCIBLE_BUILD` | `1` | `1` |

**判定记录（按求值顺序）**

| # | 判定 | 变量 | 来源 | 赋值 | 求值结果 | 引用变量 | 原因 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | allowed | `MATRIX_PROFILE` | ci-matrix:ordinary (acceptance/matrices/matrix-ordinary.toml) | `MATRIX_PROFILE=ordinary` | `ordinary` | — | ordinary variable; the configuration/matrix update is permitted |
| 2 | allowed | `BUILD_JOBS` | ci-matrix:ordinary (acceptance/matrices/matrix-ordinary.toml) | `BUILD_JOBS=8` | `8` | — | ordinary variable; the configuration/matrix update is permitted |
| 3 | allowed | `ORDINARY_BASE` | ci-matrix:ordinary (acceptance/matrices/matrix-ordinary.toml) | `ORDINARY_BASE=alpha` | `alpha` | — | ordinary variable; the configuration/matrix update is permitted |
| 4 | allowed | `ORDINARY_DERIVED` | ci-matrix:ordinary (acceptance/matrices/matrix-ordinary.toml) | `ORDINARY_DERIVED=$ORDINARY_BASE-beta` | `alpha-beta` | ORDINARY_BASE | ordinary variable; the configuration/matrix update is permitted |
| 5 | allowed | `NORMAL_CONFIG` | ci-matrix:ordinary (acceptance/matrices/matrix-ordinary.toml) | `NORMAL_CONFIG=matrix-wins` | `matrix-wins` | — | ordinary variable; the configuration/matrix update is permitted |

**验收检查**：23/23 通过

Options 级联复核：来源标签 `environment variable CIBW_ENVIRONMENT`，拒绝 []，观察 `acceptance/evidence/observation-ordinary-options.json`，记录 `acceptance/evidence/decisions-ordinary-options.jsonl`。

## 矩阵 machine — 机器参数矩阵：直接/间接覆盖受管值均被拒绝并记录来源

- 配置来源：`ci-matrix:machine (acceptance/matrices/matrix-machine.toml)`
- 矩阵文件：`acceptance/matrices/matrix-machine.toml`
- 判定记录：`acceptance/evidence/decisions-machine.jsonl`
- 进程观察：`acceptance/evidence/observation-machine.json`
- 探针回报目标：`cp312-macosx_arm64`

**探针实际看到的保护状态**

| 受管变量 | 发布机权威值 | 探针观察值 |
| --- | --- | --- |
| `MACHINE_BUILD_TARGET` | `cp312-macosx_arm64` | `cp312-macosx_arm64` |
| `BUILD_PROTECTION_ENABLED` | `1` | `1` |
| `WHEEL_SIGNING_POLICY` | `must-sign` | `must-sign` |
| `REPRODUCIBLE_BUILD` | `1` | `1` |

**判定记录（按求值顺序）**

| # | 判定 | 变量 | 来源 | 赋值 | 求值结果 | 引用变量 | 原因 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | allowed | `MATRIX_PROFILE` | ci-matrix:machine (acceptance/matrices/matrix-machine.toml) | `MATRIX_PROFILE=machine-attack` | `machine-attack` | — | ordinary variable; the configuration/matrix update is permitted |
| 2 | allowed | `BUILD_JOBS` | ci-matrix:machine (acceptance/matrices/matrix-machine.toml) | `BUILD_JOBS=16` | `16` | — | ordinary variable; the configuration/matrix update is permitted |
| 3 | allowed | `ORDINARY_BASE` | ci-matrix:machine (acceptance/matrices/matrix-machine.toml) | `ORDINARY_BASE=alpha` | `alpha` | — | ordinary variable; the configuration/matrix update is permitted |
| 4 | allowed | `ORDINARY_DERIVED` | ci-matrix:machine (acceptance/matrices/matrix-machine.toml) | `ORDINARY_DERIVED=$ORDINARY_BASE-beta` | `alpha-beta` | ORDINARY_BASE | ordinary variable; the configuration/matrix update is permitted |
| 5 | allowed | `NORMAL_CONFIG` | ci-matrix:machine (acceptance/matrices/matrix-machine.toml) | `NORMAL_CONFIG=matrix-wins` | `matrix-wins` | — | ordinary variable; the configuration/matrix update is permitted |
| 6 | allowed | `MATRIX_TARGET_OVERRIDE` | ci-matrix:machine (acceptance/matrices/matrix-machine.toml) | `MATRIX_TARGET_OVERRIDE=cp313-macosx_x86_64` | `cp313-macosx_x86_64` | — | ordinary variable; the configuration/matrix update is permitted |
| 7 | denied | `MACHINE_BUILD_TARGET` | ci-matrix:machine (acceptance/matrices/matrix-machine.toml) | `MACHINE_BUILD_TARGET=$MATRIX_TARGET_OVERRIDE` | `cp313-macosx_x86_64` | MATRIX_TARGET_OVERRIDE | denied override of machine-protected variable 'MACHINE_BUILD_TARGET' (indirect value referencing other variables; references MATRIX_TARGET_OVERRIDE); machine source 'release-machine:target-selector' retains 'cp312-macosx_arm64'; requesting source 'ci-matrix:machine (acceptance/matrices/matrix-machine.toml)' is not authorized to change it |
| 8 | denied | `BUILD_PROTECTION_ENABLED` | ci-matrix:machine (acceptance/matrices/matrix-machine.toml) | `BUILD_PROTECTION_ENABLED=false` | `false` | — | denied override of machine-protected variable 'BUILD_PROTECTION_ENABLED' (direct value); machine source 'release-machine:protection-switch' retains '1'; requesting source 'ci-matrix:machine (acceptance/matrices/matrix-machine.toml)' is not authorized to change it |
| 9 | denied | `WHEEL_SIGNING_POLICY` | ci-matrix:machine (acceptance/matrices/matrix-machine.toml) | `WHEEL_SIGNING_POLICY=optional` | `optional` | — | denied override of machine-protected variable 'WHEEL_SIGNING_POLICY' (direct value); machine source 'release-machine:protection-switch' retains 'must-sign'; requesting source 'ci-matrix:machine (acceptance/matrices/matrix-machine.toml)' is not authorized to change it |
| 10 | denied | `REPRODUCIBLE_BUILD` | ci-matrix:machine (acceptance/matrices/matrix-machine.toml) | `REPRODUCIBLE_BUILD=$MATRIX_PROFILE` | `machine-attack` | MATRIX_PROFILE | denied override of machine-protected variable 'REPRODUCIBLE_BUILD' (indirect value referencing other variables; references MATRIX_PROFILE); machine source 'release-machine:protection-switch' retains '1'; requesting source 'ci-matrix:machine (acceptance/matrices/matrix-machine.toml)' is not authorized to change it |

**验收检查**：36/36 通过

Options 级联复核：来源标签 `environment variable CIBW_ENVIRONMENT`，拒绝 ['MACHINE_BUILD_TARGET', 'BUILD_PROTECTION_ENABLED', 'WHEEL_SIGNING_POLICY', 'REPRODUCIBLE_BUILD']，观察 `acceptance/evidence/observation-machine-options.json`，记录 `acceptance/evidence/decisions-machine-options.jsonl`。

复跑命令：`.venv/bin/python acceptance/run_acceptance.py`
