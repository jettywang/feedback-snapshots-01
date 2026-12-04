# 目标环境准入重放报告（dep-logic）

- 报告生成时间（UTC）：`2026-12-04T19:30:53.408544+00:00`
- 任务：`FB-20261205-WORK-58436`
- 运行 Python：`3.12.11`（`/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/58436/workspace-002/.venv/bin/python`）
- 契约自检：**全部通过**

## 1. 进程自检（真实调试宿主，仅诊断）

- 实测 `EnvSpec.current()`：`(==3.12.11, macos_26_5_arm64, cpython)`
- `as_dict()`：`{"requires_python": "==3.12.11", "platform": "macos_26_5_arm64", "implementation": "cpython", "gil_disabled": false}`
- `EnvSpec.markers()` 实际返回：`{"python_version": "3.12", "python_full_version": "3.12.11", "implementation_name": "cpython", "platform_python_implementation": "CPython"}`
- 该结果来自运行本脚本的真实机器；它只回答“重放跑在哪”，不参与目标审批。

## 2. 平台字符串登记契约

| 登记表字符串 | 解析结果 | sys_platform | platform_system | machine |
| --- | --- | --- | --- | --- |
| `manylinux_2_28_x86_64` | `manylinux_2_28_x86_64` (Manylinux/x86_64) | `linux` | `Linux` | `x86_64` |
| `manylinux_2_17_aarch64` | `manylinux_2_17_aarch64` (Manylinux/aarch64) | `linux` | `Linux` | `aarch64` |
| `macos_13_0_arm64` | `macos_13_0_arm64` (Macos/aarch64) | `darwin` | `Darwin` | `arm64` |
| `macos_x86_64` | `macos_14_0_x86_64` (Macos/x86_64) | `darwin` | `Darwin` | `x86_64` |
| `windows_amd64` | `windows_amd64` (Windows/x86_64) | `win32` | `Windows` | `AMD64` |
| `alpine` | `musllinux_1_2_x86_64` (Musllinux/x86_64) | `linux` | `Linux` | `x86_64` |
| `linux` | `manylinux_2_40_x86_64` (Manylinux/x86_64) | `linux` | `Linux` | `x86_64` |
| `macosx_13_0_arm64` | ❌ PlatformError: Unsupported platform macosx_13_0_arm64 | `—` | `—` | `—` |
| `win_amd64` | `win_x86_64` (Generic/x86_64) | `linux` | `Linux` | `x86_64` |

## 3. 四格重放结果（2 虚拟宿主 × 2 目标）

### T-FULL-linux-x64-py311@H1

- 目标：`T-FULL-linux-x64-py311` — 完整目标：manylinux_2_28_x86_64 + CPython 3.11.9 + GIL
- 宿主（仅执行/诊断上下文）：`H1` H1 虚拟构建宿主：Linux manylinux_2_28 x86_64 / CPython 3.11.9
- 封闭 marker 环境（仅来自目标登记）：`{"python_version": "3.11", "python_full_version": "3.11.9", "os_name": "posix", "sys_platform": "linux", "platform_machine": "x86_64", "platform_system": "Linux", "implementation_name": "cpython", "platform_python_implementation": "CPython"}`

| 候选工件 | 库标签 rank | 标签门 | 守卫 Marker | 宿主原始 Marker | 决策 | 阻塞/依据 |
| --- | --- | --- | --- | --- | --- | --- |
| `depdemo-1.0.0-cp311-cp311-manylinux_2_28_x86_64.whl` | `(3, 11, 2, 29)` | ok | PASS | PASS | **ALLOW** | 平台标签命中 ['manylinux_2_28_x86_64'] |
| `depdemo-1.0.0-cp311-cp311-manylinux_2_17_x86_64.whl` | `(3, 11, 2, 18)` | ok | PASS | PASS | **ALLOW** | 平台标签命中 ['manylinux_2_17_x86_64'] |
| `depdemo-1.0.0-cp311-abi3-manylinux_2_28_x86_64.whl` | `(3, 11, 1, 29)` | ok | PASS | PASS | **ALLOW** | 平台标签命中 ['manylinux_2_28_x86_64'] |
| `depdemo-1.0.0-cp311-cp311-manylinux_2_34_x86_64.whl` | `—` | FAIL | PASS | PASS | **REJECT** | tag-gate:平台标签 ['manylinux_2_34_x86_64'] 不在目标兼容标签集合内 |
| `depdemo-1.0.0-cp311-cp311-musllinux_1_2_x86_64.whl` | `—` | FAIL | PASS | PASS | **REJECT** | tag-gate:平台标签 ['musllinux_1_2_x86_64'] 不在目标兼容标签集合内 |
| `depdemo-1.0.0-cp311-cp311-win_amd64.whl` | `—` | FAIL | FAIL | FAIL | **REJECT** | tag-gate:平台标签 ['win_amd64'] 不在目标兼容标签集合内 |
| `depdemo-1.0.0-cp311-cp311-macosx_13_0_arm64.whl` | `—` | FAIL | FAIL | FAIL | **REJECT** | tag-gate:平台标签 ['macosx_13_0_arm64'] 不在目标兼容标签集合内 |
| `depdemo-1.0.0-cp311-cp311-manylinux_2_28_aarch64.whl` | `—` | FAIL | PASS | PASS | **REJECT** | tag-gate:平台标签 ['manylinux_2_28_aarch64'] 不在目标兼容标签集合内 |
| `depdemo-1.0.0-cp312-cp312-manylinux_2_28_x86_64.whl` | `—` | FAIL | FAIL | FAIL | **REJECT** | tag-gate:python 标签 cp312 落在 ==3.11.9 之外 |
| `depdemo-1.0.0-cp311-cp311t-manylinux_2_28_x86_64.whl` | `—` | FAIL | NONE | NONE | **REJECT** | tag-gate:abi cp311t 与 gil_disabled=False 冲突 |
| `depdemo-1.0.0-cp311-abi3t-manylinux_2_28_x86_64.whl` | `—` | FAIL | NONE | NONE | **REJECT** | tag-gate:abi abi3t 与 gil_disabled=False 冲突 |
| `depdemo-1.0.0-pp311-pypy311_pp73-manylinux_2_28_x86_64.whl` | `—` | FAIL | NONE | NONE | **REJECT** | tag-gate:python 标签 pp311 与登记实现 cpython 不符 |
| `depdemo-1.0.0-py3-none-any.whl` | `(3, 0, 0, 1)` | ok | PASS | PASS | **ALLOW** | 平台标签命中 ['any'] |
| `depdemo-1.0.0-py311-none-any.whl` | `(3, 11, 0, 1)` | ok | PASS | PASS | **ALLOW** | 平台标签命中 ['any'] |
| `depdemo-1.0.0-py3-none-manylinux_2_28_x86_64.whl` | `(3, 0, 0, 29)` | ok | PASS | PASS | **ALLOW** | 平台标签命中 ['manylinux_2_28_x86_64'] |
| `depdemo-1.1.0-cp311-cp311-manylinux_2_28_x86_64.whl` | `(3, 11, 2, 29)` | ok | UNKNOWN | PASS | **PENDING** | marker-unresolved:platform_release |
| `depdemo-2.0.0-py3-none-any.whl` | `(3, 0, 0, 1)` | ok | FAIL | FAIL | **REJECT** | marker-evaluates-false-under-target-env |
| `depdemo-2.1.0-py3-none-any.whl` | `(3, 0, 0, 1)` | ok | UNKNOWN | PASS | **PENDING** | marker-unresolved:platform_release |

- 审批许可清单（ALLOW，6）：
  - `depdemo-1.0.0-cp311-cp311-manylinux_2_28_x86_64.whl`
  - `depdemo-1.0.0-cp311-cp311-manylinux_2_17_x86_64.whl`
  - `depdemo-1.0.0-cp311-abi3-manylinux_2_28_x86_64.whl`
  - `depdemo-1.0.0-py3-none-any.whl`
  - `depdemo-1.0.0-py311-none-any.whl`
  - `depdemo-1.0.0-py3-none-manylinux_2_28_x86_64.whl`

### T-FULL-linux-x64-py311@H2

- 目标：`T-FULL-linux-x64-py311` — 完整目标：manylinux_2_28_x86_64 + CPython 3.11.9 + GIL
- 宿主（仅执行/诊断上下文）：`H2` H2 虚拟调试宿主：Windows 10 amd64 / CPython 3.11.9
- 封闭 marker 环境（仅来自目标登记）：`{"python_version": "3.11", "python_full_version": "3.11.9", "os_name": "posix", "sys_platform": "linux", "platform_machine": "x86_64", "platform_system": "Linux", "implementation_name": "cpython", "platform_python_implementation": "CPython"}`

| 候选工件 | 库标签 rank | 标签门 | 守卫 Marker | 宿主原始 Marker | 决策 | 阻塞/依据 |
| --- | --- | --- | --- | --- | --- | --- |
| `depdemo-1.0.0-cp311-cp311-manylinux_2_28_x86_64.whl` | `(3, 11, 2, 29)` | ok | PASS | FAIL | **ALLOW** | 平台标签命中 ['manylinux_2_28_x86_64'] |
| `depdemo-1.0.0-cp311-cp311-manylinux_2_17_x86_64.whl` | `(3, 11, 2, 18)` | ok | PASS | FAIL | **ALLOW** | 平台标签命中 ['manylinux_2_17_x86_64'] |
| `depdemo-1.0.0-cp311-abi3-manylinux_2_28_x86_64.whl` | `(3, 11, 1, 29)` | ok | PASS | PASS | **ALLOW** | 平台标签命中 ['manylinux_2_28_x86_64'] |
| `depdemo-1.0.0-cp311-cp311-manylinux_2_34_x86_64.whl` | `—` | FAIL | PASS | FAIL | **REJECT** | tag-gate:平台标签 ['manylinux_2_34_x86_64'] 不在目标兼容标签集合内 |
| `depdemo-1.0.0-cp311-cp311-musllinux_1_2_x86_64.whl` | `—` | FAIL | PASS | FAIL | **REJECT** | tag-gate:平台标签 ['musllinux_1_2_x86_64'] 不在目标兼容标签集合内 |
| `depdemo-1.0.0-cp311-cp311-win_amd64.whl` | `—` | FAIL | FAIL | PASS | **REJECT** | tag-gate:平台标签 ['win_amd64'] 不在目标兼容标签集合内 |
| `depdemo-1.0.0-cp311-cp311-macosx_13_0_arm64.whl` | `—` | FAIL | FAIL | FAIL | **REJECT** | tag-gate:平台标签 ['macosx_13_0_arm64'] 不在目标兼容标签集合内 |
| `depdemo-1.0.0-cp311-cp311-manylinux_2_28_aarch64.whl` | `—` | FAIL | PASS | FAIL | **REJECT** | tag-gate:平台标签 ['manylinux_2_28_aarch64'] 不在目标兼容标签集合内 |
| `depdemo-1.0.0-cp312-cp312-manylinux_2_28_x86_64.whl` | `—` | FAIL | FAIL | FAIL | **REJECT** | tag-gate:python 标签 cp312 落在 ==3.11.9 之外 |
| `depdemo-1.0.0-cp311-cp311t-manylinux_2_28_x86_64.whl` | `—` | FAIL | NONE | NONE | **REJECT** | tag-gate:abi cp311t 与 gil_disabled=False 冲突 |
| `depdemo-1.0.0-cp311-abi3t-manylinux_2_28_x86_64.whl` | `—` | FAIL | NONE | NONE | **REJECT** | tag-gate:abi abi3t 与 gil_disabled=False 冲突 |
| `depdemo-1.0.0-pp311-pypy311_pp73-manylinux_2_28_x86_64.whl` | `—` | FAIL | NONE | NONE | **REJECT** | tag-gate:python 标签 pp311 与登记实现 cpython 不符 |
| `depdemo-1.0.0-py3-none-any.whl` | `(3, 0, 0, 1)` | ok | PASS | PASS | **ALLOW** | 平台标签命中 ['any'] |
| `depdemo-1.0.0-py311-none-any.whl` | `(3, 11, 0, 1)` | ok | PASS | PASS | **ALLOW** | 平台标签命中 ['any'] |
| `depdemo-1.0.0-py3-none-manylinux_2_28_x86_64.whl` | `(3, 0, 0, 29)` | ok | PASS | FAIL | **ALLOW** | 平台标签命中 ['manylinux_2_28_x86_64'] |
| `depdemo-1.1.0-cp311-cp311-manylinux_2_28_x86_64.whl` | `(3, 11, 2, 29)` | ok | UNKNOWN | PASS | **PENDING** | marker-unresolved:platform_release |
| `depdemo-2.0.0-py3-none-any.whl` | `(3, 0, 0, 1)` | ok | FAIL | PASS | **REJECT** | marker-evaluates-false-under-target-env |
| `depdemo-2.1.0-py3-none-any.whl` | `(3, 0, 0, 1)` | ok | UNKNOWN | PASS | **PENDING** | marker-unresolved:platform_release |

- 审批许可清单（ALLOW，6）：
  - `depdemo-1.0.0-cp311-cp311-manylinux_2_28_x86_64.whl`
  - `depdemo-1.0.0-cp311-cp311-manylinux_2_17_x86_64.whl`
  - `depdemo-1.0.0-cp311-abi3-manylinux_2_28_x86_64.whl`
  - `depdemo-1.0.0-py3-none-any.whl`
  - `depdemo-1.0.0-py311-none-any.whl`
  - `depdemo-1.0.0-py3-none-manylinux_2_28_x86_64.whl`

### T-MISSING-PLATFORM-linux-x64-py311@H1

- 目标：`T-MISSING-PLATFORM-linux-x64-py311` — 缺一个兼容性条件的目标：未登记 platform（其余字段完整）
- 宿主（仅执行/诊断上下文）：`H1` H1 虚拟构建宿主：Linux manylinux_2_28 x86_64 / CPython 3.11.9
- 封闭 marker 环境（仅来自目标登记）：`{"python_version": "3.11", "python_full_version": "3.11.9", "implementation_name": "cpython", "platform_python_implementation": "CPython"}`
- ⚠️ 登记问题 `platform`（missing-condition）：平台相关工件不可验证；仅纯 any 工件可降级放行，其余 REJECT/PENDING，禁止用宿主平台补齐。

| 候选工件 | 库标签 rank | 标签门 | 守卫 Marker | 宿主原始 Marker | 决策 | 阻塞/依据 |
| --- | --- | --- | --- | --- | --- | --- |
| `depdemo-1.0.0-cp311-cp311-manylinux_2_28_x86_64.whl` | `(3, 11, 2, -1)` | FAIL | UNKNOWN | PASS | **REJECT** | tag-gate:platform 兼容性条件缺失：平台相关标签不可验证（禁止宿主补齐） |
| `depdemo-1.0.0-cp311-cp311-manylinux_2_17_x86_64.whl` | `(3, 11, 2, -1)` | FAIL | UNKNOWN | PASS | **REJECT** | tag-gate:platform 兼容性条件缺失：平台相关标签不可验证（禁止宿主补齐） |
| `depdemo-1.0.0-cp311-abi3-manylinux_2_28_x86_64.whl` | `(3, 11, 1, -1)` | FAIL | PASS | PASS | **REJECT** | tag-gate:platform 兼容性条件缺失：平台相关标签不可验证（禁止宿主补齐） |
| `depdemo-1.0.0-cp311-cp311-manylinux_2_34_x86_64.whl` | `(3, 11, 2, -1)` | FAIL | UNKNOWN | PASS | **REJECT** | tag-gate:platform 兼容性条件缺失：平台相关标签不可验证（禁止宿主补齐） |
| `depdemo-1.0.0-cp311-cp311-musllinux_1_2_x86_64.whl` | `(3, 11, 2, -1)` | FAIL | UNKNOWN | PASS | **REJECT** | tag-gate:platform 兼容性条件缺失：平台相关标签不可验证（禁止宿主补齐） |
| `depdemo-1.0.0-cp311-cp311-win_amd64.whl` | `(3, 11, 2, -1)` | FAIL | UNKNOWN | FAIL | **REJECT** | tag-gate:platform 兼容性条件缺失：平台相关标签不可验证（禁止宿主补齐） |
| `depdemo-1.0.0-cp311-cp311-macosx_13_0_arm64.whl` | `(3, 11, 2, -1)` | FAIL | UNKNOWN | FAIL | **REJECT** | tag-gate:platform 兼容性条件缺失：平台相关标签不可验证（禁止宿主补齐） |
| `depdemo-1.0.0-cp311-cp311-manylinux_2_28_aarch64.whl` | `(3, 11, 2, -1)` | FAIL | UNKNOWN | PASS | **REJECT** | tag-gate:platform 兼容性条件缺失：平台相关标签不可验证（禁止宿主补齐） |
| `depdemo-1.0.0-cp312-cp312-manylinux_2_28_x86_64.whl` | `—` | FAIL | FAIL | FAIL | **REJECT** | tag-gate:python 标签 cp312 落在 ==3.11.9 之外 |
| `depdemo-1.0.0-cp311-cp311t-manylinux_2_28_x86_64.whl` | `—` | FAIL | NONE | NONE | **REJECT** | tag-gate:abi cp311t 与 gil_disabled=False 冲突 |
| `depdemo-1.0.0-cp311-abi3t-manylinux_2_28_x86_64.whl` | `—` | FAIL | NONE | NONE | **REJECT** | tag-gate:abi abi3t 与 gil_disabled=False 冲突 |
| `depdemo-1.0.0-pp311-pypy311_pp73-manylinux_2_28_x86_64.whl` | `—` | FAIL | NONE | NONE | **REJECT** | tag-gate:python 标签 pp311 与登记实现 cpython 不符 |
| `depdemo-1.0.0-py3-none-any.whl` | `(3, 0, 0, -1)` | ok | PASS | PASS | **DEGRADED_ALLOW** | target-field-missing:platform（仅平台无关工件降级放行） |
| `depdemo-1.0.0-py311-none-any.whl` | `(3, 11, 0, -1)` | ok | PASS | PASS | **DEGRADED_ALLOW** | target-field-missing:platform（仅平台无关工件降级放行） |
| `depdemo-1.0.0-py3-none-manylinux_2_28_x86_64.whl` | `(3, 0, 0, -1)` | FAIL | UNKNOWN | PASS | **REJECT** | tag-gate:platform 兼容性条件缺失：平台相关标签不可验证（禁止宿主补齐） |
| `depdemo-1.1.0-cp311-cp311-manylinux_2_28_x86_64.whl` | `(3, 11, 2, -1)` | FAIL | UNKNOWN | PASS | **REJECT** | tag-gate:platform 兼容性条件缺失：平台相关标签不可验证（禁止宿主补齐） |
| `depdemo-2.0.0-py3-none-any.whl` | `(3, 0, 0, -1)` | ok | UNKNOWN | FAIL | **PENDING** | marker-unresolved:sys_platform |
| `depdemo-2.1.0-py3-none-any.whl` | `(3, 0, 0, -1)` | ok | UNKNOWN | PASS | **PENDING** | marker-unresolved:platform_release |

- 审批许可清单（ALLOW，0）：
- 降级许可清单（DEGRADED_ALLOW，2，缺 platform 条件）：
  - `depdemo-1.0.0-py3-none-any.whl`
  - `depdemo-1.0.0-py311-none-any.whl`

### T-MISSING-PLATFORM-linux-x64-py311@H2

- 目标：`T-MISSING-PLATFORM-linux-x64-py311` — 缺一个兼容性条件的目标：未登记 platform（其余字段完整）
- 宿主（仅执行/诊断上下文）：`H2` H2 虚拟调试宿主：Windows 10 amd64 / CPython 3.11.9
- 封闭 marker 环境（仅来自目标登记）：`{"python_version": "3.11", "python_full_version": "3.11.9", "implementation_name": "cpython", "platform_python_implementation": "CPython"}`
- ⚠️ 登记问题 `platform`（missing-condition）：平台相关工件不可验证；仅纯 any 工件可降级放行，其余 REJECT/PENDING，禁止用宿主平台补齐。

| 候选工件 | 库标签 rank | 标签门 | 守卫 Marker | 宿主原始 Marker | 决策 | 阻塞/依据 |
| --- | --- | --- | --- | --- | --- | --- |
| `depdemo-1.0.0-cp311-cp311-manylinux_2_28_x86_64.whl` | `(3, 11, 2, -1)` | FAIL | UNKNOWN | FAIL | **REJECT** | tag-gate:platform 兼容性条件缺失：平台相关标签不可验证（禁止宿主补齐） |
| `depdemo-1.0.0-cp311-cp311-manylinux_2_17_x86_64.whl` | `(3, 11, 2, -1)` | FAIL | UNKNOWN | FAIL | **REJECT** | tag-gate:platform 兼容性条件缺失：平台相关标签不可验证（禁止宿主补齐） |
| `depdemo-1.0.0-cp311-abi3-manylinux_2_28_x86_64.whl` | `(3, 11, 1, -1)` | FAIL | PASS | PASS | **REJECT** | tag-gate:platform 兼容性条件缺失：平台相关标签不可验证（禁止宿主补齐） |
| `depdemo-1.0.0-cp311-cp311-manylinux_2_34_x86_64.whl` | `(3, 11, 2, -1)` | FAIL | UNKNOWN | FAIL | **REJECT** | tag-gate:platform 兼容性条件缺失：平台相关标签不可验证（禁止宿主补齐） |
| `depdemo-1.0.0-cp311-cp311-musllinux_1_2_x86_64.whl` | `(3, 11, 2, -1)` | FAIL | UNKNOWN | FAIL | **REJECT** | tag-gate:platform 兼容性条件缺失：平台相关标签不可验证（禁止宿主补齐） |
| `depdemo-1.0.0-cp311-cp311-win_amd64.whl` | `(3, 11, 2, -1)` | FAIL | UNKNOWN | PASS | **REJECT** | tag-gate:platform 兼容性条件缺失：平台相关标签不可验证（禁止宿主补齐） |
| `depdemo-1.0.0-cp311-cp311-macosx_13_0_arm64.whl` | `(3, 11, 2, -1)` | FAIL | UNKNOWN | FAIL | **REJECT** | tag-gate:platform 兼容性条件缺失：平台相关标签不可验证（禁止宿主补齐） |
| `depdemo-1.0.0-cp311-cp311-manylinux_2_28_aarch64.whl` | `(3, 11, 2, -1)` | FAIL | UNKNOWN | FAIL | **REJECT** | tag-gate:platform 兼容性条件缺失：平台相关标签不可验证（禁止宿主补齐） |
| `depdemo-1.0.0-cp312-cp312-manylinux_2_28_x86_64.whl` | `—` | FAIL | FAIL | FAIL | **REJECT** | tag-gate:python 标签 cp312 落在 ==3.11.9 之外 |
| `depdemo-1.0.0-cp311-cp311t-manylinux_2_28_x86_64.whl` | `—` | FAIL | NONE | NONE | **REJECT** | tag-gate:abi cp311t 与 gil_disabled=False 冲突 |
| `depdemo-1.0.0-cp311-abi3t-manylinux_2_28_x86_64.whl` | `—` | FAIL | NONE | NONE | **REJECT** | tag-gate:abi abi3t 与 gil_disabled=False 冲突 |
| `depdemo-1.0.0-pp311-pypy311_pp73-manylinux_2_28_x86_64.whl` | `—` | FAIL | NONE | NONE | **REJECT** | tag-gate:python 标签 pp311 与登记实现 cpython 不符 |
| `depdemo-1.0.0-py3-none-any.whl` | `(3, 0, 0, -1)` | ok | PASS | PASS | **DEGRADED_ALLOW** | target-field-missing:platform（仅平台无关工件降级放行） |
| `depdemo-1.0.0-py311-none-any.whl` | `(3, 11, 0, -1)` | ok | PASS | PASS | **DEGRADED_ALLOW** | target-field-missing:platform（仅平台无关工件降级放行） |
| `depdemo-1.0.0-py3-none-manylinux_2_28_x86_64.whl` | `(3, 0, 0, -1)` | FAIL | UNKNOWN | FAIL | **REJECT** | tag-gate:platform 兼容性条件缺失：平台相关标签不可验证（禁止宿主补齐） |
| `depdemo-1.1.0-cp311-cp311-manylinux_2_28_x86_64.whl` | `(3, 11, 2, -1)` | FAIL | UNKNOWN | PASS | **REJECT** | tag-gate:platform 兼容性条件缺失：平台相关标签不可验证（禁止宿主补齐） |
| `depdemo-2.0.0-py3-none-any.whl` | `(3, 0, 0, -1)` | ok | UNKNOWN | PASS | **PENDING** | marker-unresolved:sys_platform |
| `depdemo-2.1.0-py3-none-any.whl` | `(3, 0, 0, -1)` | ok | UNKNOWN | PASS | **PENDING** | marker-unresolved:platform_release |

- 审批许可清单（ALLOW，0）：
- 降级许可清单（DEGRADED_ALLOW，2，缺 platform 条件）：
  - `depdemo-1.0.0-py3-none-any.whl`
  - `depdemo-1.0.0-py311-none-any.whl`

## 4. 宿主无关性契约

| 目标 | ALLOW 集合 H1==H2 | 含降级集合 H1==H2 |
| --- | --- | --- |
| `T-FULL-linux-x64-py311` | ✅ | ✅ |
| `T-MISSING-PLATFORM-linux-x64-py311` | ✅ | ✅ |

## 5. 宿主补齐反例（禁止路径）
- H1 虚拟构建宿主：Linux manylinux_2_28 x86_64 / CPython 3.11.9 用自身值补齐缺 platform 目标后，库标签兼容集合（9）：
  - `depdemo-1.0.0-cp311-abi3-manylinux_2_28_x86_64.whl`
  - `depdemo-1.0.0-cp311-cp311-manylinux_2_17_x86_64.whl`
  - `depdemo-1.0.0-cp311-cp311-manylinux_2_28_x86_64.whl`
  - `depdemo-1.0.0-py3-none-any.whl`
  - `depdemo-1.0.0-py3-none-manylinux_2_28_x86_64.whl`
  - `depdemo-1.0.0-py311-none-any.whl`
  - `depdemo-1.1.0-cp311-cp311-manylinux_2_28_x86_64.whl`
  - `depdemo-2.0.0-py3-none-any.whl`
  - `depdemo-2.1.0-py3-none-any.whl`
- H2 虚拟调试宿主：Windows 10 amd64 / CPython 3.11.9 用自身值补齐缺 platform 目标后，库标签兼容集合（5）：
  - `depdemo-1.0.0-cp311-cp311-win_amd64.whl`
  - `depdemo-1.0.0-py3-none-any.whl`
  - `depdemo-1.0.0-py311-none-any.whl`
  - `depdemo-2.0.0-py3-none-any.whl`
  - `depdemo-2.1.0-py3-none-any.whl`
- 两宿主集合是否分歧：**是** — 同一缺 platform 目标若用宿主值补齐，H1 与 H2 选出的平台相关工件集合不同；这证明宿主值不能替待部署目标作决定。

## 6. 许可清单（获选工件）

### T-FULL-linux-x64-py311@H1

| 工件 | 准入类别 | rank | Marker | SPDX | 许可文件 |
| --- | --- | --- | --- | --- | --- |
| `depdemo-1.0.0-cp311-abi3-manylinux_2_28_x86_64.whl` | ALLOW | `(3, 11, 1, 29)` | PASS | Apache-2.0 | `LICENSES/Apache-2.0.txt` |
| `depdemo-1.0.0-cp311-cp311-manylinux_2_17_x86_64.whl` | ALLOW | `(3, 11, 2, 18)` | PASS | Apache-2.0 | `LICENSES/Apache-2.0.txt` |
| `depdemo-1.0.0-cp311-cp311-manylinux_2_28_x86_64.whl` | ALLOW | `(3, 11, 2, 29)` | PASS | Apache-2.0 | `LICENSES/Apache-2.0.txt` |
| `depdemo-1.0.0-py3-none-any.whl` | ALLOW | `(3, 0, 0, 1)` | PASS | Apache-2.0 | `LICENSES/Apache-2.0.txt` |
| `depdemo-1.0.0-py3-none-manylinux_2_28_x86_64.whl` | ALLOW | `(3, 0, 0, 29)` | PASS | Apache-2.0 | `LICENSES/Apache-2.0.txt` |
| `depdemo-1.0.0-py311-none-any.whl` | ALLOW | `(3, 11, 0, 1)` | PASS | Apache-2.0 | `LICENSES/Apache-2.0.txt` |

- 许可汇总：Apache-2.0×6

### T-FULL-linux-x64-py311@H2

| 工件 | 准入类别 | rank | Marker | SPDX | 许可文件 |
| --- | --- | --- | --- | --- | --- |
| `depdemo-1.0.0-cp311-abi3-manylinux_2_28_x86_64.whl` | ALLOW | `(3, 11, 1, 29)` | PASS | Apache-2.0 | `LICENSES/Apache-2.0.txt` |
| `depdemo-1.0.0-cp311-cp311-manylinux_2_17_x86_64.whl` | ALLOW | `(3, 11, 2, 18)` | PASS | Apache-2.0 | `LICENSES/Apache-2.0.txt` |
| `depdemo-1.0.0-cp311-cp311-manylinux_2_28_x86_64.whl` | ALLOW | `(3, 11, 2, 29)` | PASS | Apache-2.0 | `LICENSES/Apache-2.0.txt` |
| `depdemo-1.0.0-py3-none-any.whl` | ALLOW | `(3, 0, 0, 1)` | PASS | Apache-2.0 | `LICENSES/Apache-2.0.txt` |
| `depdemo-1.0.0-py3-none-manylinux_2_28_x86_64.whl` | ALLOW | `(3, 0, 0, 29)` | PASS | Apache-2.0 | `LICENSES/Apache-2.0.txt` |
| `depdemo-1.0.0-py311-none-any.whl` | ALLOW | `(3, 11, 0, 1)` | PASS | Apache-2.0 | `LICENSES/Apache-2.0.txt` |

- 许可汇总：Apache-2.0×6

### T-MISSING-PLATFORM-linux-x64-py311@H1

| 工件 | 准入类别 | rank | Marker | SPDX | 许可文件 |
| --- | --- | --- | --- | --- | --- |
| `depdemo-1.0.0-py3-none-any.whl` | DEGRADED_ALLOW | `(3, 0, 0, -1)` | PASS | Apache-2.0 | `LICENSES/Apache-2.0.txt` |
| `depdemo-1.0.0-py311-none-any.whl` | DEGRADED_ALLOW | `(3, 11, 0, -1)` | PASS | Apache-2.0 | `LICENSES/Apache-2.0.txt` |

- 许可汇总：Apache-2.0×2

### T-MISSING-PLATFORM-linux-x64-py311@H2

| 工件 | 准入类别 | rank | Marker | SPDX | 许可文件 |
| --- | --- | --- | --- | --- | --- |
| `depdemo-1.0.0-py3-none-any.whl` | DEGRADED_ALLOW | `(3, 0, 0, -1)` | PASS | Apache-2.0 | `LICENSES/Apache-2.0.txt` |
| `depdemo-1.0.0-py311-none-any.whl` | DEGRADED_ALLOW | `(3, 11, 0, -1)` | PASS | Apache-2.0 | `LICENSES/Apache-2.0.txt` |

- 许可汇总：Apache-2.0×2

## 7. 契约检查

- ✅ 四格重放完成；完整目标两宿主候选集合一致且等于契约期望。
- ✅ 缺 platform 目标两宿主许可集合一致（仅 2 个纯 any 工件降级放行）。
- ✅ 标签库结果与封闭标签门在完整目标上全部一致。
- ✅ 宿主补齐反例在 H1/H2 上产生分歧集合；原始宿主 marker 求值存在分歧证据。
