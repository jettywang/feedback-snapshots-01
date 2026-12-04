# dep-logic 环境模型接入选择：目标登记决定选件，宿主探测只做诊断

> 任务 `FB-20261205-WORK-58436` · 基线 `aa8cfc0`（pdm-project/dep-logic）
> 配套可运行重放：[`docs/replay/admission.py`](replay/admission.py) · 候选/许可目录：[`docs/replay/catalog.json`](replay/catalog.json)
> 实测报告：[`docs/replay/out/replay-report.md`](replay/out/replay-report.md) · 许可清单：[`docs/replay/out/license-manifest.json`](replay/out/license-manifest.json)
> 契约测试：[`tests/tags/test_target_admission.py`](../tests/tags/test_target_admission.py)（11 项，全过；仓库全量 2569 项全过）

## 0. 一页结论

**接入选择：部署审批只认“目标环境登记”（target registry），用 dep-logic 的 `EnvSpec` 把登记字段构造成目标模型；构建机/调试宿主用 `EnvSpec.current()` 做进程自检，其值只进诊断通道，绝不回填目标、不参与放行。**

dep-logic 的环境模型本身已经把三件事拆成了不同方法，但默认行为里有三个“宿主值渗漏”入口，接入层必须显式封住：

1. `EnvSpec.markers()` → `Platform.markers()` 在目标平台与当前进程同类同架构时短路返回 `{}`（[`src/dep_logic/tags/platform.py:321`](../src/dep_logic/tags/platform.py#L321)），平台 Marker 键会缺失。
2. `Marker.evaluate()` 先装载 `packaging.markers.default_environment()` 再用传入字典覆盖（[`src/dep_logic/markers/single.py:82`](../src/dep_logic/markers/single.py#L82)）；只传部分键时，缺失键静默取宿主值。
3. `EnvSpec` 把 `platform=None` 当作“无平台约束”：标签评估返回哨兵排名段 `-1`（[`src/dep_logic/tags/tags.py:213`](../src/dep_logic/tags/tags.py#L213)），`compare()` 在任一侧平台为 `None` 时返回 `LOWER_OR_EQUAL`（[`src/dep_logic/tags/tags.py:288`](../src/dep_logic/tags/tags.py#L288)）。库不会替审批判断“字段是否齐全”。

本次在两个虚拟宿主（H1 Linux x86_64、H2 Windows amd64）上各重放完整目标与缺 `platform` 条件的目标，共 4 格、每格 18 个候选：

- **完整目标**（`==3.11.9` / `manylinux_2_28_x86_64` / `cpython` / `gil_disabled=false`）：H1 与 H2 得到**完全相同的 6 个 ALLOW 候选**，许可均为 `Apache-2.0`；另有 2 个 PENDING（Marker 读未登记的 `platform_release`）、10 个 REJECT。
- **缺 platform 的目标**：两宿主得到**相同的许可清单**——0 个 ALLOW，2 个纯 `py3-none-any` 工件 `DEGRADED_ALLOW`；平台相关工件全部 REJECT，读 `sys_platform`/`platform_release` 的纯 Python 工件 PENDING。
- **反证**：若用宿主值补齐缺失的 platform，H1 选出 9 个标签兼容工件、H2 选出 5 个，集合随构建机变化——同一目标会被无声换选件。

复跑：

```sh
.venv/bin/python docs/replay/admission.py     # 生成 out/ 下三份报告，契约失败时退出码 1
.venv/bin/python -m pytest tests/tags/test_target_admission.py -q -o addopts=
```

## 1. 为什么需要这份接入选择

构建机执行 `EnvSpec.current()`（[`src/dep_logic/tags/tags.py:145`](../src/dep_logic/tags/tags.py#L145)）就能算出本机的 PEP 425 标签集合（`Platform.compatible_tags`，[`src/dep_logic/tags/platform.py:184`](../src/dep_logic/tags/platform.py#L184)）。但部署审批面对的不是构建机，而是审批单里登记的**目标环境说明**：目标虚拟机/容器的 Python 版本、平台标签、实现与 GIL 状态。

`EnvSpec.wheel_compatibility()`（[`src/dep_logic/tags/tags.py:246`](../src/dep_logic/tags/tags.py#L246)）是一个只依赖 `self`（目标模型）与工件文件名的纯函数——这意味着“算标签”的能力与“值从哪来”是两件事：**算法可以复用，输入来源必须按环节隔离**。本方案把来源分成三条通道：

```
目标登记表（审批系统下发，权威）
  └─ TargetRecord(requires_python, platform, implementation, gil_disabled)
       ├─ EnvSpec.from_spec(...)            → 标签排序/兼容判定（构建选择 + 部署门）
       └─ declared_marker_environment(...)  → 封闭 PEP508 环境（Marker 守卫）
              │
              ▼  三方互验：library rank × 封闭标签门 × guarded marker × 工件元数据
        审批决策 ALLOW / DEGRADED_ALLOW / PENDING / REJECT / BLOCKED_TARGET
              │
              ├─ 审批许可清单 admission_allowlist
              └─ 许可清单 license_manifest（SPDX + license_file）

调试/构建宿主（进程采样，非权威）
  └─ EnvSpec.current() + packaging.default_environment()
       ├─ 进程自检报告（“重放/构建跑在哪”）
       ├─ 诊断列：marker 在宿主快照下的原始求值
       └─ 反例演练：宿主补齐缺字段目标 → 证明集合会分歧（禁止路径）
```

## 2. 哪些值从目标登记，哪些只能用于调试宿主

### 2.1 必须由目标登记、并参与选件的字段

| 登记字段 | 类型/规范 | 对应 dep-logic 模型 | 缺失时的后果（本方案策略） |
| --- | --- | --- | --- |
| `requires_python` | PEP 440 字符串；部署目标建议登记**精确 pin**（如 `==3.11.9`） | `EnvSpec.requires_python`（[tags.py:108](../src/dep_logic/tags/tags.py#L108)） | 硬缺失 → 整单 `BLOCKED_TARGET`。注意 `parse_version_specifier("")` 返回任意版本的空 `RangeSpecifier`（已实测），库不报错，必须由登记表 schema 拒绝空值 |
| `platform` | dep-logic 规范平台串：`manylinux_2_28_x86_64`、`manylinux_2_17_aarch64`、`macos_13_0_arm64`、`windows_amd64`、`musllinux_1_2_x86_64`、`alpine` 等（完整别名见 [`Platform.parse` 文档](../src/dep_logic/tags/platform.py#L42)） | `EnvSpec.platform: Platform` | 缺条件 → 平台相关工件 REJECT；仅 `*-none-any` 且 Marker 不读平台变量者 `DEGRADED_ALLOW` 并在审批单标注 |
| `implementation` | `cpython` / `pypy` / `pyston` | `Implementation`（[`src/dep_logic/tags/tags.py:55`](../src/dep_logic/tags/tags.py#L55)） | 缺失 → ABI/实现标签工件不可验证，REJECT/PENDING；`implementation_name` Marker 置 UNKNOWN |
| `gil_disabled` | 显式布尔（cpython free-threaded 目标为 `true`） | `Implementation.gil_disabled` | 未显式登记 → 凡涉及 `cp3xxt`/`abi3t` 的工件 PENDING。`EnvSpec.from_spec` 默认 `False`（[tags.py:135](../src/dep_logic/tags/tags.py#L135)），**不能把“没填”吞成 false** |

登记表还应附带元数据：`target_id`、审批单号、登记人/时间、目标镜像或 VM 规格来源。这些不参与 dep-logic 计算，但进入审批证据。

**平台字符串必须用登记规范写法**（本次实测，已写入报告第 2 节）：

- `macosx_13_0_arm64`（wheel 文件名写法）传给 `Platform.parse` 直接抛 `PlatformError: Unsupported platform`；
- `win_amd64`（wheel 写法）更隐蔽：走 generic 兜底被静默解析成 `Generic("win")`/`x86_64`，其 `sys_platform` 竟返回 `"linux"`、`platform_system` 返回 `"Linux"`（[`platform.py:84`](../src/dep_logic/tags/platform.py#L84) 与 [`platform.py:284`](../src/dep_logic/tags/platform.py#L284)）。若登记表允许这种写法，标签集合与 Marker 集合会来自互相矛盾的解释。
- 正确写法是 `windows_amd64`（解析为 `Windows`/`x86_64`，`sys_platform=win32`）或 `macos_13_0_arm64`（`Macos`/`aarch64`，`sys_platform=darwin`）。

### 2.2 只能来自工件本身、不能由目标登记的事实

- wheel 文件名经 `parse_wheel_tags()`（[`src/dep_logic/tags/tags.py:18`](../src/dep_logic/tags/tags.py#L18)）拆出的 `python`/`abi`/`platform` 标签三段；
- 由 `EnvSpec.wheel_compatibility()` 算出的排序元组 `(major, minor, abi_kind, platform_rank)`（abi_kind：`0`=none、`1`=abi3/abi3t、`2`=普通 ABI；platform_rank 越大越优先，`-1` 是目标平台未登记的哨兵）；
- 工件声明的 PEP 508 Marker 表达式原文、`Requires-Python`、许可证与分发元数据。

### 2.3 只能用于调试宿主、不得进入目标选件的事实

- 进程实时采样值：`sys.version_info`、`sysconfig.get_platform()`、glibc/musl 版本探测、`platform.mac_ver()`、`platform.python_implementation()`、`Py_GIL_DISABLED`（`EnvSpec.current()`，[tags.py:145](../src/dep_logic/tags/tags.py#L145)）；
- `packaging.markers.default_environment()` 底图中的全部宿主键，尤其是目标登记没有承载字段的 `platform_release`（内核发布号）、`platform_version`、`implementation_version`；
- 宿主自己的 `os_name`/`sys_platform`/`platform_machine`/`platform_system`——当它们与目标不一致时，只能用来解释“为什么构建机自检通过、目标审批却拒绝”（例如 H2 是 Windows，看到 linux wheel 的 Marker 原始求值为 FAIL），不能替换目标值。

本次重放运行所在的真实调试宿主自检结果（脚本每次实跑采集，见报告第 1 节）：

```text
EnvSpec.current() = (==3.12.11, macos_26_5_arm64, cpython)
EnvSpec.markers() = {python_version: 3.12, python_full_version: 3.12.11,
                     implementation_name: cpython,
                     platform_python_implementation: CPython}   # 平台键被 is_current 短路
default_environment 额外含: sys_platform=darwin, platform_system=Darwin,
                     platform_machine=arm64, platform_release=25.5.0
```

这正好演示渗漏路径：`EnvSpec.current().markers()` 自己都不给平台键，调用方一旦改用 `default_environment()` 补全，用的就是这台 Mac 的值。

## 3. 三个环节实际用到的输入

| 环节 | 触发时机 | 实际输入（本方案） | dep-logic 调用点 | 输出与去向 |
| --- | --- | --- | --- | --- |
| **进程自检** | 重放/构建脚本启动、CI job 起容器后 | 活进程的 `sys`、`sysconfig`、`platform`、packaging libc 探测、`default_environment()` | `EnvSpec.current()`、`Platform.current()`、`Implementation.current()` | 宿主画像 + 自检报告；**仅诊断/日志**，可与目标 `EnvSpec.compare()` 对照解释差异 |
| **构建选择** | 选择要构建/上传/从候选目录中排序的工件时 | **目标登记字段**构造的 `EnvSpec` + 候选 wheel 文件名（PEP 425 标签）；构建机自身标签视图只用于“本机能否构建/试跑” | `EnvSpec.wheel_compatibility()`、`Platform.compatible_tags`、`parse_wheel_tags()`、`RangeSpecifier` 交集 | 带 rank 的候选排序；权威选择写入审批证据。构建机 `EnvSpec.current()` 的标签集合另存为 `build_machine_view`，不覆盖目标视图 |
| **目标部署** | 部署审批闸门 | 目标登记 → 封闭 Marker 环境（8 个可登记变量）；工件 Marker 原文；库标签 rank；工件许可元数据 | `parse_marker().evaluate(env, context="requirement")`、`EnvSpec.wheel_compatibility()`、本方案 `closed_tag_gate()` | 每工件 `ALLOW/DEGRADED_ALLOW/PENDING/REJECT/BLOCKED_TARGET` + 审批许可清单 + 许可清单 JSON |

三个环节的输入边界由引擎中的三个函数强制：`process_self_check()`（[`docs/replay/admission.py`](replay/admission.py)）只采样活进程；`classify_artifact()` 的标签判定以 `target.env_spec()` 为 `self`；`guarded_marker_verdict()` 的环境只来自 `declared_marker_environment(target)`，函数签名里根本没有 host 参数。宿主只出现在 `host_raw_marker_verdict()`（诊断列）和 `host_fill_counterexample()`（反例）中。

## 4. 标签、Marker 与选出工件的三方互验

每个候选在每个格子里产出四条独立证据并互相校验（见报告 JSON 的 `cross_checks`）：

1. **标签通道（库真值）**：`EnvSpec.wheel_compatibility(filename)` 返回 rank 元组或 `None`。
2. **标签通道（封闭策略门）**：`closed_tag_gate()` 按同款区间/ABI/平台语义独立重判，但把“目标维度缺失”从库的 `None/-1` 哨兵改成显式失败。完整目标上，18 工件 × 2 宿主 = 36 次库结果与策略门**全部 `agree`**（契约测试与报告 `contract_checks` 双重断言）。
3. **Marker 通道（封闭求值）**：先做变量闭包——Marker 引用的变量必须落在目标可登记集合 `{python_version, python_full_version, os_name, sys_platform, platform_machine, platform_system, implementation_name, platform_python_implementation}` 内，且当前登记确实提供了该键；否则结果为 `UNKNOWN`（细分 `unregistered_variables`，如 `platform_release`；或 `missing_variables`，如缺 platform 时的 `sys_platform`），**绝不调用宿主底图代答**。变量齐全才 `marker.evaluate(declared_env, context="requirement")` 得 `PASS/FAIL`。
4. **家族一致性交叉**：从 wheel 平台标签推断平台家族（`manylinux*/musllinux*/linux*→linux`、`win*→win32`、`macos*→darwin`、`any→any`），与目标 `sys_platform` 及 Marker 中的平台断言对照。例如 `depdemo-1.0.0-cp311-cp311-win_amd64.whl` 的标签家族与它自己的 Marker `sys_platform == "win32"` 互相一致，但二者都与目标 `linux` 矛盾——标签门与 Marker 门**双重拒绝**；而 `..._manylinux_2_28_aarch64.whl` 的 Marker `platform_machine == "x86_64"` 在目标环境下为 PASS，是标签通道独立拦下架构不符，证明单靠 Marker 或单靠标签都不够。

决策优先级（[`classify_artifact`](replay/admission.py)）：

```text
目标有 hard 登记错误（requires_python/平台串非法）      → BLOCKED_TARGET
否则 封闭标签门不通过                                    → REJECT（标签证据优先）
否则 Marker 封闭求值为 FAIL                              → REJECT
否则 Marker 为 UNKNOWN                                    → PENDING（等目标补登记）
否则 目标缺 platform 且工件为纯 any、Marker 可判 PASS    → DEGRADED_ALLOW
否则                                                     → ALLOW
```

获选工件还要求 `evidence_complete`：`ALLOW` 必须有非空库 rank、标签门 ok、Marker PASS/NONE、许可字段齐全。

## 5. 必要目标字段缺失时的明确处理

| 缺失/不可登记项 | 审批状态 | 具体处理（本次重放已触发的用例） |
| --- | --- | --- |
| `requires_python` 为空或非法 | `BLOCKED_TARGET` | 整单不放行；登记表 schema 层拒绝空串（库会把空串当任意版本） |
| `platform` 缺失 | 平台相关工件 `REJECT`；纯 any 且 Marker 可闭包求值 → `DEGRADED_ALLOW`；Marker 引用平台变量 → `PENDING` | 缺 platform 格子：A01–A12、A15、A16 等平台标签工件全 REJECT（库 rank 末段为 `-1` 哨兵，报告显式标注 `sentinel-platform-rank-minus-one`）；A13/A14 降级放行；A17（`sys_platform=="win32"`）与 A18（`platform_release>=...`）PENDING |
| `implementation` 缺失 | ABI/实现标签工件 REJECT/PENDING；`implementation_name` Marker UNKNOWN | 引擎已实现该分支与校验项，团队接入时按同一状态机执行 |
| `gil_disabled` 未显式登记（cpython） | 涉及 `cp3xxt`/`abi3t` 的工件 PENDING | A10/A11 在完整目标（显式 false）下被正确 REJECT；若登记留空，状态机会转 PENDING 而非默认接受普通 ABI |
| Marker 读 `platform_release`/`platform_version`/`implementation_version` | `PENDING`（变量不在目标登记域） | A16/A18 在完整目标下标签 rank 正常但决策 PENDING——标签能选、Marker 无法在目标侧证实，必须等目标补充内核/版本登记或改 Marker |
| 平台字符串写法不规范 | `BLOCKED_TARGET`（hard）或解析校验失败 | `macosx_*` 抛错、`win_amd64` 静默误解析为 linux Generic，均由 `validate_target()`/契约测试拦截 |

关键原则：**`PENDING` 不是放行，也不是拒绝，而是“证据不足、退回登记”**；审批系统应把 PENDING 工件列入补字段工单，而不是用宿主值自动补全。

## 6. 两个虚拟宿主上的重放（实际候选）

虚拟宿主是两个**显式画像**（不调用 `Platform.current()` 伪造），其完整 PEP 508 快照写在 [`admission.py`](replay/admission.py) 的 `HOST_H1/HOST_H2`：

- **H1**：`manylinux_2_28_x86_64` + CPython 3.11.9（`platform_release=6.8.0-45-generic`）；
- **H2**：`windows_amd64` + CPython 3.11.9（`platform_release=10.0.19045`）。

两个目标记录：`T-FULL`（字段齐全，且平台与 H1 同构——用于检验“宿主恰好等于目标”时渗漏是否仍被挡住）与 `T-MISSING-PLATFORM`（仅缺 platform 一个兼容性条件）。

### 6.1 完整目标 T-FULL：两宿主一致的 6 个实际候选

| 候选工件 | 库 rank | 守卫 Marker | 决策 | 许可 |
| --- | --- | --- | --- | --- |
| `depdemo-1.0.0-cp311-cp311-manylinux_2_28_x86_64.whl` | `(3,11,2,29)` | PASS（`python_version>=3.11 and sys_platform=="linux"`） | ALLOW | Apache-2.0 |
| `depdemo-1.0.0-cp311-cp311-manylinux_2_17_x86_64.whl` | `(3,11,2,18)` | PASS | ALLOW（更低平台优先级） | Apache-2.0 |
| `depdemo-1.0.0-cp311-abi3-manylinux_2_28_x86_64.whl` | `(3,11,1,29)` | PASS（`python_version>=3.9`） | ALLOW | Apache-2.0 |
| `depdemo-1.0.0-py3-none-manylinux_2_28_x86_64.whl` | `(3,0,0,29)` | PASS | ALLOW（纯 Python + 平台标签） | Apache-2.0 |
| `depdemo-1.0.0-py311-none-any.whl` | `(3,11,0,1)` | PASS（`python_version=="3.11"`） | ALLOW | Apache-2.0 |
| `depdemo-1.0.0-py3-none-any.whl` | `(3,0,0,1)` | PASS（`python_version>=3.9`） | ALLOW | Apache-2.0 |

未获选的 12 个候选及原因（两宿主相同）：`manylinux_2_34`（glibc 高于目标）、`musllinux_1_2`（libc 家族不同）、`win_amd64`、`macosx_13_0_arm64`、`manylinux_2_28_aarch64`（架构不符）、`cp312`（Python 标签超出 `==3.11.9`）、`cp311t` 与 `abi3t`（与 `gil_disabled=false` 冲突）、`pp311-pypy`（实现不符）共 9 个 REJECT；`depdemo-2.0.0-py3-none-any.whl` 因 Marker `sys_platform=="win32"` 在 linux 目标下为 FALSE 而 REJECT；`depdemo-1.1.0-...` 与 `depdemo-2.1.0-py3-none-any.whl` 因 Marker 读 `platform_release` 而 PENDING。

**宿主原始 Marker 列的对照证据**：同一批 ALLOW 工件在 H2 快照下做未封闭求值时，A01/A02/A15 等读 `sys_platform=="linux"` 的 Marker 会得到 `FAIL`（H2 是 Windows），但守卫列始终 PASS、决策始终 ALLOW——这正是“宿主值可查问题、不能替目标决定”的可观测演示。

### 6.2 缺一个兼容性条件的目标 T-MISSING-PLATFORM

- 两宿主许可集合完全一致：**ALLOW 0 个；`DEGRADED_ALLOW` 2 个**——`depdemo-1.0.0-py3-none-any.whl`、`depdemo-1.0.0-py311-none-any.whl`（库 rank 分别为 `(3,0,0,-1)`、`(3,11,0,-1)`，末位 `-1` 是平台未登记哨兵，准入层不承认其为平台排名）。
- 平台相关的 13 个工件全部 REJECT（含 `abi3-manylinux` 这类 Marker 只依赖 Python 版本的工件——平台标签本身无法验证，标签门独立拦截）。
- `depdemo-2.0.0-py3-none-any.whl` → PENDING（`sys_platform` 不在已登记环境）；`depdemo-2.1.0-py3-none-any.whl` → PENDING（`platform_release` 不可登记）。
- 报告 `host_raw_marker_divergence_evidence` 记录了原始宿主求值在 H1/H2 间的分歧（如 A01 在 H1=PASS、H2=FAIL；A17 在 H1=FAIL、H2=PASS），证明若走未封闭求值，同一缺字段目标的结论会随宿主翻转。

### 6.3 宿主补齐反例（明确禁止的接入方式）

对缺 platform 目标改用各宿主自身画像 `EnvSpec.from_spec("==3.11.9", str(host.platform), ...)` 再跑库标签兼容：

- H1 补齐 → 9 个标签兼容工件（含 3 个 manylinux 二进制、`py3-none-manylinux`、A16、A17、A18 等）；
- H2 补齐 → 5 个（含 `cp311-cp311-win_amd64` 与 A17、A18）；
- 两个集合互不相等（引擎 `host_fill_counterexample.diverges=true`，测试 `test_host_fill_counterexample_diverges` 固化）。

对照题述反例：“相同目标描述在两个宿主上缺一个字段，借宿主补齐可能无声换选件；显式完整目标应得到相同列表”——本方案的完整目标列表在两宿主上逐文件名相同（测试断言等于契约集合），缺字段时宁可降级/挂起也不借宿主补齐。

### 6.4 许可清单（交付物）

[`docs/replay/out/license-manifest.json`](replay/out/license-manifest.json) 含四格各自的 `admission_allowlist`（审批许可清单）、`degraded_allowlist`、`license_manifest`（每个获选工件的 SPDX + 许可文件 + rank + Marker 结论）与 `catalog_license_register`（全部 18 个候选的许可登记）。汇总：

| 格子 | 获选数 | 许可汇总 |
| --- | --- | --- |
| T-FULL @ H1 | 6 ALLOW | `Apache-2.0 × 6` |
| T-FULL @ H2 | 6 ALLOW | `Apache-2.0 × 6` |
| T-MISSING-PLATFORM @ H1 | 2 DEGRADED | `Apache-2.0 × 2` |
| T-MISSING-PLATFORM @ H2 | 2 DEGRADED | `Apache-2.0 × 2` |

目录中未获选候选还声明了 `MIT`（A16、A18）与 `BSD-3-Clause`（A17），完整登记见 JSON。真实接入时应把夹具的 `license` 字段替换为从 wheel 元数据（`License-Expression`/classifiers）与发布包 `LICENSES/` 读取的结果，并保留工件哈希。

## 7. 给团队的落地接入清单

1. **登记侧**：审批系统的目标环境单增加四要素必填校验——`requires_python`（精确 pin 优先）、`platform`（只收 dep-logic 规范串，用 `Platform.parse` 做保存时校验，拒绝 `macosx_*`/`win_amd64` 写法）、`implementation`（枚举）、`gil_disabled`（显式布尔，禁止默认 false 落库）。
2. **适配层**：以 [`docs/replay/admission.py`](replay/admission.py) 的 `TargetRecord` / `declared_marker_environment` / `classify_artifact` 为参考实现，封装成审批服务内的纯函数模块；不要直接用 `EnvSpec.markers()` 产出部署 Marker 环境，不要给 `Marker.evaluate` 传部分字典。
3. **三道独立判定**：库 `wheel_compatibility` rank、封闭标签门、封闭 Marker 守卫并行计算并做一致性断言；任何 `mismatch` 让审批任务失败而不是放行。
4. **状态机接线**：`ALLOW` → 生成审批许可清单与许可清单附件；`DEGRADED_ALLOW` → 允许纯 Python 交付但审批单高亮“平台条件未登记”并通知目标 owner 补单；`PENDING` → 退回补登记（精确版本/平台/内核版本变量）；`REJECT` → 记录标签与 Marker 证据；`BLOCKED_TARGET` → 登记数据质量工单。
5. **诊断通道**：构建/自检 job 仍可运行 `EnvSpec.current()` 与宿主原始 Marker 求值，把结果写入日志/审批单的“宿主诊断”区；界面上必须与“目标判定”分区展示，禁止合并成一个环境字典。
6. **CI 契约**：把 [`tests/tags/test_target_admission.py`](../tests/tags/test_target_admission.py) 纳入流水线（不依赖网络与真实 wheel），每次 dep-logic 升级后重跑 `admission.py`；报告 JSON 随审批单归档。
7. **升级注意**：本方案基于基线 `aa8cfc0` 的 API（`EnvSpec`/`Platform`/`parse_marker` 均为公开导入面）；若未来 dep-logic 改变 `EnvSpec.markers()` 的短路行为或 `platform=None` 语义，契约测试会第一时间失败。

## 8. 复跑与验证

```sh
# 1) 重放四格并刷新 docs/replay/out/ 下三份报告（契约失败退出码非 0）
.venv/bin/python docs/replay/admission.py

# 2) 本方案契约测试（11 项）
.venv/bin/python -m pytest tests/tags/test_target_admission.py -q -o addopts=

# 3) 任务基线聚焦测试 + 仓库全量
.venv/bin/python -m pytest -q -o addopts= tests/marker/test_common.py tests/marker/test_evaluation.py tests/specifier/test_range.py
.venv/bin/python -m pytest -q
```

本次实测：新增契约测试 `11 passed`；基线聚焦 `195 passed`；仓库全量 `2569 passed`。脚本只用仓库内 `dep_logic`（可编辑安装指向 `src/`）与 `packaging`，候选目录是固定合成夹具，不访问网络、不依赖真实 wheel。

## 9. 交付物索引

- `docs/target-environment-integration.md` — 本文档（团队接入选择）。
- `docs/replay/admission.py` — 三通道分离的准入引擎 + 四格重放 + 报告生成 + 自校验退出码。
- `docs/replay/catalog.json` — 18 个固定候选（PEP 425 文件名 + PEP 508 Marker + SPDX 许可）。
- `docs/replay/out/replay-report.md` / `replay-report.json` — 四格逐工件证据、宿主无关性、反例、自检与平台串契约。
- `docs/replay/out/license-manifest.json` — 审批许可清单 + 获选工件许可清单 + 全量许可登记。
- `tests/tags/test_target_admission.py` — 11 项契约测试（宿主不变量、缺字段策略、反例分歧、许可清单、CLI）。
