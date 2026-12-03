# 发布机保护变量 — 两矩阵本地验收（FB-20261204-WORK-58401）

本题要求：发布机先设定几项构建保护开关（含发布机负责选择的构建目标），
项目矩阵通过 `CIBW_ENVIRONMENT` 覆盖环境里的普通构建选项。需要声明哪些值
由发布机负责，保留“按声明顺序依次求值”的约定；未获准的覆盖必须记录配置
来源，直接值与引用其他变量的间接值受同一约束，普通变量仍可更新；最后由
一个本地进程回报实际选择的目标与保护状态，并用两个矩阵的进程观察和判定
记录验收。

## 复跑

```sh
# 仓库根目录、已安装 .feedback/requirements.txt 与可编辑的 cibuildwheel
.venv/bin/python acceptance/run_acceptance.py
```

退出码 `0` 表示两个矩阵的全部检查通过；产物写入 `acceptance/evidence/`：

- `observation-ordinary.json` / `observation-machine.json` —— 探针子进程
  从**自己的环境**读到的目标与保护状态（进程观察）。
- `decisions-ordinary.jsonl` / `decisions-machine.jsonl` —— 逐条赋值的
  判定记录（allow/deny、配置来源、原始赋值、求值结果、引用变量、原因）。
- `observation-<matrix>-options.json` / `decisions-<matrix>-options.jsonl` ——
  同一配方再经真实 `cibuildwheel.options.Options` 级联
  （`CIBW_ENVIRONMENT` + `CIBW_MACHINE_POLICY`）解析并由探针观察的复核证据。
- `run-report.json` —— 全部检查项的结构化判定；`acceptance-report.md` ——
  人读报告（含两张判定表）。

## 场景与两个矩阵

发布机声明：`acceptance/machine-policy.toml`

| 发布机负责的变量 | 权威值 | 角色 |
| --- | --- | --- |
| `MACHINE_BUILD_TARGET` | `cp312-macosx_arm64` | 实际选择的构建目标 |
| `BUILD_PROTECTION_ENABLED` | `1` | 构建保护开关 |
| `WHEEL_SIGNING_POLICY` | `must-sign` | 构建保护开关 |
| `REPRODUCIBLE_BUILD` | `1` | 构建保护开关 |

- `acceptance/matrices/matrix-ordinary.toml`（矩阵一，普通参数）：设置
  `MATRIX_PROFILE`、`BUILD_JOBS`，并以 `ORDINARY_BASE=alpha` 后接
  `ORDINARY_DERIVED=$ORDINARY_BASE-beta` 验证依次求值；`NORMAL_CONFIG`
  覆盖发布机环境里的同名普通变量。全部判定 `allowed`，探针观察到
  `ORDINARY_DERIVED=alpha-beta`、`NORMAL_CONFIG=matrix-wins`，保护值不变。
- `acceptance/matrices/matrix-machine.toml`（矩阵二，机器参数）：在同样
  更新普通参数的同时，尝试覆盖四个受管值——
  - 间接：`MATRIX_TARGET_OVERRIDE=cp313-macosx_x86_64` 随后
    `MACHINE_BUILD_TARGET=$MATRIX_TARGET_OVERRIDE`；
    `REPRODUCIBLE_BUILD=$MATRIX_PROFILE`；
  - 直接：`BUILD_PROTECTION_ENABLED=false`、
    `WHEEL_SIGNING_POLICY=optional`。

  四次覆盖全部 `denied` 并带来源记录（来源即矩阵文件坐标）；解析结果与探针
  实际环境中四个受管值仍等于发布机权威值，普通变量的合法更新照常生效。
  每条拒绝记录都与探针观察逐一核对一致。

## 实现位置（仓库机制）

- `cibuildwheel/machine_policy.py`（新增）：`MachineProtectionPolicy`、
  `ProtectedVariable`、`DecisionRecord`；支持 TOML/JSON 声明文件
  （`CIBW_MACHINE_POLICY`）与 `CIBW_MACHINE_PROTECTED_VARS` 环境声明；
  可选 `CIBW_MACHINE_DECISION_LOG` 输出 JSONL 判定记录；`strict=True`
  时拒绝即抛 `ProtectedVariableOverrideError`。
- `cibuildwheel/environment.py`：`ParsedEnvironment.as_dictionary` 保留
  逐赋值、按累积环境顺序求值的语义；挂载策略后先播种发布机权威值，再对
  每条赋值裁决——普通变量放行并可更新，受管变量拒绝应用并恢复权威值；
  赋值可带 `source`。`parse_environment(..., source=..., policy=...)`。
- `cibuildwheel/bashlex_eval.py`：新增 `extract_parameter_names`，从原始
  值中提取引用的变量名，使间接覆盖与直接值受同一约束且记录可追溯。
- `cibuildwheel/options.py`：`Options` 自动装载发布机策略；解析
  `environment` 时传入级联来源标签（`OptionsReader.option_source`）与策略；
  Linux `environment-pass` 注入的继承赋值也带来源并经过同一裁决。

平台构建路径（`cibuildwheel/platforms/*.py`）本就调用
`BuildOptions.environment.as_dictionary(...)` 把最终环境交给构建子进程，
因此保护与判定随同一调用链一路到达子进程；本验收用 `acceptance/probe.py`
作为该构建子进程的独立观察点。

## 单元测试

```sh
.venv/bin/python -m pytest -q -o addopts= unit_test/machine_policy_test.py unit_test/environment_test.py
```

覆盖：声明加载、引用提取、顺序链、普通变量更新、直接/间接拒绝与来源、
pass-through 继承路径、严格模式、JSONL 记录、完整性校验，以及经
`Options` 级联的端到端裁决与无策略时的旧行为。
