# 定制 Schema 验证类值班演练包

构建组在少数项目通过 `check-jsonschema --validator-class <pkg>:<Cls>`
挂载自有验证类。本目录是配套的**只读调用记录演练包**：用一个只记录回调、
不改变判定语义（除一条演示用授权规则外）的本地类，把三种关键状态跑成可
复核证据，并给出主规则与 `$ref` 子规则的授权选择一致性矩阵。

## 目录内容

- `recording_validator.py` — 只记录调用的本地类 `RecordingValidator`
  （基于 `jsonschema.validators.extend(Draft202012Validator, ...)`，
  每次 `properties` 规则回调追加一条 JSON 事件到 `$RECORDER_LOG`）；
  另有 `IncompatibleValidator`，用于“初始化失败”演练。
- `fixtures/` — 固定拓扑：根 schema + 4 类引用目标 + 合规/违规实例。
  - `branch_internal_fragment`：`#/$defs/internal-rule`（子 schema 无 `$schema`）
  - `branch_external_same_dialect`：外部文件，声明与根相同的 2020-12 方言
  - `branch_external_draft7`：外部文件，声明 draft-07 方言
  - `branch_external_no_dialect`：外部文件，不声明 `$schema`
  - 违规实例在每个分支的 `title` 中放入 `FORBIDDEN`，录制类的授权规则
    会拒绝含 `FORBIDDEN` 的 `title`，错误码固定为
    `BUILD_GROUP_AUTHZ_DENIED`。
- `run_drill.py` — 演练执行器（纯标准库 + 本机 `check-jsonschema`）。
- `evidence/` — 运行后生成的证据：
  - `drill-report.txt` 人读报告（含一致性矩阵和每个检查项）
  - `drill-evidence.json` 机读全量证据（每场景退出码、stdout/stderr、
    回调事件、矩阵、检查结果）
  - `calls/<scenario>.jsonl` 每个子进程的原始回调日志

## 运行

在仓库根目录（本任务工作区）执行：

```sh
.venv/bin/python drills/custom_validator/run_drill.py
```

若用系统 `python3` 启动，脚本会自动 `exec` 到仓库 `.venv/bin/python`
（存在时）。也可以直接用任意已安装 `check-jsonschema` 与 `jsonschema`
的 Python 运行；子进程会通过 `PYTHONPATH` 显式加载本目录与 `src/`。

脚本退出码 `0` 表示五个场景的预期状态全部观测到（演练自检通过）；
非 `0` 表示环境或行为与预期不符，需要先排查，不能据此启用生产。

## 三个必演场景 + 回退基线

| 场景 | 命令要点 | 预期证据 |
| --- | --- | --- |
| 标准启用 `standard-enable` | `--validator-class recording_validator:RecordingValidator --explain-validation` + 违规实例 | rc=1；stderr 有 `validator_selection: custom-class` 与回调清单；JSONL 有回调与 `deny` 决策；被拒分支与矩阵一致 |
| 合规对照 `standard-enable-good` | 同上 + 合规实例 | rc=0；有回调、无 deny |
| 读入配置却未使用 `config-read-unused` | `--builtin-schema vendor.github-workflows` 同时带 `--validator-class` | rc=2；报 `--validator-class can only be used with --schemafile`；JSONL 只有 `module-loaded`，零回调 |
| 初始化失败 `init-failure` | `--validator-class recording_validator:IncompatibleValidator` | rc=1；stderr 有稳定标记 `state=custom-validation-not-run` 与 `The custom validator did not run`；JSONL 只有 `module-loaded`，无回调、无成功判定 |
| 旧路径回退 `rollback-old-path` | 不带 `--validator-class` + `--explain-validation` + 同一违规实例 | rc=0；profile 为 `validator_selection: builtin-dialect`；输出 `validation done`；录制类零事件 |

## 本次基线结论（2026-12-04 运行）

矩阵显示定制授权回调并非对所有 `$ref` 子规则一致生效：

- 根主规则 `title` 与内部片段引用、无 `$schema` 的外部引用：录制类回调
  **ACTIVE**，`FORBIDDEN` 被拦截（rc=1，3 条 deny）。
- 声明了已知 `$schema` 的外部引用（无论与根相同的 2020-12 还是 draft-07）：
  jsonschema 的 `evolve()` 用 `validator_for(目标schema, default=自定义类)`
  重新选类，命中内置 draft 类，定制 `properties` 回调**NOT INVOKED**，
  对应 `FORBIDDEN` 内容被放行。
- 回退旧路径对同一违规实例 rc=0 放行——这正是“正常按旧方式放行”的对照证据。

因此生产启用前，审批人必须用**目标项目自己的真实 schema 拓扑**重跑本演练
（替换 `fixtures/` 或让执行器指向项目 schema，或按 runbook 手动跑），
确认矩阵中每个授权相关分支都是 ACTIVE，或已落实 runbook 中的一致性补救
措施。详见 `docs/custom-validator-rollout.rst`。

## 手动复核单条命令

```sh
RECORDER_LOG=/tmp/calls.jsonl \
PYTHONPATH=drills/custom_validator \
.venv/bin/check-jsonschema \
  --schemafile drills/custom_validator/fixtures/root.schema.json \
  --validator-class recording_validator:RecordingValidator \
  --explain-validation \
  drills/custom_validator/fixtures/instance-bad.json
echo "exit=$?"
cat /tmp/calls.jsonl
```
