# FB-58399 诊断报告：CI 文件识别中“声明格式”与“实际转换”的逐层核实

- 任务：`FB-20261204-WORK-58399`（原题 `FB-20261130-SEC-JW-021`）
- 对象：工作区快照 `c0d0d1f`（check-jsonschema 0.40.0，可编辑安装指向 `src/`，Python 3.12.11）
- 场景：同一组正常 Azure Pipelines 配置，分别经 **无扩展名工作区文件**、**显式格式覆盖**、**CI 标准输入** 三条通道送入安全审核
- 结论日期：2026-12-04

## 1. 结论（根因一句话）

三条通道的源字节完全相同（枢轴记录 SHA-256 前缀 `ae9460916082`，三份物理副本字节一致），但 check-jsonschema 在“模式校验前”有**两个互相独立的选择轴**——**解析器格式选择**（扩展名映射 / `--default-filetype` / `--force-filetype`）与**数据转换选择**（`--data-transform`，默认恒等 `Transform`）——两者任一错配，验证器收到的实例就不同，甚至根本没有实例可校验：

1. 无扩展名文件（如 `security-gate.record`）和标准输入流（CLI 中名为 `-`）在默认 `--default-filetype json` 下被格式阶段判成 **JSON**；YAML 内容在解析阶段抛 `FailedFileLoadError`（成因 `JSONDecodeError: Expecting value: line 1 column 1`），**转换阶段被跳过**（`instance_loader.py:46-49` 只在解析成功后调用 transform）。CLI 退出 1，安全闸门得到“解析失败/阻断”，但这不是模式结论。
2. 若格式选对（YAML 解析成功）却没有显式传 `--data-transform azure-pipelines`，转换阶段跑的是**恒等转换**，Azure 的 `${{ each ... }}` 表达式包装键原样保留；验证器实际收到 `jobs[0] = {'${{ each target in parameters.releaseTargets }}': [ {job: SecurityGate, ...} ]}`，命中 schema 的 `additionalProperties`（`$.jobs[0]: '${{ each ... }}' was unexpected`），退出 1——**解析成功不等于进入了已批准的转换模式**。
3. 按组内批准约定（与仓库自带 `check-azure-pipelines` hook 入口完全一致：`--builtin-schema vendor.azure-pipelines --data-transform azure-pipelines --regex-variant nonunicode`，并为无扩展名/标准输入补 `--default-filetype yaml` 或 `--force-filetype yaml`），四条通道（无扩展名+默认 yaml、显式 force yaml、`.yaml` 扩展名自动识别、stdin+约定）的探针记录到**同一个验证器实例形状指纹** `0ffc26c4f5c81248`（转换后 `jobs[0]` 为 `{job, steps}`），全部 `valid`、CLI 退出 0。

因此“看似同样的字段没有得到同一个发布结论”不是配置内容差异，而是**阶段路由差异**：格式阶段选错解析器会让流程死在解析前；转换阶段未选中会让验证器在错误形状上判定。发布闸门必须按阶段记录“选中的格式、是否运行转换、验证器实际收到的形状”，不能只看“能不能解析”。

## 2. 复现材料（同一组配置，三种投递形态）

目录：`diagnostics/ci-input-convention/`

- `configs/security-gate-each.yaml` — 组内记录 A（枢轴）：带 `${{ each target in parameters.releaseTargets }}` 的 `jobs` 表达式包装，**必须经 Azure 转换才是 schema 合法形状**（形状取自 `src/check_jsonschema/transforms/azure_pipelines.py:15-29` 文档示例并扩成安全扫描步骤）。
- `configs/steps-if-expression.yaml` — 组内记录 B：`steps` 下 `${{ if succeeded() }}` 与 `inputs` 内表达式键，形状直接取自仓库正例 `tests/example-files/hooks/positive/azure-pipelines/expression-from-lang-server.yaml`。
- `configs/plain-build.yaml` — 组内记录 C：无表达式的普通流水线（对照：有无转换都应通过）。
- `records/*.record` — 与 `configs/*.yaml` **逐字节相同**的无扩展名原始记录（`cp` 产物，SHA 一致）。
- `records/security-gate.yaml`、`records/steps-if.yaml`、`records/plain-build.yaml` — 同字节、带批准扩展名的副本（对应 hook 的文件名约定 `^(\.)?azure-pipelines\.(yml|yaml)$`）。

一次完整复现（真实 CLI + 阶段探针，约 1 秒，全部使用仓库内 vendored schema，无网络）：

```sh
bash diagnostics/ci-input-convention/run_scenario.sh
# 汇总表：diagnostics/ci-input-convention/evidence/summary.tsv / summary.json
```

形状-only 诊断探针：`diagnostics/ci-input-convention/probe/input_stage_trace.py`（驱动真实 `ParserSet`、`TRANSFORM_LIBRARY`、`BuiltinSchemaLoader`，输出每阶段 JSON；标量值不落盘，字符串只记长度，对象只记键名/类型/数组长度，源字节只记长度与 SHA-256）。

## 3. 模式校验前的真实调用路径

```
CLI 进程
└─ check-jsonschema 入口 main()                         src/check_jsonschema/cli/main_command.py:236
   ├─ --default-filetype (默认 "json")                 main_command.py:157-163
   ├─ --force-filetype                                 main_command.py:164-168
   ├─ --data-transform {azure-pipelines,gitlab-ci}     main_command.py:178-185
   ├─ args.data_transform = TRANSFORM_LIBRARY[name]   main_command.py:280-281   # 唯一的转换选择点
   └─ execute(args)                                    main_command.py:344-347
      └─ build_checker → build_instance_loader         main_command.py:315-321, 329-341
         └─ SchemaChecker.run → _run → _build_result   src/check_jsonschema/checker.py:98,84,69
            └─ InstanceLoader.iter_files()              src/check_jsonschema/instance_loader.py:29
               ├─ 名字解析：file.name（CLI 的 "-" 也是 name）；
               │  裸 BytesIO/fileno==0 才是 "<stdin>"   instance_loader.py:31-39
               │  （CLI stdin 由 BinaryFileInput("-") 接管 sys.stdin.buffer，
               │    file_wrapper.py:30-32, 26）
               ├─ ParserSet.parse_data_with_path(...)  instance_loader.py:43-45
               │  └─ ParserSet.get                     src/check_jsonschema/parsers/__init__.py:67
               │     ├─ force_filetype 优先            parsers/__init__.py:73-74
               │     └─ 否则 path_to_type(path, default)
               │        └─ 扩展名映射 _EXTENSION_MAP    src/check_jsonschema/identify_filetype.py:9-20
               │           无扩展名/未知后缀 → default  identify_filetype.py:23-32（CLI 默认 json）
               │     └─ 分发到 json/yaml/toml/json5 loader；解析异常包成 FailedFileLoadError
               │                                        parsers/__init__.py:91-104
               ├─ ParseError → 作为数据 yielded         instance_loader.py:46-47, 52
               └─ 解析成功才执行：data = self._data_transform(data)
                                                        instance_loader.py:49
                  └─ Transform.__call__                 src/check_jsonschema/transforms/base.py:21-24
                     ├─ 未选 → 恒等返回原 data
                     └─ azure-pipelines → AZURE_TRANSFORM(on_data=azure_main)
                        transforms/__init__.py:7-10; azure_pipelines.py:135
                        └─ traverse_list/traverse_dict 拆包表达式键
                           azure_pipelines.py:55-77（单键表达式 dict 解包列表）、80-122
            └─ 回到 _build_result：
               ├─ isinstance(data, ParseError) → result.record_parse_error  checker.py:72-73
               └─ 否则 get_validator(path, data)        checker.py:75
                  └─ BuiltinSchemaLoader("vendor.azure-pipelines").get_validator
                                                        src/check_jsonschema/schema_loader/main.py:245-262,139-202
               └─ validator.iter_errors(data)  ← 验证器实际收到的就是 transform 后的对象
                                                        checker.py:77
            └─ Reporter 输出；result.success 为假 → _Exit(1) / ctx.exit(1)
               checker.py:94-96; main_command.py:347; result.py:16-18
```

关键事实：**转换不会因为使用了 `--builtin-schema vendor.azure-pipelines` 或文件名像 azure-pipelines 而自动启用**。全仓 `data_transform` 的赋值只有 CLI 选项一处（`main_command.py:280-281`）；`SCHEMA_CATALOG["azure-pipelines"]["hook_config"]["add_args"]` 把 `--data-transform azure-pipelines --regex-variant nonunicode` 写进生成的 hook 入口（`src/check_jsonschema/catalog.py:43-59`），最终体现在 `.pre-commit-hooks.yaml:24-30` 的 `entry`——这就是“组内批准的输入约定”的仓库级出处。

## 4. 三通道实测矩阵（真实 CLI 退出码 + 探针阶段结论）

证据：`evidence/cli-<route>.json`（CLI `-o json`）、`evidence/cli-<route>.exit`、`evidence/traces/<route>.json`（阶段/形状 trace）、`evidence/summary.tsv`。

| # | 通道 / 路线 | 关键 argv（schema 均为 `vendor.azure-pipelines`） | CLI 退出 | CLI 结果 | 格式阶段选中 | 选择依据 | 转换阶段 | 验证器形状指纹 | 验证结论 |
|---|---|---|---|---|---|---|---|---|---|
| 01 | 无扩展名文件（现状默认） | `--data-transform azure-pipelines records/security-gate.record` | **1** | 1 条 parse_error | `json` | `default_filetype(json)`，后缀抽取为 `record`，映射表无 | 请求 azure 但**未运行**（parse_failed） | — | 未到达 |
| 02 | 无扩展名文件（批准约定补默认格式） | `--data-transform azure-pipelines --default-filetype yaml …record` | 0 | ok | `yaml` | `default_filetype(yaml)` | azure，`azure_main`，形状改变 | `0ffc26c4f5c81248` | valid |
| 03 | 显式格式覆盖 | `--data-transform azure-pipelines --force-filetype yaml …record` | 0 | ok | `yaml` | `explicit_force_filetype`（force 优先） | azure，形状改变 | `0ffc26c4f5c81248` | valid |
| 04 | 带 `.yaml` 批准文件名（hook 约定） | `--data-transform azure-pipelines records/security-gate.yaml` | 0 | ok | `yaml` | `extension_map`（`.yaml→yaml`） | azure，形状改变 | `0ffc26c4f5c81248` | valid |
| 05 | CI 标准输入（流水线约定） | `cat …each.yaml \| check-jsonschema … --data-transform azure-pipelines --default-filetype yaml -` | 0 | ok | `yaml` | 流名 `-` 无扩展名 → `default_filetype(yaml)` | azure，形状改变 | `0ffc26c4f5c81248` | valid |
| 06 | 标准输入（只传转换、未声明格式） | `cat … \| … --data-transform azure-pipelines -`（默认 json） | **1** | 1 条 parse_error | `json` | `default_filetype(json)`，名字 `-` 映射表无 | 请求 azure 但**未运行** | — | 未到达 |
| 07 | 标准输入（YAML 解析成功但漏转换） | `cat … \| … --default-filetype yaml -`（无 `--data-transform`） | **1** | 1 条 validation_error | `yaml` | `default_filetype(yaml)` | 恒等 identity，`shape_changed=false`，前后指纹同为 `726c59f070ebbe47` | `726c59f070ebbe47` | **invalid**：`$.jobs[0] additionalProperties` |
| 08 | 具名 YAML（同样漏转换的文件对照） | `… records/security-gate.yaml`（无 `--data-transform`） | **1** | 1 条 validation_error | `yaml` | `extension_map` | 恒等，形状不变 | `726c59f070ebbe47` | **invalid**：同上 |
| 09 | 组批量：3 个 `.record` + 批准约定 | `--data-transform azure-pipelines --default-filetype yaml records/*.record` | 0 | ok（3 文件） | yaml | 默认 yaml | azure | — | 全部 valid |
| 10 | 组批量：3 个 `.record` 现状默认 | `--data-transform azure-pipelines records/*.record` | **1** | **3 条 parse_error**（A/B/C 全灭） | json | 默认 json | 均未运行 | — | 未到达 |
| 11 | 组批量：3 个 `.record` 显式 force | `--data-transform azure-pipelines --force-filetype yaml records/*.record` | 0 | ok（3 文件） | yaml | force | azure | — | 全部 valid |
| 12 | 组经 stdin 逐个送入 CI 约定 | 三个 config 分别 `--default-filetype yaml --data-transform azure-pipelines -` | 0/0/0 | ok | yaml | 默认 yaml | A/B 形状改变、C（无表达式）形状不变 | A=`0ffc26c4…` B=`616b8a94…` C=`7b7bd4ba…` | 全部 valid |

文本报告留存：`evidence/text-01-extless-auto.txt`（`Several files failed to parse … JSONDecodeError: Expecting value: line 1 column 1 (char 0)`，exit 1）、`evidence/text-03-explicit-force.txt`（`ok -- validation done`，exit 0）、`evidence/text-05-stdin-convention.txt`（`ok`，exit 0）、`evidence/text-07-stdin-no-transform.txt`（Best Deep Match 为 `$.jobs[0]: Additional properties are not allowed ('${{ each target in parameters.releaseTargets }}' was unexpected)`，exit 1）。

## 5. 三条判定线的阶段证据（探针字段，形状-only）

**线 A — 格式选错，流程死在解析前（路线 01/06/10）**

`evidence/traces/01-extless-auto.json`：

- `format_selection`：`raw_extract="record"`、`extension_map_tag=null`、`detected_tag_without_force="json"`、`selected_parser_tag="json"`、`selection_basis="default_filetype(json)"`。
- `parse`：`status="parse_error"`、`error_type="FailedFileLoadError"`、`cause_type="JSONDecodeError"`，消息仅含路径，不含内容。
- `transform`：`{"status":"not_run","requested":"azure-pipelines","reason":"parse_failed"}` —— CLI  argv 里确实带了 `--data-transform azure-pipelines`（`evidence/cli-01-extless-auto.argv`），但转换**没有运行**。这正说明“命令里声明了转换”不等于“转换已执行”。

**线 B — 解析成功但转换缺位，验证器收到错误形状（路线 07/08）**

`evidence/traces/07-stdin-yaml-no-transform.json`：

- `parse.status="parsed", parser_tag="yaml"`；`transform.requested="identity_default"`、`callback="identity"`、`shape_changed=false`，转换前后形状指纹均为 `726c59f070ebbe47`。
- `validator_input.shape.fields.jobs.items[0].keys = ["${{ each target in parameters.releaseTargets }}"]` —— 验证器拿到的是表达式包装对象。
- `validation`：`status="invalid"`，顶层 `oneOf`，`best_deep_match={path:"$.jobs[0]", keyword:"additionalProperties"}`，定位器含 `$.jobs[0] additionalProperties` 等（只记 path/keyword，不记报错里回显的实例值）。
- 对照路线 02/05：同一字节、同一 YAML 解析结果，仅多了 azure 转换，`structural_changes` 记录 `$.jobs[0] keys_removed: ["${{ each … }}"]` 与 `keys_added: ["job","steps"]`，验证器形状指纹变为 `0ffc26c4f5c81248`，`validation.status="valid"`。

**线 C — 批准约定下三通道收敛到同一验证实例（路线 02/03/04/05/12-A）**

四条枢轴路线的 `content_sha256` 同为 `ae9460916082…`，`validator_input.fingerprint` 同为 `0ffc26c4f5c81248…`，`validation.status="valid"`。即：只要两个阶段都按约定选对，**无论入口是无扩展名文件、`--force-filetype` 显式覆盖、`.yaml` 自动识别还是 stdin，验证器实际收到的实例形状完全一致，发布结论一致放行**。

## 6. 为什么“同样字段”得到不同发布结论（定位）

- 源记录层面的字段确实相同（字节哈希可证）；但安全闸门的结论来自**验证器实际收到的实例**，而该实例是“格式解析 + 数据转换”两级产物：
  - 通道一（无扩展名文件）在默认配置下第一级就走错解析器，YAML 被当 JSON → 解析错误，`CheckResult` 记 `parse_errors`，`result.success=False` → 退出 1（`checker.py:72-73,95-96`）。审核程序若把退出码直接当“配置不合规”，会把**输入约定缺失**误判成**配置安全问题**（误阻断发布）；批量路线 10 中连无表达式的 C 记录也一并 parse 失败，证明这是通道问题而非内容问题。
  - 通道二（显式 `--force-filetype yaml` + 转换）两级都正确 → 放行；它代表组内已知正确的人工调用。
  - 通道三（stdin）的格式与转换**全部依赖 CI 调用方显式约定**：流名 `-`/`<stdin>` 没有扩展名可供 `path_to_type` 映射，且转换从不自动选择。CI 脚本若按批准约定同时给 `--default-filetype yaml` 与 `--data-transform azure-pipelines`（路线 05/12）→ 与通道二同结论；若只解决了“能解析 YAML”而漏了转换（路线 07），就会在表达式包装形状上得到 schema 失败，表现为“同样字段在管道里校验不过”；若连默认格式都没改（路线 06），则直接解析失败。
- 安全语义上的关键防线：**“解析成功”只是阶段 2 的状态**。YAML 解析器对 Azure 表达式键照单全收（它是合法 YAML 普通标量键），所以路线 07/08 有解析结果、有 dict、甚至有 JSON 报告，容易被审计日志归类为“已按 Azure 模式校验”；但批准的转换模式（拆包编译期表达式）没有发生，验证器在非批准形状上给出的通过/失败都不能代表组内约定下的结论。诊断必须像本探针一样分别产出 `format_selection` / `parse` / `transform`（含形状 diff 与指纹）/ `validator_input`（形状指纹）/ `validation` 五段记录。

## 7. 让安全校验使用组内批准约定（落地规则）

组内批准约定 = 仓库 hook 已固化的 Azure 校验命令（`.pre-commit-hooks.yaml:27`、`src/check_jsonschema/catalog.py:49-52`），并按入口补齐“无扩展名/标准输入无后缀”的格式声明：

| 入口 | 批准调用（在仓库根目录） |
|---|---|
| 带扩展名的工作区文件（`azure-pipelines.yaml` 等） | `.venv/bin/check-jsonschema --builtin-schema vendor.azure-pipelines --data-transform azure-pipelines --regex-variant nonunicode <file>` |
| 无扩展名原始记录（本批约定为 YAML） | 同上，额外加 `--default-filetype yaml`（让未命中扩展名映射的名字按 YAML 解析；`.yaml/.yml/.json/…` 仍走自动识别） |
| 显式格式提交 | 同上，用 `--force-filetype yaml`（或对应 `json/toml/json5`）覆盖，force 优先级最高，自动识别保留 |
| CI 标准输入 | `cat <record> \| check-jsonschema --builtin-schema vendor.azure-pipelines --data-transform azure-pipelines --regex-variant nonunicode --default-filetype yaml -` |

参考统一入口（已实测三通道均 exit 0，透传额外参数与退出码）：`diagnostics/ci-input-convention/audit_pipeline_check.sh`

```sh
diagnostics/ci-input-convention/audit_pipeline_check.sh extless  records/security-gate.record
diagnostics/ci-input-convention/audit_pipeline_check.sh explicit records/security-gate.record yaml
cat configs/security-gate-each.yaml | diagnostics/ci-input-convention/audit_pipeline_check.sh stdin yaml
```

对安全审核程序的集成要求：

1. 三个入口共用同一份“Azure 记录 = vendor.azure-pipelines + azure-pipelines 转换 + nonunicode 正则”的参数契约；格式声明按入口来源显式给出，不依赖裸默认值 `json`。
2. 发布闸门同时消费 CLI 退出码与阶段诊断：只有 `parse.status=parsed`、`transform.ran=true` 且 `validator_input.fingerprint` 与批准形状一致、`validation.status=valid` 才记“放行”；`parse_error` 归为输入通道故障（重试/修约定），`validation_failed` 才是配置问题。
3. 诊断日志只保留阶段名、选择依据、字段形状（键名/类型/长度/数组长度）与形状指纹，不回写源文档标量内容（本探针即按此实现；上游 CLI 文本/JSON 错误回显实例是其既有行为，原始日志保存在 `evidence/` 供离线核对）。
4. 自动识别与显式覆盖均为上游既有机制，本次未改动 `src/` 任何行为；回归测试 `tests/unit/test_input_format_transform_stages.py`（13 项）锁定上述阶段契约。

## 8. 产物与复现清单

- 场景与夹具：`diagnostics/ci-input-convention/configs/`、`diagnostics/ci-input-convention/records/`
- 诊断探针：`diagnostics/ci-input-convention/probe/input_stage_trace.py`（单路线阶段 trace，支持 `--source file|stdin`、`--default-filetype`、`--force-filetype`、`--transform`、`--out`）
- 证据聚合：`diagnostics/ci-input-convention/probe/aggregate.py` → `evidence/summary.json`、`evidence/summary.tsv`
- 矩阵执行器：`diagnostics/ci-input-convention/run_scenario.sh`（14 条 CLI 路线 + 11 份探针 trace + 4 份文本捕获）
- 约定入口：`diagnostics/ci-input-convention/audit_pipeline_check.sh`
- 回归测试：`tests/unit/test_input_format_transform_stages.py`
- 原始证据：`diagnostics/ci-input-convention/evidence/cli-*.json|exit|argv|err`、`evidence/traces/*.json`、`evidence/text-*.txt`

复现与验证命令：

```sh
bash diagnostics/ci-input-convention/run_scenario.sh
.venv/bin/python -m pytest -q -o addopts= tests/unit/test_input_format_transform_stages.py
.venv/bin/python -m pytest -q -o addopts= tests/unit            # 354 passed, 9 skipped
.venv/bin/python -m pytest -q -o addopts= tests/unit/cli/test_parse.py \
  tests/unit/formats/test_time.py tests/unit/test_catalog.py -k 'not color_cli_option'  # 125 passed
```

注：`tests/acceptance/test_hook_file_matches.py` 在本环境收集期因缺少可选依赖 `identify` 报错（`.feedback/requirements.txt` 未包含，基线命令也不运行该文件）；Azure hook 正例已由 `tests/acceptance/test_example_files.py -k azure`（4 passed）与本报告的真实 CLI 运行覆盖。

## 9. 最终判定

- 实际调用路径已逐层核实到 `identify_filetype.path_to_type` → `ParserSet.get/parse_data_with_path` → `InstanceLoader` 的 transform 调用点 → `BuiltinSchemaLoader` 构造的验证器与 `validator.iter_errors` 收到的对象。
- 同一组正常配置的三种投递已给出真实退出码与验证结果；分歧定位为**格式选择默认值**与**转换显式选择**两个阶段的错配，而非字段内容。
- 组内批准约定（hook 同款参数 + 无扩展名/stdin 的 YAML 格式声明）使三通道验证器实例形状指纹统一、结论统一为放行；漏转换的“解析成功”路线被探针明确标记为 `identity` + 原始包装形状 + schema 失败，不会再被误归入批准的转换模式。
