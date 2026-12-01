# Hindsight 受控采集约定（Controlled Collection Convention）

任务 `FB-20261202-WORK-58290`｜场景：隐私增强与安全合规｜Python 3.12 · Hindsight `2026.11`

隐私审查本次只批准从**样本案卷**采集**两类浏览器资料**：`history`（浏览 URL/访问记录）
与 `downloads`（下载记录）。但 Hindsight 的既有流程在解析后还会运行解释插件，插件可能
产生初始选择器之外的新项。本目录交付一套可执行、可回执的受控采集约定，让审查方能够
证明**最终共享输出严格落在本次授权范围之内**。

本目录所有案卷与插件均为演练物料：案卷数据全部是虚构的保留域名与固定时间戳，
插件只记录、不联网、不打开证据文件、不修改 Hindsight 记录。

## 一分钟复现

```sh
# 从仓库根目录（使用仓库自带 .venv）
.venv/bin/python controlled_collection/run_comparison.py
```

该命令会：重建两份合成案卷 → 加载授权清单 → 对每份案卷运行真实 Hindsight 解析与
只记录插件 → 按授权裁决插件新项 → 写出共享 JSONL、隔离台账与回执。结束时 12 项
范围符合性检查全部 `PASS`，任一失败进程以非零码退出。

也可以直接走生产 CLI（对 `dossiers/` 根目录一次跑两份案卷，内置插件与本地插件都会运行）：

```sh
HINDSIGHT_CUSTOM_PLUGIN_DIRS="$PWD/controlled_collection/plugins" \
.venv/bin/python hindsight.py \
  -i "$PWD/controlled_collection/dossiers" \
  -o /tmp/hs-controlled/cli-run -f jsonl \
  -l /tmp/hs-controlled/hindsight.log --temp_dir /tmp/hs-controlled/temp \
  --authorization "$PWD/controlled_collection/authorization-manifest.json" \
  --receipt /tmp/hs-controlled/receipt.json \
  --quarantine /tmp/hs-controlled/withheld.jsonl
```

不带 `--authorization` 时，Hindsight 行为与上游完全一致；原有 `--only/--skip`
选择器继续用于一般分析，本约定只是叠加在其上的合规层。

## 授权矩阵（本次演练）

| 案卷 | 档案标识 | 批准资料类型 | 批准插件新项 kind | 演示结果 |
| --- | --- | --- | --- | --- |
| 案卷甲 | `dossier-alpha` | `history`, `downloads` | `record_only.observation` | 读 6 条访问 + 2 条下载；插件解释 8 条；8 条新项全部输出；截留 0 |
| 案卷乙 | `dossier-beta` | `history` | （无） | 读 4 条访问；History 内 2 条下载行在场但 `downloads` 闸门拒绝（0 读取）；插件解释 4 条；4 条新项全部截留 |

两份案卷都额外放置了 `Cookies`、`Login Data`、`Preferences`、`Bookmarks`，
用于证明“文件在场 ≠ 获准采集”：这些资料的解析器与结构探测在闸门处即被跳过。

## 约定机制

实现位于 `pyhindsight/controlled_collection.py`，并在四个既有接缝处做了最小接入：

1. **授权清单** `authorization-manifest.json`（schema
   `hindsight-controlled-collection/v1`）：记录审查编号、审查方、签发时间、范围声明，
   以及每个案卷的 `archive_id`、profile 路径/标记文件、`approved_materials`
   （必须是 `--list-artifacts` 中的单一规范资料名，不接受分组名）和
   `approved_plugin_kinds`。加载时校验，任何未知资料、重复案卷、非法 kind 都直接
   报错退出（fail-closed）。清单自身 SHA-256 写入回执。
2. **档案识别**：先按清单 `profile` 路径匹配，再从 profile 目录向上查找
   `dossier.json` 标记中的 `archive_id`。未在清单中的档案拒绝运行。
3. **采集闸门** `ScopedArtifactFilter` 继承现有 `ArtifactFilter`，把用户
   `--only/--skip` 与档案授权做逻辑与：`ProcessingDisplay.run()` 在调用每个解析器前
   查询 `should_parse(artifact)`，被拒资料的解析器永不执行，`ArtifactResult`
   记录为 `skipped`，台账记录 `material_decision`（区分 `excluded_by_selector` 与
   `material_not_approved_for_archive`）。版本结构探测 `build_structure` 也经过同一
   闸门（`should_probe_database`；`History` 同时支撑 history/downloads，任一获准即探测）。
4. **插件新项闸门**：插件通过模块级 `PRODUCED_ITEMS` 声明它产生的新项 kind
   （名称形如 `plugin.item_kind`），并把观察记录放入 `session.plugin_derived_items`。
   `AnalysisSession.adjudicate_plugin_items()` 逐项按
   （档案 × kind）裁决：获准项转为 `ControlledPluginRecord`（`row_type=controlled
   plugin observation`，JSONL `data_type=controlled:plugin_observation`）进入
   `parsed_artifacts`，JSONL/XLSX/SQLite 三种输出都会携带；未获准或未声明项进入
   `session.controlled_withheld` 与隔离 JSONL，绝不进入共享结果。内置插件只给既有记录
   写 `interpretation`，不产生新行，因此不受影响。

CLI（`hindsight.py --authorization/--receipt/--quarantine`）与库入口
（`AnalysisSession(authorization=..., collection_ledger=...)`）共用同一套裁决；
`pyhindsight.plugins` 还支持 `HINDSIGHT_CUSTOM_PLUGIN_DIRS`（路径分隔符列表）加载案卷
自带的本地插件目录。

## 产物与回执

`run_comparison.py` 的全部产物在 `output/`：

- `authorization-receipt.json` / `.md`：正式回执。含清单指纹、逐案卷授权矩阵、
  案卷文件 SHA-256、每个 artifact 的读取计数与决策、插件解释计数、共享 JSONL 的
  data_type 计数与输出文件哈希、截留明细、12 项 attestation，以及完整 `ledger.events`。
- `comparison.md` / `comparison.json`：两份案卷在**读取 / 解释 / 输出**三阶段的对照表
  与结论（数字全部来自实测，不是手写）。
- `ledger.ndjson`：54 条闸门/裁决事件的追加流，可独立审计。
- `dossier-alpha/dossier-alpha.shareable.jsonl`（16 条）与
  `dossier-beta/dossier-beta.shareable.jsonl`（4 条）：实际可共享结果。
- `dossier-*/*.plugin-trace.jsonl`：只记录插件逐条观察痕迹（甲 8、乙 4）。
- `quarantine/dossier-beta.withheld.jsonl`：乙案卷 4 条未获准插件新项（仅供审查，
  不属于可共享结果）。
- `run.log`：本次运行日志。

回执中的 attestation 是对**实际写出的文件**做的独立核对，例如：共享 JSONL 中每条
基础记录的资料类型都在其档案授权内；每条插件记录的 kind 都已批准；被截留
`source_ref` 不出现在共享输出中；乙案卷 `downloads` 读取数为 0。

## 下一次授权审核怎么用

1. 核对 `authorization-receipt.json` 中 `authorization.manifest_sha256` 与审查方持有的
   清单副本一致；核对 `archives[].dossier_files[].sha256` 与送检案卷一致。
2. 重跑 `run_comparison.py`（或上文 CLI 命令），确认 attestation 全 `PASS`、计数与
   回执一致（时间戳与 `observed_at` 会变，计数/哈希口径不变；共享 JSONL 中记录内容
   除运行时间字段外保持可比）。
3. 抽查 `ledger.ndjson` 中 `material_decision` / `plugin_item_decision` 事件，
   对照 `shareable.jsonl` 与 `quarantine/*.withheld.jsonl`。
4. 若范围扩大（例如新增第三类资料或批准某个插件 kind），只改清单
   `approved_materials` / `approved_plugin_kinds` 并追加案卷；代码与测试无需改动。
   新增插件必须在 `PRODUCED_ITEMS` 中声明新 kind，否则其新项按
   `plugin_item_kind_not_declared` 截留。

## 测试

```sh
.venv/bin/python -m pytest -q -o addopts= tests/test_controlled_collection.py
```

11 个测试覆盖清单校验（未知资料/分组名/重复档案/非法 kind 均拒绝）、档案解析与
fail-closed、选择器与授权组合、两份案卷的端到端读取/解释/输出/截留计数、回执渲染、
真实 CLI `--authorization` 子进程，以及交付的比较脚本本身。

仓库既有测试在本次改动后全部通过（`tests/` 全量 412 passed；另有 6 个
XLSX/openpyxl 相关模块因当前反馈虚拟环境未安装可选依赖 `openpyxl` 而无法收集，
与本特性无关；基线命令 `tests/test_artifact_status.py tests/test_sqlite_date_nulls.py
tests/test_cache_entry_isolation.py` 29 passed）。

## 目录结构

```
controlled_collection/
├── README.md                              # 本说明
├── authorization-manifest.json            # 本次隐私审查授权清单（演练）
├── build_dossiers.py                      # 确定性生成两份合成案卷
├── run_comparison.py                      # 比较驱动器 + 回执/对照生成 + 自检
├── plugins/
│   └── record_only_logger.py              # 只记录的本地插件（声明 PRODUCED_ITEMS）
├── dossiers/                              # 生成的两份无真实数据案卷
│   ├── dossier-alpha/{dossier.json,Profile/{History,Cookies,Login Data,Preferences,Bookmarks}}
│   └── dossier-beta/...
└── output/                                # 运行产物（回执、对照、共享 JSONL、隔离、台账、日志）
```

核心库改动：`pyhindsight/controlled_collection.py`（新增）、
`pyhindsight/artifact_filter.py`（探测映射与闸门方法）、
`pyhindsight/browsers/webbrowser.py`（`ArtifactResult.artifact` 与驱动传标）、
`pyhindsight/browsers/chrome.py`（结构探测过闸）、
`pyhindsight/analysis.py`（会话授权字段、逐档案过滤器、插件裁决、三种输出的受控记录分支）、
`pyhindsight/plugins/__init__.py`（`HINDSIGHT_CUSTOM_PLUGIN_DIRS`）、
`hindsight.py`（`--authorization/--receipt/--quarantine` 与 CLI 回执）。
