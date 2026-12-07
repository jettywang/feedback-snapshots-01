# release_review — 样式导入发布复核

发布后台解析站点样式时，会遇到团队登记的共享资料（CSS `@import`）。本工具用仓库内的
**tinycss2 1.5.1** 真实解析导入规则，保留每条导入在原样式表中的规则位置，再以团队
**本地清单**的「主样式 → 材料记录」绑定和内容哈希确认被引用的实际材料，最终产出
解析报告、依赖绑定报告、Markdown 审核报告和带签名的**复核回执台账**。

核心安全原则：**批准验证的是导入的原始规则位置 + 清单绑定记录的真实内容版本，
而不是字符串路径或同名文件名。** 两个本地目录里的同名 `tokens.css` 不会互相串绑。

## 一分钟运行

```sh
# 从仓库根目录（.venv 已安装 tinycss2，或使用系统 python3）
./scripts/run_publish_review.sh
# 等价于：
.venv/bin/python -m release_review.scenario --scene scenario --state approved
.venv/bin/python -m release_review run --scene scenario --out out --fresh
.venv/bin/python -m release_review query --out out
.venv/bin/python -m release_review verify-ledger --out out
```

发布人追溯某次确认：

```sh
.venv/bin/python -m release_review query --out out --record MAT-TOKENS-ALPHA
.venv/bin/python -m release_review query --out out --main campaign.css
.venv/bin/python -m release_review query --out out --verdict missing_material
.venv/bin/python -m release_review query --out out --receipt RCP-20261208010017-d3a2ab99
```

状态转换演示（先两份同名资料都是声明，再把 catalog-alpha 升级为获准新版本）：

```sh
./scripts/demo_transition.sh          # 完整 transcript 见 evidence/transition.txt
./scripts/demo_query.sh               # 查询演示 transcript 见 evidence/query-lookups.txt
```

## 场景布局

`scenario/` 由 `release_review/scenario.py` 确定性生成（可随时重建）：

```
scenario/
├── registry/materials-manifest.json     # 本地清单：材料记录（版本/sha256/批准状态）+ 主样式绑定
├── site_styles/                         # 发布后台实际解析的站点主样式
│   ├── home.css                         # 首页：@import "tokens.css"  (home.css:9:1)
│   ├── campaign.css                    # 活动页：逐字相同的 @import "tokens.css" (campaign.css:7:1)
│   ├── legacy.css                       # 旧页：widget-kit 缺件 + site-extras 授权外
│   └── unregistered-page.css           # 无任何绑定的主样式：mystery-kit
└── materials/                           # 两个本地样式目录，放同名共享资料
    ├── catalog-alpha/
    │   ├── tokens.css                   # 同名资料①：2.1.0 获准发布的新版本（approved_release）
    │   └── APPROVAL-RECORD.json         # 批准记录（批准人/时间/批准内容哈希）
    └── catalog-beta/
        ├── tokens.css                   # 同名资料②：1.0.0-declared，仍只记录声明
        └── DECLARATION-RECORD.json      # 登记声明（声明方/时间/预览线索）
```

关键对照（本次实际运行结果）：

| 导入出现位置 | 导入原文 | 清单绑定 | 判定 | 确认的本地材料 |
|---|---|---|---|---|
| `site_styles/home.css:9:1` | `@import "tokens.css";` | `BND-HOME-ALPHA-TOKENS` → `MAT-TOKENS-ALPHA` | ✅ `verified_approved` | `materials/catalog-alpha/tokens.css` @ `2.1.0`，sha256 `3d4e1f3f…` |
| `site_styles/campaign.css:7:1` | `@import "tokens.css";`（逐字相同） | `BND-CAMPAIGN-BETA-TOKENS` → `MAT-TOKENS-BETA` | ⚠️ `declared_only` | 无（绑定 `materials/catalog-beta/tokens.css` @ `1.0.0-declared`，仅声明预览） |
| `site_styles/legacy.css:8:1` | `@import "widget-kit.css";` | `BND-LEGACY-WIDGET` → `MAT-WIDGET-GAMMA` | 🔍 `missing_material` | 无（期望 `materials/catalog-alpha/widget-kit.css` 不存在，只留线索） |
| `site_styles/legacy.css:15:1` | `@import "site-extras.css";` | 母样式授权清单不含该导入名 | ❔ `binding_target_mismatch` | 无，仅预览线索 |
| `site_styles/unregistered-page.css:6:1` | `@import "mystery-kit.css";` | 主样式无任何绑定 | ❔ `unbound_import` | 无，仅预览线索 |

反例不变量由 `tests/test_release_review.py::test_same_text_imports_bind_to_different_named_records`
固化：即使 catalog-alpha 的同名文件已是获准新版本，campaign 的逐字相同导入也只能
绑定 catalog-beta 的声明记录；beta 回执的完整 JSON 中不出现 alpha 的记录 ID、
内容哈希或路径。

## 处理流程与模块

| 模块 | 职责 |
|---|---|
| `release_review/css_imports.py` | 调用 `tinycss2.parse_stylesheet` / `decode_stylesheet_bytes`；提取顶层 `AtRule` 与块内 `AtKeywordToken` 形态的 `@import`（含 `@media`/样式规则嵌套、`"x.css"` 与 `url(x)` / `url("x")`）；输出 `line/column`（1 基，指向 `@`）、`rule_path`（如 `rules[1].content[1]`）、URL token 位置、原文切片与序列化文本。 |
| `release_review/manifest.py` | 加载并校验 `materials-manifest.json`；建立 `(主样式, import_spec) -> Binding` 精确索引、记录索引与同名记录组；不提供按文件名全局查找。 |
| `release_review/binder.py` | 绑定与判定引擎：未绑定 → 授权外 → 缺件/无哈希 → 哈希漂移 → 批准复核 / 仅声明；计算实际 sha256 与大小并和清单比对；非通过项生成 `preview_clues`。 |
| `release_review/receipts.py` | 回执落盘 `out/receipts/<id>.json`、append-only 台账 `out/ledger/receipts.jsonl`、HMAC-SHA256 签名密钥与 `verify-ledger` 校验、回执过滤查询。 |
| `release_review/report.py` | 生成中文 `review-report.md`（位置表、绑定表、结论表、回执索引、预览线索、安全不变量）。 |
| `release_review/pipeline.py` | 编排：发现 `site_styles/**/*.css` → 解析 → 判定 → 签发回执 → 写 `out/runs/<run_id>/` 与 `out/` 最新副本和 `summary.json`。 |
| `release_review/cli.py` / `__main__.py` | `run` / `query` / `verify-ledger` 命令行。 |
| `release_review/scenario.py` | 场景夹具生成器与 `python -m release_review.scenario [--state approved|declared]`。 |

## 回执（Receipt）字段

每份导入一条回执，关键字段：

- `receipt_id` / `run_id` / `issued_at`（本地时区 ISO 时间）/ `task_id`；
- `checker`：工具版本与 tinycss2 版本、解析入口；
- `import`：`occurrence_id`、`main_stylesheet`、`rule_path`、`line`/`column`、
  `url_line`/`url_column`、`import_url`、`url_syntax`、`rule_text`、
  `parent_chain`、`main_sha256`、`encoding`；
- `binding`：`binding_id`、主样式、`import_spec`、`record_id`；
- `material_record`：清单记录全量（版本、登记哈希、批准/声明元数据）；
- `material_check`：`exists`、`resolved_path`、`actual_sha256`、`manifest_sha256`、
  `sha_match`、`actual_size`、`size_match`；
- `verdict` 与中文 `finding_zh`；
- `confirmed_material`：仅 `verified_approved` 非空，给出**这次确认的那一份本地材料**
  的记录 ID、相对路径、目录、版本、批准信息与实际内容哈希；
- `preview_clues`：非复核项保留的规则位置、绑定、登记声明、预览片段等线索；
- `signature`：对除签名外的规范化 JSON 的 HMAC-SHA256（密钥在 `out/ledger/signing-key.json`）。

台账是 append-only 的：多次 `run`（不加 `--fresh`）会累积每次确认的回执，发布人可
用 `query` 回溯历史；`run --fresh` 则重建整套 `out/`。

## 判定语义

| verdict | 含义 | 是否产生材料确认 |
|---|---|---|
| `verified_approved` | 绑定记录存在、实际文件哈希/大小与清单一致、状态 `approved_release` | 是，`confirmed_material` 指向具体本地材料 |
| `declared_only` | 文件与哈希可核对，但记录只有声明、未获批准 | 否，仅名字 + 声明预览线索 |
| `missing_material` | 绑定记录存在但本地无文件或清单无内容哈希 | 否，仅规则位置与登记线索 |
| `content_drift` | 实际内容哈希/大小与清单登记版本不符（同名文件被替换/改动） | 否 |
| `binding_target_mismatch` | 母样式有绑定，但本导入原文不在其 `import_spec` 授权内 | 否 |
| `unbound_import` | 母样式在清单中没有任何绑定 | 否 |
| `unparseable_import` | 导入规则缺少可解析目标 | 否 |

## 测试

```sh
.venv/bin/python -m pytest tests/test_release_review.py -q -o addopts=
.venv/bin/python -m pytest -q -o addopts= tests/test_tinycss2.py   # 上游基线 17120 项
```

`tests/test_release_review.py` 共 10 个用例，覆盖：位置/嵌套路径、场景坐标真实性、
同名导入跨绑定反例、alpha 新版本回执、beta 不串绑、缺件线索、未绑定/授权外、
篡改哈希漂移、declared→approved 转换、台账签名与 CLI 端到端查询。
