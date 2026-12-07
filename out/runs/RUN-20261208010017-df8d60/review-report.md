# 样式导入发布复核报告

- 任务编号：`FB-20261208-WORK-58633`
- 复核运行：`RUN-20261208010017-df8d60`
- 出具时间：2026-12-08T01:00:17+08:00
- 场景根目录：`/Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58633/workspace/scenario`
- 解析器：tinycss2 1.5.1（`parse_stylesheet` / 字节解码）
- 本地清单：`registry/materials-manifest.json`（schema local-materials-manifest/1）

## 1. 解析出的导入（保留原始规则位置）

| # | 主样式 | 规则位置（行:列 / 规则路径） | 导入原文 | 目标 | 外层规则 |
|---|---|---|---|---|---|
| 1 | `site_styles/campaign.css` | `site_styles/campaign.css:7:1`<br>`rules[0]` | `@import "tokens.css";` | `tokens.css`（string） | （顶层） |
| 2 | `site_styles/home.css` | `site_styles/home.css:9:1`<br>`rules[1]` | `@import "tokens.css";` | `tokens.css`（string） | （顶层） |
| 3 | `site_styles/legacy.css` | `site_styles/legacy.css:8:1`<br>`rules[0]` | `@import "widget-kit.css";` | `widget-kit.css`（string） | （顶层） |
| 4 | `site_styles/legacy.css` | `site_styles/legacy.css:15:1`<br>`rules[2]` | `@import "site-extras.css";` | `site-extras.css`（string） | （顶层） |
| 5 | `site_styles/unregistered-page.css` | `site_styles/unregistered-page.css:6:1`<br>`rules[0]` | `@import "mystery-kit.css";` | `mystery-kit.css`（string） | （顶层） |

共解析 5 条 `@import`，覆盖 4 个主样式；每条均保留 1 基源码行列、AST 规则路径与原文切片。

## 2. 依赖绑定（主样式 → 清单记录，禁止按文件名串绑）

| 绑定 ID | 主样式 | 授权导入名 | 允许的清单记录 | 本地材料路径 | 批准状态 | 版本 |
|---|---|---|---|---|---|---|
| `BND-HOME-ALPHA-TOKENS` | `site_styles/home.css` | `tokens.css` | `MAT-TOKENS-ALPHA` | `materials/catalog-alpha/tokens.css` | approved_release | 2.1.0 |
| `BND-CAMPAIGN-BETA-TOKENS` | `site_styles/campaign.css` | `tokens.css` | `MAT-TOKENS-BETA` | `materials/catalog-beta/tokens.css` | declaration_only | 1.0.0-declared |
| `BND-LEGACY-WIDGET` | `site_styles/legacy.css` | `widget-kit.css` | `MAT-WIDGET-GAMMA` | `materials/catalog-alpha/widget-kit.css` | declaration_only | 0.9.0-declared |

## 3. 复核结论：谁只看过名字，谁已用本地批准资料复核

| # | 主样式与位置 | 导入名 | 判定 | 绑定记录 / 本地材料 | 内容指纹 | 回执 |
|---|---|---|---|---|---|---|
| 1 | `site_styles/campaign.css:7:1` | `tokens.css` | ⚠️ **仅登记声明（只看过名字）** | 绑定 `MAT-TOKENS-BETA`<br>`materials/catalog-beta/tokens.css`（declared_only） | 实际 `eca02e6c50c6d82f…` | `RCP-20261208010017-e6a3e1b2` |
| 2 | `site_styles/home.css:9:1` | `tokens.css` | ✅ **已用本地批准资料复核** | `materials/catalog-alpha/tokens.css`<br>MAT-TOKENS-ALPHA · 2.1.0 · approved_release | sha256 `3d4e1f3fbb04bc35…` | `RCP-20261208010017-d3a2ab99` |
| 3 | `site_styles/legacy.css:8:1` | `widget-kit.css` | 🔍 **缺材料（仅保留预览线索）** | 绑定 `MAT-WIDGET-GAMMA`<br>`materials/catalog-alpha/widget-kit.css`（missing_material） | 无实际内容指纹 | `RCP-20261208010017-3621c27e` |
| 4 | `site_styles/legacy.css:15:1` | `site-extras.css` | ❔ **导入文本不在该主样式授权范围内** | 母样式有绑定，但本导入名不在授权范围 | 无实际内容指纹 | `RCP-20261208010017-6ecb7231` |
| 5 | `site_styles/unregistered-page.css:6:1` | `mystery-kit.css` | ❔ **无清单绑定（仅预览线索）** | 无清单绑定（仅预览线索） | 无实际内容指纹 | `RCP-20261208010017-d59363bd` |

**判定统计：** 导入文本不在该主样式授权范围内 1；仅登记声明（只看过名字） 1；缺材料（仅保留预览线索） 1；无清单绑定（仅预览线索） 1；已用本地批准资料复核 1

## 4. 复核回执索引（发布人查询入口）

每份导入确认（或预览留存）对应一份回执，台账：`out/ledger/receipts.jsonl`。
查询示例：

```sh
python -m release_review query --out out
python -m release_review query --out out --record MAT-TOKENS-ALPHA
python -m release_review query --out out --main campaign.css
python -m release_review query --out out --receipt RCP-xxxx
python -m release_review verify-ledger --out out
```

| 回执 ID | 出具时间 | 判定 | 主样式:位置 | 确认的本地材料 |
|---|---|---|---|---|
| `RCP-20261208010017-e6a3e1b2` | 2026-12-08T01:00:17+08:00 | ⚠️ 仅登记声明（只看过名字） | `site_styles/campaign.css:7:1` | —（未确认批准材料，仅预览线索） |
| `RCP-20261208010017-d3a2ab99` | 2026-12-08T01:00:17+08:00 | ✅ 已用本地批准资料复核 | `site_styles/home.css:9:1` | `materials/catalog-alpha/tokens.css` @ 2.1.0（`3d4e1f3fbb…`） |
| `RCP-20261208010017-3621c27e` | 2026-12-08T01:00:17+08:00 | 🔍 缺材料（仅保留预览线索） | `site_styles/legacy.css:8:1` | —（未确认批准材料，仅预览线索） |
| `RCP-20261208010017-6ecb7231` | 2026-12-08T01:00:17+08:00 | ❔ 导入文本不在该主样式授权范围内 | `site_styles/legacy.css:15:1` | —（未确认批准材料，仅预览线索） |
| `RCP-20261208010017-d59363bd` | 2026-12-08T01:00:17+08:00 | ❔ 无清单绑定（仅预览线索） | `site_styles/unregistered-page.css:6:1` | —（未确认批准材料，仅预览线索） |

## 5. 非复核项的预览线索

### ⚠️ `site_styles/campaign.css:7:1` — `tokens.css`

- 结论：导入 'tokens.css' 虽绑定到同名记录 MAT-TOKENS-BETA（materials/catalog-beta/tokens.css，1.0.0-declared），但该记录 approval_status=declaration_only，仍只记录了声明；审核只认到名字与声明预览，不能报告为已用本地批准资料复核。
- 规则位置：`site_styles/campaign.css` 7:1，路径 `rules[0]`；原文 `@import "tokens.css";`
- 绑定：`BND-CAMPAIGN-BETA-TOKENS` → 记录 `MAT-TOKENS-BETA`
- 清单记录：`MAT-TOKENS-BETA`（catalog-beta）版本 1.0.0-declared，状态 `declaration_only`，登记路径 `materials/catalog-beta/tokens.css`
  - 声明方：beta 活动组（team-beta）；时间：2026-11-20T16:00:00+08:00
  - 登记预览线索：--tt-color-primary: #7c3aed; --tt-radius-md: 6px
- 本地声明稿预览（未经批准，不作为确认内容）：

  ```css
  /*
   * 团队共享资料 team-tokens —— 与 catalog-alpha 同名的 tokens.css
   * 登记记录：MAT-TOKENS-BETA（目录 catalog-beta）
   * 版本：1.0.0-declared
   * 状态：仍只记录声明（declaration_only），未用本地批准资料复核，
   *       不得作为发布依据；即使 catalog-alpha 的同名文件已获批准，
   *       本目录这份也不会因此被报告为已复核。
   * 声明片段：主色 #7c3aed；圆角 6px（beta 活动组 2026-11-20 登记）。
   */
  :root {
    --tt-color-primary: #7c3aed; /* DECLARED ONLY - NOT APPRO …[预览截断]
  ```

### 🔍 `site_styles/legacy.css:8:1` — `widget-kit.css`

- 结论：导入 'widget-kit.css' 经 BND-LEGACY-WIDGET 绑定到记录 MAT-WIDGET-GAMMA，但本地缺少实际材料（期望 materials/catalog-alpha/widget-kit.css）；只保留规则位置与登记声明等预览线索。
- 规则位置：`site_styles/legacy.css` 8:1，路径 `rules[0]`；原文 `@import "widget-kit.css";`
- 绑定：`BND-LEGACY-WIDGET` → 记录 `MAT-WIDGET-GAMMA`
- 清单记录：`MAT-WIDGET-GAMMA`（catalog-alpha）版本 0.9.0-declared，状态 `declaration_only`，登记路径 `materials/catalog-alpha/widget-kit.css`
  - 声明方：旧版活动组；时间：2026-10-12T11:00:00+08:00
  - 登记预览线索：widget-kit：按钮、卡片与面板基础样式（登记时仅附名称和用途）。
- 缺材料：期望路径 `materials/catalog-alpha/widget-kit.css`，本地不存在。
- 预览线索：widget-kit：按钮、卡片与面板基础样式（登记时仅附名称和用途）。

### ❔ `site_styles/legacy.css:15:1` — `site-extras.css`

- 结论：导入原文 'site-extras.css' 不在 site_styles/legacy.css 的授权导入范围内，保留预览线索，不进行材料确认。
- 规则位置：`site_styles/legacy.css` 15:1，路径 `rules[2]`；原文 `@import "site-extras.css";`
- 导入名不在授权范围；已授权：`widget-kit.css`

### ❔ `site_styles/unregistered-page.css:6:1` — `mystery-kit.css`

- 结论：主样式 site_styles/unregistered-page.css 的导入 'mystery-kit.css' 没有清单绑定：审核只看到导入名字与规则位置，保留预览线索，不得视为已复核。
- 规则位置：`site_styles/unregistered-page.css` 6:1，路径 `rules[0]`；原文 `@import "mystery-kit.css";`
- 清单中没有该主样式的任何绑定，导入完全未授权。

## 6. 安全不变量

1. **位置保留**：每条导入的行/列、AST 规则路径与原文切片来自 tinycss2 实际解析。
2. **绑定优先**：解析出的名字只用于匹配「母样式 + import_spec」绑定；同名资料组不会触发全局文件名查找。
3. **内容核验**：绑定记录指向的本地文件按 sha256/大小与清单登记版本比对；路径字符串本身不构成批准。
4. **批准语义**：只有哈希一致且 `approval_status=approved_release` 才生成「已复核」确认；声明稿、缺件、哈希漂移、未绑定均只留线索。
