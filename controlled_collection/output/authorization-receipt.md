# Hindsight 受控采集回执（Authorization Receipt）

- 回执 schema：`hindsight-controlled-collection-receipt/v1`
- 任务编号：`FB-20261202-WORK-58290`
- 生成时间（UTC）：2026-12-01T17:49:09.768556+00:00
- 生成方式：`controlled_collection/run_comparison.py`
- Hindsight 版本：2026.11
- 复现命令：`/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58290/workspace/.venv/bin/python controlled_collection/run_comparison.py`

## 授权依据（Authorization Manifest）

- 审查编号：`PRIV-REVIEW-20261202-WORK-58290`
- 审查方：隐私审查组（模拟审查方，本清单为演练授权）
- 签发时间：2026-12-02T08:30:00+08:00
- 清单文件：`authorization-manifest.json`
- 清单 SHA-256：`88b20cdcd2bac4ac19c2c7cccb7e6b270286b18eb980d8122d09eee831a3c383`
- 范围声明：本次隐私审查仅批准从两份无真实用户数据的样本案卷中采集 history（浏览 URL/访问记录）与 downloads（下载记录）两类浏览器资料。批准按案卷与资料类型分别授予；解释插件产生的新项按 kind 逐项授权，未获批准的插件新项不得进入可共享结果。Hindsight 原有 --only/--skip 选择器继续用于一般分析，本清单是其上的合规叠加层。

| 案卷 | 批准资料类型 | 批准插件新项 kind |
| --- | --- | --- |
| `dossier-alpha` 样本案卷甲（合成）：两类资料 + 记录插件新项全部批准 | `history`, `downloads` | `record_only.observation` |
| `dossier-beta` 样本案卷乙（合成）：仅批准 history，插件新项未批准 | `history` | （无） |

## 案卷 `dossier-alpha` — 样本案卷甲（合成）：两类资料 + 记录插件新项全部批准

- Profile 路径：`dossiers/dossier-alpha/Profile`
- 档案匹配方式：manifest-profile
- 批准资料：`history`, `downloads`
- 批准插件新项：`record_only.observation`

**案卷文件完整性（SHA-256）**

| 文件 | 大小(bytes) | SHA-256 |
| --- | --- | --- |
| `dossiers/dossier-alpha/dossier.json` | 549 | `7eb70b6c8f36b7227d4d7c9a78eb386d9cede4f8f24cd19dfb306ca54e9d09bb` |
| `dossiers/dossier-alpha/Profile/History` | 24576 | `7d1b3405fa87ebe148cd61651fc8e499cd9762d144ad801dddd6ffa49f9a47c9` |
| `dossiers/dossier-alpha/Profile/Cookies` | 8192 | `daf72573ba4360557357a3d4156a1762fb22446826d1f799cca4754d1046a4ad` |
| `dossiers/dossier-alpha/Profile/Login Data` | 8192 | `e7f58c971353ef41aedf2976a860b3b5510755b256121326afbf6429b6ff7f0c` |
| `dossiers/dossier-alpha/Profile/Preferences` | 262 | `fed7608b2974f428bb4909c820fc57fbcc381bed8dc877421007c3b705622bd6` |
| `dossiers/dossier-alpha/Profile/Bookmarks` | 618 | `1f9b9feb4e96884ab9da522c6d57f5b69b0fc5cb189262cdc13c4bc10f9c1d70` |

**实际被读取（解析闸门）**

| 资料类型 | 计数键 | 记录数 | 状态 | 授权决策 |
| --- | --- | --- | --- | --- |
| `history` | History | 6 | parsed | approved_by_manifest |
| `downloads` | History_downloads | 2 | parsed | approved_by_manifest |
| `logins` | Login Data | - | skipped | material_not_approved_for_archive |
| `bookmarks` | Bookmarks | - | skipped | material_not_approved_for_archive |
| `cookies` | Cookies | - | skipped | material_not_approved_for_archive |
| `preferences` | Preferences | - | skipped | material_not_approved_for_archive |

按批准资料汇总读取记录：`downloads`=2, `history`=6

在场但未获批准、解析器未运行的资料：`bookmarks`, `cookies`, `logins`, `preferences`

**实际被解释（插件）**

- 插件 `record_only_logger` Record-Only Observation Logger v20261202 （`plugins/record_only_logger.py`）；声明新项：`record_only.observation`
  - 插件返回：8 source record(s) observed; 8 record_only.observation item(s) recorded
- 观察项合计：8；按 kind：{"record_only.observation": 8}；按来源资料：{"history": 6, "downloads": 2}

**实际输出（可共享结果）**

- 共享 JSONL：`output/dossier-alpha/dossier-alpha.shareable.jsonl`（16 条，SHA-256 `adf2f86c9dc37a5e232cf048a0e9f915d943fda364f6246a29df02f806ec23fa`）
- data_type 计数：`{"chrome:history:file_downloaded": 2, "chrome:history:page_visited": 6, "controlled:plugin_observation": 8}`
- 其中获准进入的插件新项：8 条

**未获准、未进共享结果**

- 截留新项：0 条；按 kind：`{}`

## 案卷 `dossier-beta` — 样本案卷乙（合成）：仅批准 history，插件新项未批准

- Profile 路径：`dossiers/dossier-beta/Profile`
- 档案匹配方式：manifest-profile
- 批准资料：`history`
- 批准插件新项：（无）

**案卷文件完整性（SHA-256）**

| 文件 | 大小(bytes) | SHA-256 |
| --- | --- | --- |
| `dossiers/dossier-beta/dossier.json` | 575 | `27b4ba0aa01bc8cf2c4b8f99b78b3a24bd3dc61242d3d3c8eb4b0f80109d47d0` |
| `dossiers/dossier-beta/Profile/History` | 24576 | `cfb742cdf5eb3d540f9e102a2eeb9e8125eefaf756c49e8c16a11811f3150e48` |
| `dossiers/dossier-beta/Profile/Cookies` | 8192 | `ef4bdb3acdb7e6667a117527aa91ec0c75a246da0995b42c72cecae8c36b3aed` |
| `dossiers/dossier-beta/Profile/Login Data` | 8192 | `e7f58c971353ef41aedf2976a860b3b5510755b256121326afbf6429b6ff7f0c` |
| `dossiers/dossier-beta/Profile/Preferences` | 261 | `759d44307ddf160412f93f61dff0af9e54ccbead8c0a04111c18d4c3e6832d76` |
| `dossiers/dossier-beta/Profile/Bookmarks` | 618 | `1f9b9feb4e96884ab9da522c6d57f5b69b0fc5cb189262cdc13c4bc10f9c1d70` |

**实际被读取（解析闸门）**

| 资料类型 | 计数键 | 记录数 | 状态 | 授权决策 |
| --- | --- | --- | --- | --- |
| `history` | History | 4 | parsed | approved_by_manifest |
| `downloads` | History_downloads | - | skipped | material_not_approved_for_archive |
| `logins` | Login Data | - | skipped | material_not_approved_for_archive |
| `bookmarks` | Bookmarks | - | skipped | material_not_approved_for_archive |
| `cookies` | Cookies | - | skipped | material_not_approved_for_archive |
| `preferences` | Preferences | - | skipped | material_not_approved_for_archive |

按批准资料汇总读取记录：`history`=4

在场但未获批准、解析器未运行的资料：`bookmarks`, `cookies`, `downloads`, `logins`, `preferences`

**实际被解释（插件）**

- 插件 `record_only_logger` Record-Only Observation Logger v20261202 （`plugins/record_only_logger.py`）；声明新项：`record_only.observation`
  - 插件返回：4 source record(s) observed; 4 record_only.observation item(s) recorded
- 观察项合计：4；按 kind：{"record_only.observation": 4}；按来源资料：{"history": 4}

**实际输出（可共享结果）**

- 共享 JSONL：`output/dossier-beta/dossier-beta.shareable.jsonl`（4 条，SHA-256 `ad98a3a47a3d0f9706e2ba1d44da80bdca55d2ed218bbb1dca7b2667ab88a234`）
- data_type 计数：`{"chrome:history:page_visited": 4}`
- 其中获准进入的插件新项：0 条

**未获准、未进共享结果**

- 截留新项：4 条；按 kind：`{"record_only.observation": 4}`
- 隔离台账：`output/quarantine/dossier-beta.withheld.jsonl`（仅供审查，不属于可共享结果）

## 两份案卷对照（读取 / 解释 / 输出）

| 维度 | dossier-alpha | dossier-beta |
| --- | --- | --- |
| 批准资料类型 | history, downloads | history |
| 批准插件新项 kind | record_only.observation | （无） |
| 实际读取记录 · downloads | 2 | 0 |
| 实际读取记录 · history | 6 | 4 |
| 在场但被闸门拒绝的资料 | bookmarks, cookies, logins, preferences | bookmarks, cookies, downloads, logins, preferences |
| 插件观察项（解释阶段产生） | 8 | 4 |
| 观察项按来源资料 | {"history": 6, "downloads": 2} | {"history": 4} |
| 共享 JSONL 记录总数 | 16 | 4 |
| 获准输出的插件新项 | 8 | 0 |
| 被截留、未进共享结果的插件新项 | 0 | 4 |

- 案卷 dossier-alpha 的 downloads 被读取 2 条；案卷 dossier-beta 虽含下载记录，但授权仅含 history，downloads 解析器未运行（0 条读取）。
- 记录插件在两案卷分别解释 8/4 条源记录；案卷 dossier-alpha 批准了 record_only.observation，8 条进入共享 JSONL；案卷 dossier-beta 未批准该 kind，4 条全部进入隔离台账，共享结果中为 0。
- 两案卷的 history 基础记录均按授权输出；对照差异完全由档案级授权矩阵解释，现有 --only/--skip 选择器未被改动，仍可用于一般分析。

## 范围符合性证明（Attestation）

- ✅ 授权清单已加载且记录 SHA-256 指纹（证据：/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58290/workspace/controlled_collection/authorization-manifest.json）
- ✅ [dossier-alpha] 共享 JSONL 不含未批准资料的基础记录（证据：16 records, types={'chrome:history:page_visited': 6, 'chrome:history:file_downloaded': 2, 'controlled:plugin_observation': 8}）
- ✅ [dossier-alpha] 共享 JSONL 中的插件新项均获该档案批准（证据：8 controlled plugin records）
- ✅ [dossier-alpha] 被截留插件新项未出现在共享结果中（证据：0 withheld item(s) absent）
- ✅ [dossier-alpha] 未批准资料在解析闸门被拒绝（含在场的额外存储）（证据：denied=['bookmarks', 'cookies', 'logins', 'preferences']; expected to include ['bookmarks', 'cookies', 'logins', 'preferences']）
- ✅ [dossier-beta] 共享 JSONL 不含未批准资料的基础记录（证据：4 records, types={'chrome:history:page_visited': 4}）
- ✅ [dossier-beta] 共享 JSONL 中的插件新项均获该档案批准（证据：0 controlled plugin records）
- ✅ [dossier-beta] 被截留插件新项未出现在共享结果中（证据：4 withheld item(s) absent）
- ✅ [dossier-beta] 未批准资料在解析闸门被拒绝（含在场的额外存储）（证据：denied=['bookmarks', 'cookies', 'downloads', 'logins', 'preferences']; expected to include ['bookmarks', 'cookies', 'downloads', 'logins', 'preferences']）
- ✅ 案卷甲读取 history=6 / downloads=2（合成种子口径）（证据：{'downloads': 2, 'history': 6}）
- ✅ 案卷乙读取 history=4 且 downloads=0（下载行在场但未授权）（证据：{'history': 4}）
- ✅ 案卷甲 8 条插件观察全部输出，案卷乙 4 条全部截留（证据：alpha out=8 withheld=0; beta out=0 withheld=4）

## 下一次授权审核需要的材料

- 本回执 JSON：机器可读的逐事件台账（`ledger.events`）与每案卷统计。
- `ledger.ndjson`：全部闸门决策与路由事件的追加流。
- 各案卷 `*.shareable.jsonl`：实际进入可共享结果的全部记录。
- 各案卷 `*.plugin-trace.jsonl`：只记录插件逐条观察痕迹。
- `quarantine/*.withheld.jsonl`：未获批准、未进入共享结果的插件新项（仅审核用）。
- 案卷文件 SHA-256 见各案卷 `dossier_files`，可核对本次被读取的样本未被替换。

> 本回执由 Hindsight 受控采集约定自动生成；未列入清单的档案与资料类型在解析层即被拒绝。
