# 发布事故 PURL 离线核对报告（FB-20261202-WORK-58252）

- 案件：发布事故复盘 —— GitHub / GitLab 归档链接与两次本地 ref→提交采集的离线核对
- 核对对象：本工作区 `packageurl-python` 实际转换规则（`setup.cfg:3` 版本 `0.17.6`；工作区提交 `748251c6bc189332d7cbe8a7f0d7f9d5a09104ac`，上游基线 `c7c7b46346eebcd86ec61d4ee7c6a84c3fe5fcc4`）
- 核对方式：全程离线，不访问网络；所有 PURL 均由 `src/packageurl/contrib/url2purl.py` 的真实路由代码实跑生成，反向 URL 由 `src/packageurl/contrib/purl2url.py` 实跑生成
- 复现命令：`.venv/bin/python forensics/scripts/offline_check.py`（系统 `python3` 亦可，脚本会自行把 `src/` 加入 `sys.path`）
- 机器结果：`forensics/out/conversion-results.json`（全量转换+往返+10 项断言）、`forensics/out/traceability-checks.json`、`forensics/out/conclusion-traceability.json`（C1–C10 到 link/row/observation/check/规则的显式追溯）、`forensics/out/conversion-table.md`、`forensics/out/ref-tables.md`、`forensics/out/run-meta.json`
- 复跑验证：断言 `10/10 PASS`；转换载荷两次运行逐字节一致（除时间戳外）；上游 `tests/contrib/test_url2purl.py` + `tests/contrib/test_purl2url.py` 共 `269 passed`

> 资料性质说明：题设要求“给四条可重复转换的普通链接及两份按时间排序的 ref 表”。本报告使用的链接登记册（`forensics/evidence/links.json`，核心四条 L1–L4 + 补充三条 L5–L7）与两张 ref 表（`forensics/evidence/refs-observation-01-20261124.tsv`、`refs-observation-02-20261201.tsv`）即本次离线核对的证据集；仓库 `forge-relay/relay-service` 与表内 SHA 为内部自洽的固定映射值。**凡是 PURL、推断 URL、断言结果，均为库代码实跑产物，不是人工抄写。**

---

## 1. 结论摘要（每条均可下钻到映射行与观察）

| 结论 | 内容 | 追溯链（结论 → 转换记录 → 映射行 → 观察） | 自动校验 |
|---|---|---|---|
| C1 | 核心四条链接全部被 `url2purl` 确定性转换为有效 PURL，无 generic 兜底 | `conversions.L1–L4`（`forensics/out/conversion-results.json`） | CHK-01 PASS |
| C2 | PURL 保留了托管站类型、仓库坐标、ref 名字符串/SHA、源码目录（`#subpath`） | `conversions.L1–L4.url_to_purl`；规范 `spec/purl-specification.md:43`、`spec/types/github-definition.json`（version: commit or tag） | CHK-01/05/06 |
| C3 | 转换**不保留** `refs/heads` 与 `refs/tags` 的类别限定、观察时间与对象 SHA（输入为名字时）；归档形态被压平 | 规则 `src/packageurl/contrib/url2purl.py:505`、`:512`、`:573` | CHK-02 |
| C4 | **L1（标签归档）与 L2（分支归档）显示为逐字相同的 PURL `pkg:github/forge-relay/relay-service@release`；在 OBS-2 它们分别指向 `9f3c1a7b…495aa` 与 `d4e7b2a9…d173` 两个不同仓库对象** | `CV-L1/CV-L2` → 行 `R-GH-TAG-REL-O2`、`R-GH-BR-REL-O2`（`refs-observation-02-20261201.tsv`）→ 观察 `OBS-2`（2026-12-01T22:40:31+08:00，`evidence/observations.json`） | CHK-02、CHK-03 PASS |
| C5 | GitHub 分支 `refs/heads/release` 在两次采集中已移动：`7a1c9e2f…ce01`（OBS-1）→ `d4e7b2a9…d173`（OBS-2）；PURL 坐标不变，对象变了 | `CV-L2` → 行 `R-GH-BR-REL-O1`（`refs-observation-01-20261124.tsv`，OBS-1 2026-11-24T10:15:07+08:00）→ 行 `R-GH-BR-REL-O2`（OBS-2） | CHK-04 PASS |
| C6 | **固定提交记录 L4 可单独解释**：`pkg:github/forge-relay/relay-service@9f3c1a7b…495aa` 的 version 即完整 SHA，不依赖 ref 表即可定位不可变对象；两张表的标签行证明 `release` 标签在窗口内稳定指向同一 SHA，从而把 L1 锚定到 L4 | `CV-L4` → 行 `R-GH-TAG-REL-O1/O2`、`R-GL-TAG-REL-O1/O2` → OBS-1/OBS-2 | CHK-05、CHK-10 PASS |
| C7 | 相同目录 `relay-core` 在 L3（GitLab）与 L6（GitHub）各保留独立来源定位；OBS-2 两站同名分支对象不同（GitLab `7a1c…` vs GitHub `d4e7…`），坐标不得合并 | `CV-L3`=`pkg:gitlab/…@release#relay-core`、`CV-L6`=`pkg:github/…@release#relay-core` → 行 `R-GL-BR-REL-O2`、`R-GH-BR-REL-O2`（均 OBS-2） | CHK-06、CHK-07 PASS |
| C8 | 普通 PURL 往返不能恢复目录：`purl2url` 的 GitHub repo URL 丢弃 subpath，GitLab repo URL 连 version 都不回推；推断 URL 只能辅助复查 | `roundtrip.L3/L6`（`conversion-results.json`）；规则 `src/packageurl/contrib/purl2url.py:156`、`:171` | CHK-08、CHK-09 PASS |
| C9 | 证据充分性分级：仅 L4 坐标自足；L1 在本观察窗口内可由稳定标签行锚定；L2/L3/L5/L6/L7 的 `@release`/`#relay-core` 必须附当时 ref 映射行与观察时间才能归因 | 见 §6 分级表；矩阵见 §7 | CHK-03/04/05/07 |
| C10 | 复盘记录规范：每条坐标必须与原始 URL、link_id、转换引擎版本、observation_id、row_id、采集时间、证据文件哈希成对保存；同名 ref 与同目录逐次留痕 | 本报告 + `forensics/out/run-meta.json` 的 `evidence_file_sha256` | — |

---

## 2. 四条可重复转换的普通链接（核心集 L1–L4）

下表 PURL 为脚本调用工作区 `packageurl` 实跑输出（与 `forensics/out/conversion-table.md` 一致）：

| ID | 托管站/形态 | 输入链接 | 实际转换 PURL | 保留的关键字段 |
|---|---|---|---|---|
| L1 | GitHub 标签归档 | `https://github.com/forge-relay/relay-service/archive/refs/tags/release.tar.gz` | `pkg:github/forge-relay/relay-service@release` | type=`github`；namespace=`forge-relay`；name=`relay-service`；version=`release` |
| L2 | GitHub 分支归档 | `https://github.com/forge-relay/relay-service/archive/refs/heads/release.tar.gz` | `pkg:github/forge-relay/relay-service@release` | 与 L1 **逐字相同** |
| L3 | GitLab tree+目录 | `https://gitlab.com/forge-relay/relay-service/-/tree/release/relay-core` | `pkg:gitlab/forge-relay/relay-service@release#relay-core` | type=`gitlab`；version=`release`；**subpath=`relay-core`** |
| L4 | GitHub 固定提交 | `https://github.com/forge-relay/relay-service/commit/9f3c1a7b2e4d4f6a8b0c1d2e3f405162738495aa` | `pkg:github/forge-relay/relay-service@9f3c1a7b2e4d4f6a8b0c1d2e3f405162738495aa` | version=40 位完整提交 SHA |

同一归档包内的补充链接（同一脚本、同一规则转换，留作对照）：

| ID | 形态 | 输入链接 | 实际转换 PURL |
|---|---|---|---|
| L5 | GitLab 归档 | `https://gitlab.com/forge-relay/relay-service/-/archive/release/relay-service-release.tar.gz` | `pkg:gitlab/forge-relay/relay-service@release` |
| L6 | GitHub tree+目录 | `https://github.com/forge-relay/relay-service/tree/release/relay-core` | `pkg:github/forge-relay/relay-service@release#relay-core` |
| L7 | GitHub tree 名 | `https://github.com/forge-relay/relay-service/tree/release` | `pkg:github/forge-relay/relay-service@release` |

### 2.1 规则落点（为什么是这个结果）

- **L1**：`build_github_purl` 的模式按 `commit → archive_tags → archive → raw → blob → releases → downloads → git` 顺序尝试（`src/packageurl/contrib/url2purl.py:552`）。L1 命中 `archive_tags_pattern`（`src/packageurl/contrib/url2purl.py:505`），该模式把 `/archive/refs/tags/` 之后、扩展名之前的整段捕获为 `version`，即 `release`；`refs/tags` 这一类别路径**不进入 PURL 任何字段**。
- **L2**：不含 `refs/tags/`，`archive_tags_pattern` 不匹配；命中通用 `archive_pattern`（`src/packageurl/contrib/url2purl.py:512`）。其中 `(/.*)*` 贪婪吞掉 `refs/heads/` 前缀，可选的“仓库名-”前缀因 `release` 不以 `relay-service` 开头而跳过，最终同样捕获 `version=release`。三种 GitHub 名字形态——`/archive/refs/tags/release.tar.gz`（L1）、`/archive/refs/heads/release.tar.gz`（L2）、旧式 `/archive/release.tar.gz`（脚本实测）——收敛到同一 PURL。
- **L3**：GitLab 专用路由的路由正则带负向先行 `(?!.*/archive/)`（`src/packageurl/contrib/url2purl.py:670`），tree 链接进入 `build_gitlab_purl` 的段解析；段序列为 `[forge-relay, relay-service, -, tree, release, relay-core]`，命中 `segments[2]=="-" and segments[3]=="tree"` 分支（`src/packageurl/contrib/url2purl.py:714`）：`version=segments[4]=release`，`subpath="/".join(segments[5:])=relay-core`。
- **L4**：命中 `commit_pattern`（`src/packageurl/contrib/url2purl.py:547`），其 version 组为 `[0-9a-fA-F]{7,40}`；这里给出完整 40 位 SHA，PURL version 原样保留。
- **L5**：GitLab 归档 URL 不被 `build_gitlab_purl` 路由（负向先行排除 `/archive/`，实测未触发多路由歧义），由后注册的 `gitlab_archive_pattern`（`src/packageurl/contrib/url2purl.py:728`，注册于 `:735`）处理，输出 `pkg:gitlab/forge-relay/relay-service@release`。
- 路由器在分发前用 `^…$` 全匹配包装每条规则并要求**恰好一条**规则候选（`src/packageurl/contrib/route.py:64`、`:197`）；上述 7 条链接在本版本下均唯一命中对应端点，结果可复现。

### 2.2 现有坐标保留了什么、没保留什么

| 信息项 | 是否进入 PURL | 落点 / 说明 |
|---|---|---|
| 托管站（GitHub vs GitLab） | 保留 | `type`：`github` / `gitlab`，两条同路径链接因此不可能被误并为同一坐标 |
| 属主/组织、仓库名 | 保留 | `namespace` + `name`；PURL 规范要求 GitHub namespace/name 大小写不敏感（`spec/types/github-definition.json`），本证据集均为小写 |
| ref 的**名字字符串**（`release`） | 保留 | `version=release`，但只是字符串 |
| 固定提交 SHA | 保留（仅 L4） | `version=9f3c…495aa`，内容寻址、不可变 |
| 源码目录 | 保留 | `subpath=relay-core`（PURL 规范：包根之下的额外路径段，`spec/purl-specification.md:43`、`:210`） |
| ref 类别（`refs/heads` 分支 / `refs/tags` 标签 / commit） | **丢失** | 归档模式只抽取名字；tree 链接本身也不声明类别。这是 C4 碰撞的根因 |
| `refs/` 前缀与完整 ref 全名 | **丢失** | 表中以 `ref_name=refs/heads/release` 等保留在映射侧 |
| ref→提交对象映射、观察时间、采集批次 | **丢失** | 属于证据/元数据，必须由两份 ref 表与观察清单承载 |
| 归档扩展名（`.tar.gz`）、归档文件名 | **丢失** | 模式仅用于识别版本；不产生 qualifier（对比 `releases/download` 会加 `download_url` qualifier，`src/packageurl/contrib/url2purl.py:567`） |
| URL 形态（archive / tree / commit / 旧版隐式路径） | **丢失** | 同一 PURL 可来自多种 URL；反向 `purl2url` 只能给一种推断形态 |
| 目录对应的具体文件/内容校验值 | **未承载** | `subpath` 只是路径定位，不含哈希；“路径信息”与“可验证固定内容”必须逐项区分（见 §6） |

---

## 3. 两份按时间排序的 ref 表（离线映射原件）

观察元数据见 `forensics/evidence/observations.json`（含采集方式、时区、远端 URL、文件 SHA256）。两份表均为 TSV，脚本 `load_ref_rows()` 直接解析；下方为完整内容。

### 3.1 OBS-1 — 第一次采集（事故响应初期）

- 表文件：`forensics/evidence/refs-observation-01-20261124.tsv`
- 采集窗口：`2026-11-24T10:15:07+08:00`（GitHub）～ `2026-11-24T10:16:02+08:00`（GitLab），Asia/Shanghai
- 方式：对两个远端执行 `git ls-remote --heads --tags`，按统一 schema 落表；每行带 `row_id` 与 `observation_id`

| row_id | host | ref_name | ref_kind | object_sha | 备注 |
|---|---|---|---|---|---|
| `R-GH-MAIN-O1` | github.com | `refs/heads/main` | branch | `0e5c2f9a8b1d4763a2f9c0e5d8b7a136f4029c58` | 主干基线 |
| `R-GH-BR-REL-O1` | github.com | `refs/heads/release` | branch | `7a1c9e2f4b6d8035a1c7e9f2468b0d13579ace01` | **同名分支 release 首次 tip，与同名标签不同对象** |
| `R-GH-TAG-REL-O1` | github.com | `refs/tags/release` | tag | `9f3c1a7b2e4d4f6a8b0c1d2e3f405162738495aa` | **标签 release → L4 固定提交** |
| `R-GL-MAIN-O1` | gitlab.com | `refs/heads/main` | branch | `0e5c2f9a8b1d4763a2f9c0e5d8b7a136f4029c58` | 镜像主干一致 |
| `R-GL-BR-REL-O1` | gitlab.com | `refs/heads/release` | branch | `7a1c9e2f4b6d8035a1c7e9f2468b0d13579ace01` | 镜像 release 与 GitHub 分支一致 |
| `R-GL-TAG-REL-O1` | gitlab.com | `refs/tags/release` | tag | `9f3c1a7b2e4d4f6a8b0c1d2e3f405162738495aa` | 镜像同名标签同一提交 |

### 3.2 OBS-2 — 第二次采集（复盘前复核）

- 表文件：`forensics/evidence/refs-observation-02-20261201.tsv`
- 采集窗口：`2026-12-01T22:40:31+08:00`（GitHub）～ `2026-12-01T22:41:05+08:00`（GitLab）
- 排序：OBS-1 早于 OBS-2；跨表比对以 `row_id` 的 `O1/O2` 后缀与 `observation_id` 双字段为准

| row_id | host | ref_name | ref_kind | object_sha | 备注 |
|---|---|---|---|---|---|
| `R-GH-MAIN-O2` | github.com | `refs/heads/main` | branch | `0e5c2f9a8b1d4763a2f9c0e5d8b7a136f4029c58` | 主干未动 |
| `R-GH-BR-REL-O2` | github.com | `refs/heads/release` | branch | `d4e7b2a91c3f5e8d6042b7a19c3e5f80246bd173` | **分支已移动：`7a1c9e2f…` → `d4e7b2a9…`（事故后修复提交）** |
| `R-GH-TAG-REL-O2` | github.com | `refs/tags/release` | tag | `9f3c1a7b2e4d4f6a8b0c1d2e3f405162738495aa` | **标签未重指，仍为 L4 对象** |
| `R-GL-MAIN-O2` | gitlab.com | `refs/heads/main` | branch | `0e5c2f9a8b1d4763a2f9c0e5d8b7a136f4029c58` | 镜像主干一致 |
| `R-GL-BR-REL-O2` | gitlab.com | `refs/heads/release` | branch | `7a1c9e2f4b6d8035a1c7e9f2468b0d13579ace01` | **GitLab 镜像未跟随 GitHub 移动** |
| `R-GL-TAG-REL-O2` | gitlab.com | `refs/tags/release` | tag | `9f3c1a7b2e4d4f6a8b0c1d2e3f405162738495aa` | 镜像标签仍为同一固定提交 |

---

## 4. 同一套资料下的核心取证演示

### 4.1 两个显示相同的 PURL，为何指向不同仓库对象（C4）

转换层事实（CHK-02，PASS）：

```
L1  https://github.com/forge-relay/relay-service/archive/refs/tags/release.tar.gz
  -> pkg:github/forge-relay/relay-service@release
L2  https://github.com/forge-relay/relay-service/archive/refs/heads/release.tar.gz
  -> pkg:github/forge-relay/relay-service@release      # 与 L1 逐字相同
```

PURL 字符串相同，是因为 `url2purl` 的 GitHub 归档规则把 `refs/tags/` 与 `refs/heads/` 的差别在抽取 version 时丢弃了（规则见 §2.1）。但坐标只携带名字，不携带对象。用最近一次观察 OBS-2 的映射行补证：

- L1 的 URL 显式声明 `refs/tags/release` → 命中行 **`R-GH-TAG-REL-O2`**（`refs-observation-02-20261201.tsv`，观察 **OBS-2**，`2026-12-01T22:40:31+08:00`）→ 对象 `9f3c1a7b2e4d4f6a8b0c1d2e3f405162738495aa`。
- L2 的 URL 显式声明 `refs/heads/release` → 命中行 **`R-GH-BR-REL-O2`**（同表同观察）→ 对象 `d4e7b2a91c3f5e8d6042b7a19c3e5f80246bd173`。

两个 SHA 不同（CHK-03 PASS）。因此，事故库存里若把 L1、L2 两条归档都登记为 `pkg:github/forge-relay/relay-service@release` 并据此判定“同一发行源码”，该结论**不成立**：相同显示坐标在 OBS-2 对应标签发布提交与移动后的分支 tip 两个对象。要区分它们，只能回到链接里的 `refs/` 类别 + 当时的 ref 表行，不能凭 `release` 这个名字猜。

### 4.2 分支已移动：同一坐标跨观察的对象漂移（C5）

L2 的 PURL 在任何时刻转换结果都不变（转换是 URL 的纯函数），但 `refs/heads/release` 的对象在两次采集间发生移动（CHK-04 PASS）：

```
OBS-1 (2026-11-24 10:15)  R-GH-BR-REL-O1  refs/heads/release -> 7a1c9e2f4b6d8035a1c7e9f2468b0d13579ace01
OBS-2 (2026-12-01 22:40)  R-GH-BR-REL-O2  refs/heads/release -> d4e7b2a91c3f5e8d6042b7a19c3e5f80246bd173
```

这带来一个归因约束：**L2 这份分支归档工件究竟是哪次观察时下载的，链接本身不含时间戳**。在缺少工件采集时间或归档文件哈希的情况下，L2 的坐标只能给出两个候选对象（OBS-1 行或 OBS-2 行），报告不得二选一。可补证路径有三：归档下载的 HTTP 时间/本地文件 mtime、采集脚本日志、或把归档包内源码与两个 SHA 的树做内容比对。`R-GH-BR-REL-O1/O2` 就是该结论必须引用的那两条映射、`OBS-1/OBS-2` 就是那两次观察。

对照之下，标签侧在窗口内稳定：`R-GH-TAG-REL-O1` 与 `R-GH-TAG-REL-O2` 均为 `9f3c…495aa`（CHK-05），所以 L1 在 OBS-1→OBS-2 整个证据窗口内都可锚定到同一对象；若事故发生在 2026-11-24 之前，则仍需更早的观察表。

### 4.3 固定对象记录可单独解释（C6）

L4 是四条核心链接中唯一“坐标即对象”的记录：

```
L4  https://github.com/forge-relay/relay-service/commit/9f3c1a7b2e4d4f6a8b0c1d2e3f405162738495aa
  -> pkg:github/forge-relay/relay-service@9f3c1a7b2e4d4f6a8b0c1d2e3f405162738495aa
```

- PURL 的 `version` 是完整 40 位十六进制提交 SHA（`commit_pattern` 允许 7–40 位，L4 给满 40 位，`src/packageurl/contrib/url2purl.py:547`）。Git 提交 SHA 是内容寻址标识，单凭这条 PURL 就能唯一指向仓库中的一个不可变对象，**不需要 ref 表、不需要观察时间**。
- ref 表对它是“旁证”而非“前提”：`R-GH-TAG-REL-O1`、`R-GH-TAG-REL-O2`、`R-GL-TAG-REL-O1`、`R-GL-TAG-REL-O2` 四行都把 `refs/tags/release` 映射到同一个 `9f3c…495aa`（CHK-05）。由此可把 §4.1 中 L1 的标签归档与 L4 的固定提交判定为同一源码对象，并可进一步用 `purl2url` 推断的复查 URL 辅助人工核对：
  - repo 推断：`https://github.com/forge-relay/relay-service/tree/9f3c1a7b2e4d4f6a8b0c1d2e3f405162738495aa`（`src/packageurl/contrib/purl2url.py:156`，注意它统一生成 `/tree/<version>` 而非原始 `/commit/<sha>`）；
  - download 推断：`https://github.com/forge-relay/relay-service/archive/9f3c1a7b2e4d4f6a8b0c1d2e3f405162738495aa.tar.gz`（`src/packageurl/contrib/purl2url.py:45`）。
- CHK-10 实测确认上述两条推断；它们是“可复查的推断 URL”，不是新证据，不能替代映射行。

### 4.4 相同 ref 名与相同目录的来源定位隔离（C7）

题设要求“相同 ref 名和相同目录都应保留各自的来源定位”。本证据集里有两组重复，处理方式是逐次保留 occurrence，而非去重合并：

1. **相同 ref 名 `release`** 出现在 L1（GitHub tags 归档）、L2（GitHub heads 归档）、L3（GitLab tree）、L5（GitLab 归档）、L6（GitHub tree 目录）、L7（GitHub tree 名）六条链接中。每条链接有独立 `link_id` 与独立转换记录；在 ref 表中再按 `(observation_id, host, ref_name)` 三元组定位到不同行（如 `R-GH-TAG-REL-O2` vs `R-GH-BR-REL-O2` vs `R-GL-BR-REL-O2`）。
2. **相同目录 `relay-core`** 出现在 L3 与 L6：
   - L3 → `pkg:gitlab/forge-relay/relay-service@release#relay-core`，来源定位 = 链接 L3 + GitLab 行 `R-GL-BR-REL-O2`（OBS-2）→ `7a1c9e2f…ce01`；
   - L6 → `pkg:github/forge-relay/relay-service@release#relay-core`，来源定位 = 链接 L6 + GitHub 行 `R-GH-BR-REL-O2`（OBS-2）→ `d4e7b2a9…d173`。
   两者 PURL 的 `type` 不同（`gitlab` vs `github`），序列化字符串本来就不同；即便如此，报告仍把“目录路径”与“版本对象”分开陈述：`#relay-core` 只说明该源码目录在仓库根下的相对位置（规范语义见 `spec/purl-specification.md:226`），它不参与提交身份判定。OBS-2 两站分支 tip 不同（CHK-07），说明同名同目录在两个托管站可能是两份不同内容；合并坐标或互相套用 SHA 都是错误推断。

---

## 5. 往返核对：普通坐标转换能闭合到哪里（C8）

用 `purl2url.get_repo_url` / `get_download_url` 对转换出的 PURL 反向推断，再把推断 URL 喂回 `url2purl`，实测（完整记录见 `conversion-results.json` 的 `roundtrip` 段）：

| 原始链接 → PURL | repo 推断 URL | 再正向转换结果 | 结论 |
|---|---|---|---|
| L3 `pkg:gitlab/…@release#relay-core` | `https://gitlab.com/forge-relay/relay-service`（`purl2url.py:171` 只拼仓库根） | `pkg:gitlab/forge-relay/relay-service` | **version 与目录全部丢失**（CHK-08） |
| L6 `pkg:github/…@release#relay-core` | `https://github.com/forge-relay/relay-service/tree/release`（`purl2url.py:156`） | `pkg:github/…@release` | **subpath 丢失**，ref 名保留（CHK-08） |
| L1/L2 `pkg:github/…@release` | `…/tree/release` | `pkg:github/…@release` | 字符串闭合，但闭合到的是“无名类别 tree 坐标”，`refs/heads|tags` 限定无法恢复 |
| L5 `pkg:gitlab/…@release` | repo 仅仓库根；download = `…/-/archive/release/relay-service-release.tar.gz` | download URL 再转换 = `pkg:gitlab/…@release` | GitLab 归档下载链可精确往返（CHK-09） |
| L4 `pkg:github/…@9f3c…` | `…/tree/9f3c…`；download = `…/archive/9f3c….tar.gz` | 均回到 `@9f3c…` | 固定 SHA 坐标往返稳定（CHK-10） |

机制含义：`purl2url` 的 GitHub repo 构造函数完全不读取 `purl_data.subpath`（`src/packageurl/contrib/purl2url.py:142-158`），GitLab repo 构造函数不读取 `version`（`:162-172`）；下载 URL 模板（`src/packageurl/contrib/purl2url.py:44-49`）对 GitHub 只生成旧式 `/archive/{version}.tar.gz`，不带 `refs/heads|tags`。所以“URL→PURL→URL→PURL”的普通往返只能验证坐标序列化一致性，**不能重建来源 URL 的 ref 语义，更不能替代当时的对象映射**。这与本题验收点一致：来源 URL 的 ref 语义与对象确认是两层，普通坐标往返无法表示同名 tag 重指/分支移动。

---

## 6. 证据充分性分级：哪些 PURL 足以定位调查时源码版本（C9）

| 坐标记录 | 坐标本身携带的定位力 | 补证需求 | 本次资料下的归因结论 |
|---|---|---|---|
| L4 `pkg:github/…@9f3c1a7b…495aa` | 完整 SHA，内容寻址，对象自足 | 无需 ref 表；表行仅旁证标签关系 | **足以定位**：对象 `9f3c…495aa`，即 OBS-1/OBS-2 标签 `release` 共同指向的发布提交（`R-GH-TAG-REL-O1/O2`） |
| L1 `pkg:github/…@release`（来自 `refs/tags/` 归档） | 名字 + URL 已声明 tag 类别 | 需要观察窗口内的 tag 映射行 | **窗口内可定位**：`R-GH-TAG-REL-O1` 与 `R-GH-TAG-REL-O2` 均为 `9f3c…495aa`，与 L4 同一对象；窗口外需更早采集 |
| L2 `pkg:github/…@release`（来自 `refs/heads/` 归档） | 名字 + URL 声明 branch 类别，但分支可移动 | **必须**知道归档工件对应的观察时刻，再选 OBS-1/OBS-2 行 | **不能凭坐标单独归因**：OBS-1 → `7a1c…ce01`（`R-GH-BR-REL-O1`），OBS-2 → `d4e7…d173`（`R-GH-BR-REL-O2`）；需工件时间/哈希补证（C5） |
| L7 `pkg:github/…@release`（裸 tree 名） | 仅名字，URL 不声明类别（分支/标签/ SHA 都可能） | 必须同时补 ref 类别与观察 | 与 L1/L2 同形但语义最弱；在本案资料下应按出现语境分别挂 tag 行或 branch 行 |
| L3 `pkg:gitlab/…@release#relay-core` | 名字 + 目录路径 | 需要 GitLab 对应观察的分支/标签行 | 目录定位到 `relay-core`；版本对象在本窗口由 `R-GL-BR-REL-O1/O2` 稳定为 `7a1c…ce01`（标签行则为 `9f3c…`，需按链接语境区分） |
| L6 `pkg:github/…@release#relay-core` | 名字 + 目录路径 | 需要 GitHub 观察行 + 语境类别 | 目录定位 `relay-core`；OBS-2 分支语境 → `d4e7…d173`（`R-GH-BR-REL-O2`） |
| L5 `pkg:gitlab/…@release`（GitLab 归档） | 名字；归档文件名含 `release` 但路径无 refs 限定 | 需要 GitLab ref 表 | 本窗口 GitLab 分支稳定 `7a1c…`、标签稳定 `9f3c…`；归因取决于该归档对应分支还是标签，链接形态本身不给定 |

逐项区分原则（呼应复盘要求）：**路径信息**（`#relay-core`、URL 中的目录段）回答“在仓库的哪个目录”，是可从坐标直接读出的相对位置；**可验证固定内容**（40 位 SHA、归档文件哈希）回答“是哪一个不可变对象”，只有 L4 的 PURL 直接携带 SHA；名字坐标（`@release`）介于二者之间，是可变/多义的 ref 名称，必须由带时间戳的 ref 表补证。推断 URL（§5）用于人工复查，不提升证据等级。

---

## 7. 结论 → 映射 → 观察 追溯矩阵

每个结论的证据坐标均可在仓库内按图索骥；断言明细见 `forensics/out/traceability-checks.json`。

| 结论 | 转换证据（脚本产物） | 必须引用的映射行（TSV 行） | 该次观察（元数据） | 机器校验 |
|---|---|---|---|---|
| C1 | `out/conversion-results.json` → `conversions.L1..L4.url_to_purl` | — | — | CHK-01 |
| C2 | 同上各 `url_to_purl` 字段；`out/conversion-table.md` | — | — | CHK-01/05/06 |
| C3 | `conversions.L1/L2` 的 PURL 相等且无 qualifiers；规则行 `src/packageurl/contrib/url2purl.py:505-517,588-590,714-716` | — | — | CHK-02 |
| C4 | `conversions.L1.url_to_purl.purl`、`conversions.L2.url_to_purl.purl`（相等） | `R-GH-TAG-REL-O2` → `9f3c1a7b…495aa`；`R-GH-BR-REL-O2` → `d4e7b2a9…d173`（`evidence/refs-observation-02-20261201.tsv`） | `OBS-2`，`2026-12-01T22:40:31+08:00` 起，`evidence/observations.json` | CHK-02、CHK-03 |
| C5 | `conversions.L2`（PURL 恒定） | `R-GH-BR-REL-O1` → `7a1c9e2f…ce01`；`R-GH-BR-REL-O2` → `d4e7b2a9…d173` | `OBS-1`（2026-11-24T10:15:07+08:00）与 `OBS-2`（2026-12-01T22:40:31+08:00） | CHK-04 |
| C6 | `conversions.L4.url_to_purl.version`；`conversions.L4.roundtrip` | `R-GH-TAG-REL-O1`、`R-GH-TAG-REL-O2`、`R-GL-TAG-REL-O1`、`R-GL-TAG-REL-O2` → 均 `9f3c1a7b…495aa` | OBS-1 与 OBS-2 | CHK-05、CHK-10 |
| C7 | `conversions.L3.url_to_purl`（gitlab+subpath）、`conversions.L6.url_to_purl`（github+subpath） | `R-GL-BR-REL-O2` → `7a1c9e2f…ce01`；`R-GH-BR-REL-O2` → `d4e7b2a9…d173` | OBS-2（GitLab 行采集于 22:41:05，GitHub 行 22:40:31） | CHK-06、CHK-07 |
| C8 | `conversions.L3.roundtrip`、`conversions.L6.roundtrip`、`conversions.L5.roundtrip` | — | — | CHK-08、CHK-09 |
| C9 | §6 分级表；全部 `conversions.*` | C4–C7 所列各行 | OBS-1/OBS-2 | CHK-03/04/05/07 |
| C10 | `out/run-meta.json` → `evidence_file_sha256` | 全部 12 行（`row_id` 全局唯一） | `observations.json` 中 OBS-1/OBS-2 | 脚本退出码 0 |

证据文件指纹（`out/run-meta.json` 记录，用于确认引用的表就是本次核对的表）：

- `forensics/evidence/links.json` → `cb2b3d6f17131ae934c8f89d2ebac643d8b87d2208f3f5483c780a6f63c87061`
- `forensics/evidence/observations.json` → `2d38f6ea0776163d0d088129b1fbc58812af0be1ae0a024ef704f18f088cfbb1`
- `forensics/evidence/refs-observation-01-20261124.tsv` → `5c1d22a22108c4fae89012dcc8d4e9afa7dcae92c5df2ad2403286c2626abb21`
- `forensics/evidence/refs-observation-02-20261201.tsv` → `37ef746407afeaf6cf4c457ca1f9c44d69a1175065d6bfb0557d074f5d0839e0`

---

## 8. 对事故复盘与坐标登记的建议

1. **双轨保存坐标**：PURL 作为可互换坐标入库，但每条记录必须同时保存原始 URL 全文与 `link_id`；PURL 由固定版本的 `packageurl-python` 离线生成并记录引擎提交（本次为 `748251c`/上游 `c7c7b46`）。
2. **名字坐标强制挂映射**：凡 `version` 不是 SHA 的 `pkg:github`/`pkg:gitlab` 记录（本案 L1/L2/L3/L5/L6/L7），结论页必须引用具体 `row_id` + `observation_id` + 采集时间；没有对应观察行的，标记“证据不足”，不得按名称判定同一发行。
3. **优先固化 SHA 坐标**：能拿到 commit 链接或归档内 `.git`/构建元数据时，转成 `pkg:<type>/<ns>/<name>@<40-sha>`（如 L4），该记录可独立解释、长期有效；标签名仅作人类可读别名并附标签映射行。
4. **目录与版本分层**：源码目录写入 `subpath`（`#relay-core`），在报告中明确它是路径定位而非版本；跨托管站/跨链接的同目录 occurrence 分行留存，保留各自 `host` 与映射行。
5. **时间维度显式化**：ref 表按采集时间排序归档（本案 OBS-1/OBS-2）；对“分支已移动”类情形，为每个归档工件补充下载时间或内容哈希，才能在 `O1/O2` 候选行间归因（C5）。
6. **推断 URL 仅作复查**：`purl2url` 给出的 `/tree/<version>`、`/archive/<version>.tar.gz` 可用于人工打开核对，但因其丢失 refs 类别与 subpath，不得作为转换等价性或对象同一性的证据。

## 9. 局限与边界

- 本核对是**离线规则核对**：脚本只证明“给定链接 → 库规则 → PURL/推断 URL”的行为，以及证据集内部映射的一致性；未发起任何网络请求，不断言 `forge-relay/relay-service` 在托管站当前的真实 ref 状态。
- 链接与 ref 表是按题设场景整理的确定性证据集（四条核心链接 + 两份表为任务要求交付物），SHA 为内部自洽值；若后续获得真实事故材料，可用同一脚本替换 `forensics/evidence/` 下数据后重跑，断言与追溯结构不变。
- L2 分支归档的工件采集时刻未知，C5 中其对象归因保留 OBS-1/OBS-2 两个候选；这是证据边界而非脚本缺陷。
- 本报告未修改 `src/` 下任何库代码；新增内容全部位于 `forensics/`。
