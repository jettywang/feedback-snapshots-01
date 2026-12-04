# sbom_ledger：版本绑定的许可证词表升级与审批回放

面向 SBOM 许可证规范化的一个可运行参考实现。它在 `license-expression`
（本仓库 `src/license_expression`，环境中以可编辑方式安装）之上，解决同一个问题：

> 同一份历史清单，在词表升级前后都要能还原当时的判断；升级中发生变化的映射可以由
> 维护人审批；解析所用的符号与例外集合必须按版本绑定；原文逐字保留；别名后来移除或
> 无法确认时，输出必须人工核验的差异；审批判断可以重做，并能指出当前与历史各用了哪组符号。

本目录自带**两份小词表**和**三条合成表达式**，并已实际解析、生成报告与校验产物。

## 需求与实现对照

| 任务要求 | 实现位置 | 实测证据 |
| --- | --- | --- |
| 用 license-expression 规范化许可证 | `sbom_ledger/resolve.py` 的 `parse_with_vocab` | `out/parse-transcript.txt`（3 表达式 × 2 词表真实解析） |
| 两份小词表 | `data/vocab-1.0.0.json`、`data/vocab-2.0.0.json` | 6→7 个规范条目、19→21 个注册表面 |
| 三条合成表达式实际解析 | `data/inventory-historical.json` | 见下方“三条表达式”表；`tests/test_sbom_ledger.py` 固定断言 |
| 版本绑定真正参与解析的符号与例外集合 | `model.py` 的 `Vocab.registry_records/symbol_set_id`；`vocab.py` 构造 `Licensing` | 历史组 `symset-a17ee25ecccfae1f`，当前组 `symset-6c9647a55d2f6b8e` |
| 保留既有原文 | 清单 `raw_expression` 原样入库、报告原样回显 | 报告每条含 `raw_expression`；解析基于原文位置 |
| 别名移除/无法确认 → 需核验差异 | `diff.py` 分类 `alias_removed`；`resolve.py` 产 `ALIAS_REMOVED` 等核验项 | SBOM-001 `GPLv2`、SBOM-003 `MIT-X11` 进入 `needs_verification` |
| 维护人审批变化的映射 | `approvals.py` + `data/approvals.jsonl`（JSONL 台账）+ CLI `approve`/`bridge` | 变更组 `grp-98009fd7982b` 被决策 `dec-e23cbc93acff9c4e` 批准 `adopt_target` |
| 审批判断可重做 | 决策 ID 由判断内容派生、追加幂等；`cli replay` 重算比对 | `out/approval-redo-check.json`、`out/replay-check.json` 全 PASS；10 个测试通过 |
| 指出当前与历史使用了哪组符号 | 报告 `vocabularies.*.symbol_set_id`、每条 `symbol_sets_used`、`effective_symbols` | `out/run-summary.md` 第 2、5 节 |

## 目录结构

`sbom_ledger/` 既是场景目录也是可导入的 Python 包（含 `__init__.py`）；
在仓库根目录用 `python -m sbom_ledger.cli` 运行。

```
sbom_ledger/
├── README.md                     # 本文件
├── run-demo.sh                   # 一键：测试 + demo + replay
├── __init__.py                   # 包版本与 schema 常量
├── __main__.py                   # 支持 python -m sbom_ledger
├── model.py                      # 数据结构、确定性 JSON/哈希、符号集合指纹
├── vocab.py                      # 词表加载、表面索引、构造 license-expression Licensing
├── diff.py                       # v1→v2 映射差异与稳定 change_id/group_id
├── approvals.py                  # 审批台账：内容派生 decision_id、幂等追加、校验
├── resolve.py                    # 双词表真实解析、逐表面对账、审批应用、报告/实录
├── reporting.py                  # Markdown 摘要渲染
├── cli.py                        # diff / approve / bridge / resolve / replay / demo
├── data/
│   ├── vocab-1.0.0.json          # 小词表 v1（历史清单建表时绑定）
│   ├── vocab-2.0.0.json          # 小词表 v2（升级后）
│   ├── inventory-historical.json # 历史 SBOM：3 条记录（原文 + 当时规范化结果）
│   └── approvals.jsonl           # 维护人审批台账（种子审批，1 条）
├── tests/
│   ├── __init__.py
│   └── test_sbom_ledger.py       # 10 个聚焦测试
└── out/                          # 运行产物（已随场景生成，可随时删除重算）
    ├── mapping-diff.json         # 完整映射差异（13 条变更 + 1 个审批组）
    ├── resolution-report.json    # 确定性还原报告（核心交付物）
    ├── run-summary.md            # 人读摘要（含 replay 校验结论）
    ├── resolution-report.md      # resolve --markdown 的配套摘要
    ├── parse-transcript.txt      # 3×2 真实解析实录（令牌、去向、渲染、未知符号）
    ├── replay-check.json         # replay 五项校验结果
    └── approval-redo-check.json  # 审批 ID 稳定 + 幂等重做证据
```

所有命令都从**仓库根目录**（含 `.venv/` 与 `sbom_ledger/` 的目录）运行；
CLI 默认数据/输出路径锚定 `sbom_ledger/data` 与 `sbom_ledger/out`，与当前工作目录无关。

## 两份小词表的差异设计

词表条目即 `license-expression.LicenseSymbol` 的输入：`key` 是规范主键，
`aliases` 是可被分词器识别的别名；例外条目标 `kind: "exception"`，构造时
`is_exception=True`，因此 `WITH` 组合按库的例外规则解析。

- **v1 `mini-license-vocab@1.0.0`**（2025-03-01，6 个规范条目 / 19 个注册表面）
  - 许可证：`GPL-2.0`（旧主键，别名 `GPLv2`、`GPL 2.0`、`GPL-2.0-only`）、
    `MIT`（别名 `MIT License`、`MIT-X11`）、`Apache-2.0`（别名 `Apache License 2.0`、`Apache2`）、
    `BSD-3-Clause`（别名 `BSD 3-Clause`、`BSD3`、`New BSD`）
  - 例外：`Classpath-exception-2.0`（别名 `Classpath`、`Classpath Exception`）、
    `GCC-exception-2.0`（别名 `GCC-exception`）
- **v2 `mini-license-vocab@2.0.0`**（2026-01-20，7 个规范条目 / 21 个注册表面）
  - GPL 主键对齐 SPDX 风格为 `GPL-2.0-only`，旧表面 `GPL-2.0`、`GPL 2.0` 降级为别名；
    **`GPLv2` 因 only/or-later 语义无法确认而移除**。
  - `MIT-X11`、`New BSD`、`Classpath Exception` 三个旧别名移除；
    新增 `MIT License (Expat)`、`BSD-3`、`GCC Exception` 以及新条目 `0BSD`
    （别名 `Zero BSD`、`BSD Zero Clause`）。
  - `MIT`、`Apache-2.0`、`Classpath-exception-2.0`、`GCC-exception-2.0` 主体保持稳定。

差异引擎把每个“表面 → 规范符号”的映射分类为：

- `mapping_changed`：同一表面两版都在但去向改变。GPL 重命名波及 3 个表面，
  自动归为一个审批组 `grp-98009fd7982b`（`GPL-2.0 → GPL-2.0-only`）。
- `alias_removed`：旧表面在新版消失，共 4 个（`GPLv2`、`MIT-X11`、`New BSD`、`Classpath Exception`）。
- `surface_added`：新版新增表面，共 6 个。

## 三条合成表达式的实际解析结论

| 记录 | 原文（逐字保留） | v1 重放（历史符号组） | v2 直解析（当前符号组） | 对账结论 |
| --- | --- | --- | --- | --- |
| `SBOM-001` | `GPLv2 OR MIT` | `GPL-2.0 OR MIT`（与清单留存一致，无未知符号） | `GPLv2 OR MIT`，未知 `GPLv2` | `needs_verification`：`GPLv2` 别名移除，出 `ALIAS_REMOVED` 核验差异 |
| `SBOM-002` | `GPL-2.0 WITH Classpath` | `GPL-2.0 WITH Classpath-exception-2.0`（一致） | `GPL-2.0-only WITH Classpath-exception-2.0`（无未知） | `resolved_with_approval`：变更组经 `dec-e23cbc93acff9c4e` 批准 `adopt_target`，采信当前新映射；历史判断仍由 v1 组重放保留 |
| `SBOM-003` | `MIT-X11 AND Apache2` | `MIT AND Apache-2.0`（一致） | `MIT-X11 AND Apache-2.0`，未知 `MIT-X11` | `needs_verification`：`MIT-X11` 别名移除，出 `ALIAS_REMOVED` 核验差异 |

`out/parse-transcript.txt` 保留了每条表达式在两份词表下的逐令牌证据
（表面原文、字符位置、命中的规范键、是否注册、库渲染结果、未知符号/错误）。

## 核心机制

### 1. 符号集合版本绑定

每份词表计算两层指纹并写入报告：

- `vocab_file_sha256`：词表文件字节哈希，绑定输入文件；
- `symbol_set_id = symset-<sha256[:16]>`：对**全部注册记录**
  `(kind, canonical, surface, surface_norm, via, deprecated)` 排序后做规范化 JSON 哈希。
  这正是 `Licensing.get_advanced_tokenizer()` 装入 Aho-Corasick 自动机的主键与别名集合
  （语法关键字 `AND/OR/WITH/(/)` 由 `license-expression` 版本固定，报告同时记录引擎版本与 git 提交）。

每条记录另外给出 `effective_symbols`：该表达式实际命中的规范许可证/例外子集，
回答“这次判断真正用到了哪几个符号”。

### 2. 原文保留与双路还原

清单中的 `raw_expression` 从不被改写。每条记录同时跑：

- **历史重放**：用清单声明绑定的 v1 `Licensing` 解析，渲染结果必须等于
  `stored_normalized`（`stored_normalized_reproduced=true`），证明历史判断可还原；
- **当前重解析**：用 v2 `Licensing` 解析，保留库的直接渲染与 `unknown_license_keys`，
  未知表面不会被静默替换。

### 3. 审批台账与可重做

`data/approvals.jsonl` 是只追加的 JSONL 台账。每条决策的 `decision_id`
由判断内容（词表版本对、变更组/变更 ID、决定、审批人、理由）派生，
**不含序号与时间戳**：

- `approve --decision adopt_target|pin_source`：审批一个 `mapping_changed` 组。
  `adopt_target` 表示历史记录按 v2 新映射采信（SBOM-002 即此路径，当前库解析天然得到新主键，
  审批提供治理留痕）；`pin_source` 表示对该历史清单保留 v1 旧判断，报告采信历史重放渲染。
- `bridge`：对**已移除别名**登记 `legacy_bridge` 审批，指定目标规范键；
  解析器会在当前词表上构造审批覆盖层（注入该别名）再做一次真实解析，输出 `bridge_reparse`。
  默认场景不使用桥接，移除别名一律先进核验队列（桥接路径由测试覆盖）。
- 重复执行同一审批命令返回“幂等跳过”，台账不新增行；`replay` 重新计算差异、
  校验每条决策仍指向真实变更组/表面、重算报告并与 `out/resolution-report.json`
  逐字段比对（报告不含易变时间戳，场景时间均为固定数据）。

### 4. 核验状态机

每条记录的 `status`：

- `historical_unreproducible`：绑定词表都无法重放出留存判断（严重错误）；
- `needs_verification`：存在 `verify` 级差异（未批准的映射变更、移除别名、未知符号、解析错误），
  此时 `sanctioned_rendered=null`，只给出双路解析证据；
- `resolved_with_approval`：所有变化均被台账决策覆盖且解析干净；
- `resolved`：当前词表直接解析干净且无映射变化。

差异条目带稳定 `change_id`/`group_id` 与建议动作，可直接进入维护人工单。

## 快速复现

```sh
# 方式一：一键脚本（聚焦测试 + demo + replay）
sbom_ledger/run-demo.sh

# 方式二：逐步执行（从仓库根目录）
.venv/bin/python -m pytest sbom_ledger/tests -q -o addopts=""   # 10 passed
.venv/bin/python -m sbom_ledger.cli diff \
  --old sbom_ledger/data/vocab-1.0.0.json \
  --new sbom_ledger/data/vocab-2.0.0.json \
  -o sbom_ledger/out/mapping-diff.json
.venv/bin/python -m sbom_ledger.cli resolve --markdown          # 生成报告与摘要
.venv/bin/python -m sbom_ledger.cli replay                       # 退出码 0 = 全部可重做
.venv/bin/python -m sbom_ledger.cli demo                        # 重建全部 out/ 产物
```

重做种子审批（与台账中同一判断，验证决策 ID 不变、幂等；理由需与台账一致）：

```sh
.venv/bin/python -m sbom_ledger.cli approve \
  --group grp-98009fd7982b --decision adopt_target \
  --approver maint-zhang@example.org \
  --rationale "v2 已将规范化主键对齐 SPDX：GPL-2.0 系列表面统一迁移到 GPL-2.0-only；历史清单 SBOM-002 采用新映射重解析，v1 旧判断仍由绑定词表重放保留。GPLv2 因语义歧义已移除，不在本组批准范围，转核验队列。" \
  --decided-at 2026-02-02T14:30:00Z
# 输出：相同判断已存在于台账（幂等跳过）：dec-e23cbc93acff9c4e
```

为移除别名登记桥接（示例写入临时台账，不影响种子场景）：

```sh
.venv/bin/python -m sbom_ledger.cli bridge \
  --surface GPLv2 --kind license --target GPL-2.0-only \
  --approver maint-zhang@example.org \
  --rationale "核验后确认该组件语境为 GPL-2.0-only" \
  --ledger "$TMPDIR/bridge.jsonl"
```

## 实测验证结果

- `pytest sbom_ledger/tests`：**10 passed**（含真实子进程跑 `demo`+`replay`）。
- 仓库基线 `pytest -o addopts= tests/test_license_expression.py`：**173 passed**，未改动库源码。
- `cli demo`：`replay: PASS`、`审批重做: PASS`；三条记录状态
  `SBOM-001 needs_verification`、`SBOM-002 resolved_with_approval`、`SBOM-003 needs_verification`。
- `replay-check.json` 五项校验全 ok：差异可重算、台账校验通过、报告逐字段确定性一致、
  三条历史原文均可由 v1 符号组还原、两组符号集合不同且已绑定。

## 接入真实 SBOM / 真实词表

- 本工具的词表格式是刻意精简的审计格式（`licenses`/`exceptions` + `key`/`aliases`）；
  内部直接用 `license_expression.LicenseSymbol` 与 `Licensing` 解析，
  换成 SPDX/ScanCode 完整索引时，可用库自带的
  `license_expression.build_spdx_licensing(index)` / `build_licensing(index)`
  构造同一类 `Licensing`，再把 `Vocab.registry_records()` 的指纹思路套到索引条目上即可。
- 真实清单接入时，把每条 SBOM 许可证表达式放入 inventory 的 `records[].raw_expression`，
  并在清单文件声明 `pinned_vocab`（建议同时保存词表文件哈希或词表归档）；
  审批台账建议纳入版本控制并对 JSONL 做签名（本场景用内容派生 ID 保证可核对）。
- 本实现不修改 `license_expression` 源码；所有能力都通过其公开 API 与词表数据完成。

