# 许可证词表升级与历史清单还原报告

本报告由 `sbom_ledger` 基于 `license-expression` 对两份小词表与三条合成表达式真实解析生成；所有指纹与决策 ID 均为内容派生，重复运行结果一致。

## 1. 场景输入

- 历史清单：`demo-sbom-2025-04`（`sbom_ledger/data/inventory-historical.json`，sha256 `686ab84c45de3f9a…`）
- 清单声明绑定词表：`mini-license-vocab@1.0.0`，记录数：3
- 解析引擎：`license-expression 30.4.4`（可编辑源码 `src/license_expression`，git `1957be77c252`）
- replay 校验：✅ 通过（重算结果与报告一致）

## 2. 版本绑定的符号与例外集合

指纹覆盖词表中**真正装入解析自动机**的全部主键与别名（许可证 + 例外），即每个 `(kind, canonical, surface)` 注册记录的确定性 SHA-256。

| 角色 | 词表版本 | 文件 sha256（前16） | 符号集合 ID | 规范条目 | 注册表面 |
| --- | --- | --- | --- | --- | --- |
| 历史（清单当时） | `mini-license-vocab@1.0.0` | `b1e5d843b0da2111` | `symset-a17ee25ecccfae1f` | 6 | 19 |
| 当前（升级后） | `mini-license-vocab@2.0.0` | `a68f1122da5ea992` | `symset-6c9647a55d2f6b8e` | 7 | 21 |

历史使用符号组 `symset-a17ee25ecccfae1f`；当前使用符号组 `symset-6c9647a55d2f6b8e`。每条记录还在 `effective_symbols` 中列出本次表达式实际命中的规范符号子集。

## 3. 词表映射差异（v1 → v2）

- 变更分类计数：alias_removed=4，mapping_changed=3，surface_added=6

### 3.1 需审批的映射变更组

- `grp-98009fd7982b` 许可证规范映射迁移：GPL-2.0 -> GPL-2.0-only；涉及表面：`GPL 2.0`, `GPL-2.0`, `GPL-2.0-only`

| 表面原文 | 类别 | v1 去向 | v2 去向 | 变更 ID |
| --- | --- | --- | --- | --- |
| `GPL 2.0` | 映射变更 (license) | `GPL-2.0` (alias) | `GPL-2.0-only` (alias) | `chg-a8ec4bee4e11` |
| `GPL-2.0` | 映射变更 (license) | `GPL-2.0` (key) | `GPL-2.0-only` (alias) | `chg-88d0e2199194` |
| `GPL-2.0-only` | 映射变更 (license) | `GPL-2.0` (alias) | `GPL-2.0-only` (key) | `chg-6db60e58e73f` |
| `Classpath Exception` | 别名移除 (exception) | `Classpath-exception-2.0` (alias) | `—` (—) | `chg-96c83909640c` |
| `GPLv2` | 别名移除 (license) | `GPL-2.0` (alias) | `—` (—) | `chg-78f7c83b3997` |
| `MIT-X11` | 别名移除 (license) | `MIT` (alias) | `—` (—) | `chg-956dc1d68916` |
| `New BSD` | 别名移除 (license) | `BSD-3-Clause` (alias) | `—` (—) | `chg-885f20a6baaa` |
| `GCC Exception` | 新增表面 (exception) | `—` (—) | `GCC-exception-2.0` (alias) | `chg-2e82f8edce7b` |
| `0BSD` | 新增表面 (license) | `—` (—) | `0BSD` (key) | `chg-e62dd8734071` |
| `BSD Zero Clause` | 新增表面 (license) | `—` (—) | `0BSD` (alias) | `chg-17b660415509` |
| `BSD-3` | 新增表面 (license) | `—` (—) | `BSD-3-Clause` (alias) | `chg-a0dfcf8c20b9` |
| `MIT License (Expat)` | 新增表面 (license) | `—` (—) | `MIT` (alias) | `chg-7dd1063f884c` |
| `Zero BSD` | 新增表面 (license) | `—` (—) | `0BSD` (alias) | `chg-19217431091e` |

## 4. 维护人审批台账（可重做）

- 台账文件：`sbom_ledger/data/approvals.jsonl`；记录数：1；sha256：`bf97a639d3f6e31a`
- 决策 ID：`dec-e23cbc93acff9c4e`
- 台账与重算差异逐条核对：通过。

审批判断由判断内容（词表版本、变更组、决定、审批人、理由）派生 `decision_id`；同一审批重复执行 `approve` 幂等不重复入账，`replay` 可随时重做全部判断。

## 5. 三条表达式的还原结果

### SBOM-001 · agent-core 1.2.0 — 需核验差异

- 原始表达式（原文保留）：`GPLv2 OR MIT`
- 清单留存规范化：`GPL-2.0 OR MIT`
- 历史词表重放（`symset-a17ee25ecccfae1f`）：`GPL-2.0 OR MIT`；与留存一致：True；未知符号：无
- 当前词表直解析（`symset-6c9647a55d2f6b8e`）：`GPLv2 OR MIT`；未知符号：['GPLv2']
- 需核验差异：
  - **[verify] ALIAS_REMOVED**：别名/表面 'GPLv2' 在 2.0.0 中已移除或无法确认：历史上它解析为 GPL-2.0（1.0.0）。保留原文不改写，需维护人核验后决定是补审批桥接还是更正清单。
- 逐表面去向：
  - `GPLv2` (license)：历史 `GPL-2.0`/alias → 当前 `—（表面不存在）`/—；分类 `alias_removed`
  - `MIT` (license)：历史 `MIT`/key → 当前 `MIT`/key；分类 `unchanged`

### SBOM-002 · runtime-bindings 3.1.0 — 已还原（审批映射生效）

- 原始表达式（原文保留）：`GPL-2.0 WITH Classpath`
- 清单留存规范化：`GPL-2.0 WITH Classpath-exception-2.0`
- 历史词表重放（`symset-a17ee25ecccfae1f`）：`GPL-2.0 WITH Classpath-exception-2.0`；与留存一致：True；未知符号：无
- 当前词表直解析（`symset-6c9647a55d2f6b8e`）：`GPL-2.0-only WITH Classpath-exception-2.0`；未知符号：无
- 审批治理后的采信结果：`GPL-2.0-only WITH Classpath-exception-2.0`
- 应用的审批：
  - `dec-e23cbc93acff9c4e` mapping_approval/adopt_target by maint-zhang@example.org：v2 已将规范化主键对齐 SPDX：GPL-2.0 系列表面统一迁移到 GPL-2.0-only；历史清单 SBOM-002 采用新映射重解析，v1 旧判断仍由绑定词表重放保留。GPLv2 因语义歧义已移除，不在本组批准范围，转核验队列。
- 逐表面去向：
  - `GPL-2.0` (license)：历史 `GPL-2.0`/key → 当前 `GPL-2.0-only`/alias；分类 `mapping_changed`
  - `Classpath` (exception)：历史 `Classpath-exception-2.0`/alias → 当前 `Classpath-exception-2.0`/alias；分类 `unchanged`

### SBOM-003 · legacy-utils 0.9.0 — 需核验差异

- 原始表达式（原文保留）：`MIT-X11 AND Apache2`
- 清单留存规范化：`MIT AND Apache-2.0`
- 历史词表重放（`symset-a17ee25ecccfae1f`）：`MIT AND Apache-2.0`；与留存一致：True；未知符号：无
- 当前词表直解析（`symset-6c9647a55d2f6b8e`）：`MIT-X11 AND Apache-2.0`；未知符号：['MIT-X11']
- 需核验差异：
  - **[verify] ALIAS_REMOVED**：别名/表面 'MIT-X11' 在 2.0.0 中已移除或无法确认：历史上它解析为 MIT（1.0.0）。保留原文不改写，需维护人核验后决定是补审批桥接还是更正清单。
- 逐表面去向：
  - `MIT-X11` (license)：历史 `MIT`/alias → 当前 `—（表面不存在）`/—；分类 `alias_removed`
  - `Apache2` (license)：历史 `Apache-2.0`/alias → 当前 `Apache-2.0`/alias；分类 `unchanged`

## 6. 结论与复现方式

- 状态汇总：{"needs_verification": 2, "resolved_with_approval": 1}
- 核验差异条目总数：2

```sh
# 从仓库根目录运行（.venv 已以可编辑方式安装 license-expression）
.venv/bin/python -m sbom_ledger.cli diff \
  --old sbom_ledger/data/vocab-1.0.0.json \
  --new sbom_ledger/data/vocab-2.0.0.json \
  -o sbom_ledger/out/mapping-diff.json
.venv/bin/python -m sbom_ledger.cli resolve \
  --inventory sbom_ledger/data/inventory-historical.json \
  --old sbom_ledger/data/vocab-1.0.0.json \
  --new sbom_ledger/data/vocab-2.0.0.json \
  --ledger sbom_ledger/data/approvals.jsonl \
  -o sbom_ledger/out/resolution-report.json
.venv/bin/python -m sbom_ledger.cli replay
```

