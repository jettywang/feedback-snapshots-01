# 许可证例外取证报告 · swapped-attribution

- 案例工单：`FB-20261205-WORK-58477`
- 快照：`swapped-attribution` — 仅交换例外归属后的修订快照（main 上 E 改随 Apache-2.0）
- 原型：`forensic_proto 1.0.0`；license-expression `30.4.4`；Python 3.12.11
- 生成时间（UTC）：2026-12-04T18:00:50+00:00
- 仓库基线：`HEAD` @ `1957be77c252`
- 案例根目录：`/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/58477/workspace/forensic_proto/case_data`（仓库相对路径 `forensic_proto/case_data`）
- 报告 schema：`license-forensic-report/v1`（JSON 已写入并重新读取核对）
- 重读核对：✅ 全部核对通过（10/10 项）

## 1. 结论摘要

- 本次共记录 **4** 个原文出现：WITH 配对 **2** 个，裸符号 **2** 个；每个出现都保留独立范围，不做跨分支去重。
- 同名例外 `Forensic-Demo-Exception` 共 **2** 次：main → `Apache-2.0 WITH Forensic-Demo-Exception` （`forensic_proto/case_data/snapshots/swapped-attribution/main/review-sheet.md:10:1`，occ-0001）；release/2026-q4 → `Apache-2.0 WITH Forensic-Demo-Exception` （`forensic_proto/case_data/snapshots/swapped-attribution/release-2026-q4/review-sheet.md:8:1`，occ-0004）。
- 裸许可 `MIT` 单独出现于 `forensic_proto/case_data/snapshots/swapped-attribution/main/review-sheet.md:11:1`（occ-0002），与 WITH 内的同名许可分别立档。
- 裸许可 `BSD-3-Clause` 单独出现于 `forensic_proto/case_data/snapshots/swapped-attribution/main/review-sheet.md:12:1`（occ-0003），与 WITH 内的同名许可分别立档。
- 等价重排矩阵：2 组配对、7 种表面形式，逻辑配对稳定 = **是 ✅**。
- 审批对账：匹配 3 份旧批准，失效 1 份（APR-001），当前未批准出现 1 处。

## 2. 配对、原文范围与判定依据（逐出现）

### occ-0001 · `with_pair` · 分支 `main`

- 分支位置：`forensic_proto/case_data/snapshots/swapped-attribution/main/review-sheet.md:10:1`（文件 SHA-256 `e1eb7b18ecece3f9…`）
- 登记表达式原文：`Apache-2.0 WITH Forensic-Demo-Exception`
- 表达式文件范围：闭区间 offset `270..308`（长度 39，约定 `text[start:end+1]`）；回切校验 = ✅
- 逻辑配对（规范渲染）：`Apache-2.0 WITH Forensic-Demo-Exception`
- AST 节点：`LicenseWithExceptionSymbol`；strict 解析 = ✅；词法分组与 AST 一致 = ✅

| 组件角色 | 原文表面 | 规范键 | 词法判定依据 | 文件行:列 | 范围 | 回切 |
| --- | --- | --- | --- | --- | --- | --- |
| license | `Apache-2.0` | Apache-2.0 | known-symbol-key | 10:1 | 270..279 | ✅ |
| with_keyword | `WITH` | — | keyword:with(case-insensitive) | 10:12 | 281..284 | ✅ |
| exception | `Forensic-Demo-Exception` | Forensic-Demo-Exception | known-symbol-key | 10:17 | 286..308 | ✅ |

判定依据（实际库管线）：
  - 词法：Licensing.get_advanced_tokenizer() 底层为 Aho-Corasick Trie，Token.start/end 为闭区间，text[start:end+1] 即原始表面文本
  - 分组：license_expression.build_token_groups_for_with_subexpression 将连续的 (license, WITH, exception) 三个词法 Token 归为 WITH 配对
  - 结构：Licensing.parse(strict=True) 生成 LicenseWithExceptionSymbol(license_symbol, exception_symbol)，strict 模式校验右侧必须是 is_exception=True 的例外
  - 渲染：expression.render('{symbol.key}') 用规范键渲染，别名/大小写/空白/括号归一后配对键稳定
  - 交叉核对：词法配对序列 ['Apache-2.0 WITH Forensic-Demo-Exception'] / 裸符号序列 [] 与 AST get_literals() 序列一致=True

### occ-0002 · `bare_symbol` · 分支 `main`

- 分支位置：`forensic_proto/case_data/snapshots/swapped-attribution/main/review-sheet.md:11:1`（文件 SHA-256 `e1eb7b18ecece3f9…`）
- 登记表达式原文：`MIT`
- 表达式文件范围：闭区间 offset `310..312`（长度 3，约定 `text[start:end+1]`）；回切校验 = ✅
- 逻辑配对（规范渲染）：`MIT`
- AST 节点：`LicenseSymbol`；strict 解析 = ✅；词法分组与 AST 一致 = ✅

| 组件角色 | 原文表面 | 规范键 | 词法判定依据 | 文件行:列 | 范围 | 回切 |
| --- | --- | --- | --- | --- | --- | --- |
| license | `MIT` | MIT | known-symbol-key | 11:1 | 310..312 | ✅ |

判定依据（实际库管线）：
  - 词法：Licensing.get_advanced_tokenizer() 底层为 Aho-Corasick Trie，Token.start/end 为闭区间，text[start:end+1] 即原始表面文本
  - 分组：license_expression.build_token_groups_for_with_subexpression 将连续的 (license, WITH, exception) 三个词法 Token 归为 WITH 配对
  - 结构：Licensing.parse(strict=True) 生成 LicenseWithExceptionSymbol(license_symbol, exception_symbol)，strict 模式校验右侧必须是 is_exception=True 的例外
  - 渲染：expression.render('{symbol.key}') 用规范键渲染，别名/大小写/空白/括号归一后配对键稳定
  - 交叉核对：词法配对序列 [] / 裸符号序列 ['MIT'] 与 AST get_literals() 序列一致=True

### occ-0003 · `bare_symbol` · 分支 `main`

- 分支位置：`forensic_proto/case_data/snapshots/swapped-attribution/main/review-sheet.md:12:1`（文件 SHA-256 `e1eb7b18ecece3f9…`）
- 登记表达式原文：`BSD-3-Clause`
- 表达式文件范围：闭区间 offset `314..325`（长度 12，约定 `text[start:end+1]`）；回切校验 = ✅
- 逻辑配对（规范渲染）：`BSD-3-Clause`
- AST 节点：`LicenseSymbol`；strict 解析 = ✅；词法分组与 AST 一致 = ✅

| 组件角色 | 原文表面 | 规范键 | 词法判定依据 | 文件行:列 | 范围 | 回切 |
| --- | --- | --- | --- | --- | --- | --- |
| license | `BSD-3-Clause` | BSD-3-Clause | known-symbol-key | 12:1 | 314..325 | ✅ |

判定依据（实际库管线）：
  - 词法：Licensing.get_advanced_tokenizer() 底层为 Aho-Corasick Trie，Token.start/end 为闭区间，text[start:end+1] 即原始表面文本
  - 分组：license_expression.build_token_groups_for_with_subexpression 将连续的 (license, WITH, exception) 三个词法 Token 归为 WITH 配对
  - 结构：Licensing.parse(strict=True) 生成 LicenseWithExceptionSymbol(license_symbol, exception_symbol)，strict 模式校验右侧必须是 is_exception=True 的例外
  - 渲染：expression.render('{symbol.key}') 用规范键渲染，别名/大小写/空白/括号归一后配对键稳定
  - 交叉核对：词法配对序列 [] / 裸符号序列 ['BSD-3-Clause'] 与 AST get_literals() 序列一致=True

### occ-0004 · `with_pair` · 分支 `release/2026-q4`

- 分支位置：`forensic_proto/case_data/snapshots/swapped-attribution/release-2026-q4/review-sheet.md:8:1`（文件 SHA-256 `ae4807a1235e43a8…`）
- 登记表达式原文：`(  Apache-2.0-License   WITH   FDE-1.0  )`
- 表达式文件范围：闭区间 offset `176..216`（长度 41，约定 `text[start:end+1]`）；回切校验 = ✅
- 逻辑配对（规范渲染）：`Apache-2.0 WITH Forensic-Demo-Exception`
- AST 节点：`LicenseWithExceptionSymbol`；strict 解析 = ✅；词法分组与 AST 一致 = ✅

| 组件角色 | 原文表面 | 规范键 | 词法判定依据 | 文件行:列 | 范围 | 回切 |
| --- | --- | --- | --- | --- | --- | --- |
| license | `Apache-2.0-License` | Apache-2.0 | alias:Apache-2.0-License | 8:4 | 179..196 | ✅ |
| with_keyword | `WITH` | — | keyword:with(case-insensitive) | 8:25 | 200..203 | ✅ |
| exception | `FDE-1.0` | Forensic-Demo-Exception | alias:FDE-1.0 | 8:32 | 207..213 | ✅ |

判定依据（实际库管线）：
  - 词法：Licensing.get_advanced_tokenizer() 底层为 Aho-Corasick Trie，Token.start/end 为闭区间，text[start:end+1] 即原始表面文本
  - 分组：license_expression.build_token_groups_for_with_subexpression 将连续的 (license, WITH, exception) 三个词法 Token 归为 WITH 配对
  - 结构：Licensing.parse(strict=True) 生成 LicenseWithExceptionSymbol(license_symbol, exception_symbol)，strict 模式校验右侧必须是 is_exception=True 的例外
  - 渲染：expression.render('{symbol.key}') 用规范键渲染，别名/大小写/空白/括号归一后配对键稳定
  - 交叉核对：词法配对序列 ['Apache-2.0 WITH Forensic-Demo-Exception'] / 裸符号序列 [] 与 AST get_literals() 序列一致=True

## 3. 两个同名例外核对（报告写入并重读后）

| 同名例外键 | 出现 ID | 分支 | 当前原文位置 | 稳定逻辑配对 | 表达式范围 | 回切 |
| --- | --- | --- | --- | --- | --- | --- |
| Forensic-Demo-Exception | occ-0001 | main | `forensic_proto/case_data/snapshots/swapped-attribution/main/review-sheet.md:10:1` | `Apache-2.0 WITH Forensic-Demo-Exception` | 270..308 | ✅ |
| Forensic-Demo-Exception | occ-0004 | release/2026-q4 | `forensic_proto/case_data/snapshots/swapped-attribution/release-2026-q4/review-sheet.md:8:1` | `Apache-2.0 WITH Forensic-Demo-Exception` | 176..216 | ✅ |

> 两处例外同名但配对许可不同；报告按 occurrence 分别保存，因此跨分支的同一例外不会被去重符号列表合并。

## 4. 裸许可核对

| 裸许可规范键 | 出现 ID | 分支 | 当前原文位置 | 范围 | 表面原文 |
| --- | --- | --- | --- | --- | --- |
| `MIT` | occ-0002 | main | `forensic_proto/case_data/snapshots/swapped-attribution/main/review-sheet.md:11:1` | 310..312 | `MIT` |
| `BSD-3-Clause` | occ-0003 | main | `forensic_proto/case_data/snapshots/swapped-attribution/main/review-sheet.md:12:1` | 314..325 | `BSD-3-Clause` |

> 裸许可记录的 `kind=bare_symbol`，与 `kind=with_pair` 中同键许可（如 WITH 左侧的 `MIT`）是不同证据；审批匹配按类型区分，不会互相顶替。

## 5. 等价重排稳定性（别名 / 括号 / 不同空格）

| 期望规范配对 | 本地表面形式 | 渲染结果 | 配对稳定 | 范围回切 |
| --- | --- | --- | --- | --- |
| `MIT WITH Forensic-Demo-Exception` | `MIT WITH Forensic-Demo-Exception` | `MIT WITH Forensic-Demo-Exception` | ✅ | ✅ |
| `MIT WITH Forensic-Demo-Exception` | `mit   with   Forensic-Demo-Exception` | `MIT WITH Forensic-Demo-Exception` | ✅ | ✅ |
| `MIT WITH Forensic-Demo-Exception` | `( MIT-LICENSE  WITH  FDE-1.0 )` | `MIT WITH Forensic-Demo-Exception` | ✅ | ✅ |
| `MIT WITH Forensic-Demo-Exception` | `  MIT-LICENSE	WITH	FDE-1.0  ` | `MIT WITH Forensic-Demo-Exception` | ✅ | ✅ |
| `Apache-2.0 WITH Forensic-Demo-Exception` | `Apache-2.0 WITH Forensic-Demo-Exception` | `Apache-2.0 WITH Forensic-Demo-Exception` | ✅ | ✅ |
| `Apache-2.0 WITH Forensic-Demo-Exception` | `(  apache-2.0-license   with   fde-1.0  )` | `Apache-2.0 WITH Forensic-Demo-Exception` | ✅ | ✅ |
| `Apache-2.0 WITH Forensic-Demo-Exception` | `Apache2 WITH FDE-1.0` | `Apache-2.0 WITH Forensic-Demo-Exception` | ✅ | ✅ |

## 6. 旧批准对账：定位不再适用的批准

### 6.1 仍然适用的旧批准

| 批准号 | 分支 | 组件 | 台账登记表达式 | 命中出现 | 当前位置 |
| --- | --- | --- | --- | --- | --- |
| APR-002 | main | plain-util | `MIT` | occ-0002 | `forensic_proto/case_data/snapshots/swapped-attribution/main/review-sheet.md:11` |
| APR-003 | release/2026-q4 | widget-core | `Apache-2.0 WITH Forensic-Demo-Exception` | occ-0004 | `forensic_proto/case_data/snapshots/swapped-attribution/release-2026-q4/review-sheet.md:8` |
| APR-004 | main | c-parser | `BSD-3-Clause` | occ-0003 | `forensic_proto/case_data/snapshots/swapped-attribution/main/review-sheet.md:12` |

### 6.2 不再适用的旧批准（仅交换例外归属后）

- **失效批准 `APR-001`**（widget-core，分支 `main`，reviewer-wei，2026-11-20）
  - 台账定位：`ledger/approvals.json:7-20`（记录对象闭区间 offset `238..660`，切片含批准号 = ✅）
  - 旧契约：`MIT WITH Forensic-Demo-Exception`（解析为 WITH 配对 MIT WITH Forensic-Demo-Exception）
  - 台账保存的旧原文线索：`snapshots/baseline/main/review-sheet.md:9`（审查当时 main 分支审查单中的 WITH 例外配对）；当前位置以下方候选与第 2/3 节重算范围为准
  - 判定：旧批准 APR-001 登记的契约（WITH 配对 MIT WITH Forensic-Demo-Exception）在分支 'main' 当前原文中不存在同类型、同规范配对的出现；该批准不再适用
  - 同一例外在当前原文中的归属候选（引用已跳到当前位置）：

  | 出现 ID | 当前配对 | 分支 | 当前位置 | 解释 |
  | --- | --- | --- | --- | --- |
  | occ-0001 | `Apache-2.0 WITH Forensic-Demo-Exception` | main | `forensic_proto/case_data/snapshots/swapped-attribution/main/review-sheet.md:10:1` | 同一例外仍在该分支出现，但归属许可已改变 |

### 6.3 当前原文中尚无同分支批准的出现

| 出现 ID | 分支 | 配对 | 位置 | 表面原文 |
| --- | --- | --- | --- | --- |
| occ-0001 | main | `Apache-2.0 WITH Forensic-Demo-Exception` | `forensic_proto/case_data/snapshots/swapped-attribution/main/review-sheet.md:10:1` | `Apache-2.0 WITH Forensic-Demo-Exception` |

## 7. 普通符号简表（无位置要求，可单独查看）

独立文件：`symbols_simple.md` / `symbols_simple.csv` / `symbols_simple.json`；生成 API：`license_expression.Licensing.license_symbols(expression, unique=True, decompose=True)`

| # | 规范符号键 | 类型 | 别名 | 出现记录数 | 分支 |
| --- | --- | --- | --- | --- | --- |
| 1 | `Apache-2.0` | license | `Apache-2.0-License`, `Apache2` | 2 | main, release/2026-q4 |
| 2 | `Forensic-Demo-Exception` | license-exception | `FDE-1.0` | 2 | main, release/2026-q4 |
| 3 | `MIT` | license | `MIT-LICENSE` | 1 | main |
| 4 | `BSD-3-Clause` | license | `BSD-3-Clause-License` | 1 | main |

## 8. 写入→重读核对结果

| 核对项 | 结果 | 说明 |
| --- | --- | --- |
| report-schema | ✅ | 报告结构与 schema 版本 |
| span-reslice-current-original | ✅ | 所有原文范围按当前文件重新切片均与表面文本一致（引用跳到当前原文位置） |
| lex-ast-consistency | ✅ | 词法 WITH 分组与 license-expression AST/渲染结构一致且 strict 解析通过 |
| two-same-named-exceptions | ✅ | 从重读报告核对两个同名例外 Forensic-Demo-Exception（分属两个分支、跟随两项许可） |
| bare-license-MIT | ✅ | 从重读报告核对裸许可 MIT@main 的独立出现（不与 WITH 内同名许可合并） |
| bare-license-BSD-3-Clause | ✅ | 从重读报告核对裸许可 BSD-3-Clause@main 的独立出现（不与 WITH 内同名许可合并） |
| occurrence-totals | ✅ | 出现记录总数与类型计数 |
| equivalence-stability | ✅ | 别名/括号/空白等价重排的逻辑配对稳定且范围可回切 |
| approval-reconciliation | ✅ | 旧批准对账：匹配/失效清单与失效批准台账定位符合场景预期 |
| simple-symbol-table-parity | ✅ | 简表与 Licensing.license_symbols 普通符号清单行为一致且无位置字段 |

## 9. 可重跑入口

```sh
# 一键：基线审计 + 交换归属审计 + 独立简表 + 重读核对 + 原型自测
./forensic_proto/run_demo.sh

# 或分步执行（仓库根目录，使用 .venv 或设置 PYTHONPATH=src）
python -m forensic_proto.cli audit --snapshot baseline \
  --out forensic_proto/out/baseline
python -m forensic_proto.cli audit --snapshot swapped-attribution \
  --out forensic_proto/out/swapped-attribution
python -m forensic_proto.cli symbols --snapshot baseline \
  --out forensic_proto/out/baseline
python -m forensic_proto.cli verify \
  --report forensic_proto/out/baseline/forensic_report.json
python -m pytest -q -o addopts= forensic_proto/test_forensic_proto.py
```
