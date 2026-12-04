# 许可证例外配对取证原型（FB-20261205-WORK-58477）

面向“依赖审查单上的一项 `WITH` 许可证例外在两个分支各出现一次、文件重新排版后
审阅人要从记录回到真正含例外的原文”这一取证场景，基于本仓库 **license-expression
30.4.4 的真实词法解析、表达式结构与渲染入口** 构建的可重跑原型。原型不自行解析
表达式：所有配对都由 `license_expression` 的词法管线、AST 与 `render()` 产出，
原型只负责把库的 Token 跨度、AST 配对与文件位置、审批台账对账串成证据链。

## 场景与夹具

本地案例包 `case_data/` 完全离线、确定性：

- `catalog/local-license-index.json`：本地符号目录，含两项许可
  `MIT`（别名 `MIT-LICENSE`）、`Apache-2.0`（别名 `Apache-2.0-License`、`Apache2`），
  以及同名例外 `Forensic-Demo-Exception`（`is_exception=true`，别名 `FDE-1.0`）
  和裸许可 `BSD-3-Clause`。通过库自带的 `load_licensing_from_license_index` 装载。
- `snapshots/baseline/`：两个分支的当前原文（Markdown 审查单，`license-expr`
  代码块内每行一个表达式）：
  - 分支 `main`（`main/review-sheet.md:9-11`）：
    `MIT WITH Forensic-Demo-Exception`（例外第一次出现，跟随 MIT）、
    独立裸许可 `MIT`（第 10 行）、`BSD-3-Clause`（第 11 行）。
  - 分支 `release/2026-q4`（`release-2026-q4/review-sheet.md:8`）：
    `(  Apache-2.0-License   WITH   FDE-1.0  )`——同一例外第二次出现，
    经别名、外层括号和多空格重排后跟随 `Apache-2.0`。
- `ledger/approvals.json`：四份旧批准 `APR-001..APR-004`，记录审查当时的
  规范表达式、分支与原文线索；原型会在台账文本中定位每条记录对象的行/字符范围。
- `snapshots/swapped-attribution/`：仅交换例外归属的修订快照——`main` 第 10 行
  改为 `Apache-2.0 WITH Forensic-Demo-Exception`，裸 `MIT` 等其余行不变；
  `expectations.json` 写明该快照应判定 `APR-001` 失效。
- `equivalence-variants.json`：7 种别名/大小写/括号/空白表面形式矩阵，覆盖
  两个规范配对，用于证明“等价重排逻辑配对稳定、引用范围随当前原文变化”。

## 一键复跑

在仓库根目录（本文件的上一级）执行：

```sh
./forensic_proto/run_demo.sh
```

脚本依次：基线审计 → 交换归属审计 → 单独生成无位置简表 → 对两份已写盘报告做
独立重读核对 → 运行原型 pytest。使用 `.venv/bin/python`（已可编辑安装本仓库），
否则回退 `python3` 并设置 `PYTHONPATH=src`。最近一次运行结果：两份报告各
`10/10` 核对通过，`10 passed`（日志见 `out/demo-run.log`）。

分步命令：

```sh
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

## 产物

- `out/baseline/forensic_report.json`：机器可读取证报告（出现级记录、配对索引、
  同名例外分组、裸许可清单、等价矩阵、审批对账、简表数据、环境信息）。
- `out/baseline/forensic_report.md`：人工审阅报告（逐出现的配对/范围/判定依据、
  两个同名例外核对表、裸许可核对表、等价稳定性表、审批对账与失效定位、核对结果）。
- `out/baseline/verification.json`：写入→重读后的逐项核对结果。
- `out/baseline/symbols_simple.md|.csv|.json`：审查人员单独查看的**无位置简表**，
  由 `Licensing.license_symbols(unique=True, decompose=True)` 的普通符号清单
  行为生成，只有规范键/类型/别名/出现计数/分支，不含任何偏移或行号。
- `out/swapped-attribution/`：交换归属场景的同套产物；其中
  `reconciliation.stale` 定位失效旧批准 `APR-001`（台账 `approvals.json:7-20`，
  记录对象 offset `238..660`），并给出当前 `main/review-sheet.md:10:1` 的
  新归属候选 `Apache-2.0 WITH Forensic-Demo-Exception`。

## 取证方法学（与库的实际契约对应）

1. **实际词法解析**：`lexbridge.analyze_expression` 调用
   `Licensing.get_advanced_tokenizer().tokenize(text)`（底层
   `_pyahocorasick.Trie` Aho-Corasick），再经库的
   `build_symbols_from_unknown_tokens` 与空白过滤，最后用
   `build_token_groups_for_with_subexpression` / `is_with_subexpression`
   取得 `(license, WITH, exception)` 三 Token 组。Token 的 `start/end` 是
   **闭区间零基偏移**，满足 `text[start:end+1] == token.string`；报告中每个
   组件范围都在重读核对时重新切片验证。
2. **表达式结构**：`Licensing.parse(text, strict=True)` 生成
   `LicenseWithExceptionSymbol(license_symbol, exception_symbol)`（strict
   校验右侧 `is_exception=True`）；用 `get_literals()` 按树序枚举 AST 叶子，
   与词法分组序列交叉核对，二者一致才标记 `structure_consistent=true`。
3. **渲染入口**：`expression.render('{symbol.key}')` 产出规范键渲染
   （别名/大小写/空白/外层括号归一），`render_as_readable()` 用于可读性渲染。
   逻辑配对稳定键即 `f"{license.key} WITH {exception.key}"`。
4. **位置跳转**：规范配对键跨重排稳定，但每条记录的文件级 `line/column/span`
   都按当前快照原文重新计算；核对程序对报告中的全部范围回切当前文件。
5. **审批对账**：台账每条批准的 `recorded_expression` 用同一 Licensing 重新
   解析出契约；在**同一分支**内按“出现类型 + 规范配对键”匹配——WITH 契约只匹配
   `kind=with_pair`，裸许可契约只匹配 `kind=bare_symbol`，因此裸 `MIT` 不会
   顶替 WITH 左侧的 `MIT`。匹配不上的批准进入 `stale`，并定位台账记录范围、
   给出同例外的当前归属候选与同分支全部出现。
6. **写入与重读**：`audit` 先写 `forensic_report.json`，再 `json.load` 重读，
   由 `verify.verify_report` 从重读对象执行 10 类核对（schema、范围回切、
   词法/AST 一致、两个同名例外、裸许可、计数、等价稳定、审批预期、简表 parity），
   结果写 `verification.json`；`verify` 子命令可对任意已写报告独立再跑。

## 需求对照

| 任务要求 | 落地位置 / 证据 |
| --- | --- |
| 基于实际词法解析、表达式结构和渲染入口 | `forensic_proto/lexbridge.py`；报告每条 `ast` 与 `evidence_basis`；`verification.json` 的 `lex-ast-consistency` |
| 带别名、括号、不同空格的本地表达式 | `case_data/catalog/local-license-index.json`、两个分支审查单、`equivalence-variants.json` |
| 同一 WITH 例外分别跟随两项许可 | baseline 报告 `same_named_exceptions[0]`：`main: MIT WITH …`（occ-0001）与 `release/2026-q4: Apache-2.0 WITH …`（occ-0004） |
| 其中一项许可另有单独出现 | baseline `bare_licenses`：`MIT` @ `main/review-sheet.md:10`（occ-0002），与 occ-0001 分立 |
| 每次记录配对、各原文范围、分支位置、判定依据 | 报告 `occurrences[]`：`pairing`、`components[].span`（文件级行:列/offset/回切）、`branch/file`、`evidence_basis` |
| 等价重排逻辑配对应稳定、引用跳到当前位置 | `equivalence_checks`（7 变体全 stable）+ `span-reslice-current-original` 全过 |
| 仅交换例外归属后定位哪份旧批准不再适用 | swapped 报告 `reconciliation.stale[0] = APR-001`，含台账 `approvals.json:7-20` 定位与新归属候选 `main:10:1`；`approval-reconciliation` 核对 |
| 报告写入并重读，再核对两个同名例外及裸许可 | CLI 写→重读→`verify_report`；检查项 `two-same-named-exceptions`、`bare-license-MIT`；`test_report_write_reread_verification_passes` |
| 沿用现有普通符号清单行为 + 无位置简表单独查看 | `lexbridge.plain_symbol_list` 包装 `Licensing.license_symbols`；`symbols_simple.*` 与 `cli symbols`；`simple-symbol-table-parity` |
| 可重跑 | `forensic_proto/run_demo.sh` + `forensic_proto/test_forensic_proto.py`（10 测试） |

## 边界说明

- 原型是仓库内新增的独立包 `forensic_proto/`，**未修改** `src/license_expression/`
  与既有 `tests/`；上游基线测试仍按 `.feedback/README.md` 的命令运行。
- 取证报告刻意保留 occurrence 级重复（两个分支的同名例外各一条、WITH 内 MIT 与
  裸 MIT 各一条）；去重/分解的普通符号清单只用于 `symbols_simple.*` 简表，
  两者职责分离，避免“去重合并同名例外 / 混淆裸许可依据”。
- 所有数据为本地确定性夹具，无网络依赖；生成时间戳与 git HEAD 仅为环境元数据。
