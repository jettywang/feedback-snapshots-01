# 发布演练：交换同版本制品顺序后的复审对照

- 原始批次：`DRILL-20261202-ORDER-A`，顺序 `art-wheel-new-expression` → `art-sdist-legacy-license` → `art-dual-ambiguous-headers`
- 交换批次：`DRILL-20261202-ORDER-B-SWAPPED`，顺序 `art-sdist-legacy-license` → `art-wheel-new-expression` → `art-dual-ambiguous-headers`
- 顺序无关不变量检查：**通过 PASS**（同一制品在两种顺序下的制品结论、 finding 决策与全部回查坐标完全一致）

## 逐件对照

| 制品 | 原顺序位置 / 结论 | 交换后位置 / 结论 | 结论一致 | 声明项决策一致 |
| --- | --- | --- | --- | --- |
| `art-wheel-new-expression` | #1 / reuse_approved | #2 / reuse_approved | 是 | 是 |
| `art-sdist-legacy-license` | #2 / manual_review | #1 / manual_review | 是 | 是 |
| `art-dual-ambiguous-headers` | #3 / manual_review | #3 / manual_review | 是 | 是 |

## 逐件演练结论（可复用 / 必须人工核对）

### `art-wheel-new-expression`（wheel，Metadata-Version 2.4）

- 制品级结论：**可复用原审批（制品级自动通过）**；交换顺序后复审结论相同（reuse_approved）。
- `art-wheel-new-expression:F01` **可复用原审批** （`structured_expression_matches_ticket`）：结构化 License-Expression 'MIT' 规范化为 'MIT'，在 Metadata-Version 2.4 下通过 packaging 校验，且与原审批单 APR-2026-1128-007 记录的规范化表达式 'MIT' 一致：本声明项可复用原审批。
  - 回查原始头：`fixtures/metadata/demo_release-1.4.2-wheel.METADATA:7` （头 `License-Expression`，第 1 次出现，packaging 路由 `raw:license_expression`）

### `art-sdist-legacy-license`（sdist，Metadata-Version 2.1）

- 制品级结论：**人工复核（存在必须逐件确认的声明）**；交换顺序后复审结论相同（manual_review）。
- `art-sdist-legacy-license:F01` **必须人工核对** （`free_text_license_requires_manual_confirmation`）：旧格式自由文本 License 头（原始值与审批记录字面相同；其文本可被 packaging 规范化为 'MIT'，恰好等于审批单表达式，但这只是“看起来相同”，不改变证据渠道）。License 是自由文本字段，packaging 不对其做 SPDX 结构化校验；按内部规则不能仅凭值相同复用原审批，必须逐件人工确认。
  - 回查原始头：`fixtures/metadata/demo-release-1.4.2-sdist.PKG-INFO:7` （头 `License`，第 1 次出现，packaging 路由 `raw:license`）

### `art-dual-ambiguous-headers`（wheel，Metadata-Version 2.4）

- 制品级结论：**人工复核（存在必须逐件确认的声明）**；交换顺序后复审结论相同（manual_review）。
- `art-dual-ambiguous-headers:F01` **可复用原审批** （`structured_expression_matches_ticket`）：结构化 License-Expression 'MIT' 规范化为 'MIT'，在 Metadata-Version 2.4 下通过 packaging 校验，且与原审批单 APR-2026-1128-007 记录的规范化表达式 'MIT' 一致：本声明项可复用原审批。
  - 回查原始头：`fixtures/metadata/demo_release-1.4.2-dual.METADATA:7` （头 `License-Expression`，第 1 次出现，packaging 路由 `raw:license_expression`）
- `art-dual-ambiguous-headers:F02` **必须人工核对** （`duplicate_single_value_header_unparsed`）：单值字段 'license' 重复出现 2 次（原值序列：['MIT', 'Apache-2.0']）；packaging 不替调用方择一，整组进入 unparsed。本件是第 1 个原头（'MIT'，位于 fixtures/metadata/demo_release-1.4.2-dual.METADATA:8），必须逐件人工核对以判定有效声明与歧义处理。
  - 回查原始头：`fixtures/metadata/demo_release-1.4.2-dual.METADATA:8` （头 `License`，第 1 次出现，packaging 路由 `unparsed:license`）
- `art-dual-ambiguous-headers:F03` **必须人工核对** （`duplicate_single_value_header_unparsed`）：单值字段 'license' 重复出现 2 次（原值序列：['MIT', 'Apache-2.0']）；packaging 不替调用方择一，整组进入 unparsed。本件是第 2 个原头（'Apache-2.0'，位于 fixtures/metadata/demo_release-1.4.2-dual.METADATA:9），必须逐件人工核对以判定有效声明与歧义处理。
  - 回查原始头：`fixtures/metadata/demo_release-1.4.2-dual.METADATA:9` （头 `License`，第 2 次出现，packaging 路由 `unparsed:license`）

## 演练要点

1. 顺序只改变报告中的排列位置；结论以制品身份（id + 文件 sha256 + 原始头坐标）为键，交换 wheel/sdist 顺序后逐项不变。
2. 新格式 `License-Expression: MIT`（Metadata-Version 2.4，packaging 校验通过，规范化 `MIT` 与审批单一致）是唯一可直接复用原审批的声明项。
3. 旧格式 `License: MIT`（Metadata-Version 2.1）与审批表达式字面相同，但它是自由文本渠道，规则要求逐件人工确认；人工可对照原审批单 `APR-2026-1128-007` 留存证据，但原型不自动复用。
4. 双声明件中合法的 `License-Expression: MIT` 项可复用；两条重复 `License` 头（`MIT` 与 `Apache-2.0`）被 packaging 归入 unparsed，歧义不得由工具择一，两个原头各自生成人工核对项，因此该制品整体仍为人工复核。
5. 每条结论都可经报告中的 `文件:行号` 或 `trace` 子命令回到原始邮件头。
