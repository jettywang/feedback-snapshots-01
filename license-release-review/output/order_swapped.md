# 许可证声明离线审查报告

- 批次 ID：`DRILL-20261202-ORDER-B-SWAPPED`
- 内部规则集：`internal-license-approval-rules/v1`
- 原审批单：`APR-2026-1128-007`（demo-release 1.4.2，审批人 release-legal-oncall）
- 审批单仅记录的规范化表达式：`MIT`
- 执行方式：完全离线；仅使用仓库内 packaging 的 `parse_email`、`Metadata.from_email` 与 `canonicalize_license_expression`，外加标准库。

## 内部审查判据

1. 证据通道：只采信 packaging 现有读取路径的结果——`packaging.metadata.parse_email` 的原始邮件头路由，以及 `packaging.metadata.Metadata.from_email(validate=True)` 的结构化校验；表达式规范化使用 `packaging.licenses.canonicalize_license_expression`。
2. 结构化声明：`License-Expression` 只有在制品自身 `Metadata-Version` 满足 packaging 的版本门控（该字段自 Core Metadata 2.4 引入）、SPDX 规范化成功且 packaging 对该字段无校验错误时，才算“在对应元数据版本下验证通过的结构化声明”。
3. 复用条件：结构化声明的规范化结果与原审批单记录的规范化表达式一致时，该声明项可复用原审批；不一致则属于新许可范围，需新审批。
4. 自由文本：`License` 是自由文本字段，packaging 不做 SPDX 校验；即使其原始值或（可选的）规范化猜测与审批表达式完全相同，也一律判定为“必须人工核对”，旧值与结构化值不自动混用。
5. 未解析原头：凡被 `parse_email` 放入 `unparsed` 的头（重复的单值头、未知头、编码异常等），按每一个原始头出现逐件列示并要求人工确认；工具不对重复头静默择一。
6. 制品结论取其全部声明项中最严的结论：只要存在任一人工项，制品级结论即为人工复核；每项结论都通过 `文件:行号 + 头名 + 出现序号 + 原始头块` 回查原始头。

## 批次总览（按清单顺序）

| 顺序 | 制品 ID | 类型 | Metadata-Version | packaging 校验 | 制品结论 | 可复用项 | 人工项 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `art-sdist-legacy-license` | sdist | 2.1 | 通过 | 人工复核（存在必须逐件确认的声明） | 0 | 1 |
| 2 | `art-wheel-new-expression` | wheel | 2.4 | 通过 | 可复用原审批（制品级自动通过） | 1 | 0 |
| 3 | `art-dual-ambiguous-headers` | wheel | 2.4 | 有错误 | 人工复核（存在必须逐件确认的声明） | 1 | 2 |

## 逐件审查与原始头回查

### 1. `art-sdist-legacy-license` — 人工复核（存在必须逐件确认的声明）

- **元数据来源文件**：`fixtures/metadata/demo-release-1.4.2-sdist.PKG-INFO`
- **制品定位**：制品类型 `sdist`；归档 `dist/demo-release-1.4.2.tar.gz`；归档内元数据路径 `demo-release-1.4.2/PKG-INFO`；构建提交 `a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4`
- **文件 sha256**：`6c07abc8e0b31dbbeddd99fba740609cbe053173c0c0930775d37e2b61bb2c43`
- **Metadata-Version**：`2.1`（packaging 版本列表有效：True）；**packaging 整体结构化校验**：通过
- **演练说明**：同一提交构建的 sdist，元数据 2.1，仅带自由文本 License: MIT。

**声明项结论（按原始头出现顺序）**

#### art-sdist-legacy-license:F01 · 必须人工核对（`free_text_license_requires_manual_confirmation`）

- **声明位置 / 回查坐标**：`fixtures/metadata/demo-release-1.4.2-sdist.PKG-INFO:7` （头 `License`，第 1 次出现，packaging 路由 `raw:license`）
- **声明渠道**：`license_free_text`；原始值 = `MIT`
- **表达式规范化结果**：`MIT` → `MIT`（`packaging.licenses.canonicalize_license_expression`）
- **元数据版本**：`2.1`；自由文本 License 无版本门控
- **packaging 结构化校验**：该声明项无字段错误
- **判据说明**：自由文本 License 不属于 Core Metadata 2.4 的 License-Expression 结构化声明；旧值与当前结构化值不自动混用。
- **结论**：旧格式自由文本 License 头（原始值与审批记录字面相同；其文本可被 packaging 规范化为 'MIT'，恰好等于审批单表达式，但这只是“看起来相同”，不改变证据渠道）。License 是自由文本字段，packaging 不对其做 SPDX 结构化校验；按内部规则不能仅凭值相同复用原审批，必须逐件人工确认。
- **迁移升级建议（需人工/构建流程执行，本原型不自动改写）**：目标头 `License-Expression: MIT`，目标 `Metadata-Version: 2.4`；迁移路径：在构建元数据中改用 License-Expression 并将 Metadata-Version 提升到 2.4（或由支持 PEP 639 的构建后端生成）；升级后重跑本审查，工具不会代为改写或放行。
- **原始头原文**：

```http
License: MIT
```

**原始头回查索引（带物理行号与 packaging 路由）**

```text
     1 | Metadata-Version: 2.1    <- raw:metadata_version
     2 | Name: demo-release    <- raw:name
     3 | Version: 1.4.2    <- raw:version
     4 | Summary: Drill artifact B - sdist built from the same commit (legacy free-text License)    <- raw:summary
     5 | Author-Email: Release Bot <release@example.invalid>    <- raw:author_email
     6 | Project-URL: Homepage, https://example.invalid/demo-release    <- raw:project_urls
     7 | License: MIT    <- raw:license
```

**制品级汇总**：可复用声明项 0 个 （无）；需人工核对项 1 个 （art-sdist-legacy-license:F01）。

### 2. `art-wheel-new-expression` — 可复用原审批（制品级自动通过）

- **元数据来源文件**：`fixtures/metadata/demo_release-1.4.2-wheel.METADATA`
- **制品定位**：制品类型 `wheel`；归档 `dist/demo_release-1.4.2-py3-none-any.whl`；归档内元数据路径 `demo_release-1.4.2.dist-info/METADATA`；构建提交 `a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4`
- **文件 sha256**：`2cb5a0cc1ad1f4dc575169ea5efc9ef702587955e3891ba9ce0ae1793e957561`
- **Metadata-Version**：`2.4`（packaging 版本列表有效：True）；**packaging 整体结构化校验**：通过
- **演练说明**：同一提交构建的 wheel，元数据 2.4，带合法 License-Expression。

**声明项结论（按原始头出现顺序）**

#### art-wheel-new-expression:F01 · 可复用原审批（`structured_expression_matches_ticket`）

- **声明位置 / 回查坐标**：`fixtures/metadata/demo_release-1.4.2-wheel.METADATA:7` （头 `License-Expression`，第 1 次出现，packaging 路由 `raw:license_expression`）
- **声明渠道**：`license_expression_structured`；原始值 = `MIT`
- **表达式规范化结果**：`MIT` → `MIT`（`packaging.licenses.canonicalize_license_expression`）
- **元数据版本**：`2.4`；该字段要求 Metadata-Version ≥ 2.4
- **packaging 结构化校验**：该声明项无字段错误
- **判据说明**：在对应元数据版本下验证通过的结构化声明，且规范化结果等于审批单记录的规范化表达式，方可自动复用原审批。
- **结论**：结构化 License-Expression 'MIT' 规范化为 'MIT'，在 Metadata-Version 2.4 下通过 packaging 校验，且与原审批单 APR-2026-1128-007 记录的规范化表达式 'MIT' 一致：本声明项可复用原审批。
- **原始头原文**：

```http
License-Expression: MIT
```

**原始头回查索引（带物理行号与 packaging 路由）**

```text
     1 | Metadata-Version: 2.4    <- raw:metadata_version
     2 | Name: demo-release    <- raw:name
     3 | Version: 1.4.2    <- raw:version
     4 | Summary: Drill artifact A - wheel built from the migration commit (new structured metadata)    <- raw:summary
     5 | Author-Email: Release Bot <release@example.invalid>    <- raw:author_email
     6 | Project-URL: Homepage, https://example.invalid/demo-release    <- raw:project_urls
     7 | License-Expression: MIT    <- raw:license_expression
```

**制品级汇总**：可复用声明项 1 个 （art-wheel-new-expression:F01）；需人工核对项 0 个 （无）。

### 3. `art-dual-ambiguous-headers` — 人工复核（存在必须逐件确认的声明）

- **元数据来源文件**：`fixtures/metadata/demo_release-1.4.2-dual.METADATA`
- **制品定位**：制品类型 `wheel`；归档 `dist/demo_release-1.4.2+drilldual-py3-none-any.whl`；归档内元数据路径 `demo_release-1.4.2.dist-info/METADATA`；构建提交 `a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4`
- **文件 sha256**：`fdc87b2ada810e5f12db958073ea78ce90c8d08531201250b968a1906fe3fbb4`
- **Metadata-Version**：`2.4`（packaging 版本列表有效：True）；**packaging 整体结构化校验**：报告错误（见下/见各声明项）
- **演练说明**：第三份本地元数据：同时有合法 License-Expression 与两条冲突的重复 License 头。

**声明项结论（按原始头出现顺序）**

#### art-dual-ambiguous-headers:F01 · 可复用原审批（`structured_expression_matches_ticket`）

- **声明位置 / 回查坐标**：`fixtures/metadata/demo_release-1.4.2-dual.METADATA:7` （头 `License-Expression`，第 1 次出现，packaging 路由 `raw:license_expression`）
- **声明渠道**：`license_expression_structured`；原始值 = `MIT`
- **表达式规范化结果**：`MIT` → `MIT`（`packaging.licenses.canonicalize_license_expression`）
- **元数据版本**：`2.4`；该字段要求 Metadata-Version ≥ 2.4
- **packaging 结构化校验**：该声明项无字段错误
- **判据说明**：在对应元数据版本下验证通过的结构化声明，且规范化结果等于审批单记录的规范化表达式，方可自动复用原审批。
- **结论**：结构化 License-Expression 'MIT' 规范化为 'MIT'，在 Metadata-Version 2.4 下通过 packaging 校验，且与原审批单 APR-2026-1128-007 记录的规范化表达式 'MIT' 一致：本声明项可复用原审批。
- **原始头原文**：

```http
License-Expression: MIT
```

#### art-dual-ambiguous-headers:F02 · 必须人工核对（`duplicate_single_value_header_unparsed`）

- **声明位置 / 回查坐标**：`fixtures/metadata/demo_release-1.4.2-dual.METADATA:8` （头 `License`，第 1 次出现，packaging 路由 `unparsed:license`）
- **声明渠道**：`unparsed_raw_header`；原始值 = `MIT`
- **元数据版本**：`2.4`；原头未进入结构化字段，版本门控不适用，按未解析头逐件确认
- **packaging 结构化校验**：未通过 — license: 'license' has invalid data
- **同组未解析原值（歧义上下文）**：`MIT`、`Apache-2.0`
- **判据说明**：预期只出现一次的头被重复时，packaging 把所有原值保留在 unparsed；内部规则要求每个原头逐件确认，禁止工具静默取首/取末。
- **结论**：单值字段 'license' 重复出现 2 次（原值序列：['MIT', 'Apache-2.0']）；packaging 不替调用方择一，整组进入 unparsed。本件是第 1 个原头（'MIT'，位于 fixtures/metadata/demo_release-1.4.2-dual.METADATA:8），必须逐件人工核对以判定有效声明与歧义处理。
- **原始头原文**：

```http
License: MIT
```

#### art-dual-ambiguous-headers:F03 · 必须人工核对（`duplicate_single_value_header_unparsed`）

- **声明位置 / 回查坐标**：`fixtures/metadata/demo_release-1.4.2-dual.METADATA:9` （头 `License`，第 2 次出现，packaging 路由 `unparsed:license`）
- **声明渠道**：`unparsed_raw_header`；原始值 = `Apache-2.0`
- **元数据版本**：`2.4`；原头未进入结构化字段，版本门控不适用，按未解析头逐件确认
- **packaging 结构化校验**：未通过 — license: 'license' has invalid data
- **同组未解析原值（歧义上下文）**：`MIT`、`Apache-2.0`
- **判据说明**：预期只出现一次的头被重复时，packaging 把所有原值保留在 unparsed；内部规则要求每个原头逐件确认，禁止工具静默取首/取末。
- **结论**：单值字段 'license' 重复出现 2 次（原值序列：['MIT', 'Apache-2.0']）；packaging 不替调用方择一，整组进入 unparsed。本件是第 2 个原头（'Apache-2.0'，位于 fixtures/metadata/demo_release-1.4.2-dual.METADATA:9），必须逐件人工核对以判定有效声明与歧义处理。
- **原始头原文**：

```http
License: Apache-2.0
```

**原始头回查索引（带物理行号与 packaging 路由）**

```text
     1 | Metadata-Version: 2.4    <- raw:metadata_version
     2 | Name: demo-release    <- raw:name
     3 | Version: 1.4.2    <- raw:version
     4 | Summary: Drill artifact C - structured expression plus ambiguous duplicate License headers    <- raw:summary
     5 | Author-Email: Release Bot <release@example.invalid>    <- raw:author_email
     6 | Project-URL: Homepage, https://example.invalid/demo-release    <- raw:project_urls
     7 | License-Expression: MIT    <- raw:license_expression
     8 | License: MIT    <- unparsed:license
     9 | License: Apache-2.0    <- unparsed:license
```

**制品级汇总**：可复用声明项 1 个 （art-dual-ambiguous-headers:F01）；需人工核对项 2 个 （art-dual-ambiguous-headers:F02, art-dual-ambiguous-headers:F03）。

## 本批结论清单

### 可复用原审批的声明项（2）

- `art-wheel-new-expression:F01`：结构化 License-Expression 'MIT' 规范化为 'MIT'，在 Metadata-Version 2.4 下通过 packaging 校验，且与原审批单 APR-2026-1128-007 记录的规范化表达式 'MIT' 一致：本声明项可复用原审批。 回查：`fixtures/metadata/demo_release-1.4.2-wheel.METADATA:7` （头 `License-Expression`，第 1 次出现，packaging 路由 `raw:license_expression`）
- `art-dual-ambiguous-headers:F01`：结构化 License-Expression 'MIT' 规范化为 'MIT'，在 Metadata-Version 2.4 下通过 packaging 校验，且与原审批单 APR-2026-1128-007 记录的规范化表达式 'MIT' 一致：本声明项可复用原审批。 回查：`fixtures/metadata/demo_release-1.4.2-dual.METADATA:7` （头 `License-Expression`，第 1 次出现，packaging 路由 `raw:license_expression`）

### 必须逐件人工核对的声明项（3）

- `art-sdist-legacy-license:F01`（必须人工核对，`free_text_license_requires_manual_confirmation`）：旧格式自由文本 License 头（原始值与审批记录字面相同；其文本可被 packaging 规范化为 'MIT'，恰好等于审批单表达式，但这只是“看起来相同”，不改变证据渠道）。License 是自由文本字段，packaging 不对其做 SPDX 结构化校验；按内部规则不能仅凭值相同复用原审批，必须逐件人工确认。 回查：`fixtures/metadata/demo-release-1.4.2-sdist.PKG-INFO:7` （头 `License`，第 1 次出现，packaging 路由 `raw:license`）
- `art-dual-ambiguous-headers:F02`（必须人工核对，`duplicate_single_value_header_unparsed`）：单值字段 'license' 重复出现 2 次（原值序列：['MIT', 'Apache-2.0']）；packaging 不替调用方择一，整组进入 unparsed。本件是第 1 个原头（'MIT'，位于 fixtures/metadata/demo_release-1.4.2-dual.METADATA:8），必须逐件人工核对以判定有效声明与歧义处理。 回查：`fixtures/metadata/demo_release-1.4.2-dual.METADATA:8` （头 `License`，第 1 次出现，packaging 路由 `unparsed:license`）
- `art-dual-ambiguous-headers:F03`（必须人工核对，`duplicate_single_value_header_unparsed`）：单值字段 'license' 重复出现 2 次（原值序列：['MIT', 'Apache-2.0']）；packaging 不替调用方择一，整组进入 unparsed。本件是第 2 个原头（'Apache-2.0'，位于 fixtures/metadata/demo_release-1.4.2-dual.METADATA:9），必须逐件人工核对以判定有效声明与歧义处理。 回查：`fixtures/metadata/demo_release-1.4.2-dual.METADATA:9` （头 `License`，第 2 次出现，packaging 路由 `unparsed:license`）
