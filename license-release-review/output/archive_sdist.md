# 许可证声明离线审查报告

- 批次 ID：`archive_sdist`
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
| 1 | `arch-sdist-example` | sdist | 2.1 | 通过 | 人工复核（存在必须逐件确认的声明） | 0 | 1 |

## 逐件审查与原始头回查

### 1. `arch-sdist-example` — 人工复核（存在必须逐件确认的声明）

- **元数据来源文件**：`fixtures/archives/demo-release-1.4.2.tar.gz!demo-release-1.4.2/PKG-INFO`
- **制品定位**：制品类型 `sdist`
- **文件 sha256**：`6c07abc8e0b31dbbeddd99fba740609cbe053173c0c0930775d37e2b61bb2c43`
- **Metadata-Version**：`2.1`（packaging 版本列表有效：True）；**packaging 整体结构化校验**：通过
- **演练说明**：Single-artifact archive review.

**声明项结论（按原始头出现顺序）**

#### arch-sdist-example:F01 · 必须人工核对（`free_text_license_requires_manual_confirmation`）

- **声明位置 / 回查坐标**：`fixtures/archives/demo-release-1.4.2.tar.gz!demo-release-1.4.2/PKG-INFO:7` （头 `License`，第 1 次出现，packaging 路由 `raw:license`）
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

**制品级汇总**：可复用声明项 0 个 （无）；需人工核对项 1 个 （arch-sdist-example:F01）。

## 本批结论清单

### 可复用原审批的声明项（0）

- 无。

### 必须逐件人工核对的声明项（1）

- `arch-sdist-example:F01`（必须人工核对，`free_text_license_requires_manual_confirmation`）：旧格式自由文本 License 头（原始值与审批记录字面相同；其文本可被 packaging 规范化为 'MIT'，恰好等于审批单表达式，但这只是“看起来相同”，不改变证据渠道）。License 是自由文本字段，packaging 不对其做 SPDX 结构化校验；按内部规则不能仅凭值相同复用原审批，必须逐件人工确认。 回查：`fixtures/archives/demo-release-1.4.2.tar.gz!demo-release-1.4.2/PKG-INFO:7` （头 `License`，第 1 次出现，packaging 路由 `raw:license`）
