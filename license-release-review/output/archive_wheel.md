# 许可证声明离线审查报告

- 批次 ID：`archive_wheel`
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
| 1 | `arch-wheel-example` | wheel | 2.4 | 通过 | 可复用原审批（制品级自动通过） | 1 | 0 |

## 逐件审查与原始头回查

### 1. `arch-wheel-example` — 可复用原审批（制品级自动通过）

- **元数据来源文件**：`fixtures/archives/demo_release-1.4.2-py3-none-any.whl!demo_release-1.4.2.dist-info/METADATA`
- **制品定位**：制品类型 `wheel`
- **文件 sha256**：`2cb5a0cc1ad1f4dc575169ea5efc9ef702587955e3891ba9ce0ae1793e957561`
- **Metadata-Version**：`2.4`（packaging 版本列表有效：True）；**packaging 整体结构化校验**：通过
- **演练说明**：Single-artifact archive review.

**声明项结论（按原始头出现顺序）**

#### arch-wheel-example:F01 · 可复用原审批（`structured_expression_matches_ticket`）

- **声明位置 / 回查坐标**：`fixtures/archives/demo_release-1.4.2-py3-none-any.whl!demo_release-1.4.2.dist-info/METADATA:7` （头 `License-Expression`，第 1 次出现，packaging 路由 `raw:license_expression`）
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

**制品级汇总**：可复用声明项 1 个 （arch-wheel-example:F01）；需人工核对项 0 个 （无）。

## 本批结论清单

### 可复用原审批的声明项（1）

- `arch-wheel-example:F01`：结构化 License-Expression 'MIT' 规范化为 'MIT'，在 Metadata-Version 2.4 下通过 packaging 校验，且与原审批单 APR-2026-1128-007 记录的规范化表达式 'MIT' 一致：本声明项可复用原审批。 回查：`fixtures/archives/demo_release-1.4.2-py3-none-any.whl!demo_release-1.4.2.dist-info/METADATA:7` （头 `License-Expression`，第 1 次出现，packaging 路由 `raw:license_expression`）

### 必须逐件人工核对的声明项（0）

- 无。
