# 本地已登记的解码配置（规则版本登记处）

本目录是 `Registry.ReviewLineage` 审阅入口的**本地规则登记处**。合规报告只信任这里登记的配置版本；报告通过 `pack_id + rule_version + config_sha256` 钉住当时使用的规则包。

## 登记清单

| 索引项 | 版本 | 文件 | 状态 | 对 `TimeZoneInformation\TimeZoneKeyName` 的解释 |
| --- | --- | --- | --- | --- |
| `approved-registry-decoding` | `2025.06.01-v1-legacy` | `rule-pack-v1-legacy.json` | registered（更新前旧规则） | 无登记规则 → `unrecognized_type` |
| `approved-registry-decoding` | `2026.12.01-v2-current` | `rule-pack-v2-current.json` | registered（当前规则） | `v2-timezone-key-name-interpretation`：UTF-16LE 解码 → `decoded` |

`registry.json` 是登记索引；`RuleRegistry`（`Registry/ReviewLineage.py`）读取索引并加载引用的规则包。没有索引时也会加载目录下全部 `*.json` 规则包。

## 规则包契约（`python-registry.review-rule-pack/v1`）

- `pack_id` / `rule_version`：规则身份坐标；`config_sha256` 由规则包规范化 JSON（`sort_keys=True`、无空白）的 SHA-256 得到，报告生成时写入 `rule_config.config_sha256`，回放时校验。
- `rules[]`：批准的解释规则，按 `selector.key_path` + `selector.value_name`（大小写不敏感）匹配审阅目标。
  - `expected_type_code`：登记的实际类型码（如 `RegSZ=1`、`RegDWord=4`）。与材料观测类型不符时返回 `type_mismatch` 并扣留派生负载。
  - `decoder.kind` + `decoder.options`：具体解码配置。内置 `native`（走旧 `RegistryValue.value()`）、`utf16le_text`（编码/字节序/去 NUL/长度上限）、`dword_le`、`qword_le`。
  - `interpretation`：该派生结果的语义标签（如 `windows-time-zone-key-name`）。
- `field_rules.roles`：可见字段规则。`compliance` 视图只含材料身份摘要、规则坐标、观测类型与被批准的派生值，不含 `raw_bytes_b64` 与 `source_path`；`forensic` 视图保留原始字节 Base64、来源路径与完整规则包。原始字节与派生值的授权因此可以不同。

## 缺失规则边界

`review_case/reports/report-archived-v0-missing.json` 钉住的 `2024.11.01-v0-archived` 规则包**不在本登记处**（其快照仅作为历史报告内的证据留存）。回放该报告得到 `rules-missing`：历史记录仍可读，但不会用当前 v2 规则重新解释。

新增/停用配置时，应新增带新版本号的文件并更新 `registry.json`；不要改写已登记版本的内容，以保证历史报告可按原规则复算。
