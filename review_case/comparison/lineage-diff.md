# 对照一：同一材料 A，旧规则 v1 → 当前规则 v2（规则变化）

- 结论：原材料身份相同（同一份 hive）；规则配置不同（解释规则变化）
- 可见字段角色：`compliance`

## 1. 原始材料身份

| 侧 | 材料名 | SHA-256 | 大小 |
| --- | --- | --- | --- |
| A | `lineage-case-a.hive` | `8c07023d99090b354194b319264762a3107e2e5d0614f03368de64e8ca5db11e` | 8192 |
| B | `lineage-case-a.hive` | `8c07023d99090b354194b319264762a3107e2e5d0614f03368de64e8ca5db11e` | 8192 |

原材料身份相同：**是**（identical）

## 2. 解码规则配置

| 侧 | 包 | 规则版本 | 配置 SHA-256 |
| --- | --- | --- | --- |
| A | `approved-registry-decoding` | `2025.06.01-v1-legacy` | `d3c5ef6e0991f67be147285c7c77b2658d59b7e01c357c34a231db9d2e3b7265` |
| B | `approved-registry-decoding` | `2026.12.01-v2-current` | `467d368cabb78cc8e4621ce40b9850342cfa1e5ce138b444341b26141567a6ef` |

整包配置相同：**否**

## 3. 允许查看的派生结果与条目分类

| 键路径 / 值名 | A 状态 → B 状态 | A 可见派生值 | B 可见派生值 | 分类 |
| --- | --- | --- | --- | --- |
| `TimeZoneInformation\StandardName` | decoded → decoded | `"@tzres.dll,-322"` | `"@tzres.dll,-322"` | `unchanged` |
| `TimeZoneInformation\TimeZoneKeyName` | unrecognized_type → decoded | `—` | `"W. Europe Standard Time"` | `rule_change` |

- `TimeZoneInformation\StandardName` → **unchanged**：该值适用的解码规则相同
- `TimeZoneInformation\TimeZoneKeyName` → **rule_change**：该值适用的解码规则/配置不同（解释规则发生变化）

分类汇总：`{"rule_change": 1, "unchanged": 1}`

# 对照二：同一规则 v2，材料 A → 内容变更的材料 B（确切证据变化）

- 结论：原材料身份不同（确切证据变化）；规则配置相同
- 可见字段角色：`compliance`

## 1. 原始材料身份

| 侧 | 材料名 | SHA-256 | 大小 |
| --- | --- | --- | --- |
| A | `lineage-case-a.hive` | `8c07023d99090b354194b319264762a3107e2e5d0614f03368de64e8ca5db11e` | 8192 |
| B | `lineage-case-b.hive` | `5a6cf4af5b923ca89a7c0be7dc1379ae9ad4e0b1d891ae7d2be5c5e50e6fde8a` | 8192 |

原材料身份相同：**否**（bytes-changed）

## 2. 解码规则配置

| 侧 | 包 | 规则版本 | 配置 SHA-256 |
| --- | --- | --- | --- |
| A | `approved-registry-decoding` | `2026.12.01-v2-current` | `467d368cabb78cc8e4621ce40b9850342cfa1e5ce138b444341b26141567a6ef` |
| B | `approved-registry-decoding` | `2026.12.01-v2-current` | `467d368cabb78cc8e4621ce40b9850342cfa1e5ce138b444341b26141567a6ef` |

整包配置相同：**是**

## 3. 允许查看的派生结果与条目分类

| 键路径 / 值名 | A 状态 → B 状态 | A 可见派生值 | B 可见派生值 | 分类 |
| --- | --- | --- | --- | --- |
| `TimeZoneInformation\StandardName` | decoded → decoded | `"@tzres.dll,-322"` | `"@tzres.dll,-322"` | `unchanged` |
| `TimeZoneInformation\TimeZoneKeyName` | decoded → decoded | `"W. Europe Standard Time"` | `"E. Europe Standard Time"` | `evidence_change` |

- `TimeZoneInformation\StandardName` → **unchanged**：整份原材料身份不同，但该值字节未变（变更位于材料其他位置）；该值适用的解码规则相同
- `TimeZoneInformation\TimeZoneKeyName` → **evidence_change**：该值的原始字节摘要不同（确切证据发生变化）；该值适用的解码规则相同

分类汇总：`{"evidence_change": 1, "unchanged": 1}`

## 4. 旧规则复查与缺失规则边界

- `report-a-v1-legacy.json` 用登记的 v1 包回放：状态 `replayed`，与历史报告一致：`True`；TimeZoneKeyName 在旧规则下仍为 `unrecognized_type`。
- `report-archived-v0-missing.json` 钉住本地未登记的 2024.11.01-v0-archived：回放状态 `rules-missing`，未用 v2 重新解释（recomputed=False），历史记录仍可读。

## 5. 验收事实

```json
{
  "diff_classification": {
    "evidence_change_timezone_entry": "evidence_change",
    "evidence_pair_summary": {
      "evidence_change": 1,
      "unchanged": 1
    },
    "rule_change_timezone_entry": "rule_change",
    "rule_pair_summary": {
      "rule_change": 1,
      "unchanged": 1
    },
    "standard_name_in_rule_pair": "unchanged"
  },
  "field_visibility": {
    "compliance_hides_raw_bytes": true,
    "compliance_hides_source_path": true,
    "compliance_shows_decoded": true,
    "forensic_keeps_raw_bytes": true,
    "forensic_raw_matches_old_api": true
  },
  "legacy_data_api": {
    "case_a_raw_sha256": "31b5e86d3e543e6bab5c24c7b5c1a256790694d16af28beaf4531a10f6ccaaa7",
    "case_a_timezone_type": "RegSZ",
    "case_a_timezone_value": "W. Europe Standard Time",
    "case_b_timezone_type": "RegSZ",
    "case_b_timezone_value": "E. Europe Standard Time"
  },
  "registered_versions": [
    "2025.06.01-v1-legacy",
    "2026.12.01-v2-current"
  ],
  "replay_boundaries": {
    "archived_v0_available_versions": [
      "2025.06.01-v1-legacy",
      "2026.12.01-v2-current"
    ],
    "archived_v0_recomputed": false,
    "archived_v0_replay_status": "rules-missing",
    "archived_v0_stored_timezone_status": "unrecognized_type",
    "legacy_v1_matches_historical": true,
    "legacy_v1_replay_status": "replayed",
    "legacy_v1_timezone_still_unrecognized": "unrecognized_type"
  },
  "same_value_case_a": {
    "observed_type_code": 1,
    "observed_type_name": "RegSZ",
    "v1_decoded_value": null,
    "v1_reason": "rule pack 2025.06.01-v1-legacy registers no approved interpretation for TimeZoneInformation\\TimeZoneKeyName; observed type RegSZ (0x1) is therefore an unrecognized type under this configuration",
    "v1_status": "unrecognized_type",
    "v2_decoded_value": "W. Europe Standard Time",
    "v2_rule_id": "v2-timezone-key-name-interpretation",
    "v2_status": "decoded"
  },
  "second_material_case_b": {
    "material_a_sha256": "8c07023d99090b354194b319264762a3107e2e5d0614f03368de64e8ca5db11e",
    "material_b_sha256": "5a6cf4af5b923ca89a7c0be7dc1379ae9ad4e0b1d891ae7d2be5c5e50e6fde8a",
    "materials_distinct": true,
    "same_size": true,
    "v2_decoded_value_b": "E. Europe Standard Time"
  },
  "two_registered_configs": true
}
```
