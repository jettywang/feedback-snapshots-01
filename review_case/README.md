# 可复跑的报告版本对照场景（FB-58580）

同一份 hive 在解释规则更新前后产生的报告存在差异。本目录用**本地两个已登记配置**和**两份原材料**把三类事实分开：

1. **规则变化（rule change）**：原材料字节完全相同，仅规则包版本不同，同一值从“未识别类型”变为“合法解读”。
2. **确切证据变化（evidence change）**：规则配置完全相同，原材料字节确有变更，派生值随之改变。
3. **规则缺失边界（missing rules）**：历史报告钉住的旧配置已不在本地登记处，回放返回 `rules-missing`，绝不拿当前规则猜回旧报告。

## 材料身份

| 材料 | 文件 | 来源 | SHA-256（见 `scenario-result.json`） |
| --- | --- | --- | --- |
| 材料 A（原始 hive） | `materials/lineage-case-a.hive` | `tests/reg_samples/issue22.hive` 的逐字节副本（MD5 `0f8f1276f2a4fafc03b2a31775898800`） | `8c07023d…ca5db11e` |
| 材料 B（内容确有变更） | `materials/lineage-case-b.hive` | 对 A 中 `TimeZoneKeyName` 的 UTF-16LE 数据做**等长**改写：`W. Europe Standard Time` → `E. Europe Standard Time`（均 23 字符，48 字节），结构与其余值不变 | `5a6cf4af…e6fde8a` |

`build_case_materials()`（`Registry/ReviewLineage.py`）幂等生成两份材料并校验种子 MD5 与唯一字节块；`review_case/run_scenario.py` 一键重建全部产物。

## 报告版本（`reports/`）

| 报告 | 材料 | 钉住的规则 | `TimeZoneKeyName` 结果 |
| --- | --- | --- | --- |
| `report-a-v1-legacy.json` | A | `2025.06.01-v1-legacy`（旧） | `unrecognized_type`（包内无该值解释规则） |
| `report-a-v2-current.json` | A | `2026.12.01-v2-current`（当前） | `decoded` = `W. Europe Standard Time` |
| `report-b-v2-current.json` | B | `2026.12.01-v2-current`（当前） | `decoded` = `E. Europe Standard Time` |
| `report-archived-v0-missing.json` | A | `2024.11.01-v0-archived`（本地未登记） | 历史记录为 `unrecognized_type`；回放 `rules-missing` |

每份报告都保存：`material`（label/name/sha256/size/hive 内部名/内部来源路径）、`rule_config`（坐标 + `config_sha256` + 完整规则包）、`scope.targets`、逐值 `entries`（观测类型码/类型名、`raw_sha256`、`raw_bytes_b64`、状态、命中规则与解码器、派生值）和 `summary`。`report_id` 由材料身份、规则坐标/哈希与审阅目标内容寻址，相同输入稳定不变。

## 对照产物（`comparison/`）

- `lineage-diff.md`：人读对照（原始材料身份表、规则版本表、允许查看的派生结果表、条目分类与缺失边界、验收事实）。
- `lineage-diff.json`：机器读 bundle，含三对报告对照与回放回执。
- `scenario-result.json`（本目录）：端到端验收事实回执。

关键分类（条目级）：

- A-v1 vs A-v2（同一材料 A）：`TimeZoneKeyName` → **`rule_change`**；`StandardName` 两侧适用同一规则、同一结果 → `unchanged`。
- A-v2 vs B-v2（同一 v2 规则）：`TimeZoneKeyName` → **`evidence_change`**（原始字节摘要不同）；`StandardName` 字节未变 → `unchanged`。
- A-v1 vs B-v2：`TimeZoneKeyName` → `rule_and_evidence_change`。

## 复跑命令

```sh
# 1) 运行完整场景并重建 review_case/ 全部产物（确定性时间戳与内容寻址 ID）
.venv/bin/python review_case/run_scenario.py
# 等价入口：
.venv/bin/python -m Registry.ReviewLineage demo

# 2) 列出本地已登记配置
.venv/bin/python -m Registry.ReviewLineage list-packs

# 3) 按旧规则复查历史报告（应 replayed / matches_historical=true，
#    且 TimeZoneKeyName 仍为 unrecognized_type）
.venv/bin/python -m Registry.ReviewLineage replay \
  --report review_case/reports/report-a-v1-legacy.json

# 4) 复查钉住缺失 v0 配置的归档报告（退出码 2，replay_status=rules-missing）
.venv/bin/python -m Registry.ReviewLineage replay \
  --report review_case/reports/report-archived-v0-missing.json

# 5) 任意两份报告的分类对照
.venv/bin/python -m Registry.ReviewLineage diff \
  --a review_case/reports/report-a-v1-legacy.json \
  --b review_case/reports/report-a-v2-current.json \
  --out "$TMPDIR/rule-diff.json" --md "$TMPDIR/rule-diff.md"

# 6) 自动化测试（含 18 项审阅血缘测试 + 既有 37 项基线测试）
.venv/bin/python -m pytest -q -o addopts= tests/
```

## 库 API 速览（`Registry.ReviewLineage`）

```python
from pathlib import Path
from Registry import ReviewLineage as rl

rules = rl.load_rule_registry("review_rules")
v1 = rules.get(rule_version="2025.06.01-v1-legacy")
v2 = rules.get(rule_version="2026.12.01-v2-current")
targets = [("TimeZoneInformation", "TimeZoneKeyName")]

report_old = rl.review_material("review_case/materials/lineage-case-a.hive", v1, targets)
report_new = rl.review_material("review_case/materials/lineage-case-a.hive", v2, targets)
report_b   = rl.review_material("review_case/materials/lineage-case-b.hive",  v2, targets)

rl.compare_reports(report_old, report_new)   # TimeZoneKeyName -> rule_change
rl.compare_reports(report_new, report_b)     # TimeZoneKeyName -> evidence_change

rl.view_report(report_new, "compliance")     # 隐藏 raw_bytes_b64 / source_path
rl.view_report(report_new, "forensic")       # 保留原始字节 Base64

rl.replay_report(rl.read_report("review_case/reports/report-a-v1-legacy.json"),
                 rules_dir="review_rules", repo_root=".")
# -> replay_status="replayed", matches_historical=True

rl.replay_report(rl.read_report("review_case/reports/report-archived-v0-missing.json"),
                 rules_dir="review_rules", repo_root=".")
# -> replay_status="rules-missing", recomputed=False
```

读取层始终是未改动的高层 data API：`Registry.Registry(path).root().value(name).value()` 取解码值、`.raw_data()` 取原始字节、`.value_type()` / `.value_type_str()` 取类型；审阅层只在其上增加版本化解释、可见性投影与血缘对照。
