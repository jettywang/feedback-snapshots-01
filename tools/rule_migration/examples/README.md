# 示例数据说明

## 两代规则

- `rules/v1/`（generation `2026.10`）：维护 `pypi`、`npm`、`maven` 三个类型，无 `swid`。
- `rules/v2/`（generation `2026.11`）：
  - 新增 `swid` 类型（一次新增类型）。
  - `pypi` 增加名称正则 `[a-z0-9]+(-[a-z0-9]+)*`（一次已有坐标规则收紧）。
  - `npm` 放宽名称大小写规则；`maven` 调整严格模式限定符集合。

## 台账坐标与预期分类（严格模式）

| 编号 | purl 摘要 | v1 → v2 | 分类 | 审查 |
| --- | --- | --- | --- | --- |
| COORD-0001 | `pkg:pypi/ruamel.yaml@0.18` | valid → name-pattern 错误 | regressed | pending |
| COORD-0002 | `pkg:pypi/zope.interface@6.1` | valid → name-pattern 错误 | regressed | pending |
| COORD-0003 | `pkg:npm/UpperCasePkg@1.0` | name-case 告警 → valid | improved | confirmed |
| COORD-0004 | `pkg:maven/...?classifier=...&vcs_url=...` | info → 不同内容的 info | changed | pending |
| COORD-0005 | `pkg:swid/...?tag_id=...` | unknown-type → valid | incomparable (`unknown-type`) | pending |
| COORD-0006 | `pkg:pypi/typing_extensions@4.12` | valid → name-pattern 错误 | regressed | pending |
| COORD-0007 | `pkg:maven/org.apache.commons/lang3@3.14` | valid → valid | unchanged | confirmed |

台账中的 `approved_finding` 是每条坐标在历史规则下的**原始批准依据**，迁移过程只读不改；
新结果只写入迁移回执的 `new_outcome`，两者分别保存。
