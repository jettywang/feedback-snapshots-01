# 客户编号迁移取证对照（xlrd 实际读取）

- 生成时间(UTC): `2026-12-07T17:58:29.825256+00:00`
- 读取器: xlrd `2.0.2` @ `/Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/58649/workspace/xlrd/__init__.py`
- 证据原则: 格式索引是**工作簿内**索引；同一索引在不同文件中定义不同，来源身份按 `(文件 sha256, 工作表, 坐标, 类型, 原值, XF, 格式键, 格式串)` 指纹区分。

## 1. 同一格式索引、不同补零定义（跨工作簿格式表）

| 格式索引 | A 文件内定义 (`customer_ids_a.xls`) | B 文件内定义 (`customer_ids_b.xls`) | 定义不同 |
| --- | --- | --- | --- |
| `164` | `00000` | `000000` | 是 |
| `165` | `"CUST-"00000` | `"B-"000000` | 是 |

## 2. A 表（含文字编号 + 常量前缀数值格式）A 列逐格对照

| 坐标 | xlrd 类型 | 原值( repr ) | 格 XF | 本簿格式键 | 本簿格式定义 | 可确认显示 | 显示依据/缺口 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| A1 | TEXT | `'客户编号'` | 1 | 0 | `General` | `客户编号` | xlrd CTYPE_TEXT: the stored string itself is the display |
| A2 | TEXT | `'00123'` | 2 | 49 | `@` | `00123` | xlrd CTYPE_TEXT: the stored string itself is the display |
| A3 | NUMBER | `123.0` | 3 | 164 | `00000` | `00123` | recomputed from this workbook's FORMAT key 164 (workbook_FOR_biFF_record); renderer explained the identifier placeholder part |
| A4 | NUMBER | `456.0` | 3 | 164 | `00000` | `00456` | recomputed from this workbook's FORMAT key 164 (workbook_FOR_biFF_record); renderer explained the identifier placeholder part |
| A5 | NUMBER | `123.0` | 4 | 165 | `"CUST-"00000` | `CUST-00123` | recomputed from this workbook's FORMAT key 165 (workbook_FOR_biFF_record); renderer explained the identifier placeholder part |
| A6 | TEXT | `'CUST-00123'` | 2 | 49 | `@` | `CUST-00123` | xlrd CTYPE_TEXT: the stored string itself is the display |
| A7 | TEXT | `'00042'` | 2 | 49 | `@` | `00042` | xlrd CTYPE_TEXT: the stored string itself is the display |
| A8 | NUMBER | `42.0` | 3 | 164 | `00000` | `00042` | recomputed from this workbook's FORMAT key 164 (workbook_FOR_biFF_record); renderer explained the identifier placeholder part |

## 3. B 表 A 列逐格对照

| 坐标 | xlrd 类型 | 原值( repr ) | 格 XF | 本簿格式键 | 本簿格式定义 | 可确认显示 | 显示依据/缺口 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| A1 | TEXT | `'客户编号'` | 1 | 0 | `General` | `客户编号` | xlrd CTYPE_TEXT: the stored string itself is the display |
| A2 | TEXT | `'000123'` | 2 | 49 | `@` | `000123` | xlrd CTYPE_TEXT: the stored string itself is the display |
| A3 | NUMBER | `123.0` | 3 | 164 | `000000` | `000123` | recomputed from this workbook's FORMAT key 164 (workbook_FOR_biFF_record); renderer explained the identifier placeholder part |
| A4 | TEXT | `'00123'` | 2 | 49 | `@` | `00123` | xlrd CTYPE_TEXT: the stored string itself is the display |
| A5 | NUMBER | `42.0` | 3 | 164 | `000000` | `000042` | recomputed from this workbook's FORMAT key 164 (workbook_FOR_biFF_record); renderer explained the identifier placeholder part |
| A6 | TEXT | `'000042'` | 2 | 49 | `@` | `000042` | xlrd CTYPE_TEXT: the stored string itself is the display |
| A7 | NUMBER | `789.0` | 4 | 165 | `"B-"000000` | `B-000789` | recomputed from this workbook's FORMAT key 165 (workbook_FOR_biFF_record); renderer explained the identifier placeholder part |
| A8 | TEXT | `'B-000789'` | 2 | 49 | `@` | `B-000789` | xlrd CTYPE_TEXT: the stored string itself is the display |

## 4. 单格格式突变文件 A-mutated（仅 A3 的 ixfe 3→4）A 列

| 坐标 | xlrd 类型 | 原值( repr ) | 格 XF | 本簿格式键 | 本簿格式定义 | 可确认显示 |
| --- | --- | --- | --- | --- | --- | --- |
| A1 | TEXT | `'客户编号'` | 1 | 0 | `General` | `客户编号` |
| A2 | TEXT | `'00123'` | 2 | 49 | `@` | `00123` |
| A3 | NUMBER | `123.0` | 4 | 165 | `"CUST-"00000` | `CUST-00123` |
| A4 | NUMBER | `456.0` | 3 | 164 | `00000` | `00456` |
| A5 | NUMBER | `123.0` | 4 | 165 | `"CUST-"00000` | `CUST-00123` |
| A6 | TEXT | `'CUST-00123'` | 2 | 49 | `@` | `CUST-00123` |
| A7 | TEXT | `'00042'` | 2 | 49 | `@` | `00042` |
| A8 | NUMBER | `42.0` | 3 | 164 | `00000` | `00042` |

## 5. 无格式信息读取（formatting_info=False）保留的缺口

无格式读取下 `Sheet.cell(...).xf_index` 一律为 `None`，单元格到 XF/FORMAT 的链接不经公开 API 暴露；文字格仍可直接确认其存储字符串，数值格的补零显示在该读取模式下标记为 `EVIDENCE_GAP`，不得据此合并来源。共 11 个数值格落入该缺口：

| 文件 | 坐标 | 类型 | 原值 | 有格式读取的可确认显示 |
| --- | --- | --- | --- | --- |
| workbook_a | A3 | NUMBER | `123.0` | `00123` |
| workbook_a | A4 | NUMBER | `456.0` | `00456` |
| workbook_a | A5 | NUMBER | `123.0` | `CUST-00123` |
| workbook_a | A8 | NUMBER | `42.0` | `00042` |
| workbook_b | A3 | NUMBER | `123.0` | `000123` |
| workbook_b | A5 | NUMBER | `42.0` | `000042` |
| workbook_b | A7 | NUMBER | `789.0` | `B-000789` |
| workbook_a_mutated_one_format | A3 | NUMBER | `123.0` | `CUST-00123` |
| workbook_a_mutated_one_format | A4 | NUMBER | `456.0` | `00456` |
| workbook_a_mutated_one_format | A5 | NUMBER | `123.0` | `CUST-00123` |
| workbook_a_mutated_one_format | A8 | NUMBER | `42.0` | `00042` |

## 6. 逐文件同显示碰撞（相同显示不得合并为相同来源）

### workbook_a (`fixtures/customer_ids_a.xls`)

- 显示 `00042` 由 2 个不同来源记录产生（指纹数 2）：
    - workbook_a!A7 : TEXT 原值 `'00042'` ; XF=2 格式键=49 `@` ; 状态=confirmed_text_literal ; 指纹 `5bde1d57eaeb…`
    - workbook_a!A8 : NUMBER 原值 `42.0` ; XF=3 格式键=164 `00000` ; 状态=confirmed_recomputed_from_workbook_format ; 指纹 `ecd9a68a3f0a…`
- 显示 `00123` 由 2 个不同来源记录产生（指纹数 2）：
    - workbook_a!A2 : TEXT 原值 `'00123'` ; XF=2 格式键=49 `@` ; 状态=confirmed_text_literal ; 指纹 `a2a1768530eb…`
    - workbook_a!A3 : NUMBER 原值 `123.0` ; XF=3 格式键=164 `00000` ; 状态=confirmed_recomputed_from_workbook_format ; 指纹 `71a3606ad05e…`
- 显示 `CUST-00123` 由 2 个不同来源记录产生（指纹数 2）：
    - workbook_a!A5 : NUMBER 原值 `123.0` ; XF=4 格式键=165 `"CUST-"00000` ; 状态=confirmed_recomputed_from_workbook_format ; 指纹 `5d52015737f6…`
    - workbook_a!A6 : TEXT 原值 `'CUST-00123'` ; XF=2 格式键=49 `@` ; 状态=confirmed_text_literal ; 指纹 `814e0d7aecb7…`

### workbook_b (`fixtures/customer_ids_b.xls`)

- 显示 `000042` 由 2 个不同来源记录产生（指纹数 2）：
    - workbook_b!A5 : NUMBER 原值 `42.0` ; XF=3 格式键=164 `000000` ; 状态=confirmed_recomputed_from_workbook_format ; 指纹 `e9333912d807…`
    - workbook_b!A6 : TEXT 原值 `'000042'` ; XF=2 格式键=49 `@` ; 状态=confirmed_text_literal ; 指纹 `bd0bae4b7d40…`
- 显示 `000123` 由 2 个不同来源记录产生（指纹数 2）：
    - workbook_b!A2 : TEXT 原值 `'000123'` ; XF=2 格式键=49 `@` ; 状态=confirmed_text_literal ; 指纹 `175bcbe564df…`
    - workbook_b!A3 : NUMBER 原值 `123.0` ; XF=3 格式键=164 `000000` ; 状态=confirmed_recomputed_from_workbook_format ; 指纹 `b34a4e3277ca…`
- 显示 `B-000789` 由 2 个不同来源记录产生（指纹数 2）：
    - workbook_b!A7 : NUMBER 原值 `789.0` ; XF=4 格式键=165 `"B-"000000` ; 状态=confirmed_recomputed_from_workbook_format ; 指纹 `cce47e86c12d…`
    - workbook_b!A8 : TEXT 原值 `'B-000789'` ; XF=2 格式键=49 `@` ; 状态=confirmed_text_literal ; 指纹 `1fc71adb1e97…`

### workbook_a_mutated_one_format (`fixtures/customer_ids_a_mutated_one_format.xls`)

- 显示 `00042` 由 2 个不同来源记录产生（指纹数 2）：
    - workbook_a_mutated_one_format!A7 : TEXT 原值 `'00042'` ; XF=2 格式键=49 `@` ; 状态=confirmed_text_literal ; 指纹 `53d6a2e98623…`
    - workbook_a_mutated_one_format!A8 : NUMBER 原值 `42.0` ; XF=3 格式键=164 `00000` ; 状态=confirmed_recomputed_from_workbook_format ; 指纹 `9b1406e71606…`
- 显示 `CUST-00123` 由 3 个不同来源记录产生（指纹数 3）：
    - workbook_a_mutated_one_format!A3 : NUMBER 原值 `123.0` ; XF=4 格式键=165 `"CUST-"00000` ; 状态=confirmed_recomputed_from_workbook_format ; 指纹 `8d1b1e817adc…`
    - workbook_a_mutated_one_format!A5 : NUMBER 原值 `123.0` ; XF=4 格式键=165 `"CUST-"00000` ; 状态=confirmed_recomputed_from_workbook_format ; 指纹 `6b4862d79beb…`
    - workbook_a_mutated_one_format!A6 : TEXT 原值 `'CUST-00123'` ; XF=2 格式键=49 `@` ; 状态=confirmed_text_literal ; 指纹 `b748392c91d9…`

## 7. 渲染器门禁自测

- 可解释用例通过 7/7；拒绝用例 4 条（日期/括号指令/百分比等一律不给重算显示）。
