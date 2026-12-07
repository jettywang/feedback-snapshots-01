# 历史调查命名区域证据迁移回查报告

本报告依据旧工作簿内 NAME 记录的原始定义，配合迁移台账中的已知查看位置
（`check_positions.json`）逐项重建证据所在单元格。绝对引用沿用普通绝对范围读取；相对引用仅在存在定位条件（台账锚点或 WINDOW2 活动单元格）时解析，并在缺少条件时如实记录不确定性、转人工复核。

## survey_anchor_alpha.xls

| 名称 | 类型 | 结论 | 锚点条件 | 真实位置 | 证据值 | 来源/不确定性 |
| --- | --- | --- | --- | --- | --- | --- |
| A1Z10 | relative | 相对引用-已带条件定位 | WINDOW2 活动单元格 / A1 | Sheet3!A1:N1 | Sheet3!B1=Jan；Sheet3!C1=Feb；Sheet3!D1=Mar；Sheet3!E1=Apr；Sheet3!F1=May；Sheet3!G1=Jun；Sheet3!H1=Jul；Sheet3!I1=Aug；Sheet3!J1=Sep；Sheet3!K1=Oct；Sheet3!L1=Nov；Sheet3!M1=Dec；Sheet3!N1=Year Tot | 范围按实际表尺寸裁剪；NAME 原始定义 + WINDOW2 活动单元格锚点 |
| addnumstr | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| all_local_ranges | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| Apostrophe | absolute | 绝对引用-直接读取 | — | Seamus O'Reilly!A1 | Seamus O'Reilly!A1=42.0 | 范围按实际表尺寸裁剪；绝对引用，直接取自 NAME 记录 |
| ASCII_String | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| BottomLine | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| EmptyString | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| Expenses | absolute | 绝对引用-直接读取 | — | Sheet3!B3:N3 | — | 绝对引用，直接取自 NAME 记录 |
| Faux | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| Intersection | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| List | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| LocalRange | absolute | 绝对引用-直接读取 | — | Sheet1!A1 | — | 绝对引用，直接取自 NAME 记录 |
| localRange | absolute | 绝对引用-直接读取 | — | Sheet2!A1:A1 | — | 范围按实际表尺寸裁剪；绝对引用，直接取自 NAME 记录 |
| Localrange | absolute | 绝对引用-直接读取 | — | Sheet3!C3 | — | 绝对引用，直接取自 NAME 记录 |
| Moscow | absolute | 绝对引用-直接读取 | — | Sheet1:Sheet3!A1:A10 | — | 范围按实际表尺寸裁剪；绝对引用，直接取自 NAME 记录 |
| NegInt | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| numCatNum | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| numcatnum2 | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| PosFloat | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| PosInt | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| Print_Area | absolute | 绝对引用-直接读取 | — | Sheet3!A1:N4 | Sheet3!B1=Jan；Sheet3!C1=Feb；Sheet3!D1=Mar；Sheet3!E1=Apr；Sheet3!F1=May；Sheet3!G1=Jun；Sheet3!H1=Jul；Sheet3!I1=Aug；Sheet3!J1=Sep；Sheet3!K1=Oct；Sheet3!L1=Nov；Sheet3!M1=Dec；Sheet3!N1=Year Tot；Sheet3!A2=Sales；Sheet3!A3=Expenses；Sheet3!A4=Profit；Sheet3!M4=4321.0；Sheet3!N4=9876.0 | 绝对引用，直接取自 NAME 记录 |
| Print_Titles | relative | 相对引用-已带条件定位 | WINDOW2 活动单元格 / A1 | Sheet3!A1:A1；Sheet3!A1:N1 | Sheet3!B1=Jan；Sheet3!C1=Feb；Sheet3!D1=Mar；Sheet3!E1=Apr；Sheet3!F1=May；Sheet3!G1=Jun；Sheet3!H1=Jul；Sheet3!I1=Aug；Sheet3!J1=Sep；Sheet3!K1=Oct；Sheet3!L1=Nov；Sheet3!M1=Dec；Sheet3!N1=Year Tot | NAME 原始定义 + WINDOW2 活动单元格锚点；范围按实际表尺寸裁剪 |
| Profit | absolute | 绝对引用-直接读取 | — | Sheet3!B4:N4 | Sheet3!M4=4321.0；Sheet3!N4=9876.0 | 绝对引用，直接取自 NAME 记录 |
| rectangle1 | absolute | 绝对引用-直接读取 | — | Sheet3!A9:D10 | Sheet3!A9=1.0；Sheet3!B9=2.0；Sheet3!C9=4.0；Sheet3!D9=8.0；Sheet3!A10=16.0；Sheet3!B10=32.0；Sheet3!C10=64.0；Sheet3!D10=128.0 | 绝对引用，直接取自 NAME 记录 |
| rectangle2 | absolute | 绝对引用-直接读取 | — | Sheet3!C10:F11 | Sheet3!C10=64.0；Sheet3!D10=128.0；Sheet3!E10=256.0；Sheet3!F10=512.0；Sheet3!C11=1024.0；Sheet3!D11=2048.0；Sheet3!E11=4096.0；Sheet3!F11=8192.0 | 绝对引用，直接取自 NAME 记录 |
| RelativeNeg | relative | 相对引用-已带条件定位 | WINDOW2 活动单元格 / A1 | Sheet1!A1:A1 | — | 范围按实际表尺寸裁剪；NAME 原始定义 + WINDOW2 活动单元格锚点 |
| RelativePos | relative | 相对引用-已带条件定位 | 迁移台账 / K11 | Sheet1!A11 | — | NAME 原始定义 + 迁移台账锚点 |
| Sales | absolute | 绝对引用-直接读取 | — | Sheet3!B2:N2 | — | 绝对引用，直接取自 NAME 记录 |
| twofivesix | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| UnicodeString | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| Union | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| vrai | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| Year_Tot | absolute | 绝对引用-直接读取 | — | Sheet3!N2:N4 | Sheet3!N4=9876.0 | 绝对引用，直接取自 NAME 记录 |
| Москва | absolute | 绝对引用-直接读取 | — | Sheet1:Sheet3!A1:A10 | — | 范围按实际表尺寸裁剪；绝对引用，直接取自 NAME 记录 |

## survey_anchor_bravo.xls

| 名称 | 类型 | 结论 | 锚点条件 | 真实位置 | 证据值 | 来源/不确定性 |
| --- | --- | --- | --- | --- | --- | --- |
| A1Z10 | relative | 相对引用-已带条件定位 | 迁移台账 / A27 | Sheet3!A9:H11 | Sheet3!A9=1.0；Sheet3!B9=2.0；Sheet3!C9=4.0；Sheet3!D9=8.0；Sheet3!A10=16.0；Sheet3!B10=32.0；Sheet3!C10=64.0；Sheet3!D10=128.0；Sheet3!E10=256.0；Sheet3!F10=512.0；Sheet3!C11=1024.0；Sheet3!D11=2048.0；Sheet3!E11=4096.0；Sheet3!F11=8192.0 | NAME 原始定义 + 迁移台账锚点 |
| addnumstr | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| all_local_ranges | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| Apostrophe | absolute | 绝对引用-直接读取 | — | Seamus O'Reilly!A1 | Seamus O'Reilly!A1=42.0 | 范围按实际表尺寸裁剪；绝对引用，直接取自 NAME 记录 |
| ASCII_String | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| BottomLine | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| EmptyString | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| Expenses | absolute | 绝对引用-直接读取 | — | Sheet3!B3:N3 | — | 绝对引用，直接取自 NAME 记录 |
| Faux | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| Intersection | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| List | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| LocalRange | absolute | 绝对引用-直接读取 | — | Sheet1!A1 | — | 绝对引用，直接取自 NAME 记录 |
| localRange | absolute | 绝对引用-直接读取 | — | Sheet2!A1:A1 | — | 范围按实际表尺寸裁剪；绝对引用，直接取自 NAME 记录 |
| Localrange | absolute | 绝对引用-直接读取 | — | Sheet3!C3 | — | 绝对引用，直接取自 NAME 记录 |
| Moscow | absolute | 绝对引用-直接读取 | — | Sheet1:Sheet3!A1:A10 | — | 范围按实际表尺寸裁剪；绝对引用，直接取自 NAME 记录 |
| NegInt | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| numCatNum | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| numcatnum2 | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| PosFloat | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| PosInt | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| Print_Area | absolute | 绝对引用-直接读取 | — | Sheet3!A1:N4 | Sheet3!B1=Jan；Sheet3!C1=Feb；Sheet3!D1=Mar；Sheet3!E1=Apr；Sheet3!F1=May；Sheet3!G1=Jun；Sheet3!H1=Jul；Sheet3!I1=Aug；Sheet3!J1=Sep；Sheet3!K1=Oct；Sheet3!L1=Nov；Sheet3!M1=Dec；Sheet3!N1=Year Tot；Sheet3!A2=Sales；Sheet3!A3=Expenses；Sheet3!A4=Profit；Sheet3!M4=4321.0；Sheet3!N4=9876.0 | 绝对引用，直接取自 NAME 记录 |
| Print_Titles | relative | 相对引用-已带条件定位 | WINDOW2 活动单元格 / A1 | Sheet3!A1:A1；Sheet3!A1:N1 | Sheet3!B1=Jan；Sheet3!C1=Feb；Sheet3!D1=Mar；Sheet3!E1=Apr；Sheet3!F1=May；Sheet3!G1=Jun；Sheet3!H1=Jul；Sheet3!I1=Aug；Sheet3!J1=Sep；Sheet3!K1=Oct；Sheet3!L1=Nov；Sheet3!M1=Dec；Sheet3!N1=Year Tot | NAME 原始定义 + WINDOW2 活动单元格锚点；范围按实际表尺寸裁剪 |
| Profit | absolute | 绝对引用-直接读取 | — | Sheet3!B4:N4 | Sheet3!M4=4321.0；Sheet3!N4=9876.0 | 绝对引用，直接取自 NAME 记录 |
| rectangle1 | absolute | 绝对引用-直接读取 | — | Sheet3!A9:D10 | Sheet3!A9=1.0；Sheet3!B9=2.0；Sheet3!C9=4.0；Sheet3!D9=8.0；Sheet3!A10=16.0；Sheet3!B10=32.0；Sheet3!C10=64.0；Sheet3!D10=128.0 | 绝对引用，直接取自 NAME 记录 |
| rectangle2 | absolute | 绝对引用-直接读取 | — | Sheet3!C10:F11 | Sheet3!C10=64.0；Sheet3!D10=128.0；Sheet3!E10=256.0；Sheet3!F10=512.0；Sheet3!C11=1024.0；Sheet3!D11=2048.0；Sheet3!E11=4096.0；Sheet3!F11=8192.0 | 绝对引用，直接取自 NAME 记录 |
| RelativeNeg | relative | 相对引用-已带条件定位 | WINDOW2 活动单元格 / A1 | Sheet1!A1:A1 | — | 范围按实际表尺寸裁剪；NAME 原始定义 + WINDOW2 活动单元格锚点 |
| RelativePos | relative | 相对引用-已带条件定位 | WINDOW2 活动单元格 / A1 | Sheet1!A1:A10 | — | 范围按实际表尺寸裁剪；NAME 原始定义 + WINDOW2 活动单元格锚点 |
| Sales | absolute | 绝对引用-直接读取 | — | Sheet3!B2:N2 | — | 绝对引用，直接取自 NAME 记录 |
| twofivesix | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| UnicodeString | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| Union | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| vrai | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| Year_Tot | absolute | 绝对引用-直接读取 | — | Sheet3!N2:N4 | Sheet3!N4=9876.0 | 绝对引用，直接取自 NAME 记录 |
| Москва | absolute | 绝对引用-直接读取 | — | Sheet1:Sheet3!A1:A10 | — | 范围按实际表尺寸裁剪；绝对引用，直接取自 NAME 记录 |

## survey_no_anchor.xls

| 名称 | 类型 | 结论 | 锚点条件 | 真实位置 | 证据值 | 来源/不确定性 |
| --- | --- | --- | --- | --- | --- | --- |
| A1Z10 | relative | 无法确认-转人工复核 | — | （未定位） | — | 相对引用，缺锚点未定位；相对引用缺少台账查看位置且无可用 WINDOW2 锚点，定义时光标位置未知 |
| addnumstr | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| all_local_ranges | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| Apostrophe | absolute | 绝对引用-直接读取 | — | Seamus O'Reilly!A1 | Seamus O'Reilly!A1=42.0 | 范围按实际表尺寸裁剪；绝对引用，直接取自 NAME 记录 |
| ASCII_String | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| BottomLine | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| EmptyString | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| Expenses | absolute | 绝对引用-直接读取 | — | Sheet3!B3:N3 | — | 绝对引用，直接取自 NAME 记录 |
| Faux | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| Intersection | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| List | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| LocalRange | absolute | 绝对引用-直接读取 | — | Sheet1!A1 | — | 绝对引用，直接取自 NAME 记录 |
| localRange | absolute | 绝对引用-直接读取 | — | Sheet2!A1:A1 | — | 范围按实际表尺寸裁剪；绝对引用，直接取自 NAME 记录 |
| Localrange | absolute | 绝对引用-直接读取 | — | Sheet3!C3 | — | 绝对引用，直接取自 NAME 记录 |
| Moscow | absolute | 绝对引用-直接读取 | — | Sheet1:Sheet3!A1:A10 | — | 范围按实际表尺寸裁剪；绝对引用，直接取自 NAME 记录 |
| NegInt | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| numCatNum | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| numcatnum2 | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| PosFloat | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| PosInt | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| Print_Area | absolute | 绝对引用-直接读取 | — | Sheet3!A1:N4 | Sheet3!B1=Jan；Sheet3!C1=Feb；Sheet3!D1=Mar；Sheet3!E1=Apr；Sheet3!F1=May；Sheet3!G1=Jun；Sheet3!H1=Jul；Sheet3!I1=Aug；Sheet3!J1=Sep；Sheet3!K1=Oct；Sheet3!L1=Nov；Sheet3!M1=Dec；Sheet3!N1=Year Tot；Sheet3!A2=Sales；Sheet3!A3=Expenses；Sheet3!A4=Profit；Sheet3!M4=4321.0；Sheet3!N4=9876.0 | 绝对引用，直接取自 NAME 记录 |
| Print_Titles | relative | 无法确认-转人工复核 | — | （未定位）；（未定位） | — | 相对引用，缺锚点未定位；相对引用缺少台账查看位置且无可用 WINDOW2 锚点，定义时光标位置未知 |
| Profit | absolute | 绝对引用-直接读取 | — | Sheet3!B4:N4 | Sheet3!M4=4321.0；Sheet3!N4=9876.0 | 绝对引用，直接取自 NAME 记录 |
| rectangle1 | absolute | 绝对引用-直接读取 | — | Sheet3!A9:D10 | Sheet3!A9=1.0；Sheet3!B9=2.0；Sheet3!C9=4.0；Sheet3!D9=8.0；Sheet3!A10=16.0；Sheet3!B10=32.0；Sheet3!C10=64.0；Sheet3!D10=128.0 | 绝对引用，直接取自 NAME 记录 |
| rectangle2 | absolute | 绝对引用-直接读取 | — | Sheet3!C10:F11 | Sheet3!C10=64.0；Sheet3!D10=128.0；Sheet3!E10=256.0；Sheet3!F10=512.0；Sheet3!C11=1024.0；Sheet3!D11=2048.0；Sheet3!E11=4096.0；Sheet3!F11=8192.0 | 绝对引用，直接取自 NAME 记录 |
| RelativeNeg | relative | 无法确认-转人工复核 | — | （未定位） | — | 相对引用，缺锚点未定位；相对引用缺少台账查看位置且无可用 WINDOW2 锚点，定义时光标位置未知 |
| RelativePos | relative | 无法确认-转人工复核 | — | （未定位） | — | 相对引用，缺锚点未定位；相对引用缺少台账查看位置且无可用 WINDOW2 锚点，定义时光标位置未知 |
| Sales | absolute | 绝对引用-直接读取 | — | Sheet3!B2:N2 | — | 绝对引用，直接取自 NAME 记录 |
| twofivesix | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| UnicodeString | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| Union | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| vrai | — | 非单元格引用 | — |  | — | Name does not evaluate to a cell reference |
| Year_Tot | absolute | 绝对引用-直接读取 | — | Sheet3!N2:N4 | Sheet3!N4=9876.0 | 绝对引用，直接取自 NAME 记录 |
| Москва | absolute | 绝对引用-直接读取 | — | Sheet1:Sheet3!A1:A10 | — | 范围按实际表尺寸裁剪；绝对引用，直接取自 NAME 记录 |

## 人工复核队列（4 条）

- `survey_no_anchor.xls`（A1Z10）：相对引用缺少台账查看位置且无可用 WINDOW2 锚点，定义时光标位置未知
- `survey_no_anchor.xls`（Print_Titles）：相对引用缺少台账查看位置且无可用 WINDOW2 锚点，定义时光标位置未知
- `survey_no_anchor.xls`（RelativeNeg）：相对引用缺少台账查看位置且无可用 WINDOW2 锚点，定义时光标位置未知
- `survey_no_anchor.xls`（RelativePos）：相对引用缺少台账查看位置且无可用 WINDOW2 锚点，定义时光标位置未知
