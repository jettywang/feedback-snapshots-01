# 普通符号简表（无位置要求）

- 生成 API：`license_expression.Licensing.license_symbols(expression, unique=True, decompose=True)`
- 说明：与库的普通符号清单行为一致：规范键、分解 WITH、去重、按首次出现排序；不含任何偏移/行号等位置字段。出现记录数来自取证级 occurrence 清单（不去重）。

| # | 规范符号键 | 类型 | 别名 | 出现记录数 | 所在分支 |
| --- | --- | --- | --- | --- | --- |
| 1 | `Apache-2.0` | license | `Apache-2.0-License`, `Apache2` | 2 | `main`, `release/2026-q4` |
| 2 | `Forensic-Demo-Exception` | license-exception | `FDE-1.0` | 2 | `main`, `release/2026-q4` |
| 3 | `MIT` | license | `MIT-LICENSE` | 1 | `main` |
| 4 | `BSD-3-Clause` | license | `BSD-3-Clause-License` | 1 | `main` |
