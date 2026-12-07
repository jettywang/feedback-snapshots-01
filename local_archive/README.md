# 本地旧账档（legacy ledger archive）

本目录存放用于“外发共享摘录”流程的本地旧 `.xls`（BIFF8）夹具，**不外发**。

## 文件

- `ledger_source.csv` — 人工维护的来源数据，列名带 `_internal` 后缀，仅财务内部使用。
- `ledger_old.xls` — 由 `scripts/build_local_ledger_fixture.py` 确定性生成的旧版 Excel 档，已签入仓库供测试与演示。

重新生成（需要本机 LibreOffice headless 的 `soffice`）：

```sh
.venv/bin/python scripts/build_local_ledger_fixture.py
```

## 列布局（内部列名，禁止外发）

| 列 | 内部表头 | 含义 |
| -- | -------- | ---- |
| A | `acct_code_internal` | 科目代码 |
| B | `acct_name_internal` | 科目名称 |
| C | `plain_amount_internal` | 普通填入的金额（NUMBER 记录） |
| D | `formula_amount_internal` | 公式金额，缓存值与 C 列显示一致（FORMULA 记录） |
| E | `plain_note_internal` | 普通填入的文本（LABELSST 记录） |
| F | `formula_note_internal` | 公式文本，缓存值与 E 列显示一致（FORMULA + STRING 记录） |
| G | `plain_booked_internal` | 普通填入的记账标志（NUMBER 记录） |
| H | `formula_booked_internal` | 公式标志，缓存值与 G 列显示一致（FORMULA 记录） |

D/F/H 列的公式是对同行 C/E/G 列的单元格引用（BIFF8 `PtgRef3d`），
因此普通格与公式格在 xlrd 公共 API 下值与类型完全相同，例如 C2 与 D2 都是数值 `7.0`。

## xlrd 能看到什么

- **公共 API 路径**（`sheet.cell/cell_type/cell_value`）：只能取得已保存的值与单元格类型，
  无法区分普通填入格与带缓存值的公式格，也读不到公式表达式文本。
- **原始 BIFF 记录路径**（`xlrd.ledger_sharing.scan_cell_origins`）：直接扫描
  `FORMULA`/`NUMBER`/`LABELSST` 等记录，可证明单元格的产生方式，并得到公式令牌字节长度，
  但同样无法还原公式字符串、引用输入或重算结果。

## 外发产物

由 `scripts/share_ledger_excerpt.py` 生成：

- `shared_excerpt.csv` — 仅含获准数据值与中性类型标签，不含内部列名、公式信息、诊断或来源字段。
- `internal_audit.json` — 财务内审记录，标出每个单元格可证明的产生方式及当前接口无法证明的事项（仅内部）。
- `verification.json` — 对外文件的纯净度校验与文本/数值公式格的缓存值核对结果。
