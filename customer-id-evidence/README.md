# 旧表客户编号迁移：前导零文字 vs 数值格式显示 —— 来源证据包

本目录是一个可复现的取证/对照实验，回答迁移旧 XLS 时的核心问题：

- 客户编号 `00123` 到底是**本来就带前导零的文字**（xlrd `CTYPE_TEXT`，原值即 `'00123'`），
  还是一个**数值 `123` 靠本工作簿自己的数字格式 `00000` 才显示成 `00123`**（xlrd `CTYPE_NUMBER`，
  原值 `123.0`，经 `单元格 XF → XF.format_key → 本簿 FORMAT 记录` 链解释）。
- 格式索引是**工作簿内**索引：同一个索引 `164` 在两份文件里可以是不同的补零定义
  （A 簿 `00000` 五位补零；B 簿 `000000` 六位补零），绝不能跨文件按索引或按显示字符串合并来源。
- 数字格式只有在**该工作簿内找到实际 FORMAT 定义**、且渲染器能解释用于编号的占位部分时，
  才给出可重算显示值；否则保留证据缺口。

## 一键复现

```bash
bash customer-id-evidence/run_all.sh
```

流水线依次：生成两份 XLS → 对 A 簿 `A3` 做单格格式突变（1 字节补丁）→ 渲染门禁自测与
BIFF 记录审计 → xlrd 有/无格式双模式取证并生成对照 → 51 项断言 + LibreOffice 渲染比对 +
xlrd 1.2.0 次要读取器交叉验证。需要的 Python 解释器是仓库自带 `.venv/bin/python`
（xlrd 2.0.2 以 editable 方式指向本仓库 `xlrd/`）；脚本只用标准库 + xlrd。
LibreOffice 使用本机已有的捆绑 headless 版本（`soffice` 在 PATH 中）。

> 环境备注：沙箱内 PyPI 不可达、无 `xlwt`，因此夹具由 `src/biff8_cfb.py` 这个
> 零依赖的 BIFF8/CFB2 写入器直接生成“正常 XLS”。文件有效性经过三重独立验证：
> 工作区 xlrd 2.0.2（双模式）、miniconda xlrd 1.2.0、LibreOffice 26.8（可打开、
> 可另存 xlsx 且完整保留格式、CSV 渲染与本包重算显示 24/24 一致）。

## 夹具设计

工作表均为 `客户编号台账`，A 列是客户编号、B 列是来源角色说明。

`fixtures/customer_ids_a.xls`（工作簿 A；格式表为本簿自有）：

| 格式键 | 本簿格式定义 | 用途 |
| --- | --- | --- |
| `164 (0x00A4)` | `00000` | 五位补零 |
| `165 (0x00A5)` | `"CUST-"00000` | 常量前缀 `CUST-` + 五位补零 |
| `49` | `@`（xlrd 内置文本格式） | 文字编号格 |

A 列关键格（Excel 坐标）：

| 坐标 | xlrd 类型 | 原值 | 采用格式 | 可确认显示 |
| --- | --- | --- | --- | --- |
| `A2` | TEXT | `'00123'` | `@` | `00123`（文字本身） |
| `A3` | NUMBER | `123.0` | 键164 `00000` | `00123`（重算；**突变目标**） |
| `A4` | NUMBER | `456.0` | 键164 `00000` | `00456` |
| `A5` | NUMBER | `123.0` | 键165 `"CUST-"00000` | `CUST-00123` |
| `A6` | TEXT | `'CUST-00123'` | `@` | `CUST-00123`（文字本身） |
| `A7` | TEXT | `'00042'` | `@` | `00042` |
| `A8` | NUMBER | `42.0` | 键164 `00000` | `00042` |

`fixtures/customer_ids_b.xls`（工作簿 B）：**同一格式键 `164` 定义为 `000000`**
（六位补零），键 `165` 定义为 `"B-"000000`。B 列关键碰撞：`A2` 文字 `'000123'`
与 `A3` 数值 `123`+`000000` 都显示 `000123`；`A4` 文字 `'00123'` 又与 A 簿的
`00123` 显示跨文件相同。

`fixtures/customer_ids_a_mutated_one_format.xls`：A 的突变副本，**只把 `A3`
NUMBER 记录里的 ixfe 字段从 XF 索引 `3`（键164 `00000`）改写为 `4`（键165
`"CUST-"00000`）**。两文件逐字节比较仅 1 个字节不同（文件偏移见
`evidence/mutation_audit.json`），FORMAT/XF 表与所有单元格原值、类型均不变；
A3 显示由 `00123` 变为 `CUST-00123`，并与同簿 `A5`（数值+前缀格式）、`A6`
（文字前缀）形成三来源同显示组。

## 双模式读取与证据缺口

- 有格式：`xlrd.open_workbook(path, formatting_info=True)`，
  `sheet.cell(r,c).xf_index` → `book.xf_list[xf].format_key` →
  `book.format_map[key].format_str`（且 `biff_audit` 能在原始 FORMAT 记录中找到
  实际定义）。
- 无格式：`formatting_info=False`。在本环境 xlrd 2.0.2 上实测：公开 `Cell.xf_index`
  一律为 `None`、`Sheet._cell_xf_indexes` 为空；原始 ctype/value 与有格式读取完全一致。
  因此 11 个数值编号格在“无格式读取”视角下的补零显示一律保留为
  `EVIDENCE_GAP_no_cell_to_format_link_in_formatting_info_False`
  （见 `evidence/comparison.md` 第 5 节），不允许用猜测或跨簿索引补全。
  （该 xlrd 版本在 False 模式下内部仍会解析全局 FORMAT/XF 表，这一现象已原样记入
  `evidence/xlrd_raw_snapshots.json` 的 `note`，但迁移对照不以该内部结构替代单元格链接。）
- 渲染门禁 `src/display_recompute.py` 只实现编号所需的占位符语法
  （`0`/`#` 位、双引号常量、`\x` 转义、普通字面量与 `-` 等锚点），
  7 个正向用例全部正确；遇到日期 token、`[Red]` 类括号指令、`0.0%`、小数/千分位
  等返回 `ok=False` 并给出原因（自测见 `evidence/formatter_selftest.json`）。

## 交付物清单

- `fixtures/customer_ids_a.xls`、`fixtures/customer_ids_b.xls`、
  `fixtures/customer_ids_a_mutated_one_format.xls` —— 三份正常 XLS。
- `evidence/comparison.md` —— 人读对照：跨簿格式索引映射、三文件 A 列逐格
  原值/类型/XF/本簿格式/可确认显示/依据、无格式缺口、逐文件同显示碰撞分组。
- `evidence/comparison.csv` —— 48 个单元格的机器可读全量对照
  （UTF-8 BOM，含 `file_sha256`、坐标、xlrd 类型与 `value_repr`、格式键/串/来源、
  显示状态、无格式模式列、`source_fingerprint`）。
- `evidence/evidence_report.json` —— 完整结构化报告（含碰撞分组与跨簿索引对照）。
- `evidence/xlrd_raw_snapshots.json` —— 每个文件两种模式的 xlrd 实际读取快照
  （format_map、xf_list、每格 ctype/value/xf_index、xlrd 版本与路径、日志）。
- `evidence/biff_audit_*.json` —— 用 xlrd CompDoc 解包后逐记录行走的原始 BIFF
  审计（BOF/FORMAT/XF/BOUNDSHEET/SST/DIMENSIONS/CELL/EOF 的偏移与解析值）。
- `evidence/mutation_audit.json` —— 突变定位、旧/新 XF 链、逐字节差异偏移与哈希。
- `evidence/lo_render_crosscheck.json` + `lo-render/*.csv` —— LibreOffice
  带“按显示导出”过滤参数渲染的 A 列与本包重算值的 24/24 比对。
- `verification/verification_report.json`、`verification/verification_summary.md`
  —— 51 项检查结果（0 硬性失败；唯一软警告是系统 `/usr/bin/python3` 未装 xlrd）。
- `src/` —— `biff8_cfb.py`（XLS 写入器）、`build_fixtures.py`（夹具场景）、
  `mutate_one_format.py`（单格突变）、`biff_audit.py`（记录审计）、
  `display_recompute.py`（显示重算与门禁）、`extract_evidence.py`（取证/报告）、
  `verify_all.py`（总验证）、`secondary_reader.py`（xlrd 1.2.0 旁证）。

## 迁移结论（给迁移程序的规则）

1. 一行客户编号的来源身份必须包含 `(源文件哈希, 工作表, 坐标)`；显示字符串只是派生属性，
   不能作为去重/合并键。本包验证：A 簿 `00123` 同时来自文字 `A2` 与数值格式格 `A3`，
   B 簿 `000123` 同时来自文字 `A2` 与数值格 `A3`；跨文件还有 `00123` 的三个不同来源。
2. 数值格的编号显示必须沿“单元格 XF 索引 → 该工作簿 `XF.format_key` → 该工作簿
   `FORMAT` 记录串”解析；`164` 在 A/B 两簿定义不同，跨簿复用索引语义会直接算错。
3. 文字格（xlrd `CTYPE_TEXT`）以存储字符串为准，即使它长得像补零编号或带前缀；
   数值格只有在格式定义真实存在且编号段可解释时才产出重算显示，否则挂起为人工证据缺口。
4. 格式变更实验证明：同一原值 `123.0`、同一类型 NUMBER，仅改一个格的 XF 引用，
   显示就从 `00123` 变为 `CUST-00123`（LibreOffice 同样如此）——迁移时应保留
   “值 + 类型 + 工作簿格式表 + 格格式引用”四层证据，而不是只保存可见编号。
