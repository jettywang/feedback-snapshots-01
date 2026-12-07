# 打印统计表外发范围核对（FB-20261208-WORK-58653）

同一个后台生成打印版统计表。外发只批准部分正文行；重复分页标题（Print Titles）
和页眉页脚由另外的配置生成。本目录用一个**短工作簿（内审版，沿用现有完整配置）**
和一份**缩小范围后的外发产物**做对照，并在生成后**重新读取实际 XLSX 包**核对
定义名、页眉页脚、表格数据与共享文本。

## 三类（实际为四条通道）独立批准

`scenario.py` 把后台报告建模为同一份材料，并为每类材料给出独立批准集合
（`ReleasePolicy`）：

- `body_row_ids`：正文行批准，例如外发只放行 `R01/R02/R04`，两条合成校验行
  `R03/R05`（含 `SYN-BODY-03-7C21`、`SYN-BODY-05-9D44`、`合成内部值 8848`、
  `内部成本合成值 999999`）不写入；
- `title_line_ids`：重复标题行批准。内审版 `repeat_rows(0, 1)` 生成
  `_xlnm.Print_Titles = 打印统计表!$1:$2`（主标题 + 含 `SYN-TITLE-MARKER-8F3A`
  的内部标题行）；外发只批准主标题 `T-MAIN`，生成 `打印统计表!$1:$1`；
- `header_fragment_ids` / `footer_fragment_ids`：页眉、页脚片段分别批准。
  内审页眉右侧含 `SYN-HEADER-3C91`、页脚右侧含 `SYN-FOOTER-77B2` 与内部邮箱；
  外发只合成获准的左/中片段。

关键原则：**外发工作簿是用同一渲染路径按批准策略从头生成的**，未批准材料根本不
传给 XlsxWriter，因此不会以任何形式（单元格、`sharedStrings.xml`、
`headerFooter`、定义名、文档属性）进入外发包；而不是先写全量再隐藏或删行
（那样内部值仍会留在 XML/共享字符串里）。范围调整只改外发策略
（如 `EXTERNAL_STRICT_POLICY`），内审版始终用 `INTERNAL_AUDIT_POLICY`
渲染，保持现有配置不变。

## 目录与产物

- `scenario.py`：后台报告数据、合成内部标记、三套批准策略、布局预期与页眉页脚合成。
- `builder.py`：基于仓库内 XlsxWriter（可编辑安装）渲染两个工作簿。
- `package_reader.py`：仅用标准库 `zipfile` + `xml.etree` 重新读取真实包：
  `workbook.xml` 定义名与工作表关系、工作表 `headerFooter` 与单元格网格、
  `sharedStrings.xml`，并保留每个 ZIP 部件的解码文本用于整包扫描。
- `verify.py`：28 项核对 + 报告渲染/落盘，`main()` 返回非零表示未通过。
- `test_release_scope.py`：pytest 回归（含交付产物自身的核对、严格缩范围测试）。
- `artifacts/print_stats_full_internal_audit.xlsx`：**短工作簿 / 内审版**
  （8 行区域 A1:G8，含全部内部合成材料）。
- `artifacts/print_stats_external_narrowed.xlsx`：**缩小范围后的外发产物**
  （A1:G5：1 行获准重复标题 + 表头 + 3 行获准正文）。
- `artifacts/verification_report.json` / `verification_report.txt`：
  重新读取后的逐项证据与对照摘要（最近一次运行 28/28 PASS）。

## 运行

在仓库根目录（本工作区已具备 `.venv`，且以可编辑方式安装了本仓库 XlsxWriter）：

```sh
# 重建对照工作簿并执行全部核对，重写 artifacts/ 下的 xlsx 与报告
.venv/bin/python -m dlp_print_release

# 只核对已交付的两个 xlsx（不重建），并刷新报告
.venv/bin/python -m dlp_print_release.verify

# 可重复的自动化测试
.venv/bin/python -m pytest -q -o addopts= dlp_print_release/test_release_scope.py
```

## 验收点对应

- “重新读取实际定义名”：`internal/external-defined-names-listed`、
  `*-print-titles-name`、`*-print-area-name`、`*-user-scope-name` 直接解析
  `xl/workbook.xml` 的 `<definedName>`（含 `_xlnm.Print_Titles`、
  `_xlnm.Print_Area`、`InternalAuditScope`、`ExternalReleaseScope`）。
- “页眉页脚”：`*-header-text` / `*-footer-text` 解析工作表
  `<headerFooter><oddHeader>/<oddFooter>`（XML 转义还原后与批准片段合成串逐字一致）。
- “表格数据和共享文本”：`*-table-grid` 逐格比对解析后的单元格（共享字符串按索引
  还原）与 `sharedStrings.xml`；`external-shared-strings-clean/complete`、
  `internal-shared-strings-carry-synthetic` 双向校验。
- “获准的分页标题仍可用”：`external-approved-title-usable` 把
  `_xlnm.Print_Titles=打印统计表!$1:$1` 解析回真实第 1 行，确认该行非空且含获准
  标题 `2026年11月渠道统计打印表`，且包 dimension 为 `A1:G5`、引用的工作表部件存在。
- “合成内部值没有留在外发文件里”：`external-whole-package-sweep` 对 20 个标记/
  禁用词（含 `SYN`、`合成`、`INTERNAL` 兜底）扫描外发包**每一个 ZIP 部件**，
  全部 CLEAN；`internal-package-carries-markers` 同时证明内审包确实携带全部标记
  及其部件位置，避免核对空转。

最近一次结果：`28/28 项通过 => ALL PASS`，pytest `6 passed`，任务给定基线
三个测试文件 `29 passed`。
