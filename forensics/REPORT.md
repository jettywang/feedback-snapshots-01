# 供方档案编码与原字节位置取证报告

- 任务编号：FB-20261208-WORK-58613（seed `465c01b`，SmarterCSV 1.19.0）
- 报告日期：2026-12-08（Asia/Shanghai）
- 复核对象：两家供方提交的同构 CSV 档案
- 配套代码：`lib/smarter_csv/encoding_evidence.rb`（新增）及 `reader.rb` / `file_io.rb` / `headers.rb` / `peekable_io.rb` / `reader_options.rb` / `smarter_csv.rb` 的最小接线
- 机器证据：`forensics/evidence/verification_report.json`（115 项检查全过）、`forensics/evidence/forward_only_report.json`（7 步全过）、`forensics/evidence/verification_output.txt`、`forensics/evidence/forward_only_output.txt`、`forensics/evidence/rspec_focused_output.txt`（951 例 0 失败）

## 一、结论（TL;DR）

1. 两份档案解码后得到**完全相同的表格**（3 条记录、4 列，含中文多字节字段 `material` / `remark`），但原字节布局不同：供方 A 是 **UTF-8 带 BOM**（236 字节，BOM `EF BB BF`），供方 B 是 **GB18030 无 BOM**（194 字节）。同一逻辑值在两份档案里对应不同的字节区间（例：首条记录 `remark` 均为 `华东仓补货（加急）`，A 位于 `[73,100)` 共 27 字节，B 位于 `[67,85)` 共 18 字节）。
2. 已为 SmarterCSV 增加**可选编码证据**能力：`encoding_evidence: true` 时，读取结果附带本次实际采用的编码、判定依据（`explicit_option` / `bom_signature` / `default_option`）、BOM 证据，以及表头与每条记录/字段在**原档案字节坐标系**下的半开区间 `[byte_start, byte_end)`。默认关闭，不改变任何既有行哈希与热路径行为。
3. 按要求完成两次复核：**显式编码**（A 用 `utf-8`、B 用 `gb18030`）与**正常自动读取**（库默认 `file_encoding:'utf-8'` + 分隔符 `:auto` + BOM 处理）。前者两份档案表格逐行相等；后者 A 凭 BOM 正确解码（依据 `bom_signature`），B 被默认按 UTF-8 读取，多字节字段成为无效字节（负面对照，依据 `default_option`）——这正是“表面数据一致、复盘必须回到原字节”的风险点。
4. 所有标注的多字节字段区间都从原档案**读回最小原字节片段**并与输出值逐字比对，全部一致；另用一个**只能向前读**的流（无 `rewind/pos/seek`，并对真实 `IO.pipe` 验证 `Errno::ESPIPE`）证明：同一坐标在单向读取中仍可作为检查点逐段收割验证，但消费过的位置无法事后随机回访。
5. 若只保存解码后的哈希而不保存字节/编码依据/BOM/坐标，本报告第十节列出的证据全部缺失，原字节不可重定位，两供方无法完成取证对账。

## 二、档案清单与指纹

档案由 `forensics/tools/build_archives.rb` 从同一张逻辑表确定性生成（重复运行字节与 sha256 不变），清单见 `forensics/archives/MANIFEST.json`。

| 档案 | 编码 | BOM | 字节数 | sha256 |
|---|---|---|---:|---|
| `forensics/archives/supplier_a_utf8_bom.csv`（供方 A） | UTF-8 | 有，`EF BB BF` @ `[0,3)` | 236 | `88abc6cef63eff8248babb826bbe8fdbce8d79662fb970079cc958c1076884d9` |
| `forensics/archives/supplier_b_gb18030.csv`（供方 B） | GB18030 | 无 | 194 | `31bfb89a89b89f9bc64da2945a84de2abc7ed22997580a65f1eda32568cc67d3` |

行分隔符均为 LF（`0A`），列分隔符为 ASCII 逗号；多字节值内不含 ASCII 逗号/引号，因此字段的“最小原字节片段”就是该字段在原文件中的原始字节本身。

解码后统一表格（两次显式读取、A 的默认自动读取、两种向前读读取均与此相等）：

| supplier_id | batch_no | material | remark |
|---|---|---|---|
| SUP-001 | PC-20261208-01 | 铜接头 | 华东仓补货（加急） |
| SUP-002 | PC-20261208-02 | 密封圈 | 质检合格·随附合格证 |
| SUP-003 | PC-20261209-01 | 不锈钢法兰 | 西北项目备用·含质保书 |

## 三、统一字节位置口径

证据报告与本报告一律采用同一口径（机器可读常量 `SmarterCSV::EncodingEvidence::COORDINATE_CONVENTION`）：

- **坐标单位**：字节（byte），不是字符；偏移从**原始输入的第一个字节**起算（档案文件即磁盘首字节；流即其发出的首字节），偏移 0。
- **区间形式**：0 基、半开区间 `[byte_start, byte_end)`，长度 `byte_end - byte_start`。
- **BOM 单列**：BOM 自身登记为 `encoding.bom.range = [0, bom_bytesize)`，不计入任何记录内容；首条记录的 `byte_start` 从 BOM 之后开始（A 为 3）。
- **记录区间**覆盖该逻辑记录对应的全部物理行字节，含行分隔符（LF/CRLF/CR）；带引号多行字段的记录区间是其所有拼接物理行的并集（首行起点 → 末行终点）。
- **字段区间**为字节级 CSV 扫描得到的内容区间（无引号字段即其 token 本身；带引号字段为去掉两侧引号后的内部字节），字段坐标为相对原源的全局偏移，可直接 `File.binread(path).byteslice(start, length)` 读回。
- 该口径刻意不使用字符偏移：UTF-8 下一个汉字 3 字节、GB18030 下 2 字节，统一字符偏移无法把同一逻辑值重定位到两份不同编码档案的原字节（题面反例）。

## 四、本次读取实际采用的编码与依据

`verify_evidence.rb` 共执行 6 次带证据读取；`encoding.basis` 取值与含义：

- `:explicit_option`：调用方显式传入 `file_encoding:`，库按该编码打开/转码（依据是本次调用选项，证据里同时记录 `requested_option` 与规范化后的 `effective_source_encoding`）。
- `:bom_signature`：未显式指定编码，但首字节命中标准 BOM 签名，BOM 声明的编码即为实际源编码（默认选项 `utf-8` 与 UTF-8 BOM 一致，BOM 同时被剥离）。
- `:default_option`：既无显式选项也无 BOM，使用库默认 `file_encoding:'utf-8'`。SmarterCSV 只自动探测**分隔符**、剥离 BOM，**不做非 BOM 文本编码嗅探**；此依据下非 UTF-8 字节会被宽容保留（可能为无效 UTF-8），报告如实标注 `library_performs_content_encoding_detection: false`。

| 运行 ID | 读取方式 | 关键选项 | 实际编码 | 依据 | BOM | 表格结果 |
|---|---|---|---|---|---|---|
| `A_explicit_utf8` | 文件路径（可寻迹 File） | `file_encoding:'utf-8'` | UTF-8 | `explicit_option` | `efbbbf`（佐证） | 3 行 = 基准表 |
| `B_explicit_gb18030` | 文件路径 | `file_encoding:'gb18030'` | GB18030 | `explicit_option` | 无 | 3 行 = 基准表 |
| `A_auto_default` | 文件路径，正常自动读取 | 默认（`utf-8`，sep `:auto`） | UTF-8 | `bom_signature` | `efbbbf` | 3 行 = 基准表 |
| `B_auto_default_negative_control` | 文件路径，正常自动读取 | 默认 | UTF-8（默认假设） | `default_option` | 无 | ASCII 列正确；多字节字段为无效 UTF-8 原字节 |
| `A_forward_only_utf8_bom` | 单向流 `ForwardOnlyStream`（无 rewind/pos/seek，报 UTF-8 元数据） | 默认 | UTF-8 | `bom_signature` | `efbbbf` | 3 行 = 基准表；坐标与文件路径运行**逐一相同** |
| `B_forward_only_gb18030` | 单向流（报 GB18030 元数据） | `file_encoding:'gb18030'` | GB18030 | `explicit_option` | 无 | 3 行 = 基准表；坐标与文件路径运行相同 |

说明：本环境未编译 C 扩展（`SmarterCSV::Parser.respond_to?(:parse_csv_line_c) == false`），全部走纯 Ruby 解析路径；证据插桩位于两条解析路径共享的 Ruby 读行循环，C 加速路径同样会收集证据。

## 五、所取记录在各档案的字节位置（统一口径）

下表为两次**显式编码复核**的完整坐标（表头 + 3 条数据记录 + 全部字段）。`A_auto_default`、`A_forward_only_utf8_bom` 的坐标与 A 显式运行完全一致；`B_auto_default_negative_control` 的坐标与 B 显式运行完全一致（坐标只取决于字节布局，与解码是否成功无关）。

### 供方 A：`supplier_a_utf8_bom.csv`（UTF-8 + BOM，236 字节）

BOM 区间：`[0,3)` = `EF BB BF`。

| 记录 | CSV 行号 | 记录区间 `[start,end)`（长度） | 字段区间 `name=[start,end)` |
|---|---:|---|---|
| header | 1 | `[3,40)`（37B；物理行 `[0,40)` 含 BOM） | `supplier_id=[3,14)` `batch_no=[15,23)` `material=[24,32)` `remark=[33,39)` |
| data #0 `SUP-001` | 2 | `[40,101)`（61B） | `supplier_id=[40,47)` `batch_no=[48,62)` `material=[63,72)`（9B） `remark=[73,100)`（27B） |
| data #1 `SUP-002` | 3 | `[101,164)`（63B） | `supplier_id=[101,108)` `batch_no=[109,123)` `material=[124,133)`（9B） `remark=[134,163)`（29B） |
| data #2 `SUP-003` | 4 | `[164,236)`（72B） | `supplier_id=[164,171)` `batch_no=[172,186)` `material=[187,202)`（15B） `remark=[203,235)`（32B） |

记录区间首尾相接，末条记录终点 `236` = 文件大小（含末尾 LF）。

### 供方 B：`supplier_b_gb18030.csv`（GB18030 无 BOM，194 字节）

| 记录 | CSV 行号 | 记录区间 `[start,end)`（长度） | 字段区间 `name=[start,end)` |
|---|---:|---|---|
| header | 1 | `[0,37)`（37B） | `supplier_id=[0,11)` `batch_no=[12,20)` `material=[21,29)` `remark=[30,36)` |
| data #0 `SUP-001` | 2 | `[37,86)`（49B） | `supplier_id=[37,44)` `batch_no=[45,59)` `material=[60,66)`（6B） `remark=[67,85)`（18B） |
| data #1 `SUP-002` | 3 | `[86,137)`（51B） | `supplier_id=[86,93)` `batch_no=[94,108)` `material=[109,115)`（6B） `remark=[116,136)`（20B） |
| data #2 `SUP-003` | 4 | `[137,194)`（57B） | `supplier_id=[137,144)` `batch_no=[145,159)` `material=[160,170)`（10B） `remark=[171,193)`（22B） |

同样首尾相接，末终点 `194` = 文件大小。对照可见：同一 `SUP-001` 的 `remark` 在 A 是 `[73,100)`（UTF-8 27 字节），在 B 是 `[67,85)`（GB18030 18 字节）——**相同显示值、不同原字节位置**，且 A 整体因 BOM 与更宽的多字节编码而后移。

## 六、复核一：显式编码读取

命令：

```sh
.feedback/bundle-env exec ruby forensics/tools/verify_evidence.rb
```

脚本对 A 传 `file_encoding: 'utf-8'`、对 B 传 `file_encoding: 'gb18030'`，均开启 `encoding_evidence: true`。结果：

- `table:A_explicit==B_explicit`：两份读取的行哈希数组**逐行相等**（115 项检查中的表对账项全部 PASS）。
- 证据依据分别为 `explicit_option`；A 的 BOM 仍被识别为 `efbbbf` 并剥离，B 无 BOM。
- 关键片段回读（首条记录 `remark`，最小原字节片段）：

| 档案 | 字段区间 | 片段十六进制（原字节） | 按实际编码解码 | 输出值 | 比对 |
|---|---|---|---|---|---|
| A | `[73,100)` | `e58d8ee4b89ce4bb93e8a1a5e8b4a7efbc88e58aa0e680a5efbc89` | UTF-8 → `华东仓补货（加急）` | `华东仓补货（加急）` | MATCH |
| B | `[67,85)` | `bbaab6abb2d6b2b9bbf5a3a8bcd3bcb1a3a9` | GB18030 → `华东仓补货（加急）` | `华东仓补货（加急）` | MATCH |

全部 6 个多字节字段 × 健康运行（显式 A/B、自动 A、两种向前读）共数十条片段审计均 MATCH，明细见 `verification_report.json` 的 `fragment_audits`。

## 七、复核二：正常自动读取

使用库默认参数（不传 `file_encoding`，`col_sep/row_sep` 均为 `:auto`，即值班最常见的 `SmarterCSV.process(path)` 形态）：

- **A（UTF-8 BOM）**：走可寻迹 File + 自动探测分隔符流程；BOM 在首行被识别剥离，证据依据 `bom_signature`，坐标与显式 UTF-8 运行完全相同，表格等于基准表；`remark` 片段 `[73,100)` 回读 MATCH。
- **B（GB18030 无 BOM）**：默认按 UTF-8 打开/解释。SmarterCSV 的宽容策略保留原始字节（未开启 `force_utf8` 时不做替换），输出的 `remark` 是 tagged-UTF-8 但 `valid_encoding? == false` 的 GB 字节（如首行 `\xBB\xAA\xB6\xAB\xB2ֲ\xB9\xBB\xF5\xA3\xA8\xBCӼ\xB1\xA3\xA9`）。证据依据如实记为 `default_option`，并通过负向检查确认：
  - `negative:B_auto_multibyte_not_decoded` PASS（多字节字段无效）；
  - `negative:B_auto_ascii_columns_still_match` PASS（`supplier_id=SUP-001`、`batch_no=PC-20261208-01` 等 ASCII 表面列照常一致）；
  - 该运行的字段片段与输出做**原始字节恒等**比对（`raw-fragment bytes == output bytes`）全部 MATCH——证明坐标仍然准确，只是解码口径错误。

这组对照给出复盘结论：**“表面数据一致”只覆盖 ASCII/结构层；多字节字段的正确性取决于实际编码，而编码依据必须随读取结果留证**。值班若看到 `basis=default_option` 且字段 `valid_encoding?=false`，应改用显式编码（或 `gb18030:UTF-8` 转码对）重读。

## 八、最小原字节片段回读比对（方法与全量结果）

复核脚本对每个带字符串输出的字段执行：

1. 取证据中的全局 `[byte_start, byte_end)`；
2. 对**原始档案字节** `File.binread(path).byteslice(start, length)` 得到最小片段（不经过任何解码/转码）；
3. 用本次实际编码 `force_encoding` 后转 UTF-8，与证据里记录的最终输出值（或结果哈希值）比较；
4. 对默认误读的 B 负面对照，退化为片段字节与输出字符串字节的恒等比较。

完整性坐标检查同时断言：所有区间在文件范围内、记录区间单调不重叠、首记录起点等于 BOM 长度、末记录终点等于文件大小、字段区间包含于记录区间。最终 **115/115 检查通过**（`forensics/evidence/verification_output.txt` 含逐条 `[PASS]`）。

## 九、只能向前读的例子：哪些位置仍可验证

独立可运行示例：`forensics/tools/forward_only_example.rb`（输出留档 `forensics/evidence/forward_only_output.txt`，结构化结果 `forward_only_report.json`，7/7 步骤通过）。

示例用 `ForwardOnlyStream`（只实现 `read/gets/readline/each_char/eof?/close` 与编码元数据，**刻意不提供 `rewind/pos/seek`**，等价于管道/STDIN/一次性网络流）包装 A 的原始字节：

1. SmarterCSV 以 `encoding_evidence: true` 读取：内部因不可寻迹而使用 `PeekableIO`（先 `peek` 缓冲并剥离 BOM、探测后回放），解码表格正确，证据坐标 `record=[40,101)`、`remark=[73,100)` 与可寻迹文件路径运行**逐一相同**——`PeekableIO` 把被 `peek` 剥掉的 3 字节 BOM 计入坐标基址（`note_stream_bom!` → `phase_base`）。
2. 在可寻迹原档案上随机回读 `[73,100)` 片段，解码等于输出（Step 2）。
3. **单向检查点验证**：另开一个全新的 `ForwardOnlyStream`，逐行 `gets("\n")` 并维护字节游标；读到 CSV 第 2 行（目标记录）时捕获整行 61 字节，与档案 `[40,101)` 切片相等；当游标跨过 `[73,100)` 时按重叠区间收割 27 字节窗口，与最小原片段及解码值完全相等（Step 3）。
4. 限制验证：包装流 `respond_to?(:rewind/seek/pos)` 均为 false；对真实 `IO.pipe` 读端读完一行后调用 `rewind`，得到 `Errno::ESPIPE: Illegal seek`（Step 4）。

**因此，在只能向前读的条件下仍可验证的位置：**

- 证据给出的全部 `[start,end)` 坐标是相对于源流首字节的单调字节计数，坐标本身可在任何相同字节的副本（如落盘档案、重新投递的同一供方文件）上用随机读复核；
- 在单次正向读取过程中，可把偏移当作检查点，用滚动字节游标在窗口经过时**当场收割最小片段**并与输出比对（示例 Step 3）；按 CSV 行号定位也是等价检查点；
- 经过 `PeekableIO` 的探测前缀缓冲/回放，开头一小段（含 BOM 后的表头区）在库内部可重放，证据坐标对该路径同样成立。

**仍不可验证 / 必须补证据的部分：**

- 真正的一次性流（管道/STDIN/socket）在字节被消费后**无法随机回访**已过位置（无 seek，内核对管道 `lseek` 返回 ESPIPE）；事后片段回读依赖已持久化的原档案，或在读取当口留存片段/摘要（如 sha256）；
- 本特性记录坐标与编码依据，但默认不把每个字段的原始片段或哈希落盘；生产取证链路应在读取侧同时保存原始文件指纹与（必要时）目标片段。

## 十、只存解码结果时还缺哪些证据

若交付物只有 `[{supplier_id: ..., remark: "华东仓补货（加急）"}]` 这类解码后哈希，以下证据全部缺失，复盘无法回到原字节：

1. **原字节与指纹**：原始档案本体或最小字段片段、整文件 sha256/大小；没有字节，所有偏移都无所附丽。
2. **实际编码与依据**：本次用的是显式 `file_encoding`、BOM 签名还是 UTF-8 默认；显式选项的原值（含 `ext:int` 转码对）。解码后的字符串不区分“GB→UTF-8 正确转码”与“UTF-8 默认宽容保留无效字节”。
3. **BOM 证据**：是否存在 BOM、签名十六进制（`EF BB BF` / `FF FE` …）、字节长度与区间；A、B 的坐标差首先来自这 3 字节前缀。
4. **字节坐标**：统一口径的记录/字段 `[start,end)`（本报告第三节）；字符偏移在不同编码间不可换算回原字节。
5. **结构解释参数**：`col_sep/row_sep` 是自动探测还是显式值、`quote_char/quote_escaping/quote_boundary`、`skip_lines`、`strip_whitespace`、多行引号拼接范围；这些决定记录边界。
6. **输入形态与可复访性**：路径/可寻迹 File vs 不可寻迹流（pipe/STDIN/自定义 IO）、是否经过 `PeekableIO`、流是否被消费关闭；决定事后能否随机回读。
7. **解码健康度**：结果字符串的 `valid_encoding?`、非法字节与替换发生情况（如 B 默认读取的无效 GB 字节）；`force_utf8` / `invalid_byte_sequence` 设置。
8. **运行环境与版本**：Ruby/SmarterCSV 版本、C 扩展是否加载、运行命令与选项；保证第三方可复现同一坐标。
9. **记录关联键**：证据记录与结果行的对应关系（`row_index`、`csv_line_number/file_line_number` 或业务主键 `supplier_id`），避免坐标与行脱钩。

本次交付已在库内证据报告中覆盖 2–4、6（输入元数据）、7（可由输出编码状态判断）、8（验证 JSON 的 environment）与 9；第 1 项的整文件指纹由 `MANIFEST.json` / 验证 JSON 的 `archives.*.sha256` 提供，字段级原始片段的十六进制审计保存在 `verification_report.json` 的 `fragment_audits`。若值班只导出解码表格而不启用 `encoding_evidence`，则上述 2–4、9 均不会产生——这正是本特性默认关闭、需显式开启的原因。

## 十一、代码改动与使用方式

新增 `lib/smarter_csv/encoding_evidence.rb`：`SmarterCSV::EncodingEvidence`（BOM 签名识别 `detect_bom`、字节级字段区间扫描 `scan_field_ranges`、每次运行的 `Recorder` 与 JSON 友好报告 `to_h`）。

接线（全部为可选、被动观察）：

- `lib/smarter_csv/reader_options.rb:65` 新增默认 `encoding_evidence: false`；`lib/smarter_csv/reader_options.rb:326` 校验必须为布尔。
- `lib/smarter_csv/reader.rb:61` 按选项创建 `Recorder`；`lib/smarter_csv/reader.rb:78` 提供 `Reader#encoding_evidence`；`process` 中在句柄就绪后写入输入元数据（`lib/smarter_csv/reader.rb:174`）、探测相位开始时清零坐标（`lib/smarter_csv/reader.rb:232`）、包裹表头记录（`lib/smarter_csv/reader.rb:245`）、主循环每条数据记录开桶/收尾（`lib/smarter_csv/reader.rb:369`、`lib/smarter_csv/reader.rb:525`），并在多行拼接续行处观察原始字节（`lib/smarter_csv/reader.rb:415`）。
- `lib/smarter_csv/file_io.rb:16` 在统一读行点 `next_line_with_counts` 对读入的原始行做证据观察（BOM 剥离/转码之前）。
- `lib/smarter_csv/peekable_io.rb:31` 新增 `evidence_recorder` 挂钩；`peek` 剥离 BOM 时上报，修正单向缓冲路径的坐标基址。
- `lib/smarter_csv/headers.rb:28` 表头多行拼接续行同样观察。
- `lib/smarter_csv.rb:207` 新增 `SmarterCSV.encoding_evidence` 线程级访问器，并在 `.process/.each/.each_chunk` 的 ensure 中留存本次报告（与既有 `SmarterCSV.errors/.warnings` 同模式）。

用法：

```ruby
# 直接使用 Reader（可拿 reader.encoding_evidence）
reader = SmarterCSV::Reader.new('forensics/archives/supplier_b_gb18030.csv',
                                file_encoding: 'gb18030',
                                encoding_evidence: true)
rows = reader.process
report = reader.encoding_evidence
report[:encoding][:basis]                 # => :explicit_option
report[:encoding][:effective_source_encoding] # => "GB18030"
report[:records].each { |r| puts [r[:role], r[:byte_start], r[:byte_end]] }
r = report[:records].find { |x| x[:role] == :data && x[:row_index] == 0 }
r[:fields].find { |f| f[:name] == 'remark' } # => { byte_start: 67, byte_end: 85, bytesize: 18, output_value: "华东仓补货（加急）", ... }

# 类方法 + 线程级证据
rows = SmarterCSV.process(path, encoding_evidence: true, file_encoding: 'utf-8')
SmarterCSV.encoding_evidence[:encoding][:basis] # => :bom_signature（A 档案默认读取时）
```

设计约束：选项关闭时 `@evidence` 为 nil，循环中只有 `&.` 空安全调用，结果哈希与既有用法完全不变（有专门测试断言开启/关闭返回行相等）；证据不向行哈希注入任何键；坐标计算只依赖读入字节计数与 BOM 基址，不依赖字符编码长度，因此 UTF-8/GB18030/ISO-8859-1 等单编码路径与原始字节流路径均成立。转码对（`ext:int`，如 `gb18030:utf-8`）下，物理行跨度可由 IO 字节位置语义保证，但字段扫描若拿到的是转码后字符串则坐标空间会是内部编码字节；本报告场景使用单编码显式选项与默认 UTF-8，均为原字节坐标。

## 十二、复现步骤

```sh
# 依赖（冻结环境，已随仓库 .feedback/vendor 准备）
BUNDLE_FROZEN=true .feedback/bundle-env install --quiet

# 1) 确定性生成两份供方档案 + MANIFEST（可重复，字节不变）
.feedback/bundle-env exec ruby forensics/tools/build_archives.rb

# 2) 主复核：6 次读取、115 项检查、产出 verification_report.json
.feedback/bundle-env exec ruby forensics/tools/verify_evidence.rb
#   期望结尾：CHECKS: 115/115 passed / ALL VERIFICATION CHECKS PASSED（退出码 0）

# 3) 只能向前读示例（7 步，含 IO.pipe ESPIPE）
.feedback/bundle-env exec ruby forensics/tools/forward_only_example.rb

# 4) 新增功能测试（13 例）
.feedback/bundle-env exec rspec -Ilib -Ispec --options /dev/null -r ./spec/spec_helper \
  spec/smarter_csv/encoding_evidence_spec.rb

# 5) 任务相关聚焦套件（951 例，含基线 value_converters/chunked 与编码/PeekableIO/Reader 等）
.feedback/bundle-env exec rspec -Ilib -Ispec --options /dev/null -r ./spec/spec_helper \
  spec/features/converters/value_converters_spec.rb \
  spec/features/chunked/chunked_spec.rb \
  spec/smarter_csv/encoding_evidence_spec.rb \
  spec/smarter_csv/file_encoding_spec.rb \
  spec/features/peekable_io_integration_spec.rb \
  spec/smarter_csv/peekable_io_spec.rb \
  spec/smarter_csv/reader_spec.rb \
  spec/smarter_csv/reader_options_processing_spec.rb \
  spec/smarter_csv/option_validations_spec.rb \
  spec/smarter_csv/errors_preservation_spec.rb \
  spec/smarter_csv/instrumentation_hooks_spec.rb \
  spec/smarter_csv/count_quote_chars_ruby_fallback_spec.rb \
  spec/smarter_csv/parser_ruby_fallback_spec.rb
```

## 十三、测试与环境说明

- 新增 `spec/smarter_csv/encoding_evidence_spec.rb`：13 个示例，覆盖选项契约/校验、UTF-8 BOM 证据与坐标、GB18030 显式读取与异编码同表不同坐标、单向流坐标等价、分块与 `Reader#each`、多行引号记录跨度、开启证据不改变结果、JSON 可序列化。
- 聚焦读取/编码套件 **951 examples, 0 failures**（日志 `forensics/evidence/rspec_focused_output.txt`，其中包含题面指定的基线两个文件 72 例）。
- 全量 `spec/`：3173 examples，42 failures。已逐一归因并在**暂存全部代码改动后的原始快照上复跑确认同样失败**，均为本沙箱/冻结环境的预存限制，与本次改动无关：
  - 39 个 Writer 相关失败：测试硬编码写 `/tmp/test_encoding_output.csv` 等 `/tmp` 根路径，本会话 Seatbelt 沙箱只允许写 `$TMPDIR`（`/tmp/claude-501`）等白名单目录，`/tmp` 根写入返回 `Errno::EPERM`（已用独立 Ruby 探针复现）；
  - 3 个 `spec/smarter_csv/parse/nil_line_input_spec.rb` 失败：依赖未编译的 C 扩展入口（`parse_csv_line_c` 等 `NoMethodError`），本基线按 `-Ilib` 纯 Ruby 运行，`lib/smarter_csv/smarter_csv.bundle` 不存在。
- 取证脚本自身：`verify_evidence.rb` 115/115 检查通过、退出码 0；`forward_only_example.rb` 7/7 步骤通过、退出码 0。
