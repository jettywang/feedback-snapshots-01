# 许可证审批迁移 · 离线审查原型（License → License-Expression）

面向发布审批从自由文本 `License` 迁移到 Core Metadata `License-Expression`
（PEP 639，`Metadata-Version: 2.4`）的可执行离线原型。它复用本仓库
**packaging 现有的读取路径**——原始邮件头解析、按元数据版本门控的结构化
校验、SPDX 表达式规范化——把每个制品的「声明位置 / 元数据版本 / 表达式规范
化结果 / 不可解析原头字段」关联成可回查的审查结论，并按内部规则给出
「可复用原审批」或「逐件人工核对」的判定。

- 完全离线：运行期只依赖 Python 标准库与仓库内的 `packaging`（packaging 自身
  无第三方运行时依赖），不访问网络。
- 不修改 `src/packaging` 与 `tests/` 任何既有文件；所有交付物都在本目录。

## 一分钟运行

```sh
cd license-release-review

# 1) 内置自检：验证 packaging 路由/校验/规范化、三份夹具结论、回查坐标、顺序不变量
../.venv/bin/python review.py selftest

# 2) 发布演练：原始顺序 + 交换 wheel/sdist 顺序，产出全部报告
../.venv/bin/python review.py drill
# 或直接： ./run_drill.sh
```

产物在 `output/`：

- `order_original.md` / `order_original.json`：原始顺序（wheel 新格式 → sdist
  旧自由文本 → 双声明歧义件）的完整审查报告与机器可读结果。
- `order_swapped.md` / `order_swapped.json`：交换前两份同版本制品顺序后的复审。
- `drill_comparison.md` / `drill_comparison.json`：两次顺序的逐件对照与顺序
  无关不变量检查（`order_invariant_pass: true`）。
- `archive_wheel.md` / `archive_wheel.json`：直接审查真实 wheel 归档内
  `*.dist-info/METADATA` 的示例。
- `selftest.log` / `drill_console.log`：最近一次自检与演练的控制台记录。

其他用法：

```sh
# 审查单个松散元数据文件（自动套用 fixtures/approval_ticket.json）
../.venv/bin/python review.py review \
  --file fixtures/metadata/demo_release-1.4.2-wheel.METADATA \
  --name my-review --out output

# 直接审查 wheel / sdist 归档（自动定位 METADATA / PKG-INFO，也可用 --member 指定）
../.venv/bin/python review.py review \
  --file fixtures/archives/demo_release-1.4.2-py3-none-any.whl

# 从任意清单审查（清单格式见 fixtures/batches/*.json，路径相对清单文件）
../.venv/bin/python review.py review --manifest fixtures/batches/order_original.json

# 从结论回查原始头：带物理行号与 packaging 路由标注
../.venv/bin/python review.py trace \
  --manifest fixtures/batches/order_original.json \
  --artifact-id art-dual-ambiguous-headers --header license,license-expression

# 重建 wheel/sdist 演练归档（由三份元数据片段中的 A/B 打包，可重复执行）
../.venv/bin/python fixtures/make_archives.py
```

`review --strict` 会在存在非 `reuse_approved` 制品时以退出码 `2` 结束，便于
接入离线门禁；`drill` 在顺序不变量被破坏时以退出码 `1` 结束。

## 内部判据（规则集 `internal-license-approval-rules/v1`）

1. **证据只来自 packaging 现有读取路径**：
   - `packaging.metadata.parse_email(data)`：原始 RFC 822 邮件头解析。识别的
     单值字段进入 `RawMetadata`（如 `raw["license_expression"]`、
     `raw["license"]`）；重复的单值头、未知头、编码异常头等进入
     `unparsed: dict[str, list[str]]`，且保留每一个原值。
   - `packaging.metadata.Metadata.from_email(data, validate=True)`：结构化
     校验，含按 `Metadata-Version` 的字段门控（`License-Expression` 的
     `_Validator.added == "2.4"`，直接从 packaging 的描述符读取，不硬编码）。
   - `packaging.licenses.canonicalize_license_expression(value)`：SPDX 表达式
     校验与规范化（如 `mit` → `MIT`、`mit and (apache-2.0 or bsd-2-clause)`
     → `MIT AND (Apache-2.0 OR BSD-2-Clause)`）。
2. **结构化声明才可能复用**：`License-Expression` 必须同时满足——SPDX 规范化
   成功、制品 `Metadata-Version` 有效且 ≥ 2.4、packaging 对 `license-expression`
   字段无校验错误。其规范化结果与原审批单记录的规范化表达式（审批单本身也经
   同一规范化器校验）一致时，该声明项判定 `reuse_approval`（可复用原审批）；
   合法但表达式不同则为 `new_approval_required`（超出原审批范围）。
3. **自由文本一律人工**：`License` 字段在 packaging 中是不做 SPDX 校验的
   普通字符串。即使原值与审批表达式字面相同、甚至文本恰好能被规范化成同一
   表达式（演练件 B 正是如此），也判定 `manual_confirm`，并给出升级建议
   （改用 `License-Expression` 并把 `Metadata-Version` 提到 `2.4`），但原型
   不自动改写元数据、不据此放行。
4. **未解析原头逐件确认**：`unparsed` 中的每个头出现生成一个独立 finding，
   带第几次出现、物理行号、原始头块与同组全部原值；重复 `License` 时工具不
   静默取首或取末。
5. **制品结论取最严项**：任一 finding 为人工/新审批，制品级即为
   `manual_review`；全部为匹配的结构化复用项才是 `reuse_approved`。
6. **每项结论可回查**：finding 的 `evidence` 记录来源文件（或
   `归档!成员路径`）、头名（原样大小写 + 小写规范名）、出现序号、起止物理行、
   原始头块、解析值与 packaging 路由；Markdown 报告附带行号和路由标注的原始
   头索引，`trace` 子命令可单独打印。JSON 报告还内嵌 `source_text`，离线即可
   复核。

## 演练数据（同一项目版本 `demo-release 1.4.2`）

| 制品 id | 元数据片段 | 制品定位（演练） | Metadata-Version | 许可证头 | packaging 路由 | 制品结论 |
| --- | --- | --- | --- | --- | --- | --- |
| `art-wheel-new-expression` | `fixtures/metadata/demo_release-1.4.2-wheel.METADATA` | wheel `dist/demo_release-1.4.2-py3-none-any.whl` → `demo_release-1.4.2.dist-info/METADATA` | 2.4 | `License-Expression: MIT`（第 7 行） | `raw:license_expression`，校验通过 | **`reuse_approved`**：F01 规范化 `MIT` 与审批单 `APR-2026-1128-007` 一致，可复用 |
| `art-sdist-legacy-license` | `fixtures/metadata/demo-release-1.4.2-sdist.PKG-INFO` | sdist `dist/demo-release-1.4.2.tar.gz` → `demo-release-1.4.2/PKG-INFO`（同一提交 `a1b2c3d4…c3d4`） | 2.1 | `License: MIT`（第 7 行） | `raw:license`（自由文本，packaging 不校验） | **`manual_review`**：F01 与审批值字面/规范化都相同，但渠道是自由文本，必须逐件人工核对（可对照原审批单留证） |
| `art-dual-ambiguous-headers` | `fixtures/metadata/demo_release-1.4.2-dual.METADATA` | wheel `dist/demo_release-1.4.2+drilldual-py3-none-any.whl` → `…/METADATA` | 2.4 | 第 7 行 `License-Expression: MIT`；第 8 行 `License: MIT`；第 9 行 `License: Apache-2.0` | 表达式入 `raw:license_expression`；两条重复 `License` 入 `unparsed:license` | **`manual_review`**：F01 表达式项可复用；F02/F03 两个重复原头各自必须人工核对（`MIT` 与 `Apache-2.0` 冲突，歧义不得自动择一） |

审批单 `fixtures/approval_ticket.json` 模拟迁移前的旧工单：只记录规范化表达式
`MIT`，没有头位置、元数据版本或原始文本。

### 交换顺序复审

- `fixtures/batches/order_original.json`：A → B → C（wheel 与 sdist 的原始
  先后）。
- `fixtures/batches/order_swapped.json`：B → A → C，仅交换两份同版本制品
  （同一提交的 wheel/sdist）在清单中的位置，文件内容与身份不变。
- 两次审查中三个制品的 `verdict`、finding 决策、`header_inventory` 乃至完整
  制品 JSON 逐字段相等（见 `output/drill_comparison.json` 的
  `full_review_equal: true`）；Markdown 报告的差异仅为批次 ID 与 A/B 章节
  排列顺序。结论以制品 id + 文件 sha256 + 原始头坐标为键，与受理顺序无关。

### 从结论回查原始头（示例）

```sh
../.venv/bin/python review.py trace \
  --manifest fixtures/batches/order_original.json \
  --artifact-id art-dual-ambiguous-headers
```

输出带物理行号与路由：

```text
>    7 | License-Expression: MIT    <- raw:license_expression
>    8 | License: MIT               <- unparsed:license
>    9 | License: Apache-2.0       <- unparsed:license
```

报告中每条 finding 的 `evidence.location()` 形如
`fixtures/metadata/demo_release-1.4.2-dual.METADATA:8`，JSON 中可按
`findings[*].evidence` 直接取到 `raw_header_block`。

## 旧文件怎样升级（迁移路径，原型只给建议不代改）

1. 在构建元数据中用 `License-Expression: <合法 SPDX 表达式>` 取代（或过渡
   期间并存但需人工裁决）自由文本 `License`；表达式必须能被
   `canonicalize_license_expression` 接受。
2. 将 `Metadata-Version` 提升到 `2.4`（`License-Expression` / `License-File`
   的引入版本；更低版本即使写了该头，packaging 也会报
   “License-Expression introduced in metadata version 2.4, not 2.3”，
   自检用例覆盖了这一门控）。
3. 优先由支持 PEP 639 的构建后端（如新版 setuptools/hatchling）从
   `LICENSE`/`LICENSES/` 生成表达式与 `License-File`，避免手工抄写。
4. 重新构建 wheel 与 sdist，重跑本原型；新的结构化项在版本门控下通过且规范
   化结果落入审批范围时方可复用原审批，其余项仍逐件人工确认。

## 目录结构

```text
license-release-review/
├── review.py                 # 可执行入口（自动把仓库 src/ 加入 sys.path）
├── run_drill.sh              # selftest + drill 一键演练（优先用 ../.venv）
├── README.md
├── license_review/
│   ├── cli.py                # review / drill / trace / selftest 子命令
│   ├── engine.py             # packaging 读取路径 + 规则判定 + 数据模型
│   ├── headers.py           # 物理行号级原始头出现索引
│   ├── sources.py            # 松散文件 / wheel(zip) / sdist(tar) 元数据加载
│   ├── render.py             # 控制台摘要、Markdown 报告、原始头 trace
│   ├── drill.py              # 两顺序对照与不变量
│   └── selftest.py           # 5 组离线自检
├── fixtures/
│   ├── approval_ticket.json  # 旧审批单（仅规范化表达式 MIT）
│   ├── metadata/              # 三份同版本本地元数据演练片段
│   ├── batches/              # 原始顺序 / 交换顺序清单
│   ├── archives/             # 由 A/B 打包的演练 wheel 与 sdist
│   └── make_archives.py      # 归档夹具生成器
└── output/                   # 生成的 JSON/Markdown 报告与运行日志
```

## 边界说明

- 这是审查原型，不做审批系统集成、不写回审批单、不改写元数据、不校验归档
  签名或完整性之外的供应链属性。
- 规则中的「可复用」仅指**声明项证据与旧审批记录的规范化表达式匹配且通过
  对应版本的结构化校验**；最终发布放行仍由发布岗按本报告的人工项裁决。
- 演练数据（项目名、提交号、归档名、审批单号）均为合成数据；`output/` 是
  本次运行生成的证据快照，重新执行命令会覆盖同名报告。
