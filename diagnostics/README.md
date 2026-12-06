# RST 图片尺寸链路布局诊断（readme_renderer × Docutils 0.23 × nh3）

面向包详情页前端维护者。回答一个问题：**两个 RST 图表在 HTML 预览里看到的尺寸，
为什么和包详情页布局不一致；`width` / `height` / `scale` 到底在哪一步变成浏览器
可见的 HTML 属性或样式。**

所有结论都由本目录的脚本在仓库当前环境（`.venv`：`docutils==0.23`、`nh3==0.3.8`，
与 `.feedback/requirements.txt` 一致）真实运行得到，可按阶段重跑。

---

## 1. 结论速览

尺寸信息要穿过四站，每一站都会改变它的形态：

1. **Docutils 解析（节点阶段）**：`:width:` / `:height:` 经选项校验后原样挂到
   `nodes.image` 上，是字符串（`"200"`、`"100px"`、`"25.0%"`）；`:scale: 50%`
   被 `directives.percentage` 转成整数 `50`。解析阶段**不读取图片**。
2. **Docutils HTML 翻译器 `image_size()`（决策阶段，docutils 0.23 新增逻辑）**：
   把节点尺寸解析成 `(数值, 单位)`，乘以 `scale/100`；
   - 无单位数值 → 生成 `width` / `height` **HTML 属性**（四舍五入整数，已乘 scale）；
   - 带单位（`px`/`%`/`em`…）→ 生成内联 **`style="width: …; height: …;"`**（已乘 scale）；
   - 有 `:scale:` 且宽高不足两个时，调用 `read_size_with_PIL()` 读图片自然尺寸来补全。
3. **readme_renderer 的 `emptytag` 覆盖（关键分叉点）**：
   `readme_renderer/rst.py:31` 的 `ReadMeHTMLTranslator.emptytag` 在输出 `<img>` 前，
   于 `readme_renderer/rst.py:40-43` **无条件用节点上的原始
   `width` / `height` 字符串覆盖属性**——不乘 scale、保留 `px`/`%` 原串。
   于是第 2 步算出的“缩放后值”在属性侧被原始值顶替。
4. **nh3 清洗（最后输出）**：`readme_renderer/clean.py:39` 的 `img` 白名单只有
   `src, width, height, alt, align, class`，**没有 `style`**。第 2 步生成的缩放
   `style` 被整段剥除；nh3 重新序列化为 HTML5。

因此在**当前线上生产路径**上：

- `:scale:` 对最终浏览器 DOM **没有任何可见效果**：它算出的样式被清洗剥掉，
  它想补的自然尺寸探测又被 `read_size_with_PIL` 覆盖成 no-op（见第 6 节，
  这条“禁止主动读取图片”的约束保持不变）。
- 浏览器最终能看到的尺寸载体只有两类：
  - 原始 RST 字符串变成的 `width` / `height` 属性（可能是合法整数 `width="200"`，
    也可能是带单位的非标准维度值 `width="25.0%"`、`height="100px"`）；
  - 详情页自己的 CSS（容器宽度、`max-width`、`height`、浮动 class）。
- “HTML 预览”通常只套了少量/另一套样式，“包详情页”有完整 README CSS 与容器约束。
  同一个最终 DOM，在两套 CSS 上下文里 `getBoundingClientRect()` 可以不同——
  这就是预览尺寸与页面布局不一致的直接来源。

---

## 2. 一键重跑

```sh
# 仓库根目录、使用仓库自带 .venv
.venv/bin/python diagnostics/image_layout_trace.py --check     # 追踪 + 15 项契约断言 + 生成 harness + 尝试无头浏览器
.venv/bin/python diagnostics/image_layout_trace.py --no-browser # 跳过浏览器探测
diagnostics/run_diagnostic.sh --check                           # 等价的 shell 包装（自动选 .venv/bin/python）

# 单条仓库 fixture 走公开 CLI（不经诊断脚本）
.venv/bin/python -m readme_renderer -f rst tests/fixtures/test_rst_png_attrs.rst

# 只跑锁定该链路的测试
.venv/bin/python -m pytest -q -o addopts= tests/test_image_layout_diagnostic.py
```

产物：

- `diagnostics/out/trace.json` —— 10 个样例、四个阶段的完整机器可读记录
  （节点属性、钩子事件、清洗前 HTML、最终 HTML、最终 DOM 的 img 属性与祖先链、环境版本）。
- `diagnostics/out/trace.md` —— 同内容的人读版逐阶段记录。
- `diagnostics/out/cases/<case-id>.rst|pre-clean.html|final.html` —— 每个样例的
  源 RST、翻译器清洗前片段、`render()` 最终片段。
- `diagnostics/harness.html` —— 浏览器布局测量页：5 个本地样例 ×
  （1 个“清洗前翻译器输出”层 + 3 个 CSS 上下文）= 20 个 `<img>` 槽位；
  页面脚本在 load 后把每个图片的属性、固有尺寸、`getBoundingClientRect()`、
  计算样式写入表格和 `<pre id="measure-report">`。
- `diagnostics/out/browser-measurements.json` —— 无头浏览器自动测量结果；
  在本沙箱内会记录为 `dump_without_report`（原因见第 7 节），在你自己的终端会写入真实数值。
- `diagnostics/examples/01..05-*.rst` 与同名 `.html` —— 可直接用 CLI 重跑、
  可直接双击打开的三个必查样例与对照对（图片在 `diagnostics/assets/`，脚本用
  Python 标准库生成，PNG 固有尺寸 400×200 与 200×100）。

浏览器实测（请在你自己的终端/机器上执行，沙箱内浏览器起不来，见第 7 节）：

```sh
open diagnostics/harness.html
# 或无头导出测量 JSON（脚本本身也会自动尝试这条命令）：
"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
  --headless=new --dump-dom "file://$PWD/diagnostics/harness.html" \
  | grep -A200 'id="measure-report"'
```

---

## 3. 管线逐阶段地图（代码位置）

| 阶段 | 代码位置 | 发生了什么 | 尺寸的形态 |
| --- | --- | --- | --- |
| RST 源码 | `tests/fixtures/test_rst_png_attrs.rst` 等 | `:width:` / `:height:` / `:scale:` 文本 | 文本选项 |
| 1 解析 | `.venv/lib/python3.12/site-packages/docutils/parsers/rst/directives/images.py:50`（`option_spec`）、`images.py:99`（节点构造）；`.../directives/__init__.py:235`（`percentage`→int）；`.../docutils/nodes.py:3132`（`parse_measure`） | 单位规范化（`25.0%` 保持为字符串 `'25.0%'`，`100px`→`'100px'`，`50%`→整数 `50`），原样挂到 `nodes.image` | 节点属性：字符串 / `scale` 为 int |
| 2 尺寸决策 | `.venv/.../docutils/writers/_html_base.py:419`（`image_size`） | 解析 w/h；`scale` 因子相乘；带单位→`style` 声明，无单位→整数属性；缺尺寸且有 scale 时调 PIL 钩子 | `{'style': 'width: 25%; height: 100px;'}` 或 `{'width': '200', 'height': '100'}` 或 `{}` |
| 2b 读图钩子 | `readme_renderer/rst.py:49`（`read_size_with_PIL` 覆盖为 `return`）；原实现见 `_html_base.py:455` | docutils 仍会调用该钩子，但覆盖版零 I/O 返回 `None`，不读盘、不发请求、不发警告 | 自然尺寸补充被跳过 |
| 2c 出标签 | `_html_base.py:1153`（`visit_image`，`:1160` 取 `image_size`，`:1214` 调 `emptytag`）→ `readme_renderer/rst.py:31`（`emptytag` 覆盖，`:40-43` 回注原始 w/h）→ `_html_base.py:550`（`starttag` 按属性名排序序列化）、`:616`（`emptytag`） | 覆盖把原始节点值写进 attributes；输出自闭合、属性按字母序、值经 HTML 转义 | 清洗前 `<img ... style="…" width="原始串" height="原始串" />` |
| 3 清洗 | `readme_renderer/rst.py:140-147`（`publish_parts` + `clean`）；`readme_renderer/clean.py:39`（`img` 白名单）；`clean.py:76`（`nh3.clean`） | `style` 不在白名单 → 移除；`width/height/alt/class/align/src` 保留；nh3 重序列化 | 最终 `<img … width="…" height="…">`（HTML5 无自闭合斜杠） |
| 4 布局 | 浏览器 + 详情页 CSS | HTML 尺寸属性是最低优先级的表现层提示；作者 CSS 的 `width/height/max-width` 可覆盖；无属性时用图片固有尺寸；`harness.html` 实测矩形 | `getBoundingClientRect()` / computed style |

---

## 4. 三个必查样例的实测记录

以下数值均来自本次运行的 `diagnostics/out/trace.json`（环境：Python 3.12.11、
Docutils 0.23、nh3 0.3.8）。仓库自带 fixture 用的是 `https://example.com/...`
远程 URI（渲染路径不会请求它们）；本地同款样例用 `diagnostics/assets/` 下脚本
生成的 PNG，行为完全一致。

### 4.1 显式宽高（仓库 fixture：`test_rst_png_attrs.rst`）

```rst
.. image:: https://example.com/badge.png
   :height: 100px
   :width: 25.0%
   :alt: alternate text
   :align: right
```

- **Stage 1 节点属性**：`{'width': '25.0%', 'height': '100px', 'alt': 'alternate text',
  'align': 'right', 'uri': 'https://example.com/badge.png', ...}`（无 `scale`）。
- **Stage 2 `image_size()` 返回**：`{'style': 'width: 25%; height: 100px;'}`
  （`parse_measure('25.0%')` 得 `(25.0, '%')`，`f'{value:g}'` 输出 `25`；scale=100 不变）。
- **`emptytag()` 入口（`visit_image` 传入，覆盖前）**：
  `src=…, style="width: 25%; height: 100px;", classes=['align-right'], alt=…`
  —— 此时还没有 width/height 键。
- **覆盖版回注原始值后、nh3 清洗前**：

  ```html
  <img alt="alternate text" class="align-right" height="100px"
       src="https://example.com/badge.png"
       style="width: 25%; height: 100px;" width="25.0%" />
  ```

- **Stage 3/4 最终 DOM（`render()` 输出，与
  `tests/fixtures/test_rst_png_attrs.html` 逐字一致，契约断言已锁定）**：

  ```html
  <img alt="alternate text" class="align-right" height="100px"
       src="https://example.com/badge.png" width="25.0%">
  ```

- **浏览器可见尺寸载体**：`width="25.0%"`、`height="100px"` 两个原始字符串属性；
  docutils 算出的标准 `style` 已不存在。`class="align-right"` 留给页面 CSS 做浮动。

### 4.2 只写 scale（`tests/test_rst.py:95` 的仓库内样例 / `examples/03`）

```rst
.. image:: https://example.com/badge.svg
   :scale: 50%
```

- **Stage 1 节点属性**：`{'scale': 50, 'uri': 'https://example.com/badge.svg'}`，无 width/height。
- **Stage 2 事件**：docutils `image_size()` 因 `'scale' in node and len(measures) < 2`
  调用 `read_size_with_PIL()`；录制到钩子调用事件，但 `ReadMeHTMLTranslator` 的覆盖版
  直接 `return None`（**零文件/网络访问**）；`image_size()` 最终返回 `{}`。
- **清洗前 / 最终 DOM**：

  ```html
  <img alt="https://example.com/badge.svg" src="https://example.com/badge.svg">
  ```

- 渲染警告流为空，`render()` 正常返回（`tests/test_rst.py` 的
  `test_image_with_scale_and_url_does_not_abort_render` 与新增
  `tests/test_image_layout_diagnostic.py` 锁定）。
- **含义**：`scale: 50%` 没有在最终 HTML 留下任何痕迹；本地 400×200 样例
  （`case scale_only`）会按**固有 400×200** 布局，而不是用户预期的 200×100。

### 4.3 不带尺寸（仓库 fixture：`test_rst_png.rst` / `examples/04`）

```rst
.. image:: https://example.com/badge.png
```

- **Stage 1**：节点只有 `uri`（`alt` 由翻译器回退为 URI）。
- **Stage 2**：`image_size()` 返回 `{}`；不触发 PIL 钩子（没有 scale）。
- **最终 DOM**：

  ```html
  <img alt="https://example.com/badge.png" src="https://example.com/badge.png">
  ```

- **浏览器布局来源**：图片固有尺寸。本地对照样例 `assets/chart-200x100.png` 的
  IHDR 实测为 `200×100`，故 UA 上下文盒子即 200×100。

### 4.4 关键附加样例：显式宽高 + scale（`case explicit_plus_scale`）

```rst
.. image:: assets/chart-400x200.png
   :width: 200px
   :height: 100px
   :scale: 50%
```

- `image_size()` 返回 **`{'style': 'width: 100px; height: 50px;'}`** —— scale
  在这一步确实被正确乘进了尺寸。
- 覆盖后的清洗前标签同时包含缩放样式与**未缩放原始属性**：

  ```html
  <img alt="…" height="100px" src="…"
       style="width: 100px; height: 50px;" width="200px" />
  ```

- nh3 之后的最终 DOM 只剩原始值：

  ```html
  <img alt="…" height="100px" src="assets/chart-400x200.png" width="200px">
  ```

这就是 `:scale:` 被“双重抵消”的完整证据：覆盖层用原始节点值顶替了属性，
清洗层又剥掉了承载缩放结果的 `style`。`tests/test_rst.py:114` 原本只保证
“不崩溃”，本诊断的契约断言把这一实际行为也固定了下来。

### 4.5 汇总矩阵

| 样例 | 节点上的尺寸 | `image_size` 产物 | 最终 DOM 的尺寸载体 | 实际布局由谁决定 |
| --- | --- | --- | --- | --- |
| 显式整数宽高（对照 A） | `width="200" height="100"` | `width=200,height=100` | `width="200" height="100"` | 合法整数属性提示 + 页面 CSS |
| 显式带单位（fixture） | `width="25.0%" height="100px"` | `style="width:25%;height:100px;"` | `width="25.0%" height="100px"`（无 style） | 带单位属性的浏览器容错解释 + 页面 CSS/容器 |
| 只写 scale | `scale=50` | `{}`（读图钩子被禁用） | 无任何尺寸属性 | 图片固有尺寸 + 页面 CSS |
| 不带尺寸（对照 B） | 无 | `{}` | 无尺寸属性 | 图片固有尺寸 + 页面 CSS |
| 显式宽高 + scale | `width="200px" height="100px" scale=50` | `style="width:100px;height:50px;"` | `width="200px" height="100px"`（scale 消失） | 原始未缩放属性 + 页面 CSS |

---

## 5. 对照实验：视觉同尺寸的两条路径

`diagnostics/image_layout_trace.py` 用标准库生成两张同一图表设计的 PNG：

- `diagnostics/assets/chart-400x200.png`：固有 **400×200**（10×5 网格 + 5 根柱）。
- `diagnostics/assets/chart-200x100.png`：同一逻辑设计按 0.5 绘制，固有 **200×100**。

| 维度 | 样例 A：显式属性路径（`explicit_wh` / `examples/01`） | 样例 B：自然尺寸路径（`no_dims` / `examples/04`） |
| --- | --- | --- |
| RST | `.. image:: assets/chart-400x200.png` + `:width: 200` `:height: 100` | `.. image:: assets/chart-200x100.png`（无选项） |
| Stage 1 节点 | `width='200', height='100'` | 无尺寸键 |
| 最终 DOM | `<img … height="100" src="…/chart-400x200.png" width="200">` | `<img … src="…/chart-200x100.png">` |
| 位图固有尺寸 | 400×200 | 200×100 |
| UA 裸上下文盒子 | 属性提示 → **200×100** | 固有 → **200×100** |
| 详情页式 CSS（`img{max-width:100%;height:auto}`，720px 容器） | `height:auto` 作者规则覆盖 `height="100"` 提示；宽度取 `width="200"`，按 2:1 比例得高 100 → **200×100** | 宽度 auto 取固有 200，`height:auto` → **200×100** |
| 320px 窄栏（内容宽约 296） | 200 < 296，不触发 `max-width` 钳制 → **200×100** | 同上 → **200×100** |

结论：**当属性是合法整数、且页面 CSS 用 `height:auto` 保比例时，“显式属性”和
“自然尺寸”两条路径在三个上下文里盒子相同**——这正是“两个视觉大小相同的样例”。
但两者的尺寸来源本质不同：A 的 200×100 是作者侧表现提示（可被任意一条 CSS
`width/height` 规则覆盖），B 的 200×100 是位图固有比例。真正会产生预览/页面
不一致的是第 4 节的另外三类输入：

- `scale_only`：用户期望 scale 后的小图，实际按 400×200 固有尺寸渲染；
- `unitful_attrs`：最终属性是 `width="25.0%"` / `height="100px"` 这类非规范
  整数维度值，不同浏览器/上下文对其解释不同，且 `height="100px"` 会与
  `max-width` 缩放后的宽度冲突，可能拉伸或溢出；
- 预览容器与详情页容器宽度不同时，百分比属性和 `max-width:100%` 的钳制时机不同。

`diagnostics/harness.html` 的第 ① 区额外嵌入了**清洗前翻译器输出**（内联
`style` 仍生效），可以直接对照“管线本意尺寸”（如 `explicit_plus_scale` 的
100×50、`unitful_attrs` 的 `25%×100px`）与第 ② 区最终 DOM 在三种 CSS 上下文里的
实测矩形；第 ③ 区表格自动给出每行的 `attrWidth/attrHeight/attrStyle`、
`naturalWidth/Height`、`rectWidth/Height`、`computedWidth/Height`。

---

## 6. “禁止主动读取图片”约束的保留方式

该约束是线上安全/稳定性要求，本次诊断**没有改动、也不建议通过恢复读图来
“修复” scale**：

- 渲染设置 `file_insertion_enabled = False`（`readme_renderer/rst.py:81`），
  且 `halt_level = 2`（`readme_renderer/rst.py:85`）——Docutils 的任何
  WARNING/2 都会让 `publish_parts` 抛 `SystemMessage`，`render()` 直接返回 `None`。
- 仓库已在 `ReadMeHTMLTranslator.read_size_with_PIL`
  （`readme_renderer/rst.py:49-57`，源自 #359）把 Docutils 0.23 的图片尺寸探针
  覆盖为 no-op。追踪证明：scale-only 样例中 Docutils 仍会调用这个钩子，但覆盖版
  立即返回，**不调用 `PIL.Image.open`、不 `uri2path`、不发起任何网络请求**，
  也不产生警告；图片按自然尺寸（或无尺寸）输出，渲染不中断。
- 测试锁定：`tests/test_rst.py:95`（远程 URL + scale 不中止）、
  `tests/test_rst.py:114`（显式宽高 + scale），以及新增
  `tests/test_image_layout_diagnostic.py`（scale-only 最终无尺寸属性且警告为空、
  覆盖钩子返回 `None`、诊断脚本 `--check` 全过）。
- 诊断脚本本身只读取它**自己生成**的两张 PNG 的 IHDR 头（`png_dimensions`），
  不经过 `readme_renderer` 渲染路径的任何读图逻辑，也不访问示例中的远程 URI。

若未来要让 `:scale:` 真正生效，需要同时满足三件事，否则只会复现本次发现的断裂：
1. 尺寸来源只能是 RST 显式值或打包内可信本地资源，绝不能对远程 URI 发探测请求；
2. 缩放结果必须写成 nh3 白名单允许的整数 `width/height` 属性（`style` 会被剥）；
3. `emptytag` 覆盖不能再用未缩放的 `node["width"]/node["height"]` 覆盖计算结果。

---

## 7. 前端维护者的排查清单

1. **用线上真实 CSS 复现**：直接用浏览器打开 `diagnostics/harness.html`，
   在 DevTools 里把包详情页真实的 README 样式表贴进来（或临时给
   `.ctx-page .ctx-body` 注入线上 `#readme`/`.readme` 的 `img` 规则），
   观察 20 个槽位的矩形变化；要固化进脚本就修改
   `diagnostics/image_layout_trace.py` 中的 `HARNESS_CSS` / `CONTEXTS` 后重跑。
2. **逐图看四个值**：Elements 面板里的 `width/height/class` 属性；
   Computed 的 `width/height/max-width`；Console 里
   `img.naturalWidth/naturalHeight` 与 `img.getBoundingClientRect()`
   （harness 的 `#measure-report` 已汇总）。
3. **统一兜底样式**（与当前产物兼容，且不依赖被清洗掉的 `style`）：

   ```css
   .package-readme img { max-width: 100%; height: auto; }
   .package-readme img.align-right { float: right; margin: 0 0 16px 24px; }
   .package-readme img.align-left  { float: left;  margin: 0 24px 16px 0; }
   ```

   `height: auto` 作者规则会覆盖 `height="100"` 这类表现属性，保证宽度被
   `max-width` 钳制时比例不失真；预览页应引用**同一份** README 图片 CSS 与
   同等宽度容器，避免“预览一套布局、详情页一套布局”。
4. **不要在前端假设 `:scale:` 已生效**：当前输出里 scale 不可见；遇到
   `:scale:` 图表尺寸不符，按第 4 节定位到后端链路，而不是在 CSS 里猜测缩放。
5. **把诊断接进发布/视觉回归**：CI 中运行
   `.venv/bin/python diagnostics/image_layout_trace.py --check`
   （契约断言会在链路行为变化时失败），或对 `harness.html` 做截图比对。

---

## 8. 本环境的验证记录与沙箱限制

- 全量测试：`.venv/bin/python -m pytest -q -o addopts=` → **109 passed, 2 skipped**；
  其中新增 `tests/test_image_layout_diagnostic.py` 5 项全过。
- `.feedback/README.md` 记录的基线命令
  （`tests/test_txt.py tests/test_markdown.py tests/test_rst.py -k 'not malicious
  and not raw and not malformed'`）→ **81 passed, 3 deselected**。
- 新增 Python 文件通过仓库配置的 ruff（显式路径）与 flake8
  （`flake8 readme_renderer tests` 全绿）。
- 本任务的 Bash 沙箱（macOS Seatbelt）**禁止 socket bind**：实测
  `socket(AF_UNIX).bind()` 与 `socket(AF_INET).bind(127.0.0.1)` 均抛
  `PermissionError: [Errno 1] Operation not permitted`。因此无头 Chrome 158
  在启动阶段因 ProcessSingleton 无法创建 Unix socket 目录而中止
  （`process_singleton_posix.cc:1046`，returncode 21，记录在
  `diagnostics/out/browser-measurements.json`）；`open`/Apple Events 也被沙箱禁用。
  这不是诊断工具或页面的问题：请在沙箱外的自己终端运行第 2 节的浏览器命令，
  `out/browser-measurements.json` 会自动得到真实的 `rectWidth/rectHeight`
  与 computed 样式。
