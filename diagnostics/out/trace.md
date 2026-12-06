# RST 图片尺寸链路逐阶段记录

生成时间（UTC）：2026-12-06T17:10:08.309847+00:00
Python 3.12.11 / Docutils 0.23 / nh3 0.3.8

本地生成的对照 PNG 固有尺寸：
- `diagnostics/assets/chart-400x200.png`：`400×200` px（IHDR 头读取）
- `diagnostics/assets/chart-200x100.png`：`200×100` px（IHDR 头读取）

## 显式宽高（无单位整数 → HTML width/height 属性）— 对照样例 A

```rst
.. image:: assets/chart-400x200.png
   :width: 200
   :height: 100
   :alt: explicit width=200 height=100 on a 400x200 bitmap
```

**Stage 1 — Docutils `nodes.image` 属性（解析后、翻译前）**

`ids` = `[]`<br>`classes` = `[]`<br>`names` = `[]`<br>`dupnames` = `[]`<br>`width` = `"200"`<br>`height` = `"100"`<br>`alt` = `"explicit width=200 height=100 on a 400x200 bitmap"`<br>`uri` = `"assets/chart-400x200.png"`

**Stage 2 — 翻译器钩子记录**

- `image_size()` 返回：`width` = `"200"`<br>`height` = `"100"`
- `emptytag()` 入口（visit_image 传入）：`src` = `"assets/chart-400x200.png"`<br>`width` = `"200"`<br>`height` = `"100"`<br>`alt` = `"explicit width=200 height=100 on a 400x200 bitmap"`
- 覆盖版注入原始 node width/height 后序列化：
  `<img alt="explicit width=200 height=100 on a 400x200 bitmap" height="100" src="assets/chart-400x200.png" width="200" />`

**Stage 2 输出 — nh3 清洗前的 HTML 片段**

```html
<img alt="explicit width=200 height=100 on a 400x200 bitmap" height="100" src="assets/chart-400x200.png" width="200" />
```

**Stage 3/4 — `render()` 最终 HTML 与最终 DOM 的 img 属性**

```html
<img alt="explicit width=200 height=100 on a 400x200 bitmap" height="100" src="assets/chart-400x200.png" width="200">
```

- DOM `<img>` 祖先链：`#root`
  属性：`alt` = `"explicit width=200 height=100 on a 400x200 bitmap"`<br>`height` = `"100"`<br>`src` = `"assets/chart-400x200.png"`<br>`width` = `"200"`

> 诊断要点：属性驱动：原始节点值 200/100 经翻译器与清洗后仍是 width/height 属性

## 显式宽高但带单位（仓库 fixture 同款 25.0% / 100px）

```rst
.. image:: assets/chart-400x200.png
   :width: 25.0%
   :height: 100px
   :align: right
   :alt: width 25.0 percent and height 100 px
```

**Stage 1 — Docutils `nodes.image` 属性（解析后、翻译前）**

`ids` = `[]`<br>`classes` = `[]`<br>`names` = `[]`<br>`dupnames` = `[]`<br>`width` = `"25.0%"`<br>`height` = `"100px"`<br>`align` = `"right"`<br>`alt` = `"width 25.0 percent and height 100 px"`<br>`uri` = `"assets/chart-400x200.png"`

**Stage 2 — 翻译器钩子记录**

- `image_size()` 返回：`style` = `"width: 25%; height: 100px;"`
- `emptytag()` 入口（visit_image 传入）：`src` = `"assets/chart-400x200.png"`<br>`style` = `"width: 25%; height: 100px;"`<br>`classes` = `"['align-right']"`<br>`alt` = `"width 25.0 percent and height 100 px"`
- 覆盖版注入原始 node width/height 后序列化：
  `<img alt="width 25.0 percent and height 100 px" class="align-right" height="100px" src="assets/chart-400x200.png" style="width: 25%; height: 100px;" width="25.0%" />`

**Stage 2 输出 — nh3 清洗前的 HTML 片段**

```html
<img alt="width 25.0 percent and height 100 px" class="align-right" height="100px" src="assets/chart-400x200.png" style="width: 25%; height: 100px;" width="25.0%" />
```

**Stage 3/4 — `render()` 最终 HTML 与最终 DOM 的 img 属性**

```html
<img alt="width 25.0 percent and height 100 px" class="align-right" height="100px" src="assets/chart-400x200.png" width="25.0%">
```

- DOM `<img>` 祖先链：`#root`
  属性：`alt` = `"width 25.0 percent and height 100 px"`<br>`class` = `"align-right"`<br>`height` = `"100px"`<br>`src` = `"assets/chart-400x200.png"`<br>`width` = `"25.0%"`

> 诊断要点：docutils 0.23 先把带单位尺寸算成内联 style；nh3 白名单不含 style，最终只剩原始属性字符串

## 只写 :scale: 50%（不写宽高）

```rst
.. image:: assets/chart-400x200.png
   :scale: 50%
   :alt: scale only, image size probe disabled
```

**Stage 1 — Docutils `nodes.image` 属性（解析后、翻译前）**

`ids` = `[]`<br>`classes` = `[]`<br>`names` = `[]`<br>`dupnames` = `[]`<br>`scale` = `50`<br>`alt` = `"scale only, image size probe disabled"`<br>`uri` = `"assets/chart-400x200.png"`

**Stage 2 — 翻译器钩子记录**

- `read_size_with_PIL()` 被调用，uri=`assets/chart-400x200.png`；readme_renderer 覆盖版直接 `return`，不读文件/不发请求
- `image_size()` 返回：（无）
- `emptytag()` 入口（visit_image 传入）：`src` = `"assets/chart-400x200.png"`<br>`alt` = `"scale only, image size probe disabled"`
- 覆盖版注入原始 node width/height 后序列化：
  `<img alt="scale only, image size probe disabled" src="assets/chart-400x200.png" />`

**Stage 2 输出 — nh3 清洗前的 HTML 片段**

```html
<img alt="scale only, image size probe disabled" src="assets/chart-400x200.png" />
```

**Stage 3/4 — `render()` 最终 HTML 与最终 DOM 的 img 属性**

```html
<img alt="scale only, image size probe disabled" src="assets/chart-400x200.png">
```

- DOM `<img>` 祖先链：`#root`
  属性：`alt` = `"scale only, image size probe disabled"`<br>`src` = `"assets/chart-400x200.png"`

> 诊断要点：docutils 会调用 read_size_with_PIL 补自然尺寸；readme_renderer 将该钩子置为 no-op，scale 无机可乘，最终无任何尺寸属性

## 不带任何尺寸（自然尺寸 200x100）— 对照样例 B

```rst
.. image:: assets/chart-200x100.png
   :alt: no dimension options, intrinsic 200x100 bitmap
```

**Stage 1 — Docutils `nodes.image` 属性（解析后、翻译前）**

`ids` = `[]`<br>`classes` = `[]`<br>`names` = `[]`<br>`dupnames` = `[]`<br>`alt` = `"no dimension options, intrinsic 200x100 bitmap"`<br>`uri` = `"assets/chart-200x100.png"`

**Stage 2 — 翻译器钩子记录**

- `image_size()` 返回：（无）
- `emptytag()` 入口（visit_image 传入）：`src` = `"assets/chart-200x100.png"`<br>`alt` = `"no dimension options, intrinsic 200x100 bitmap"`
- 覆盖版注入原始 node width/height 后序列化：
  `<img alt="no dimension options, intrinsic 200x100 bitmap" src="assets/chart-200x100.png" />`

**Stage 2 输出 — nh3 清洗前的 HTML 片段**

```html
<img alt="no dimension options, intrinsic 200x100 bitmap" src="assets/chart-200x100.png" />
```

**Stage 3/4 — `render()` 最终 HTML 与最终 DOM 的 img 属性**

```html
<img alt="no dimension options, intrinsic 200x100 bitmap" src="assets/chart-200x100.png">
```

- DOM `<img>` 祖先链：`#root`
  属性：`alt` = `"no dimension options, intrinsic 200x100 bitmap"`<br>`src` = `"assets/chart-200x100.png"`

> 诊断要点：自然尺寸驱动：最终 <img> 只有 src/alt，浏览器按 PNG 固有尺寸布局

## 显式宽高 + :scale: 50%（scale 去向的关键样例）

```rst
.. image:: assets/chart-400x200.png
   :width: 200px
   :height: 100px
   :scale: 50%
   :alt: explicit dimensions plus scale
```

**Stage 1 — Docutils `nodes.image` 属性（解析后、翻译前）**

`ids` = `[]`<br>`classes` = `[]`<br>`names` = `[]`<br>`dupnames` = `[]`<br>`width` = `"200px"`<br>`height` = `"100px"`<br>`scale` = `50`<br>`alt` = `"explicit dimensions plus scale"`<br>`uri` = `"assets/chart-400x200.png"`

**Stage 2 — 翻译器钩子记录**

- `image_size()` 返回：`style` = `"width: 100px; height: 50px;"`
- `emptytag()` 入口（visit_image 传入）：`src` = `"assets/chart-400x200.png"`<br>`style` = `"width: 100px; height: 50px;"`<br>`alt` = `"explicit dimensions plus scale"`
- 覆盖版注入原始 node width/height 后序列化：
  `<img alt="explicit dimensions plus scale" height="100px" src="assets/chart-400x200.png" style="width: 100px; height: 50px;" width="200px" />`

**Stage 2 输出 — nh3 清洗前的 HTML 片段**

```html
<img alt="explicit dimensions plus scale" height="100px" src="assets/chart-400x200.png" style="width: 100px; height: 50px;" width="200px" />
```

**Stage 3/4 — `render()` 最终 HTML 与最终 DOM 的 img 属性**

```html
<img alt="explicit dimensions plus scale" height="100px" src="assets/chart-400x200.png" width="200px">
```

- DOM `<img>` 祖先链：`#root`
  属性：`alt` = `"explicit dimensions plus scale"`<br>`height` = `"100px"`<br>`src` = `"assets/chart-400x200.png"`<br>`width` = `"200px"`

> 诊断要点：翻译器算出 scale 后的 style(100px/50px)，但 emptytag 覆盖把原始 200px/100px 塞回属性，清洗又剥掉 style —— scale 在最终 DOM 完全消失

## 仓库本地示例 tests/fixtures/test_rst_png_attrs.rst

仓库源文件：`tests/fixtures/test_rst_png_attrs.rst`

```rst
.. image:: https://example.com/badge.png
   :height: 100px
   :width: 25.0%
   :alt: alternate text
   :align: right
```

**Stage 1 — Docutils `nodes.image` 属性（解析后、翻译前）**

`ids` = `[]`<br>`classes` = `[]`<br>`names` = `[]`<br>`dupnames` = `[]`<br>`height` = `"100px"`<br>`width` = `"25.0%"`<br>`alt` = `"alternate text"`<br>`align` = `"right"`<br>`uri` = `"https://example.com/badge.png"`

**Stage 2 — 翻译器钩子记录**

- `image_size()` 返回：`style` = `"width: 25%; height: 100px;"`
- `emptytag()` 入口（visit_image 传入）：`src` = `"https://example.com/badge.png"`<br>`style` = `"width: 25%; height: 100px;"`<br>`classes` = `"['align-right']"`<br>`alt` = `"alternate text"`
- 覆盖版注入原始 node width/height 后序列化：
  `<img alt="alternate text" class="align-right" height="100px" src="https://example.com/badge.png" style="width: 25%; height: 100px;" width="25.0%" />`

**Stage 2 输出 — nh3 清洗前的 HTML 片段**

```html
<img alt="alternate text" class="align-right" height="100px" src="https://example.com/badge.png" style="width: 25%; height: 100px;" width="25.0%" />
```

**Stage 3/4 — `render()` 最终 HTML 与最终 DOM 的 img 属性**

```html
<img alt="alternate text" class="align-right" height="100px" src="https://example.com/badge.png" width="25.0%">
```

- DOM `<img>` 祖先链：`#root`
  属性：`alt` = `"alternate text"`<br>`class` = `"align-right"`<br>`height` = `"100px"`<br>`src` = `"https://example.com/badge.png"`<br>`width` = `"25.0%"`

> 诊断要点：直接读取仓库 fixture：tests/fixtures/test_rst_png_attrs.rst

## 仓库本地示例 tests/fixtures/test_rst_png.rst

仓库源文件：`tests/fixtures/test_rst_png.rst`

```rst
.. image:: https://example.com/badge.png
```

**Stage 1 — Docutils `nodes.image` 属性（解析后、翻译前）**

`ids` = `[]`<br>`classes` = `[]`<br>`names` = `[]`<br>`dupnames` = `[]`<br>`uri` = `"https://example.com/badge.png"`

**Stage 2 — 翻译器钩子记录**

- `image_size()` 返回：（无）
- `emptytag()` 入口（visit_image 传入）：`src` = `"https://example.com/badge.png"`<br>`alt` = `"https://example.com/badge.png"`
- 覆盖版注入原始 node width/height 后序列化：
  `<img alt="https://example.com/badge.png" src="https://example.com/badge.png" />`

**Stage 2 输出 — nh3 清洗前的 HTML 片段**

```html
<img alt="https://example.com/badge.png" src="https://example.com/badge.png" />
```

**Stage 3/4 — `render()` 最终 HTML 与最终 DOM 的 img 属性**

```html
<img alt="https://example.com/badge.png" src="https://example.com/badge.png">
```

- DOM `<img>` 祖先链：`#root`
  属性：`alt` = `"https://example.com/badge.png"`<br>`src` = `"https://example.com/badge.png"`

> 诊断要点：直接读取仓库 fixture：tests/fixtures/test_rst_png.rst

## 仓库本地示例 tests/fixtures/test_rst_svg_attrs.rst

仓库源文件：`tests/fixtures/test_rst_svg_attrs.rst`

```rst
.. image:: https://example.com/badge.svg
   :height: 100px
   :width: 25.0%
   :alt: alternate text
   :align: right
```

**Stage 1 — Docutils `nodes.image` 属性（解析后、翻译前）**

`ids` = `[]`<br>`classes` = `[]`<br>`names` = `[]`<br>`dupnames` = `[]`<br>`height` = `"100px"`<br>`width` = `"25.0%"`<br>`alt` = `"alternate text"`<br>`align` = `"right"`<br>`uri` = `"https://example.com/badge.svg"`

**Stage 2 — 翻译器钩子记录**

- `image_size()` 返回：`style` = `"width: 25%; height: 100px;"`
- `emptytag()` 入口（visit_image 传入）：`src` = `"https://example.com/badge.svg"`<br>`style` = `"width: 25%; height: 100px;"`<br>`classes` = `"['align-right']"`<br>`alt` = `"alternate text"`
- 覆盖版注入原始 node width/height 后序列化：
  `<img alt="alternate text" class="align-right" height="100px" src="https://example.com/badge.svg" style="width: 25%; height: 100px;" width="25.0%" />`

**Stage 2 输出 — nh3 清洗前的 HTML 片段**

```html
<img alt="alternate text" class="align-right" height="100px" src="https://example.com/badge.svg" style="width: 25%; height: 100px;" width="25.0%" />
```

**Stage 3/4 — `render()` 最终 HTML 与最终 DOM 的 img 属性**

```html
<img alt="alternate text" class="align-right" height="100px" src="https://example.com/badge.svg" width="25.0%">
```

- DOM `<img>` 祖先链：`#root`
  属性：`alt` = `"alternate text"`<br>`class` = `"align-right"`<br>`height` = `"100px"`<br>`src` = `"https://example.com/badge.svg"`<br>`width` = `"25.0%"`

> 诊断要点：直接读取仓库 fixture：tests/fixtures/test_rst_svg_attrs.rst

## 仓库本地示例 tests/fixtures/test_rst_svg.rst

仓库源文件：`tests/fixtures/test_rst_svg.rst`

```rst
.. image:: https://example.com/badge.svg
```

**Stage 1 — Docutils `nodes.image` 属性（解析后、翻译前）**

`ids` = `[]`<br>`classes` = `[]`<br>`names` = `[]`<br>`dupnames` = `[]`<br>`uri` = `"https://example.com/badge.svg"`

**Stage 2 — 翻译器钩子记录**

- `image_size()` 返回：（无）
- `emptytag()` 入口（visit_image 传入）：`src` = `"https://example.com/badge.svg"`<br>`alt` = `"https://example.com/badge.svg"`
- 覆盖版注入原始 node width/height 后序列化：
  `<img alt="https://example.com/badge.svg" src="https://example.com/badge.svg" />`

**Stage 2 输出 — nh3 清洗前的 HTML 片段**

```html
<img alt="https://example.com/badge.svg" src="https://example.com/badge.svg" />
```

**Stage 3/4 — `render()` 最终 HTML 与最终 DOM 的 img 属性**

```html
<img alt="https://example.com/badge.svg" src="https://example.com/badge.svg">
```

- DOM `<img>` 祖先链：`#root`
  属性：`alt` = `"https://example.com/badge.svg"`<br>`src` = `"https://example.com/badge.svg"`

> 诊断要点：直接读取仓库 fixture：tests/fixtures/test_rst_svg.rst

## 仓库本地示例 tests/fixtures/test_rst_figure.rst

仓库源文件：`tests/fixtures/test_rst_figure.rst`

```rst
.. figure:: https://raw.githubusercontent.com/schlatterbeck/plot-antenna/master/test/12-el-azimuth.png
    :align: center

    This is the caption for the figure
```

**Stage 1 — Docutils `nodes.image` 属性（解析后、翻译前）**

`ids` = `[]`<br>`classes` = `[]`<br>`names` = `[]`<br>`dupnames` = `[]`<br>`uri` = `"https://raw.githubusercontent.com/schlatterbeck/plot-antenna/master/test/12-el-azimuth.png"`

**Stage 2 — 翻译器钩子记录**

- `image_size()` 返回：（无）
- `emptytag()` 入口（visit_image 传入）：`src` = `"https://raw.githubusercontent.com/schlatterbeck/plot-antenna/master/test/12-el-azimuth.png"`<br>`alt` = `"https://raw.githubusercontent.com/schlatterbeck/plot-antenna/master/test/12-el-azimuth.png"`
- 覆盖版注入原始 node width/height 后序列化：
  `<img alt="https://raw.githubusercontent.com/schlatterbeck/plot-antenna/master/test/12-el-azimuth.png" src="https://raw.githubusercontent.com/schlatterbeck/plot-antenna/master/test/12-el-azimuth.png" />`

**Stage 2 输出 — nh3 清洗前的 HTML 片段**

```html
<figure class="align-center">
<img alt="https://raw.githubusercontent.com/schlatterbeck/plot-antenna/master/test/12-el-azimuth.png" src="https://raw.githubusercontent.com/schlatterbeck/plot-antenna/master/test/12-el-azimuth.png" />
<figcaption>
<p>This is the caption for the figure</p>
</figcaption>
</figure>
```

**Stage 3/4 — `render()` 最终 HTML 与最终 DOM 的 img 属性**

```html
<figure class="align-center">
<img alt="https://raw.githubusercontent.com/schlatterbeck/plot-antenna/master/test/12-el-azimuth.png" src="https://raw.githubusercontent.com/schlatterbeck/plot-antenna/master/test/12-el-azimuth.png">
<figcaption>
<p>This is the caption for the figure</p>
</figcaption>
</figure>
```

- DOM `<img>` 祖先链：`figure.align-center`
  属性：`alt` = `"https://raw.githubusercontent.com/schlatterbeck/plot-antenna/master/test/12-el-azimuth.png"`<br>`src` = `"https://raw.githubusercontent.com/schlatterbeck/plot-antenna/master/test/12-el-azimuth.png"`

> 诊断要点：直接读取仓库 fixture：tests/fixtures/test_rst_figure.rst
