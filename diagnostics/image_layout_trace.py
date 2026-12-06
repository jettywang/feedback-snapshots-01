# ruff: noqa: RUF001  # Chinese user-facing diagnostic strings are intentional.
#!/usr/bin/env python3
"""Stage-by-stage layout diagnostic for RST image sizing in readme_renderer.

Traces ``width`` / ``height`` / ``scale`` through four stages:

  Stage 1  Docutils parse  -> ``nodes.image`` attributes
  Stage 2  ``ReadMeHTMLTranslator`` -> ``image_size()`` decision, the
           ``read_size_with_PIL()`` probe hook, ``emptytag()`` hand-off
           attributes and the raw (pre-nh3) ``<img>`` tag
  Stage 3  the real ``readme_renderer.rst.render()`` -> nh3-cleaned HTML
  Stage 4  a stdlib DOM parse of the final HTML plus a self-contained
           browser harness that measures the laid-out boxes in three CSS
           contexts (raw preview, package-page-like, narrow column)

The production constraint "the render path must not actively read images"
is preserved: this script uses ``ReadMeHTMLTranslator`` unchanged, whose
``read_size_with_PIL`` is a no-op.  The only image files it decodes are the
two deterministic PNG fixtures it generates itself (IHDR header only).

Run from the repository root:

    .venv/bin/python diagnostics/image_layout_trace.py
    .venv/bin/python diagnostics/image_layout_trace.py --check
    .venv/bin/python diagnostics/image_layout_trace.py --no-browser

Outputs land in ``diagnostics/out/`` and ``diagnostics/harness.html``.
"""

from __future__ import annotations

import argparse
import html as html_lib
import io
import json
import os
import platform
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

import docutils  # noqa: E402
import nh3  # noqa: E402
from docutils import nodes  # noqa: E402
from docutils.core import publish_doctree  # noqa: E402
from docutils.writers._html_base import HTMLTranslator as BaseHTMLTranslator  # noqa: E402

from readme_renderer import rst as rst_mod  # noqa: E402
from readme_renderer.rst import SETTINGS, ReadMeHTMLTranslator  # noqa: E402

DIAG_DIR = Path(__file__).resolve().parent
ASSETS_DIR = DIAG_DIR / "assets"
OUT_DIR = DIAG_DIR / "out"
CASES_DIR = OUT_DIR / "cases"
HARNESS_PATH = DIAG_DIR / "harness.html"
TRACE_JSON = OUT_DIR / "trace.json"
TRACE_MD = OUT_DIR / "trace.md"
BROWSER_JSON = OUT_DIR / "browser-measurements.json"

PNG_EXPLICIT = ASSETS_DIR / "chart-400x200.png"
PNG_NATURAL = ASSETS_DIR / "chart-200x100.png"

# ---------------------------------------------------------------------------
# Local, dependency-free image fixtures
# ---------------------------------------------------------------------------


def _png_chunk(chunk_type: bytes, payload: bytes) -> bytes:
    return (
        struct.pack(">I", len(payload))
        + chunk_type
        + payload
        + struct.pack(">I", zlib.crc32(chunk_type + payload) & 0xFFFFFFFF)
    )


def _fill_rect(
    pixels: bytearray, width: int, height: int, scale: float,
    x0: float, y0: float, x1: float, y1: float, color: tuple[int, int, int],
) -> None:
    """Fill a rectangle expressed in the shared 400x200 logical design."""
    px0 = max(0, round(x0 * scale))
    py0 = max(0, round(y0 * scale))
    px1 = min(width, round(x1 * scale))
    py1 = min(height, round(y1 * scale))
    for y in range(py0, py1):
        row = y * width * 3
        for x in range(px0, px1):
            i = row + x * 3
            pixels[i:i + 3] = bytes(color)


def write_chart_png(path: Path, width: int, height: int) -> None:
    """Write a deterministic chart-like RGB PNG with the stdlib only.

    Both fixtures draw the same 400x200 logical chart; the 200x100 file
    scales the design by 0.5, so displaying the 400x200 file at 200x100 via
    explicit attributes and displaying the 200x100 file at natural size
    produce the same visual box and the same chart.
    """
    scale = width / 400.0
    pixels = bytearray(width * height * 3)
    white = (255, 255, 255)
    _fill_rect(pixels, width, height, scale, 0, 0, 400, 200, white)

    grid = (226, 226, 226)
    axis = (74, 74, 74)
    frame = (52, 52, 52)
    palette = [
        (76, 120, 168), (245, 133, 18), (84, 162, 75),
        (228, 87, 86), (114, 183, 178),
    ]

    # Outer frame.
    _fill_rect(pixels, width, height, scale, 2, 2, 398, 4, frame)
    _fill_rect(pixels, width, height, scale, 2, 196, 398, 198, frame)
    _fill_rect(pixels, width, height, scale, 2, 2, 4, 198, frame)
    _fill_rect(pixels, width, height, scale, 396, 2, 398, 198, frame)

    # Plot grid: vertical slots and horizontal rows.
    for gx in range(34, 385, 70):
        _fill_rect(pixels, width, height, scale, gx, 18, gx + 1.5, 168, grid)
    for gy in (40, 72, 104, 136):
        _fill_rect(pixels, width, height, scale, 34, gy, 384, gy + 1.5, grid)

    # Axes.
    _fill_rect(pixels, width, height, scale, 34, 18, 36, 168, axis)
    _fill_rect(pixels, width, height, scale, 34, 166, 384, 168, axis)

    # Five bars (baseline y=168), tops given as logical y coordinates.
    centers = (69, 139, 209, 279, 349)
    tops = (108, 68, 94, 42, 82)
    for center, top, color in zip(centers, tops, palette, strict=True):
        _fill_rect(pixels, width, height, scale,
                   center - 15, top, center + 15, 168, color)
        # Highlight edge so scaled-down bars stay readable.
        _fill_rect(pixels, width, height, scale,
                   center - 15, top, center - 12, 168,
                   tuple(max(0, c - 40) for c in color))

    raw = bytearray()
    stride = width * 3
    for y in range(height):
        raw.append(0)  # PNG filter type 0 (none) for this scanline
        raw.extend(pixels[y * stride:(y + 1) * stride])

    png = (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
        + _png_chunk(b"IDAT", zlib.compress(bytes(raw), 9))
        + _png_chunk(b"IEND", b"")
    )
    path.write_bytes(png)


def png_dimensions(path: Path) -> tuple[int, int]:
    data = path.read_bytes()
    if data[:8] != b"\x89PNG\r\n\x1a\n" or data[12:16] != b"IHDR":
        raise ValueError(f"not a PNG: {path}")
    width, height = struct.unpack(">II", data[16:24])
    return width, height


def ensure_assets() -> dict[str, tuple[int, int]]:
    ASSETS_DIR.mkdir(parents=True, exist_ok=True)
    write_chart_png(PNG_EXPLICIT, 400, 200)
    write_chart_png(PNG_NATURAL, 200, 100)
    return {
        PNG_EXPLICIT.name: png_dimensions(PNG_EXPLICIT),
        PNG_NATURAL.name: png_dimensions(PNG_NATURAL),
    }


# ---------------------------------------------------------------------------
# Cases: the three required checks + the matched-size pair + repo fixtures
# ---------------------------------------------------------------------------

LOCAL_CASES: list[dict[str, str]] = [
    {
        "id": "explicit_wh",
        "title": "显式宽高（无单位整数 → HTML width/height 属性）— 对照样例 A",
        "rst": (
            ".. image:: assets/chart-400x200.png\n"
            "   :width: 200\n"
            "   :height: 100\n"
            "   :alt: explicit width=200 height=100 on a 400x200 bitmap\n"
        ),
        "point": "属性驱动：原始节点值 200/100 经翻译器与清洗后仍是 width/height 属性",
    },
    {
        "id": "unitful_attrs",
        "title": "显式宽高但带单位（仓库 fixture 同款 25.0% / 100px）",
        "rst": (
            ".. image:: assets/chart-400x200.png\n"
            "   :width: 25.0%\n"
            "   :height: 100px\n"
            "   :align: right\n"
            "   :alt: width 25.0 percent and height 100 px\n"
        ),
        "point": "docutils 0.23 先把带单位尺寸算成内联 style；nh3 白名单不含 style，最终只剩原始属性字符串",
    },
    {
        "id": "scale_only",
        "title": "只写 :scale: 50%（不写宽高）",
        "rst": (
            ".. image:: assets/chart-400x200.png\n"
            "   :scale: 50%\n"
            "   :alt: scale only, image size probe disabled\n"
        ),
        "point": "docutils 会调用 read_size_with_PIL 补自然尺寸；readme_renderer 将该钩子置为 no-op，scale 无机可乘，最终无任何尺寸属性",
    },
    {
        "id": "no_dims",
        "title": "不带任何尺寸（自然尺寸 200x100）— 对照样例 B",
        "rst": (
            ".. image:: assets/chart-200x100.png\n"
            "   :alt: no dimension options, intrinsic 200x100 bitmap\n"
        ),
        "point": "自然尺寸驱动：最终 <img> 只有 src/alt，浏览器按 PNG 固有尺寸布局",
    },
    {
        "id": "explicit_plus_scale",
        "title": "显式宽高 + :scale: 50%（scale 去向的关键样例）",
        "rst": (
            ".. image:: assets/chart-400x200.png\n"
            "   :width: 200px\n"
            "   :height: 100px\n"
            "   :scale: 50%\n"
            "   :alt: explicit dimensions plus scale\n"
        ),
        "point": "翻译器算出 scale 后的 style(100px/50px)，但 emptytag 覆盖把原始 200px/100px 塞回属性，清洗又剥掉 style —— scale 在最终 DOM 完全消失",
    },
]

FIXTURE_FILES = [
    ("fixture_png_attrs", "tests/fixtures/test_rst_png_attrs.rst"),
    ("fixture_png_plain", "tests/fixtures/test_rst_png.rst"),
    ("fixture_svg_attrs", "tests/fixtures/test_rst_svg_attrs.rst"),
    ("fixture_svg_plain", "tests/fixtures/test_rst_svg.rst"),
    ("fixture_figure", "tests/fixtures/test_rst_figure.rst"),
]


def load_fixture_cases() -> list[dict[str, str]]:
    cases: list[dict[str, str]] = []
    for cid, rel in FIXTURE_FILES:
        path = REPO_ROOT / rel
        cases.append({
            "id": cid,
            "title": f"仓库本地示例 {rel}",
            "rst": path.read_text(encoding="utf-8"),
            "point": f"直接读取仓库 fixture：{rel}",
            "source_file": rel,
        })
    return cases


# ---------------------------------------------------------------------------
# Stage 4: tiny DOM builder over the sanitized final HTML
# ---------------------------------------------------------------------------

VOID_TAGS = {
    "img", "br", "hr", "input", "meta", "link", "col", "area",
    "base", "embed", "source", "track", "wbr",
}


class _DomBuilder(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.root: dict[str, Any] = {"tag": "#root", "attrs": {}, "children": []}
        self.stack: list[dict[str, Any]] = [self.root]

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        node = {"tag": tag, "attrs": {k: (v or "") for k, v in attrs}, "children": []}
        self.stack[-1]["children"].append(node)
        if tag not in VOID_TAGS:
            self.stack.append(node)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.stack[-1]["children"].append(
            {"tag": tag, "attrs": {k: (v or "") for k, v in attrs}, "children": []}
        )

    def handle_data(self, data: str) -> None:
        if data.strip():
            self.stack[-1]["children"].append({"tag": "#text", "text": data})

    def handle_endtag(self, tag: str) -> None:
        for index in range(len(self.stack) - 1, 0, -1):
            if self.stack[index]["tag"] == tag:
                del self.stack[index:]
                return


def parse_dom(html_text: str) -> dict[str, Any]:
    builder = _DomBuilder()
    builder.feed(html_text)
    return builder.root


def find_images(root: dict[str, Any]) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []

    def label_of(node: dict[str, Any]) -> str:
        classes = node.get("attrs", {}).get("class", "")
        return node["tag"] + (f".{classes.replace(' ', '.')}" if classes else "")

    def walk(node: dict[str, Any], ancestors: list[str]) -> None:
        for child in node.get("children", []):
            if child.get("tag") == "#text":
                continue
            if child.get("tag") == "img":
                found.append({
                    "attrs": child.get("attrs", {}),
                    "ancestors": ancestors,
                })
            else:
                walk(child, [*ancestors, label_of(child)])

    walk(root, [])
    return found


# ---------------------------------------------------------------------------
# Stage 2 instrumentation
# ---------------------------------------------------------------------------

def _stringify_atts(attributes: dict[str, Any]) -> dict[str, str]:
    return {key: str(value) for key, value in attributes.items()}


class TranslatorRecorder:
    """Patch the translator class hooks and collect stage-2 hand-offs."""

    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []
        self._orig_image_size = ReadMeHTMLTranslator.image_size
        self._orig_pil = ReadMeHTMLTranslator.read_size_with_PIL
        self._orig_override_emptytag = ReadMeHTMLTranslator.emptytag
        self._orig_base_emptytag = BaseHTMLTranslator.emptytag

    def install(self) -> None:
        recorder = self

        def image_size(self: ReadMeHTMLTranslator, node: nodes.image) -> dict[str, str]:
            result = recorder._orig_image_size(self, node)
            recorder.events.append({
                "stage": "image_size_decision",
                "node_attributes": dict(node.attributes),
                "size_atts_returned": {k: str(v) for k, v in result.items()},
            })
            return result

        def read_size_with_pil(self: ReadMeHTMLTranslator, node: nodes.image) -> None:
            # This is the production no-op override; call it to prove the hook
            # fires but performs no filesystem/network access.
            recorder.events.append({
                "stage": "read_size_with_PIL_hook_called",
                "uri": node["uri"],
                "effect": "ReadMeHTMLTranslator override returns None immediately; "
                          "no image is read (the online no-image-read constraint)",
            })
            return recorder._orig_pil(self, node)

        def override_emptytag(
            self: ReadMeHTMLTranslator, node: nodes.Element, tagname: str,
            suffix: str = "\n", **attributes: Any,
        ) -> str:
            recorder.events.append({
                "stage": "emptytag_entry_before_readme_override",
                "tag": tagname,
                "attributes_from_visit_image": _stringify_atts(attributes),
            })
            return recorder._orig_override_emptytag(
                self, node, tagname, suffix, **attributes
            )

        def base_emptytag(
            self: BaseHTMLTranslator, node: nodes.Element, tagname: str,
            suffix: str = "\n", **attributes: Any,
        ) -> str:
            tag = recorder._orig_base_emptytag(
                self, node, tagname, suffix, **attributes
            )
            recorder.events.append({
                "stage": "emptytag_serialized_after_readme_override",
                "tag": tagname,
                "attributes_serialized": _stringify_atts(attributes),
                "raw_tag": tag.strip(),
            })
            return tag

        ReadMeHTMLTranslator.image_size = image_size  # type: ignore[method-assign]
        ReadMeHTMLTranslator.read_size_with_PIL = read_size_with_pil  # type: ignore[method-assign]
        ReadMeHTMLTranslator.emptytag = override_emptytag  # type: ignore[method-assign]
        BaseHTMLTranslator.emptytag = base_emptytag  # type: ignore[method-assign]

    def restore(self) -> None:
        ReadMeHTMLTranslator.image_size = self._orig_image_size  # type: ignore[method-assign]
        ReadMeHTMLTranslator.read_size_with_PIL = self._orig_pil  # type: ignore[method-assign]
        ReadMeHTMLTranslator.emptytag = self._orig_override_emptytag  # type: ignore[method-assign]
        BaseHTMLTranslator.emptytag = self._orig_base_emptytag  # type: ignore[method-assign]


# ---------------------------------------------------------------------------
# Run one case through all four stages
# ---------------------------------------------------------------------------

def trace_case(case: dict[str, str], recorder: TranslatorRecorder) -> dict[str, Any]:
    rst_text = case["rst"]
    case_id = case["id"]
    recorder.events = []

    # Stage 1: parse tree (no rendering, no image access).
    parse_warnings = io.StringIO()
    doctree = publish_doctree(
        rst_text,
        settings_overrides={**SETTINGS, "warning_stream": parse_warnings},
    )
    image_nodes = [dict(node.attributes) for node in doctree.findall(nodes.image)]

    # Stage 3 capture point: wrap the ``clean`` symbol used by rst.render so
    # we also keep the exact pre-nh3 HTML produced by the translator.
    clean_inputs: dict[str, str] = {}
    original_clean = rst_mod.clean

    def capturing_clean(html_text: str, *args: Any, **kwargs: Any) -> str | None:
        clean_inputs[case_id] = html_text
        return original_clean(html_text, *args, **kwargs)

    rst_mod.clean = capturing_clean  # type: ignore[assignment]
    warnings = io.StringIO()
    try:
        final_html = rst_mod.render(rst_text, stream=warnings)
    finally:
        rst_mod.clean = original_clean  # type: ignore[assignment]

    pre_clean_html = clean_inputs.get(case_id, "")

    # Stage 4: final DOM.
    dom = parse_dom(final_html or "")
    images = find_images(dom)

    return {
        "id": case_id,
        "title": case["title"],
        "point": case.get("point", ""),
        "source_file": case.get("source_file"),
        "rst": rst_text,
        "stage1_image_nodes": image_nodes,
        "stage1_parse_warnings": parse_warnings.getvalue(),
        "stage2_events": list(recorder.events),
        "stage2_pre_clean_html": pre_clean_html.strip(),
        "stage3_final_html": (final_html or "").strip(),
        "stage3_render_warnings": warnings.getvalue(),
        "stage4_images": images,
    }


# ---------------------------------------------------------------------------
# Markdown report
# ---------------------------------------------------------------------------

def _md_attrs(attrs: dict[str, Any]) -> str:
    if not attrs:
        return "（无）"
    return "<br>".join(f"`{key}` = `{json.dumps(value, ensure_ascii=False)}`"
                       for key, value in attrs.items())


def write_trace_markdown(results: list[dict[str, Any]], assets: dict[str, tuple[int, int]]) -> None:
    lines: list[str] = []
    lines.append("# RST 图片尺寸链路逐阶段记录\n")
    lines.append(f"生成时间（UTC）：{datetime.now(timezone.utc).isoformat()}")
    lines.append(f"Python {platform.python_version()} / Docutils {docutils.__version__} / "
                 f"nh3 {nh3.__version__}")
    lines.append("")
    lines.append("本地生成的对照 PNG 固有尺寸：")
    for name, size in assets.items():
        lines.append(f"- `diagnostics/assets/{name}`：`{size[0]}×{size[1]}` px（IHDR 头读取）")
    lines.append("")

    order = [c["id"] for c in LOCAL_CASES] + [c["id"] for c in load_fixture_cases()]
    by_id = {r["id"]: r for r in results}
    for case_id in order:
        result = by_id[case_id]
        lines.append(f"## {result['title']}\n")
        if result.get("source_file"):
            lines.append(f"仓库源文件：`{result['source_file']}`\n")
        lines.append("```rst")
        lines.append(result["rst"].rstrip())
        lines.append("```\n")
        lines.append("**Stage 1 — Docutils `nodes.image` 属性（解析后、翻译前）**\n")
        lines += [_md_attrs(node_attrs) for node_attrs in result["stage1_image_nodes"]]
        if not result["stage1_image_nodes"]:
            lines.append("（文档中没有 image 节点）")
        lines.append("")
        lines.append("**Stage 2 — 翻译器钩子记录**\n")
        for event in result["stage2_events"]:
            stage = event["stage"]
            if stage == "image_size_decision":
                lines.append(f"- `image_size()` 返回：{_md_attrs(event['size_atts_returned'])}")
            elif stage == "read_size_with_PIL_hook_called":
                lines.append(f"- `read_size_with_PIL()` 被调用，uri=`{event['uri']}`；"
                             "readme_renderer 覆盖版直接 `return`，不读文件/不发请求")
            elif stage == "emptytag_entry_before_readme_override":
                lines.append(f"- `emptytag()` 入口（visit_image 传入）：{_md_attrs(event['attributes_from_visit_image'])}")
            elif stage == "emptytag_serialized_after_readme_override":
                lines.append("- 覆盖版注入原始 node width/height 后序列化：")
                lines.append(f"  `{event['raw_tag']}`")
        lines.append("")
        lines.append("**Stage 2 输出 — nh3 清洗前的 HTML 片段**\n")
        lines.append("```html")
        lines.append(result["stage2_pre_clean_html"])
        lines.append("```\n")
        if result["stage3_render_warnings"].strip():
            lines.append("**Stage 3 — 渲染警告**\n")
            lines.append("```")
            lines.append(result["stage3_render_warnings"].strip())
            lines.append("```\n")
        lines.append("**Stage 3/4 — `render()` 最终 HTML 与最终 DOM 的 img 属性**\n")
        lines.append("```html")
        lines.append(result["stage3_final_html"])
        lines.append("```\n")
        for img in result["stage4_images"]:
            lines.append(f"- DOM `<img>` 祖先链：`{' > '.join(img['ancestors']) or '#root'}`")
            lines.append(f"  属性：{_md_attrs(img['attrs'])}")
        lines.append("")
        lines.append(f"> 诊断要点：{result['point']}\n")

    TRACE_MD.write_text("\n".join(lines), encoding="utf-8")


# ---------------------------------------------------------------------------
# Browser harness
# ---------------------------------------------------------------------------

MEASURE_JS = r"""
(function () {
  function measure() {
    var rows = [];
    document.querySelectorAll('.diag-slot img').forEach(function (img) {
      var slot = img.closest('.diag-slot');
      var card = img.closest('.diag-case');
      var caseId = slot && slot.getAttribute('data-case')
        ? slot.getAttribute('data-case')
        : (card ? card.getAttribute('data-case') : '?');
      var rect = img.getBoundingClientRect();
      var cs = window.getComputedStyle(img);
      rows.push({
        case: caseId,
        layer: slot ? slot.getAttribute('data-layer') : '?',
        context: slot ? slot.getAttribute('data-context') : '?',
        src: img.getAttribute('src'),
        attrWidth: img.getAttribute('width'),
        attrHeight: img.getAttribute('height'),
        attrStyle: img.getAttribute('style'),
        attrClass: img.getAttribute('class'),
        naturalWidth: img.naturalWidth,
        naturalHeight: img.naturalHeight,
        rectWidth: Math.round(rect.width * 100) / 100,
        rectHeight: Math.round(rect.height * 100) / 100,
        computedWidth: cs.width,
        computedHeight: cs.height,
        cssMaxWidth: cs.maxWidth,
        cssHeight: cs.height,
        complete: img.complete
      });
    });
    var json = JSON.stringify(rows, null, 2);
    var report = document.getElementById('measure-report');
    if (report) { report.textContent = json; }
    var table = document.getElementById('measure-table');
    if (table) {
      var head = '<tr><th>case</th><th>layer</th><th>context</th>'
        + '<th>width attr</th><th>height attr</th><th>style attr</th>'
        + '<th>natural</th><th>rect WxH</th><th>computed W/H</th></tr>';
      var body = rows.map(function (r) {
        return '<tr>' + '<td>' + r.case + '</td><td>' + r.layer + '</td><td>' + r.context + '</td>'
          + '<td>' + (r.attrWidth == null ? '—' : r.attrWidth) + '</td>'
          + '<td>' + (r.attrHeight == null ? '—' : r.attrHeight) + '</td>'
          + '<td>' + (r.attrStyle == null ? '—' : r.attrStyle) + '</td>'
          + '<td>' + r.naturalWidth + '×' + r.naturalHeight + '</td>'
          + '<td>' + r.rectWidth + '×' + r.rectHeight + '</td>'
          + '<td>' + r.computedWidth + ' / ' + r.computedHeight + '</td>'
          + '</tr>';
      }).join('');
      table.innerHTML = '<thead>' + head + '</thead><tbody>' + body + '</tbody>';
    }
    window.__DIAG_MEASUREMENTS__ = rows;
  }
  if (document.readyState === 'loading') {
    window.addEventListener('load', measure);
  } else {
    measure();
  }
  window.addEventListener('load', function () { setTimeout(measure, 120); });
})();
"""

HARNESS_CSS = """
:root { color-scheme: light; }
* { box-sizing: border-box; }
body { margin: 0; padding: 24px; font: 14px/1.6 -apple-system, BlinkMacSystemFont,
  "Segoe UI", "PingFang SC", "Helvetica Neue", Arial, sans-serif; color: #1f2328;
  background: #f6f8fa; }
header, section.panel { background: #fff; border: 1px solid #d0d7de; border-radius: 10px;
  padding: 20px 24px; margin: 0 auto 20px; max-width: 1080px; }
h1 { margin-top: 0; font-size: 22px; }
h2 { font-size: 17px; margin-top: 0; }
h3 { font-size: 15px; margin: 18px 0 6px; }
code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
pre.rst { background: #f6f8fa; border: 1px solid #eaeef2; border-radius: 6px;
  padding: 10px; font-size: 12px; white-space: pre-wrap; margin: 6px 0; }
.diag-case { border: 1px solid #eaeef2; border-radius: 8px; padding: 12px 16px; margin: 14px 0; }
.diag-case h3 { margin-top: 4px; }
.diag-slot { border: 1px dashed #b6c0ca; border-radius: 6px; padding: 10px 12px;
  margin: 10px 0; min-height: 44px; background: #fff; }
.slot-tag { font-size: 11px; color: #6e7781; text-transform: uppercase; letter-spacing: .04em;
  margin-bottom: 6px; }
img { outline: 1px dashed rgba(214, 39, 40, .55); }
.ctx { border-top: 2px solid #d0d7de; padding-top: 12px; margin-top: 18px; }
.ctx-ua .ctx-body { padding: 8px 0; }
.ctx-page .ctx-body { max-width: 720px; margin: 0 auto; padding: 18px;
  border: 1px solid #d0d7de; border-radius: 6px; background: #fff; }
.ctx-page img { max-width: 100%; height: auto; }
.ctx-page img.align-right { float: right; margin: 4px 0 12px 20px; }
.ctx-page img.align-left { float: left; margin: 4px 20px 12px 0; }
.ctx-narrow .ctx-body { width: 320px; padding: 12px; border: 1px solid #d0d7de;
  border-radius: 6px; background: #fff; }
.ctx-narrow img { max-width: 100%; height: auto; }
.ctx-narrow img.align-right { float: right; margin: 0 0 8px 12px; }
#measure-table { border-collapse: collapse; width: 100%; font-size: 12px; margin: 10px 0; }
#measure-table th, #measure-table td { border: 1px solid #d0d7de; padding: 4px 8px;
  text-align: left; vertical-align: top; }
#measure-table th { background: #f6f8fa; }
#measure-report { background: #0d1117; color: #c9d1d9; padding: 12px; border-radius: 6px;
  font-size: 11px; overflow: auto; max-height: 420px; white-space: pre; }
.badge { display: inline-block; font-size: 11px; padding: 1px 8px; border-radius: 999px;
  background: #ddf4ff; color: #0969da; margin-left: 8px; }
"""

CONTEXTS = [
    ("ua", "ua-default", "上下文 A：无详情页 CSS（近似 HTML 预览/裸片段，尺寸只由 HTML 属性与固有尺寸决定）"),
    ("page", "package-page-like", "上下文 B：包详情页式 CSS（容器 720px；`img{max-width:100%;height:auto}`；align 浮动）——用前请替换为线上真实样式"),
    ("narrow", "narrow-320", "上下文 C：320px 窄栏/移动端容器 + 同一套响应式 img 规则"),
]


def build_harness(results: list[dict[str, Any]]) -> Path:
    local_ids = {case["id"] for case in LOCAL_CASES}
    local = [r for r in results if r["id"] in local_ids]
    by_id = {r["id"]: r for r in local}

    cards_preclean: list[str] = []
    for case in LOCAL_CASES:
        result = by_id[case["id"]]
        cards_preclean.append(
            f'<article class="diag-case" data-case="{case["id"]}">'
            f"<h3>{html_lib.escape(case['title'])}</h3>"
            f'<pre class="rst">{html_lib.escape(case["rst"].rstrip())}</pre>'
            '<div class="diag-slot" data-case="' + case["id"] + '" '
            'data-layer="pre-clean" data-context="translator-raw">'
            '<div class="slot-tag">Stage 2 输出 · nh3 清洗前（内联 style 仍被浏览器采用）</div>'
            f'{result["stage2_pre_clean_html"]}'
            "</div></article>"
        )

    context_sections: list[str] = []
    for key, context_label, description in CONTEXTS:
        slots: list[str] = []
        for case in LOCAL_CASES:
            result = by_id[case["id"]]
            slots.append(
                f'<div class="diag-slot" data-case="{case["id"]}" '
                f'data-layer="final" data-context="{context_label}">'
                f'<div class="slot-tag">{case["id"]} · 最终 DOM 片段</div>'
                f'{result["stage3_final_html"]}'
                "</div>"
            )
        context_sections.append(
            f'<section class="ctx ctx-{key}" data-context="{context_label}">'
            f"<h3>{html_lib.escape(description)}</h3>"
            f'<div class="ctx-body">{"".join(slots)}</div></section>'
        )

    harness = f"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>readme_renderer RST 图片尺寸布局诊断</title>
<style>{HARNESS_CSS}</style>
</head>
<body>
<header>
  <h1>RST 图表尺寸链路 · 布局诊断 harness</h1>
  <p>本页由 <code>diagnostics/image_layout_trace.py</code> 生成。红色虚线框为每个
  <code>&lt;img&gt;</code> 的实际边框盒；下方表格与 <code>#measure-report</code>
  由页面脚本在 load 后写入 <code>getBoundingClientRect()</code> 与计算样式。
  可直接用浏览器打开本文件，或用脚本的无头模式重跑。</p>
</header>
<section class="panel">
  <h2>① 翻译器原始输出（Stage 2，清洗前）<span class="badge">style 生效</span></h2>
  <p>这里嵌入的是 Docutils 翻译器在 <code>nh3.clean</code> 之前的输出：
  Docutils 0.23 把带单位/scale 计算结果写进 <code>style</code>，
  readme_renderer 的 <code>emptytag</code> 覆盖又把原始 width/height 字符串注入属性。
  未经过清洗，因此内联 <code>style</code> 会被浏览器采用——这是“管线本意尺寸”。</p>
  {"".join(cards_preclean)}
</section>
<section class="panel">
  <h2>② 最终 DOM（Stage 3/4，nh3 清洗后）在三种布局上下文</h2>
  <p>线上 <code>readme_renderer.render()</code> 的产物：<code>style</code> 不在
  <code>img</code> 属性白名单中会被 nh3 移除，浏览器只看得到
  <code>width</code>/<code>height</code> 属性（原始 RST 字符串）、class 与页面 CSS。</p>
  {"".join(context_sections)}
</section>
<section class="panel">
  <h2>③ 浏览器实测数据</h2>
  <table id="measure-table"></table>
  <pre id="measure-report">measurements pending…</pre>
</section>
<script>{MEASURE_JS}</script>
</body>
</html>
"""
    HARNESS_PATH.write_text(harness, encoding="utf-8")
    return HARNESS_PATH


# ---------------------------------------------------------------------------
# Optional headless-browser measurement
# ---------------------------------------------------------------------------

BROWSER_CANDIDATES = [
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    os.environ.get("CHROME_BIN", ""),
    shutil.which("google-chrome") or "",
    shutil.which("chromium") or "",
    shutil.which("chromium-browser") or "",
]


class _ReportExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._in_report = False
        self.parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "pre" and dict(attrs).get("id") == "measure-report":
            self._in_report = True

    def handle_endtag(self, tag: str) -> None:
        if tag == "pre":
            self._in_report = False

    def handle_data(self, data: str) -> None:
        if self._in_report:
            self.parts.append(data)


def run_browser_measurements() -> dict[str, Any]:
    executable = next((p for p in BROWSER_CANDIDATES if p and Path(p).is_file()), None)
    if not executable:
        result = {"status": "no_browser", "message": "未找到 Chrome/Chromium；请用浏览器打开 harness.html"}
        BROWSER_JSON.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        return result

    profile_dir = Path(tempfile.mkdtemp(prefix="imgdiag-chrome-", dir=os.environ.get("TMPDIR") or None))
    command = [
        executable,
        "--headless=new",
        "--no-sandbox",
        "--disable-gpu",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-crash-reporter",
        "--disable-breakpad",
        f"--user-data-dir={profile_dir}",
        "--virtual-time-budget=6000",
        "--dump-dom",
        HARNESS_PATH.as_uri(),
    ]
    try:
        completed = subprocess.run(command, capture_output=True, text=True, timeout=90)
    except (OSError, subprocess.SubprocessError) as exc:
        result = {"status": "browser_launch_failed", "error": repr(exc), "command": " ".join(command)}
        BROWSER_JSON.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        return result

    extractor = _ReportExtractor()
    extractor.feed(completed.stdout)
    report_text = "".join(extractor.parts).strip()
    if report_text and report_text != "measurements pending…":
        try:
            rows = json.loads(report_text)
        except json.JSONDecodeError:
            rows = None
        if rows is not None:
            result = {"status": "ok", "browser": executable, "rows": rows}
            BROWSER_JSON.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
            return result

    stderr_tail = completed.stderr.strip().splitlines()[-8:]
    result = {
        "status": "dump_without_report",
        "browser": executable,
        "returncode": completed.returncode,
        "stderr_tail": stderr_tail,
        "manual_command": (
            f'"{executable}" --headless=new --dump-dom "{HARNESS_PATH.as_uri()}" '
            "> diagnostics/out/chrome-dump.html  # then inspect #measure-report"
        ),
        "hint": "本沙箱可能禁止浏览器的 Unix socket/写 profile；请在沙箱外或你自己的终端运行 harness",
    }
    BROWSER_JSON.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    return result


# ---------------------------------------------------------------------------
# Contract checks (used by --check and by tests)
# ---------------------------------------------------------------------------

def _first_img(result: dict[str, Any]) -> dict[str, str]:
    images = result["stage4_images"]
    assert images, f"{result['id']}: no <img> in final DOM"
    return images[0]["attrs"]


def run_checks(results: list[dict[str, Any]], assets: dict[str, tuple[int, int]]) -> list[str]:
    by_id = {r["id"]: r for r in results}
    failures: list[str] = []

    def expect(condition: bool, message: str) -> None:
        if condition:
            print(f"  PASS  {message}")
        else:
            print(f"  FAIL  {message}")
            failures.append(message)

    print("Contract checks:")
    expect(assets.get(PNG_EXPLICIT.name) == (400, 200), "generated explicit sample is 400x200")
    expect(assets.get(PNG_NATURAL.name) == (200, 100), "generated natural sample is 200x100")

    explicit = _first_img(by_id["explicit_wh"])
    expect(explicit.get("width") == "200" and explicit.get("height") == "100",
           "explicit_wh final img carries width=200 height=100 attributes")
    expect("style" not in explicit, "explicit_wh final img has no style attribute")

    unitful = _first_img(by_id["unitful_attrs"])
    expect(unitful.get("width") == "25.0%" and unitful.get("height") == "100px",
           "unitful_attrs final img keeps raw width=25.0% height=100px strings")
    expect("style" not in unitful, "unitful_attrs: docutils style was stripped by nh3")
    expect(unitful.get("class") == "align-right", "unitful_attrs keeps align-right class")

    scale_only = _first_img(by_id["scale_only"])
    expect("width" not in scale_only and "height" not in scale_only and "style" not in scale_only,
           "scale_only final img has NO width/height/style (scale cannot be applied without probe)")
    pil_events = [e for e in by_id["scale_only"]["stage2_events"]
                  if e["stage"] == "read_size_with_PIL_hook_called"]
    expect(bool(pil_events), "scale_only: docutils invoked the read_size_with_PIL hook")
    expect(not by_id["scale_only"]["stage3_render_warnings"].strip(),
           "scale_only: render emits no warnings (no fatal SystemMessage)")

    no_dims = _first_img(by_id["no_dims"])
    expect("width" not in no_dims and "height" not in no_dims,
           "no_dims final img has no dimension attributes (browser uses intrinsic size)")

    plus_scale = _first_img(by_id["explicit_plus_scale"])
    expect(plus_scale.get("width") == "200px" and plus_scale.get("height") == "100px",
           "explicit_plus_scale final img keeps RAW unscaled 200px/100px")
    expect("style" not in plus_scale, "explicit_plus_scale scaled style is stripped by nh3")
    decision = next(e for e in by_id["explicit_plus_scale"]["stage2_events"]
                    if e["stage"] == "image_size_decision")
    expect("width: 100px" in decision["size_atts_returned"].get("style", "")
           and "height: 50px" in decision["size_atts_returned"].get("style", ""),
           "explicit_plus_scale: translator did compute scale -> style width:100px;height:50px")

    fixture_expected = (REPO_ROOT / "tests/fixtures/test_rst_png_attrs.html").read_text(encoding="utf-8")
    expect(by_id["fixture_png_attrs"]["stage3_final_html"] == fixture_expected.strip(),
           "fixture_png_attrs trace reproduces tests/fixtures/test_rst_png_attrs.html exactly")

    return failures


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="run stage trace plus contract assertions (for CI)")
    parser.add_argument("--no-browser", action="store_true",
                        help="skip the optional headless-browser measurement")
    args = parser.parse_args(argv)

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    CASES_DIR.mkdir(parents=True, exist_ok=True)

    print("[1/5] Generating local PNG fixtures ...")
    assets = ensure_assets()
    for name, size in assets.items():
        print(f"      {ASSETS_DIR / name} -> {size[0]}x{size[1]}")

    all_cases = LOCAL_CASES + load_fixture_cases()
    recorder = TranslatorRecorder()
    recorder.install()
    results: list[dict[str, Any]] = []
    try:
        print(f"[2/5] Tracing {len(all_cases)} RST cases through parse/translator/clean/DOM ...")
        for case in all_cases:
            result = trace_case(case, recorder)
            results.append(result)
            (CASES_DIR / f"{case['id']}.rst").write_text(case["rst"], encoding="utf-8")
            (CASES_DIR / f"{case['id']}.final.html").write_text(
                result["stage3_final_html"] + "\n", encoding="utf-8")
            (CASES_DIR / f"{case['id']}.pre-clean.html").write_text(
                result["stage2_pre_clean_html"] + "\n", encoding="utf-8")
            first = result["stage4_images"][0]["attrs"] if result["stage4_images"] else {}
            print(f"      - {case['id']:<22} final img attrs: "
                  f"{ {k: first.get(k) for k in ('width', 'height', 'style', 'class') if k in first} }")
    finally:
        recorder.restore()

    environment = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "docutils": docutils.__version__,
        "nh3": nh3.__version__,
        "readme_renderer": getattr(rst_mod, "__version__", "unknown"),
        "repo_root": str(REPO_ROOT),
    }
    TRACE_JSON.write_text(
        json.dumps({"environment": environment, "assets": {k: list(v) for k, v in assets.items()},
                     "cases": results}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    write_trace_markdown(results, assets)
    print(f"[3/5] Wrote {TRACE_JSON.relative_to(REPO_ROOT)} and {TRACE_MD.relative_to(REPO_ROOT)}")

    print("[4/5] Building browser harness ...")
    harness = build_harness(results)
    print(f"      {harness.relative_to(REPO_ROOT)}")

    browser_result: dict[str, Any] = {"status": "skipped"}
    if not args.no_browser:
        print("[5/5] Trying headless Chromium measurement ...")
        browser_result = run_browser_measurements()
        print(f"      browser measurement status: {browser_result.get('status')}")
    else:
        print("[5/5] Browser measurement skipped (--no-browser)")
        BROWSER_JSON.write_text(json.dumps(browser_result, ensure_ascii=False, indent=2),
                                encoding="utf-8")

    if args.check:
        failures = run_checks(results, assets)
        if failures:
            print(f"\n{len(failures)} contract check(s) failed.")
            return 1
        print("\nAll contract checks passed.")

    print("\nDone. Rerun stages manually:")
    print("  RST -> HTML (public CLI): .venv/bin/python -m readme_renderer -f rst "
          "tests/fixtures/test_rst_png_attrs.rst")
    print(f"  Open harness:             open {HARNESS_PATH}")
    if browser_result.get("status") != "ok":
        print("  Headless measure:         \"<Chrome>\" --headless=new --dump-dom "
              f"\"{HARNESS_PATH.as_uri()}\"")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
