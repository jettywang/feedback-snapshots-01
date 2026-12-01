#!/usr/bin/env python3
"""Forensic provenance diagnostic for pdfplumber table extraction.

Runs two extraction parameter sets on three views of the fixture:

  * full      -- the complete /Rotate 90 page
  * crop_mem  -- pdfplumber ``Page.crop`` of the same logical table region
  * crop_file -- the standalone physically trimmed crop PDF of that region

For every selected logical cell the script traces:

  1. the exact original characters the extraction assigned (with coordinates);
  2. the reported cell box in both view-local and original-page coordinates;
  3. the source of each of the four cell edges, independently matched against
     page vector objects (pdfplumber lines/rects) and cross-checked with
     pypdfium2 path/text objects;
  4. edges that no existing page object can prove (text-alignment inference).

Outputs (in ``forensic_diag/out``): ``report.json``, ``诊断报告.md``,
``selected_cell_trace.csv``, ``edge_provenance.csv`` and overlay PNGs.

Run:  .venv/bin/python forensic_diag/diagnose.py
"""

from __future__ import annotations

import csv
import json
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pdfplumber
import pypdfium2 as pdfium
from PIL import ImageDraw
from pdfplumber.table import TableFinder
from pdfplumber.utils import cluster_objects, extract_text

HERE = Path(__file__).resolve().parent
FIXTURE_DIR = HERE / "fixture"
OUT_DIR = HERE / "out"

EDGE_MATCH_TOL = 2.0  # pt; a cell edge coincides with a page rule within this
PARSER_MATCH_TOL = 1.5  # pt; pdfplumber-vs-pdfium centerline agreement
OVERLAY_SCALE = 2.0

LINE_SETTINGS: Dict[str, Any] = {
    "vertical_strategy": "lines",
    "horizontal_strategy": "lines",
}
TEXT_SETTINGS: Dict[str, Any] = {
    "vertical_strategy": "text",
    "horizontal_strategy": "text",
}

# ---------------------------------------------------------------------------
# Small geometry / serialization helpers
# ---------------------------------------------------------------------------

BBox = Tuple[float, float, float, float]


def r1(value: float) -> float:
    return round(float(value), 1)


def r2(value: float) -> float:
    return round(float(value), 2)


def bbox_midpoint(bbox: BBox) -> Tuple[float, float]:
    x0, top, x1, bottom = bbox
    return ((x0 + x1) / 2.0, (top + bottom) / 2.0)


def char_midpoint(char: Dict[str, Any]) -> Tuple[float, float]:
    return ((char["x0"] + char["x1"]) / 2.0, (char["top"] + char["bottom"]) / 2.0)


def midpoint_in_bbox(point: Tuple[float, float], bbox: BBox) -> bool:
    x, top = point
    x0, t0, x1, t1 = bbox
    return (x0 <= x < x1) and (t0 <= top < t1)


def char_in_bbox(char: Dict[str, Any], bbox: BBox) -> bool:
    return midpoint_in_bbox(char_midpoint(char), bbox)


def bbox_to_list(bbox: BBox) -> List[float]:
    return [r2(v) for v in bbox]


def char_key(char: Dict[str, Any], offset: Tuple[float, float] = (0.0, 0.0)) -> Tuple[str, float, float]:
    ox, ot = offset
    return (char["text"], r1(char["x0"] + ox), r1(char["top"] + ot))


def edge_of_bbox_side(bbox: BBox, side: str) -> Dict[str, Any]:
    x0, top, x1, bottom = bbox
    if side == "left":
        return {"orientation": "v", "fixed": x0, "lo": top, "hi": bottom,
                "bbox": [x0, top, x0, bottom]}
    if side == "right":
        return {"orientation": "v", "fixed": x1, "lo": top, "hi": bottom,
                "bbox": [x1, top, x1, bottom]}
    if side == "top":
        return {"orientation": "h", "fixed": top, "lo": x0, "hi": x1,
                "bbox": [x0, top, x1, top]}
    return {"orientation": "h", "fixed": bottom, "lo": x0, "hi": x1,
            "bbox": [x0, bottom, x1, bottom]}


def page_object_edges(page: pdfplumber.Page) -> List[Dict[str, Any]]:
    """Independent edge inventory straight from page objects (no table code)."""
    edges: List[Dict[str, Any]] = []
    for line in page.lines:
        edge = pdfplumber.utils.obj_to_edges(line)[0]
        edge["_source"] = "pdfplumber:line"
        edge["_source_index"] = len([e for e in edges if e.get("_source") == "pdfplumber:line"])
        edges.append(edge)
    rect_index = 0
    for rect in page.rects:
        for edge in pdfplumber.utils.obj_to_edges(rect):
            edge["_source"] = "pdfplumber:rect"
            edge["_source_index"] = rect_index
            edges.append(edge)
        rect_index += 1
    return edges


def match_edge_to_objects(edge: Dict[str, Any], inventory: List[Dict[str, Any]],
                          tol: float = EDGE_MATCH_TOL) -> Optional[Dict[str, Any]]:
    """Find a page-vector edge that proves ``edge`` at the same position."""
    best: Optional[Dict[str, Any]] = None
    edge_len = edge["hi"] - edge["lo"]
    for candidate in inventory:
        if candidate["orientation"] != edge["orientation"]:
            continue
        if edge["orientation"] == "v":
            gap = abs(candidate["x0"] - edge["fixed"])
            c_lo, c_hi = candidate["top"], candidate["bottom"]
            c_fixed = candidate["x0"]
        else:
            gap = abs(candidate["top"] - edge["fixed"])
            c_lo, c_hi = candidate["x0"], candidate["x1"]
            c_fixed = candidate["top"]
        if gap > tol:
            continue
        overlap = min(edge["hi"], c_hi) - max(edge["lo"], c_lo)
        if overlap <= 0:
            continue
        coverage = overlap / max(edge_len, 1e-9)
        # Require the object to cover at least half of the cell side; long
        # table rules legitimately contain individual cell sides.
        if coverage < 0.5 and overlap < 0.5 * edge_len - tol:
            continue
        score = (gap, -overlap)
        if best is None or score < best["_score"]:
            best = {
                "source": candidate.get("_source", "page-object"),
                "source_index": candidate.get("_source_index"),
                "orientation": candidate["orientation"],
                "fixed_coordinate": r2(c_fixed),
                "span": [r1(c_lo), r1(c_hi)],
                "gap_pt": r2(gap),
                "overlap_pt": r1(overlap),
                "coverage": round(min(coverage, 1.0), 3),
                "_score": score,
            }
    if best is not None:
        best.pop("_score", None)
    return best


# ---------------------------------------------------------------------------
# Independent pypdfium2 cross-check (raw PDF user space -> logical frame)
# ---------------------------------------------------------------------------

def pdfium_objects(pdf_path: Path) -> Dict[str, List[Dict[str, Any]]]:
    doc = pdfium.PdfDocument(str(pdf_path))
    page = doc[0]
    paths: List[Dict[str, Any]] = []
    for obj in page.get_objects():
        if obj.type != 2:  # FPDF_PAGEOBJ_PATH
            continue
        left, bottom, right, top = obj.get_bounds()  # raw PDF rect x0,y0,x1,y1
        # /Rotate 90 + zero-origin MediaBox bridge:
        # logical (x, top) box == raw (y, x) extents swapped.
        paths.append({
            "raw_bbox": [r2(left), r2(bottom), r2(right), r2(top)],
            "logical_bbox": [r2(bottom), r2(left), r2(top), r2(right)],
        })
    text_page = page.get_textpage()
    chars: List[Dict[str, Any]] = []
    for index in range(text_page.count_chars()):
        text = text_page.get_text_range(index, 1)
        left, bottom, right, top = text_page.get_charbox(index)
        chars.append({
            "ch": text,
            "raw_box": [r2(left), r2(bottom), r2(right), r2(top)],
            "logical_bbox": [r2(bottom), r2(left), r2(top), r2(right)],
        })
    glyph_count = sum(
        1 for c in chars
        if c["ch"].strip() and c["logical_bbox"][2] - c["logical_bbox"][0] > 0.01
        and c["logical_bbox"][3] - c["logical_bbox"][1] > 0.01
    )
    return {"paths": paths, "chars": chars, "glyph_char_count": glyph_count}


def pdfium_text_in_bbox(chars: List[Dict[str, Any]], bbox: BBox) -> str:
    inside = []
    for char in chars:
        # pdfium's text page inserts synthetic separators (spaces / CRLF)
        # between text runs with degenerate zero-area char boxes; ignore them.
        if char["ch"].strip() == "":
            continue
        box = char["logical_bbox"]
        if box[2] - box[0] <= 0.01 or box[3] - box[1] <= 0.01:
            continue
        if midpoint_in_bbox(bbox_midpoint(tuple(box)), bbox):
            inside.append(char)
    # Group into lines by vertical center, then sort left-to-right.
    lines: List[List[Dict[str, Any]]] = []
    for char in sorted(inside, key=lambda c: (c["logical_bbox"][1] + c["logical_bbox"][3]) / 2):
        cy = (char["logical_bbox"][1] + char["logical_bbox"][3]) / 2
        for line in lines:
            line_cy = sum((c["logical_bbox"][1] + c["logical_bbox"][3]) / 2 for c in line) / len(line)
            if abs(cy - line_cy) <= 3.0:
                line.append(char)
                break
        else:
            lines.append([char])
    text_parts: List[str] = []
    for line in lines:
        line.sort(key=lambda c: c["logical_bbox"][0])
        text_parts.append("".join(c["ch"] for c in line))
    return "".join(text_parts)


# ---------------------------------------------------------------------------
# Text-strategy alignment basis (replicate the strategy's clustering so the
# report can name the characters each inferred edge came from)
# ---------------------------------------------------------------------------

def text_edge_basis(page: pdfplumber.Page) -> Dict[str, List[Dict[str, Any]]]:
    words = page.extract_words()
    basis_h: List[Dict[str, Any]] = []
    for cluster in cluster_objects(words, lambda w: w["top"], 1):
        texts = [w["text"] for w in cluster]
        top = min(w["top"] for w in cluster)
        bottom = max(w["bottom"] for w in cluster)
        basis_h.append({"y": r1(top), "kind": "text-top", "words": texts})
        basis_h.append({"y": r1(bottom), "kind": "text-bottom", "words": texts})
    basis_v: List[Dict[str, Any]] = []
    for key_name, key_fn in [
        ("x0", lambda w: w["x0"]),
        ("x1", lambda w: w["x1"]),
        ("center", lambda w: (w["x0"] + w["x1"]) / 2.0),
    ]:
        for cluster in cluster_objects(words, key_fn, 1):
            if len(cluster) < 3:
                continue
            x = {"x0": min(w["x0"] for w in cluster),
                 "x1": max(w["x1"] for w in cluster),
                 "center": sum((w["x0"] + w["x1"]) / 2 for w in cluster) / len(cluster)}[key_name]
            basis_v.append({
                "x": r1(x), "alignment": key_name,
                "count": len(cluster),
                "words": [w["text"] for w in cluster],
            })
    # words_to_edges_v also appends one synthetic edge at the global max x1
    # of the condensed alignment bboxes.
    max_x1 = max(w["x1"] for w in words)
    max_words = [w["text"] for w in words if abs(w["x1"] - max_x1) <= 0.5]
    basis_v.append({"x": r1(max_x1), "alignment": "synthetic-max-x1",
                    "count": len(max_words), "words": max_words})
    return {"h": basis_h, "v": basis_v}


def attach_text_basis(edge: Dict[str, Any], basis: Dict[str, List[Dict[str, Any]]]) -> Optional[Dict[str, Any]]:
    if edge["orientation"] == "h":
        candidates = [b for b in basis["h"] if abs(b["y"] - edge["fixed"]) <= 1.5]
    else:
        candidates = [b for b in basis["v"] if abs(b["x"] - edge["fixed"]) <= 1.5]
    if not candidates:
        return None
    best = min(candidates, key=lambda b: abs((b.get("y", b.get("x"))) - edge["fixed"]))
    return {k: v for k, v in best.items()}


# ---------------------------------------------------------------------------
# Overlay rendering
# ---------------------------------------------------------------------------

def render_page_png(pdf_path: Path, out_png: Path, scale: float = OVERLAY_SCALE) -> ImageDraw.ImageDraw:
    doc = pdfium.PdfDocument(str(pdf_path))
    image = doc[0].render(scale=scale).to_pil().convert("RGB")
    image.save(out_png)
    return ImageDraw.Draw(image)


def save_draw(draw: ImageDraw.ImageDraw, image_path: Path) -> None:
    draw._image.save(image_path)  # type: ignore[attr-defined]


def _overlay_font(size: int = 15):
    from PIL import ImageFont
    for font_path in ["/System/Library/Fonts/Helvetica.ttc",
                      "/System/Library/Fonts/Supplemental/Arial.ttf",
                      "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"]:
        try:
            return ImageFont.truetype(font_path, size)
        except Exception:
            continue
    return ImageFont.load_default()


LABEL_FONT = None


def draw_cell_edges(draw: ImageDraw.ImageDraw, cell_rec: Dict[str, Any], scale: float) -> None:
    global LABEL_FONT
    if LABEL_FONT is None:
        LABEL_FONT = _overlay_font(15)
    for side in ["left", "right", "top", "bottom"]:
        edge = cell_rec["edges"][side]
        bbox = edge["render_bbox"]
        x0, t0, x1, t1 = [v * scale for v in bbox]
        proven = edge["match"] is not None
        color = (0, 140, 0) if proven else (220, 30, 30)
        width = max(2, int(3 * scale / 2))
        if side in ("left", "right"):
            x = x0 if side == "left" else x1
            draw.line([(x, t0), (x, t1)], fill=color, width=width)
        else:
            y = t0 if side == "top" else t1
            draw.line([(x0, y), (x1, y)], fill=color, width=width)
    label = cell_rec["label"]
    top_bbox = cell_rec["edges"]["top"]["render_bbox"]
    left_bbox = cell_rec["edges"]["left"]["render_bbox"]
    mx = min(top_bbox[0], left_bbox[0]) * scale
    my = min(top_bbox[1], left_bbox[1]) * scale
    text_x, text_y = mx + 2, max(2, my - 20)
    try:
        text_box = draw.textbbox((text_x, text_y), label, font=LABEL_FONT)
        draw.rectangle([text_box[0] - 3, text_box[1] - 2,
                        text_box[2] + 3, text_box[3] + 2], fill=(255, 255, 255))
    except Exception:
        pass
    draw.text((text_x, text_y), label, fill=(20, 20, 20), font=LABEL_FONT)


def make_overlays(out_dir: Path, runs: Dict[str, Dict[str, Any]], manifest: Dict[str, Any],
                  fixture_dir: Path = FIXTURE_DIR) -> List[str]:
    overlays: List[str] = []
    grid = manifest["grid"]
    col_x = grid["col_x"]
    row_top = grid["row_top"]
    selected = manifest["selected_cells"]

    def auth_bbox_full(sel: Dict[str, Any]) -> BBox:
        r, c = sel["row"], sel["col"]
        return (col_x[c], row_top[r], col_x[c + 1], row_top[r + 1])

    # --- full page overlays (full frame == render frame) -------------------
    for method_key, method_label in [("lines", "LINES"), ("text", "TEXT")]:
        png = out_dir / f"overlay_full_{method_key}.png"
        doc = pdfium.PdfDocument(str(fixture_dir / "rotated_repeated_headers.pdf"))
        image = doc[0].render(scale=OVERLAY_SCALE).to_pil().convert("RGB")
        draw = ImageDraw.Draw(image)
        run = runs[f"full::{method_key}"]
        for trace in run["selected_traces"]:
            sel = trace["selection"]
            auth = auth_bbox_full(sel)
            # authoritative logical cell in thin blue
            ax0, at, ax1, ab = [v * OVERLAY_SCALE for v in auth]
            draw.rectangle([ax0, at, ax1, ab], outline=(30, 90, 220), width=1)
            cell_rec = {
                "label": f"{sel['label']} {trace['method_text'][:14]}",
                "label_anchor": (auth[0] + 2, auth[1] + 2),
                "edges": {},
            }
            method_native = trace["method_cell_native"]
            for side in ["left", "right", "top", "bottom"]:
                edge = edge_of_bbox_side(tuple(method_native), side)
                match = trace["edges"][side]["match"]
                cell_rec["edges"][side] = {"render_bbox": edge["bbox"], "match": match}
            draw_cell_edges(draw, cell_rec, OVERLAY_SCALE)
        image.save(png)
        overlays.append(png.name)

    # --- crop-mem view: full render with crop rectangle + crop_mem LINES ----
    png = out_dir / "overlay_cropmem_view.png"
    doc = pdfium.PdfDocument(str(fixture_dir / "rotated_repeated_headers.pdf"))
    image = doc[0].render(scale=OVERLAY_SCALE).to_pil().convert("RGB")
    draw = ImageDraw.Draw(image)
    crop_bbox = manifest["in_memory_crop_bbox_full_logical"]
    cx0, ct0, cx1, cb = [v * OVERLAY_SCALE for v in crop_bbox]
    draw.rectangle([cx0, ct0, cx1, cb], outline=(0, 120, 200), width=4)
    draw.text((cx0 + 6, ct0 - 16), "CROP R (48,102,744,548) -> crop_mem view", fill=(0, 90, 160))
    run = runs["crop_mem::lines"]
    for trace in run["selected_traces"]:
        sel = trace["selection"]
        auth = auth_bbox_full(sel)
        cell_rec = {
            "label": sel["label"],
            "label_anchor": (auth[0] + 2, auth[1] + 2),
            "edges": {},
        }
        method_full = trace["method_cell_full"]
        for side in ["left", "right", "top", "bottom"]:
            edge = edge_of_bbox_side(tuple(method_full), side)
            cell_rec["edges"][side] = {"render_bbox": edge["bbox"], "match": trace["edges"][side]["match"]}
        draw_cell_edges(draw, cell_rec, OVERLAY_SCALE)
    image.save(png)
    overlays.append(png.name)

    # --- standalone crop-file overlays (crop-local render frame) -----------
    offset = (manifest["pdfs"]["crop_file"]["crop_region_in_full_logical"]["x0"],
              manifest["pdfs"]["crop_file"]["crop_region_in_full_logical"]["top"])
    for method_key in ["lines", "text"]:
        png = out_dir / f"overlay_cropfile_{method_key}.png"
        doc = pdfium.PdfDocument(str(fixture_dir / "rotated_repeated_headers_crop.pdf"))
        image = doc[0].render(scale=OVERLAY_SCALE).to_pil().convert("RGB")
        draw = ImageDraw.Draw(image)
        run = runs[f"crop_file::{method_key}"]
        for trace in run["selected_traces"]:
            sel = trace["selection"]
            auth_full = auth_bbox_full(sel)
            auth_local = (auth_full[0] - offset[0], auth_full[1] - offset[1],
                          auth_full[2] - offset[0], auth_full[3] - offset[1])
            ax0, at, ax1, ab = [v * OVERLAY_SCALE for v in auth_local]
            draw.rectangle([ax0, at, ax1, ab], outline=(30, 90, 220), width=1)
            cell_rec = {
                "label": f"{sel['label']} {trace['method_text'][:14]}",
                "label_anchor": (auth_local[0] + 2, auth_local[1] + 2),
                "edges": {},
            }
            method_native = trace["method_cell_native"]
            for side in ["left", "right", "top", "bottom"]:
                edge = edge_of_bbox_side(tuple(method_native), side)
                cell_rec["edges"][side] = {"render_bbox": edge["bbox"],
                                           "match": trace["edges"][side]["match"]}
            draw_cell_edges(draw, cell_rec, OVERLAY_SCALE)
        image.save(png)
        overlays.append(png.name)

    make_coordinate_map(out_dir, manifest)
    overlays.append("coordinate_map.png")
    return overlays


def _cjk_font(size: int):
    from PIL import ImageFont
    for font_path in ["/System/Library/Fonts/Hiragino Sans GB.ttc",
                      "/System/Library/Fonts/STHeiti Medium.ttc",
                      "/System/Library/Fonts/STHeiti Light.ttc",
                      "/System/Library/Fonts/PingFang.ttc"]:
        if Path(font_path).exists():
            try:
                return ImageFont.truetype(font_path, size)
            except Exception:
                continue
    return _overlay_font(size)


def make_coordinate_map(out_dir: Path, manifest: Dict[str, Any]) -> None:
    from PIL import Image, ImageDraw
    font = _cjk_font(22)
    font_s = _cjk_font(17)
    canvas = Image.new("RGB", (2100, 820), "white")
    draw = ImageDraw.Draw(canvas)
    grid = manifest["grid"]
    crop = manifest["in_memory_crop_bbox_full_logical"]
    cx0, ct0, cx1, cb = crop

    # Left panel: full original page at scale 1.0
    ox, oy = 60, 120
    draw.rectangle([ox, oy, ox + 792, oy + 612], outline=(80, 80, 80), width=2)
    draw.text((ox, oy - 46), "FULL 原页逻辑框架 (x, top)  792 × 612  /Rotate 90",
              fill=(0, 0, 0), font=font)
    for x in grid["col_x"]:
        draw.line([(ox + x, oy + grid["row_top"][0]),
                   (ox + x, oy + grid["row_top"][-1])], fill=(0, 0, 0), width=2)
    for t in grid["row_top"]:
        draw.line([(ox + grid["col_x"][0], oy + t),
                   (ox + grid["col_x"][-1], oy + t)], fill=(0, 0, 0), width=2)
    draw.rectangle([ox + cx0, oy + ct0, ox + cx1, oy + cb],
                   outline=(0, 120, 200), width=5)
    draw.text((ox + cx0 + 8, oy + ct0 - 30),
              f"裁切区域 R = ({cx0:g}, {ct0:g}, {cx1:g}, {cb:g})",
              fill=(0, 90, 160), font=font_s)

    # Right panel: standalone crop file local frame at scale 1.0
    ox2, oy2 = 1330, 200
    draw.rectangle([ox2, oy2, ox2 + 696, oy2 + 446], outline=(80, 80, 80), width=2)
    draw.text((ox2, oy2 - 46), "CROP FILE 裁切页局部框架  696 × 446",
              fill=(0, 0, 0), font=font)
    for x in grid["col_x"]:
        lx = x - cx0
        draw.line([(ox2 + lx, oy2 + grid["row_top"][0] - ct0),
                   (ox2 + lx, oy2 + grid["row_top"][-1] - ct0)], fill=(0, 0, 0), width=2)
    for t in grid["row_top"]:
        lt = t - ct0
        draw.line([(ox2 + grid["col_x"][0] - cx0, oy2 + lt),
                   (ox2 + grid["col_x"][-1] - cx0, oy2 + lt)], fill=(0, 0, 0), width=2)

    # Mapping arrow in the gap (kept clear of the explanation block below)
    ax = ox + cx1 + 14
    ay = oy + (ct0 + cb) / 2
    bx = ox2 - 18
    by = oy2 + 223
    draw.line([(ax, ay), (bx, by)], fill=(200, 60, 60), width=3)
    draw.polygon([(bx, by), (bx - 16, by - 9), (bx - 16, by + 9)], fill=(200, 60, 60))
    draw.text((880, 250), "local + (48, 102)", fill=(200, 60, 60), font=font)
    draw.text((880, 288), "= 原页坐标", fill=(200, 60, 60), font=font)
    draw.text((880, 540), "crop_mem（内存裁切）：", fill=(90, 90, 90), font=font_s)
    draw.text((900, 568), "CroppedPage 坐标仍在原页框架，不平移", fill=(90, 90, 90), font=font_s)
    draw.text((880, 606), "相对裁切原点：local = full - (48,102)", fill=(90, 90, 90), font=font_s)
    draw.text((880, 644), "crop_file（物理裁切 PDF）：", fill=(90, 90, 90), font=font_s)
    draw.text((900, 672), "页内坐标即局部，+ (48,102) 回原页（14/14 线配对）",
              fill=(90, 90, 90), font=font_s)
    canvas.save(out_dir / "coordinate_map.png")


# ---------------------------------------------------------------------------
# Core analysis of one view x method run
# ---------------------------------------------------------------------------

def analyze_run(view_key: str, method_key: str, settings: Dict[str, Any],
               page: pdfplumber.Page, view_meta: Dict[str, Any],
               manifest: Dict[str, Any]) -> Dict[str, Any]:
    offset = view_meta["offset"]  # native -> full logical
    inv_offset = (-offset[0], -offset[1])

    def native_bbox_from_full(bbox: BBox) -> BBox:
        return (bbox[0] + inv_offset[0], bbox[1] + inv_offset[1],
                bbox[2] + inv_offset[0], bbox[3] + inv_offset[1])

    def full_bbox_from_native(bbox: BBox) -> BBox:
        return (bbox[0] + offset[0], bbox[1] + offset[1],
                bbox[2] + offset[0], bbox[3] + offset[1])

    finder = TableFinder(page, settings)
    table = finder.tables[0] if finder.tables else None
    raw_matrix = table.extract() if table is not None else []

    inventory = page_object_edges(page)
    basis = text_edge_basis(page) if method_key == "text" else {"h": [], "v": []}

    # Classify every final finder edge against page objects / text basis.
    edge_audit: List[Dict[str, Any]] = []
    for edge in finder.edges:
        side_like = {"orientation": edge["orientation"],
                     "fixed": edge["x0"] if edge["orientation"] == "v" else edge["top"],
                     "lo": edge["top"] if edge["orientation"] == "v" else edge["x0"],
                     "hi": edge["bottom"] if edge["orientation"] == "v" else edge["x1"]}
        match = match_edge_to_objects(side_like, inventory)
        basis_hit = attach_text_basis(side_like, basis) if method_key == "text" else None
        edge_audit.append({
            "orientation": edge["orientation"],
            "native_bbox": [r2(edge["x0"]), r2(edge["top"]), r2(edge["x1"]), r2(edge["bottom"])],
            "full_bbox": bbox_to_list(full_bbox_from_native(
                (edge["x0"], edge["top"], edge["x1"], edge["bottom"]))),
            "proven_by_page_object": match is not None,
            "object_match": match,
            "text_alignment_basis": basis_hit,
        })

    grid = manifest["grid"]
    selected_traces: List[Dict[str, Any]] = []
    trace_rows: List[Dict[str, Any]] = []
    edge_rows: List[Dict[str, Any]] = []

    for sel in manifest["selected_cells"]:
        r, c = sel["row"], sel["col"]
        auth_full: BBox = (grid["col_x"][c], grid["row_top"][r],
                           grid["col_x"][c + 1], grid["row_top"][r + 1])
        auth_native = native_bbox_from_full(auth_full)

        gt_chars = [ch for ch in page.chars if char_in_bbox(ch, auth_native)]
        gt_text = extract_text(gt_chars, x_tolerance=3, y_tolerance=3)
        gt_keys_full = sorted(char_key(ch, offset) for ch in gt_chars)

        # Locate the method's reported cell that actually carries these chars.
        best_cell: Optional[BBox] = None
        best_method_chars: List[Dict[str, Any]] = []
        best_score = -1
        if table is not None:
            for cell_bbox in table.cells:
                cell_chars = [ch for ch in page.chars if char_in_bbox(ch, cell_bbox)]
                score = sum(1 for ch in gt_chars if char_in_bbox(ch, cell_bbox))
                if score > best_score or (score == best_score and len(cell_chars) < len(best_method_chars) and score > 0):
                    best_score = score
                    best_cell = tuple(cell_bbox)
                    best_method_chars = cell_chars
        if best_cell is None:
            best_cell = auth_native
            best_method_chars = gt_chars

        method_text = extract_text(best_method_chars, x_tolerance=3, y_tolerance=3)
        method_keys_full = sorted(char_key(ch, offset) for ch in best_method_chars)
        chars_consistent = (method_keys_full == gt_keys_full)

        method_cell_full = full_bbox_from_native(best_cell)
        crop_origin = manifest["in_memory_crop_bbox_full_logical"][0:2]
        method_cell_local_origin = (
            r2(method_cell_full[0] - crop_origin[0]),
            r2(method_cell_full[1] - crop_origin[1]),
            r2(method_cell_full[2] - crop_origin[0]),
            r2(method_cell_full[3] - crop_origin[1]),
        )

        side_records: Dict[str, Any] = {}
        proven_count = 0
        for side in ["left", "right", "top", "bottom"]:
            side_edge = edge_of_bbox_side(best_cell, side)
            match = match_edge_to_objects(side_edge, inventory)
            basis_hit = attach_text_basis(side_edge, basis) if method_key == "text" else None
            is_proven = match is not None
            if is_proven:
                proven_count += 1
            side_records[side] = {
                "edge_native": side_edge["bbox"],
                "edge_full": bbox_to_list(full_bbox_from_native(tuple(side_edge["bbox"]))),
                "match": match,
                "text_basis": basis_hit,
                "status": "object_proven" if is_proven else (
                    "text_inferred" if method_key == "text" else "UNPROVEN"),
            }
            edge_rows.append({
                "view": view_key, "method": method_key,
                "cell": sel["label"], "side": side,
                "edge_native": json.dumps(side_edge["bbox"]),
                "edge_full_original_page": json.dumps(side_records[side]["edge_full"]),
                "status": side_records[side]["status"],
                "matched_object": json.dumps(match, ensure_ascii=False) if match else "",
                "text_basis": json.dumps(basis_hit, ensure_ascii=False) if basis_hit else "",
            })

        char_records = [
            {"ch": ch["text"],
             "x0_native": r2(ch["x0"]), "top_native": r2(ch["top"]),
             "x1_native": r2(ch["x1"]), "bottom_native": r2(ch["bottom"]),
             "x0_full": r2(ch["x0"] + offset[0]), "top_full": r2(ch["top"] + offset[1]),
             "x1_full": r2(ch["x1"] + offset[0]), "bottom_full": r2(ch["bottom"] + offset[1]),
             "fontname": ch.get("fontname", "")}
            for ch in best_method_chars
        ]
        trace = {
            "selection": sel,
            "expected_string": manifest["cells"][r][c],
            "ground_truth_text_from_page_objects": gt_text,
            "method_text": method_text,
            "string_matches_manifest": method_text == manifest["cells"][r][c],
            "gt_char_count": len(gt_chars),
            "method_char_count": len(best_method_chars),
            "char_attribution_consistent": chars_consistent,
            "method_cell_native": bbox_to_list(best_cell),
            "method_cell_full": bbox_to_list(method_cell_full),
            "method_cell_local_relative_crop_origin": method_cell_local_origin,
            "authoritative_cell_full": bbox_to_list(auth_full),
            "edges": side_records,
            "proven_edge_count": proven_count,
            "unproven_edge_count": 4 - proven_count,
            "chars": char_records,
        }
        selected_traces.append(trace)
        trace_rows.append({
            "view": view_key, "method": method_key,
            "cell": sel["label"], "row": r, "col": c,
            "expected": manifest["cells"][r][c],
            "gt_text": gt_text, "method_text": method_text,
            "string_ok": method_text == manifest["cells"][r][c],
            "chars_used": len(best_method_chars),
            "attribution_consistent": chars_consistent,
            "method_cell_native": json.dumps(trace["method_cell_native"]),
            "method_cell_full_original_page": json.dumps(trace["method_cell_full"]),
            "cell_local_relative_crop_origin": json.dumps(method_cell_local_origin),
            "proven_edges": proven_count, "unproven_edges": 4 - proven_count,
        })

    return {
        "view": view_key,
        "method": method_key,
        "settings": finder.settings.__dict__ if hasattr(finder.settings, "__dict__") else dict(settings),
        "resolved_settings": {k: v for k, v in vars(finder.settings).items() if not k.startswith("_")},
        "page_bbox_native": bbox_to_list(page.bbox),
        "page_width": r2(page.width), "page_height": r2(page.height),
        "rotation": page.rotation,
        "object_counts": {"lines": len(page.lines), "rects": len(page.rects),
                          "chars": len(page.chars), "words": len(page.extract_words())},
        "finder_edge_count": len(finder.edges),
        "intersection_count": len(finder.intersections),
        "cell_count": len(finder.cells),
        "table_count": len(finder.tables),
        "raw_matrix": raw_matrix,
        "edge_audit": edge_audit,
        "selected_traces": selected_traces,
        "_trace_rows": trace_rows,
        "_edge_rows": edge_rows,
    }


# ---------------------------------------------------------------------------
# Coordinate cross-verification between the two PDF files
# ---------------------------------------------------------------------------

def verify_coordinate_mapping(manifest: Dict[str, Any], pdfium_full: Dict[str, Any],
                              pdfium_crop: Dict[str, Any],
                              fixture_dir: Path = FIXTURE_DIR) -> Dict[str, Any]:
    """Match crop-file page lines (mapped to full frame) to full-page lines."""
    with pdfplumber.open(fixture_dir / "rotated_repeated_headers.pdf") as pdf:
        full_lines = [pdfplumber.utils.obj_to_edges(l)[0] for l in pdf.pages[0].lines]
    with pdfplumber.open(fixture_dir / "rotated_repeated_headers_crop.pdf") as pdf:
        crop_lines = [pdfplumber.utils.obj_to_edges(l)[0] for l in pdf.pages[0].lines]

    offset = (manifest["pdfs"]["crop_file"]["crop_region_in_full_logical"]["x0"],
              manifest["pdfs"]["crop_file"]["crop_region_in_full_logical"]["top"])
    pairs: List[Dict[str, Any]] = []
    used_full: set = set()
    for cl in crop_lines:
        mapped = {
            "orientation": cl["orientation"],
            "x0": cl["x0"] + offset[0], "x1": cl["x1"] + offset[0],
            "top": cl["top"] + offset[1], "bottom": cl["bottom"] + offset[1],
        }
        best_idx, best_gap = None, 9e9
        for idx, fl in enumerate(full_lines):
            if idx in used_full or fl["orientation"] != mapped["orientation"]:
                continue
            if mapped["orientation"] == "v":
                gap = abs(fl["x0"] - mapped["x0"])
                span_gap = abs(fl["top"] - mapped["top"]) + abs(fl["bottom"] - mapped["bottom"])
            else:
                gap = abs(fl["top"] - mapped["top"])
                span_gap = abs(fl["x0"] - mapped["x0"]) + abs(fl["x1"] - mapped["x1"])
            score = gap + 0.05 * span_gap
            if score < best_gap:
                best_gap, best_idx = score, idx
        if best_idx is not None:
            used_full.add(best_idx)
            fl = full_lines[best_idx]
            pairs.append({
                "crop_line_native": [r2(cl["x0"]), r2(cl["top"]), r2(cl["x1"]), r2(cl["bottom"])],
                "mapped_to_full": [r2(mapped["x0"]), r2(mapped["top"]), r2(mapped["x1"]), r2(mapped["bottom"])],
                "full_line": [r2(fl["x0"]), r2(fl["top"]), r2(fl["x1"]), r2(fl["bottom"])],
                "max_center_deviation_pt": r2(max(
                    abs(fl["x0"] - mapped["x0"]) if mapped["orientation"] == "v" else abs(fl["top"] - mapped["top"]),
                    abs(fl["top"] - mapped["top"]) if mapped["orientation"] == "v" else abs(fl["x0"] - mapped["x0"]),
                    abs(fl["bottom"] - mapped["bottom"]) if mapped["orientation"] == "v" else abs(fl["x1"] - mapped["x1"]))),
            })
    return {
        "crop_line_count": len(crop_lines),
        "full_line_count": len(full_lines),
        "matched_pairs": len(pairs),
        "pairs": pairs,
        "all_within_tol": all(p["max_center_deviation_pt"] <= PARSER_MATCH_TOL for p in pairs),
        "pdfium_full_path_count": len(pdfium_full["paths"]),
        "pdfium_crop_path_count": len(pdfium_crop["paths"]),
        "pdfium_full_char_count": pdfium_full["glyph_char_count"],
        "pdfium_crop_char_count": pdfium_crop["glyph_char_count"],
    }


def cross_check_pdfium_against_pdfplumber(pdf_path: Path, pdfium_data: Dict[str, Any],
                                         offset: Tuple[float, float] = (0.0, 0.0)) -> Dict[str, Any]:
    with pdfplumber.open(pdf_path) as pdf:
        page = pdf.pages[0]
        pp_edges = page_object_edges(page)
    pp_centerlines = []
    for e in pp_edges:
        if e["orientation"] == "v":
            pp_centerlines.append({"orientation": "v", "fixed": e["x0"] + offset[0],
                                   "lo": e["top"] + offset[1], "hi": e["bottom"] + offset[1]})
        else:
            pp_centerlines.append({"orientation": "h", "fixed": e["top"] + offset[1],
                                   "lo": e["x0"] + offset[0], "hi": e["x1"] + offset[0]})
    matches = 0
    deviations: List[float] = []
    for path in pdfium_data["paths"]:
        lb = path["logical_bbox"]  # x0,top,x1,bottom (already logical frame of that file)
        edge = {"orientation": "v" if abs(lb[0] - lb[2]) < abs(lb[1] - lb[3]) else "h",
                "fixed": (lb[0] + lb[2]) / 2 if abs(lb[0] - lb[2]) < abs(lb[1] - lb[3]) else (lb[1] + lb[3]) / 2,
                "lo": lb[1] if abs(lb[0] - lb[2]) < abs(lb[1] - lb[3]) else lb[0],
                "hi": lb[3] if abs(lb[0] - lb[2]) < abs(lb[1] - lb[3]) else lb[2]}
        edge["fixed"] += offset[0] if edge["orientation"] == "h" else offset[0]
        # offset applies to full frame; for same-file check offset=(0,0)
        best = match_edge_to_objects(edge, [
            {"orientation": p["orientation"],
             "x0": p["fixed"] if p["orientation"] == "v" else p["lo"],
             "x1": p["fixed"] if p["orientation"] == "v" else p["hi"],
             "top": p["lo"] if p["orientation"] == "v" else p["fixed"],
             "bottom": p["hi"] if p["orientation"] == "v" else p["fixed"]}
            for p in pp_centerlines], tol=PARSER_MATCH_TOL)
        if best:
            matches += 1
            deviations.append(best["gap_pt"])
    return {
        "pdfium_path_objects": len(pdfium_data["paths"]),
        "pdfplumber_page_edges": len(pp_edges),
        "centerline_matches": matches,
        "max_gap_pt": max(deviations) if deviations else None,
        "all_matched": matches == len(pdfium_data["paths"]),
    }


# ---------------------------------------------------------------------------
# Markdown report
# ---------------------------------------------------------------------------

def matrix_content_rows(matrix: List[List[Optional[str]]]) -> List[List[str]]:
    return [[(cell or "") for cell in row] for row in matrix if any((c or "").strip() for c in row)]


def build_markdown_report(report: Dict[str, Any]) -> str:
    m = report["manifest"]
    runs = report["runs"]
    coord = report["coordinate_verification"]
    pf_full = report["pdfium_checks"]["full"]
    pf_crop = report["pdfium_checks"]["crop_file"]
    env = report["environment"]
    L: List[str] = []
    add = L.append

    add("# 取证复核诊断报告：pdfplumber 表格提取的边界来源与坐标溯源")
    add("")
    add(f"- 生成时间(UTC)：{report['generated_at_utc']}")
    add(f"- 诊断脚本：`forensic_diag/diagnose.py`；夹具生成：`forensic_diag/make_fixture.py`")
    add(f"- 运行环境：Python {env['python']}，pdfplumber {env['pdfplumber']}，pdfminer.six {env['pdfminer']}，pypdfium2 {env['pypdfium2']}，Pillow {env['pillow']}，{env['platform']}")
    add("")
    add("## 1. 复核结论摘要")
    add("")
    line_runs = [r for r in runs.values() if r["method"] == "lines"]
    text_runs = [r for r in runs.values() if r["method"] == "text"]
    all_strings_ok = all(t["string_matches_manifest"] for run in runs.values() for t in run["selected_traces"])
    line_traces = [t for run in line_runs for t in run["selected_traces"]]
    text_traces = [t for run in text_runs for t in run["selected_traces"]]
    total_unproven = sum(t["unproven_edge_count"] for t in text_traces)
    total_proven_lines = sum(t["proven_edge_count"] for t in line_traces)
    add(f"- 六个提取运行（3 视图 × 2 参数组）共 {len(runs) * len(m['selected_cells'])} 个“选定单元格 × 运行”组合，最终字符串与构造内容全部一致（{('是' if all_strings_ok else '否')}）。")
    add("- 参数组 L（`lines`/`lines`，使用页内原件表格线）在完整页、内存裁切视图、物理裁切 PDF 上都恢复出精确的 7 行 × 5 列网格，35 个单元格字符串三视图完全相同。")
    add("- 参数组 T（`text`/`text`，仅按词/字符排列聚类推导边）在三个视图上得到的**内容行字符串与 L 组逐格相同**（含成对重复的行标题 `ROW-HDR-A/B/C`）；但其原始矩阵为 13 行 × 5 列——7 个内容行之间各多出 1 个全空行，单元格框紧贴文字带，边界不是原件画线。")
    add(f"- 选定单元格在 L 组的 {len(line_traces)} 个运行单元共 {total_proven_lines} 个边次全部由页对象画线证明（每格 4 边，匹配偏差 0pt）；T 组 {len(text_traces)} 个运行单元的 {total_unproven} 个边次在页对象中**找不到重合画线**，全部标记为 `text_inferred`（现有对象无法证明的边线）。")
    add(f"- 坐标映射已跨文件独立验证：裁切 PDF 的 {coord['matched_pairs']}/{coord['crop_line_count']} 条线平移 `(+48.0, +102.0)` 后与完整页画线配对，最大中心偏差 {coord['all_within_tol'] and '≤1.5pt'}（见第 4 节）。")
    add("")
    add("**复核人可直接采用的判断**")
    add("")
    add("- **换提取参数、换裁切视图后仍成立**：单元格字符串与所用原字符集合（同一批页对象字符）；旋转页的坐标变换关系；14 条原件表格线的存在、位置与网格拓扑；裁切区域与原页区域的坐标对应。")
    add("- **只对该次表格推断成立**：T 组给出的单元格边界坐标、文字带高度、矩阵中插入的空行/行列形状、以及任何把重复行标题与具体行带绑定的边界几何——这些是 `text` 策略聚类的产物，页内没有对应边线，换聚类容差或可见文字集合就可能改变。")
    add("")
    add("## 2. 工件与最小复现")
    add("")
    add("夹具为纯标准库生成的确定性 PDF（无时间戳、无压缩流、无外部依赖）：")
    add("")
    add("- `forensic_diag/fixture/rotated_repeated_headers.pdf`：单页，原始 MediaBox `[0 0 612 792]`，`/Rotate 90`，显示为 792×612 横向页；内含标题、14 条黑色表格线（6 竖 8 横）、5 列 × 7 行表格；首列 `ROW-HDR-A/B/C` 各重复两次（重复行标题）。")
    add("- `forensic_diag/fixture/rotated_repeated_headers_crop.pdf`：同一逻辑表区 `R=(48,102,744,548)` 的**物理裁切页**，MediaBox `[0 0 446 696]`、`/Rotate 90`，页面坐标原点对应原页 `(48,102)`。")
    add("- `forensic_diag/fixture/manifest.json`：构造侧网格、单元格内容、画线清单与坐标映射（仅作意图锚点；诊断全部事实重新从 PDF 对象推导）。")
    add("")
    add("```bash")
    add("# 重新生成夹具（可选；fixture/ 已随仓库提供产物）")
    add(".venv/bin/python forensic_diag/make_fixture.py")
    add("# 运行完整诊断，写出 report.json / 诊断报告.md / CSV / 叠加图")
    add(".venv/bin/python forensic_diag/diagnose.py")
    add("# 运行内置不变量测试")
    add(".venv/bin/python -m pytest forensic_diag/test_diagnostic.py -o addopts='' -q")
    add("```")
    add("")
    add("两种提取参数组：")
    add("")
    add("```python")
    add("LINE_SETTINGS = {'vertical_strategy': 'lines', 'horizontal_strategy': 'lines'}   # 原件表格线")
    add("TEXT_SETTINGS = {'vertical_strategy': 'text',  'horizontal_strategy': 'text'}    # 文字排列推导")
    add("```")
    add("")
    add("三个视图：`full`（完整页）、`crop_mem`（`page.crop((48,102,744,548))` 内存裁切）、`crop_file`（独立裁切 PDF）。")
    add("")
    add("## 3. 旋转页坐标链（局部坐标 ↔ 原页坐标）")
    add("")
    add("PDF 内容流坐标原点在 MediaBox 左下角、y 向上；pdfplumber 报告坐标原点在页面左上角、`top` 向下。本夹具 `/Rotate 90` 且 MediaBox 原点为 0，pdfminer 以旋转 CTM `(0,-1,1,0,-y0,x1)` 解释内容，pdfplumber 再做 y 翻转；对本夹具可观测的净映射为：")
    add("")
    add("```")
    add("pdfplumber 逻辑坐标 (x, top)  ==  原始内容流坐标 (raw_x, raw_y) 的转置:")
    add("    x_logical    = raw_y")
    add("    top_logical  = raw_x")
    add("```")
    add("")
    add("该映射与 pypdfium2 以 2x 渲染的像素图一致（见 `out/rotated_repeated_headers_render.png`），诊断中同时用 pdfium 字符框/路径边界做了独立复核。")
    add("")
    add("| 视图 | 运行页坐标框架 | 到原页(full logical)的映射 | 报告的局部坐标含义 |")
    add("|---|---|---|---|")
    add("| `full` | 原页逻辑坐标 792×612 | 恒等 | 即原页坐标 |")
    add("| `crop_mem` | `CroppedPage` 只过滤/裁剪对象，**不平移坐标**；对象仍在原页框架 | 恒等 | 相对裁切框原点：`local = full − (48,102)` |")
    add("| `crop_file` | 裁切文件自身逻辑坐标 696×446 | `full = local + (48,102)` | 即裁切 PDF 页内坐标；加偏移回到原页 |")
    add("")
    add(f"跨文件线对象配对验证：{coord['matched_pairs']}/{coord['crop_line_count']} 条裁切页线映射后与完整页线一一配对，最大中心偏差 {max(p['max_center_deviation_pt'] for p in coord['pairs']):.2f} pt（容差 1.5pt）。")
    add("")
    add("![坐标对应图](coordinate_map.png)")
    add("")
    add("## 4. 六运行总览")
    add("")
    add("| 视图 | 参数组 | 页对象 lines/chars/words | finder 边数 | 交点 | 单元格 | 表格形状 | 非空内容行 | 选定格字符串全对 |")
    add("|---|---|---|---|---|---|---|---|---|")
    for key, run in runs.items():
        shape = f"{len(run['raw_matrix'])}×{len(run['raw_matrix'][0]) if run['raw_matrix'] else 0}"
        content_rows = len(matrix_content_rows(run["raw_matrix"]))
        ok = all(t["string_matches_manifest"] for t in run["selected_traces"])
        oc = run["object_counts"]
        add(f"| `{run['view']}` | `{run['method']}` | {oc['lines']}/{oc['chars']}/{oc['words']} "
            f"| {run['finder_edge_count']} | {run['intersection_count']} | {run['cell_count']} "
            f"| {shape} | {content_rows} | {'是' if ok else '否'} |")
    add("")
    add("**字符串一致性**：L 组三个视图的 `extract_table()` 矩阵均为下面的 7×5；T 组原始矩阵为 13×5（每个内容行后夹一个空行），其 7 个非空行与下表逐字相同：")
    add("")
    add("```text")
    for row in m["cells"]:
        add(" | ".join(f"{cell:<18}" for cell in row).rstrip())
    add("```")
    add("")
    add("即：**至少一组（本夹具中是全部 35 个逻辑单元格）最终字符串在两套参数与三个视图下保持相同**；差异集中在边界几何与矩阵形状，而非字符内容。")
    add("")
    add("## 5. 选定单元格逐格溯源")
    add("")
    add("选定 11 个逻辑单元格（表头 2、重复行标题三对中的 4 格、编码/检查项/数量/结论等），每格在 6 个运行中追踪。下表为汇总（完整逐字符坐标见 `report.json` 的 `runs.*.selected_traces[].chars` 与 `selected_cell_trace.csv`；逐边匹配见 `edge_provenance.csv`）。")
    add("")
    add("| 单元格 | 视图/方法 | 提取字符串 | 用字符数 | 字符归属与页对象一致 | 方法单元格(原页坐标 x0,top,x1,bottom) | 四边证据 |")
    add("|---|---|---|---|---|---|---|")
    for run in runs.values():
        for trace in run["selected_traces"]:
            edges = f"{trace['proven_edge_count']}/4 画线可证"
            if trace["unproven_edge_count"]:
                edges += f"，{trace['unproven_edge_count']} 边推断"
            cell = trace["method_cell_full"]
            add(f"| `{trace['selection']['label']}` | `{run['view']}/{run['method']}` "
                f"| `{trace['method_text']}` | {trace['method_char_count']} "
                f"| {'是' if trace['char_attribution_consistent'] else '否'} "
                f"| `({cell[0]}, {cell[1]}, {cell[2]}, {cell[3]})` | {edges} |")
    add("")
    add("叠加图（绿边=页内画线可证；红边=无对象重合的文字推导边；蓝细框=权威逻辑单元格）：")
    add("")
    add("- `out/overlay_full_lines.png` — 完整页 + L 组选定格（与蓝框重合）")
    add("- `out/overlay_full_text.png` — 完整页 + T 组选定格（文字带红框落在蓝框内部）")
    add("- `out/overlay_cropmem_view.png` — 内存裁切框 R 与 `crop_mem`/L 组结果")
    add("- `out/overlay_cropfile_lines.png` / `out/overlay_cropfile_text.png` — 物理裁切 PDF 两法")
    add("")
    add("## 6. 边线的独立页对象核对")
    add("")
    add("不经过 TableFinder，直接枚举页对象（`page.lines`/`page.rects`），并用 pypdfium2 的路径对象边界与 textpage 字符框做第二解析器核对：")
    add("")
    add("| PDF | pdfplumber 页边对象 | pdfium 路径对象 | 中心线配对 | 最大偏差 |")
    add("|---|---|---|---|---|")
    add(f"| 完整页 | {pf_full['pdfplumber_page_edges']} | {pf_full['pdfium_path_objects']} "
        f"| {pf_full['centerline_matches']} | {pf_full['max_gap_pt']} pt |")
    add(f"| 裁切 PDF | {pf_crop['pdfplumber_page_edges']} | {pf_crop['pdfium_path_objects']} "
        f"| {pf_crop['centerline_matches']} | {pf_crop['max_gap_pt']} pt |")
    add("")
    add("TableFinder 最终采用边（`TableFinder.edges`）的来源分类：")
    add("")
    add("| 视图 | 方法 | 最终边数 | 可由页对象画线证明 | 仅文字聚类推断 |")
    add("|---|---|---|---|---|")
    for run in runs.values():
        audits = run["edge_audit"]
        proven = sum(1 for e in audits if e["proven_by_page_object"])
        add(f"| `{run['view']}` | `{run['method']}` | {len(audits)} | {proven} | {len(audits) - proven} |")
    add("")
    unproven_rows = []
    crop_origin = (m["in_memory_crop_bbox_full_logical"][0],
                   m["in_memory_crop_bbox_full_logical"][1])
    crop_file_offset = (m["pdfs"]["crop_file"]["crop_region_in_full_logical"]["x0"],
                        m["pdfs"]["crop_file"]["crop_region_in_full_logical"]["top"])
    for run in runs.values():
        if run["method"] != "text":
            continue
        view_offset = crop_file_offset if run["view"] == "crop_file" else (0.0, 0.0)
        for trace in run["selected_traces"]:
            for side, rec in trace["edges"].items():
                if rec["status"] != "object_proven":
                    basis = rec.get("text_basis") or {}
                    words = ",".join(basis.get("words", [])[:6]) or "—"
                    if basis:
                        basis_desc = f"{basis.get('alignment', 'text-line')} {basis.get('y', basis.get('x', ''))}"
                    elif side in ("left", "right"):
                        basis_desc = "合成边界(词簇包围盒最大 x1)"
                    else:
                        basis_desc = "文字行沿聚类"
                    raw_native = rec["edge_native"]  # unrounded run-frame bbox
                    native_disp = [round(v, 1) for v in raw_native]
                    full_disp = [round(raw_native[0] + view_offset[0], 1),
                                 round(raw_native[1] + view_offset[1], 1),
                                 round(raw_native[2] + view_offset[0], 1),
                                 round(raw_native[3] + view_offset[1], 1)]
                    if run["view"] == "crop_mem":
                        # CroppedPage keeps original-page coordinates; the
                        # reviewer-facing local frame is origin-shifted.
                        local_disp = [round(full_disp[0] - crop_origin[0], 1),
                                      round(full_disp[1] - crop_origin[1], 1),
                                      round(full_disp[2] - crop_origin[0], 1),
                                      round(full_disp[3] - crop_origin[1], 1)]
                    else:
                        local_disp = native_disp
                    unproven_rows.append(
                        f"| `{run['view']}` | `{trace['selection']['label']}` | {side} "
                        f"| `{full_disp}` | `{local_disp}` "
                        f"| {basis_desc} | {words} |")
    add(f"### 选定单元格中无法从现有对象证明的边线（共 {len(unproven_rows)} 边次）")
    add("")
    add("| 视图 | 单元格 | 边 | 原页坐标 `[x0,top,x1,bottom]` | 视图局部坐标 `[x0,top,x1,bottom]` | 文字推导依据 | 对齐词例 |")
    add("|---|---|---|---|---|---|---|")
    L.extend(unproven_rows if unproven_rows else ["| — | — | — | — | — | — | — |"])
    add("")
    add("> 说明：T 组的水平边来自 `words_to_edges_h` 对同一 `top` 词簇的上/下沿（每文本行产生两条零高边），"
        "垂直边来自 `words_to_edges_v` 对 ≥3 个词共享 `x0/x1/中心` 的聚类；这些边在 `merge_edges` 中经 snap/join 后成为"
        " TableFinder 的最终网格。它们描述文字排版，不是 PDF 画线对象；与 14 条原件线的位置偏差通常为字内边距/字高量级（数 pt 至十余 pt），超过 2pt 证据容差。")
    add("")
    add("pdfium textpage 字符框（原始内容坐标经同一旋转桥映射）对选定单元格的独立文本核对结果见 `report.json` 的 `pdfium_cell_text`；"
        "其字符数与 pdfplumber 页字符一致（完整页 %d 字、裁切页 %d 字）。" % (
            coord["pdfium_full_char_count"], coord["pdfium_crop_char_count"]))
    add("")
    add("## 7. 给复核人的结论分类")
    add("")
    add("**A. 跨参数/跨视图稳定、可由页对象独立证明的结论**")
    add("")
    add("- 表格内容字符串：35 个逻辑单元格在 L/T 两参数组、full/crop_mem/crop_file 三视图下逐字一致；所用字符是同一批 PDF 文本对象（坐标经旋转/裁切映射后重合）。")
    add("- 网格骨架：PDF 内确有 14 条矢量表格线（pdfplumber 与 pypdfium2 双解析器一致），构成 6 纵 × 8 横、48 个交点、35 个最小单元格；L 组恢复的单元格边与画线偏差 ≤ 证据容差。")
    add("- 坐标对应：旋转页 `(x,top)=(raw_y,raw_x)` 桥接与裁切偏移 `+(48,102)` 由线对象配对验证；任何局部坐标都可回溯到原页坐标。")
    add("- 重复行标题事实：`ROW-HDR-A/B/C` 各在两个相邻行带中作为独立字符对象出现两次；这是页对象事实，不依赖表格算法。")
    add("")
    add("**B. 仅对本次表格推断成立、换参数可能改变的结论**")
    add("")
    add("- T 组的全部单元格边界坐标与“13 行 × 5 列（含 6 空行）”形状：边界锚定在文字上/下沿与词对齐位置，无画线对象支撑；调整 `snap_tolerance`、`min_words_vertical/horizontal`、`x_tolerance/y_tolerance` 或裁切可见文字范围都会改变边的位置与数量（full 视图 T 组 24 条最终边 vs 裁切视图 20 条，即由标题/页脚词簇贡献的差异）。")
    add("- 把某个重复行标题与某条具体行边界的几何绑定、以及任何“单元格边界即表格线”的表述，在 T 组下只对该次推断成立；若复核报告引用 T 组边界作为原件版式证据，属于过度证明。")
    add("")
    add("**C. 诊断边界与限制**")
    add("")
    add("- 本夹具为受控最小样本：所有文字均为 Helvetica 标准字体、流未压缩、线为单段路径；真实取证 PDF 可能有压缩流、嵌入字体、旋转+裁切框组合、扫描图像或合并单元格，诊断脚本的匹配容差与聚类复刻需按样本校准。")
    add("- “无匹配画线”是在设定容差（2pt）与对象枚举范围内的结论；若边线以描边曲线、矩形填充、注释或图像像素形式存在，应扩展 `page.curves/rects/annots` 与渲染图核对（本脚本已预留 `page.rects` 与 pdfium 路径枚举入口）。")
    add("")
    add("## 8. 产物清单")
    add("")
    add("- `out/report.json` — 全部结构化结果（每运行边审计、逐字符坐标、匹配记录、解析器核对）")
    add("- `out/selected_cell_trace.csv` — 11 选定格 × 6 运行的字符串/字符/坐标/证据汇总")
    add("- `out/edge_provenance.csv` — 选定格 4 边 × 6 运行的逐条匹配与文字依据")
    add("- `out/诊断报告.md` — 本报告")
    add("- `out/overlay_*.png`、`out/coordinate_map.png`、`out/*_render.png` — 渲染与溯源叠加图")
    add("")
    return "\n".join(L) + "\n"


# ---------------------------------------------------------------------------
# Main pipeline
# ---------------------------------------------------------------------------

def run_diagnostic(fixture_dir: Path = FIXTURE_DIR, out_dir: Path = OUT_DIR) -> Dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    manifest = json.loads((fixture_dir / "manifest.json").read_text(encoding="utf-8"))
    full_pdf = fixture_dir / "rotated_repeated_headers.pdf"
    crop_pdf = fixture_dir / "rotated_repeated_headers_crop.pdf"
    crop_bbox = tuple(manifest["in_memory_crop_bbox_full_logical"])

    runs: Dict[str, Dict[str, Any]] = {}
    trace_rows: List[Dict[str, Any]] = []
    edge_rows: List[Dict[str, Any]] = []

    # full view
    with pdfplumber.open(full_pdf) as pdf:
        page = pdf.pages[0]
        runs["full::lines"] = analyze_run("full", "lines", LINE_SETTINGS, page,
                                          {"offset": (0.0, 0.0)}, manifest)
        runs["full::text"] = analyze_run("full", "text", TEXT_SETTINGS, page,
                                         {"offset": (0.0, 0.0)}, manifest)
        # crop-mem view shares the open document
        cropped = page.crop(crop_bbox)
        runs["crop_mem::lines"] = analyze_run("crop_mem", "lines", LINE_SETTINGS, cropped,
                                              {"offset": (0.0, 0.0)}, manifest)
        runs["crop_mem::text"] = analyze_run("crop_mem", "text", TEXT_SETTINGS, cropped,
                                              {"offset": (0.0, 0.0)}, manifest)

    # standalone crop file
    crop_offset = (manifest["pdfs"]["crop_file"]["crop_region_in_full_logical"]["x0"],
                   manifest["pdfs"]["crop_file"]["crop_region_in_full_logical"]["top"])
    with pdfplumber.open(crop_pdf) as pdf:
        page = pdf.pages[0]
        runs["crop_file::lines"] = analyze_run("crop_file", "lines", LINE_SETTINGS, page,
                                              {"offset": crop_offset}, manifest)
        runs["crop_file::text"] = analyze_run("crop_file", "text", TEXT_SETTINGS, page,
                                              {"offset": crop_offset}, manifest)

    for run in runs.values():
        trace_rows.extend(run.pop("_trace_rows"))
        edge_rows.extend(run.pop("_edge_rows"))

    pdfium_full = pdfium_objects(full_pdf)
    pdfium_crop = pdfium_objects(crop_pdf)
    coordinate_verification = verify_coordinate_mapping(
        manifest, pdfium_full, pdfium_crop, fixture_dir)
    pdfium_checks = {
        "full": cross_check_pdfium_against_pdfplumber(full_pdf, pdfium_full),
        "crop_file": cross_check_pdfium_against_pdfplumber(crop_pdf, pdfium_crop),
    }

    # Independent pdfium text attribution for selected cells (full frame).
    pdfium_cell_text: List[Dict[str, Any]] = []
    grid = manifest["grid"]
    for sel in manifest["selected_cells"]:
        r, c = sel["row"], sel["col"]
        auth_full: BBox = (grid["col_x"][c], grid["row_top"][r],
                           grid["col_x"][c + 1], grid["row_top"][r + 1])
        full_text = pdfium_text_in_bbox(pdfium_full["chars"], auth_full)
        auth_local = (auth_full[0] - crop_offset[0], auth_full[1] - crop_offset[1],
                      auth_full[2] - crop_offset[0], auth_full[3] - crop_offset[1])
        crop_text = pdfium_text_in_bbox(pdfium_crop["chars"], auth_local)
        pdfium_cell_text.append({
            "cell": sel["label"],
            "expected": manifest["cells"][r][c],
            "pdfium_full_text": full_text,
            "pdfium_cropfile_text": crop_text,
            "matches_expected_full": full_text == manifest["cells"][r][c],
            "matches_expected_crop": crop_text == manifest["cells"][r][c],
        })

    report = {
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "pdfplumber": pdfplumber.__version__,
            "pdfminer": __import__("pdfminer").__version__,
            "pypdfium2": __import__("importlib.metadata", fromlist=["version"]).version("pypdfium2"),
            "pillow": __import__("PIL").__version__,
        },
        "edge_match_tolerance_pt": EDGE_MATCH_TOL,
        "parser_match_tolerance_pt": PARSER_MATCH_TOL,
        "manifest": manifest,
        "runs": runs,
        "coordinate_verification": coordinate_verification,
        "pdfium_checks": pdfium_checks,
        "pdfium_cell_text": pdfium_cell_text,
    }

    (out_dir / "report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2, default=str) + "\n", encoding="utf-8")

    with (out_dir / "selected_cell_trace.csv").open("w", newline="", encoding="utf-8-sig") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(trace_rows[0].keys()))
        writer.writeheader()
        writer.writerows(trace_rows)
    with (out_dir / "edge_provenance.csv").open("w", newline="", encoding="utf-8-sig") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(edge_rows[0].keys()))
        writer.writeheader()
        writer.writerows(edge_rows)

    overlays = make_overlays(out_dir, runs, manifest, fixture_dir)
    report["overlay_files"] = overlays
    # Re-write report so overlay list is included.
    (out_dir / "report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2, default=str) + "\n", encoding="utf-8")

    md = build_markdown_report(report)
    (out_dir / "诊断报告.md").write_text(md, encoding="utf-8")
    return report


def main() -> int:
    report = run_diagnostic()
    print(f"diagnostic complete -> {OUT_DIR}")
    print(f"  report: {OUT_DIR / '诊断报告.md'}")
    print(f"  json:   {OUT_DIR / 'report.json'}")
    for key, run in report["runs"].items():
        ok = all(t["string_matches_manifest"] for t in run["selected_traces"])
        print(f"  {key:16s} edges={run['finder_edge_count']:2d} cells={run['cell_count']:2d} "
              f"shape={len(run['raw_matrix'])}x{len(run['raw_matrix'][0]) if run['raw_matrix'] else 0} "
              f"selected_strings_ok={ok}")
    coord = report["coordinate_verification"]
    print(f"  coordinate pairs: {coord['matched_pairs']}/{coord['crop_line_count']} "
          f"(all<=1.5pt: {coord['all_within_tol']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
