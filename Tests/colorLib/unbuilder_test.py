import subprocess
import sys

import pytest

from fontTools.fontBuilder import FontBuilder
from fontTools.pens.ttGlyphPen import TTGlyphPen
from fontTools.ttLib import TTFont
from fontTools.ttLib.tables import otTables as ot
from fontTools.colorLib.builder import buildColrV1, buildCOLR
from fontTools.colorLib.errors import ColorLayerRangeError
from fontTools.colorLib.unbuilder import (
    unbuildColrV1,
    unbuildColrGlyph,
    unbuildColrV1Isolated,
    LayerListUnbuilder,
)

TEST_COLOR_GLYPHS = {
    "glyph00010": {
        "Format": int(ot.PaintFormat.PaintColrLayers),
        "Layers": [
            {
                "Format": int(ot.PaintFormat.PaintGlyph),
                "Paint": {
                    "Format": int(ot.PaintFormat.PaintSolid),
                    "PaletteIndex": 2,
                    "Alpha": 0.5,
                },
                "Glyph": "glyph00011",
            },
            {
                "Format": int(ot.PaintFormat.PaintGlyph),
                "Paint": {
                    "Format": int(ot.PaintFormat.PaintVarLinearGradient),
                    "ColorLine": {
                        "Extend": "repeat",
                        "ColorStop": [
                            {
                                "StopOffset": 0.0,
                                "PaletteIndex": 3,
                                "Alpha": 1.0,
                                "VarIndexBase": 0,
                            },
                            {
                                "StopOffset": 0.5,
                                "PaletteIndex": 4,
                                "Alpha": 1.0,
                                "VarIndexBase": 1,
                            },
                            {
                                "StopOffset": 1.0,
                                "PaletteIndex": 5,
                                "Alpha": 1.0,
                                "VarIndexBase": 2,
                            },
                        ],
                    },
                    "x0": 1,
                    "y0": 2,
                    "x1": -3,
                    "y1": -4,
                    "x2": 5,
                    "y2": 6,
                    "VarIndexBase": 0xFFFFFFFF,
                },
                "Glyph": "glyph00012",
            },
            {
                "Format": int(ot.PaintFormat.PaintGlyph),
                "Paint": {
                    "Format": int(ot.PaintFormat.PaintVarTransform),
                    "Paint": {
                        "Format": int(ot.PaintFormat.PaintRadialGradient),
                        "ColorLine": {
                            "Extend": "pad",
                            "ColorStop": [
                                {
                                    "StopOffset": 0,
                                    "PaletteIndex": 6,
                                    "Alpha": 1.0,
                                },
                                {
                                    "StopOffset": 1.0,
                                    "PaletteIndex": 7,
                                    "Alpha": 0.4,
                                },
                            ],
                        },
                        "x0": 7,
                        "y0": 8,
                        "r0": 9,
                        "x1": 10,
                        "y1": 11,
                        "r1": 12,
                    },
                    "Transform": {
                        "xx": -13.0,
                        "yx": 14.0,
                        "xy": 15.0,
                        "yy": -17.0,
                        "dx": 18.0,
                        "dy": 19.0,
                        "VarIndexBase": 3,
                    },
                },
                "Glyph": "glyph00013",
            },
            {
                "Format": int(ot.PaintFormat.PaintVarTranslate),
                "Paint": {
                    "Format": int(ot.PaintFormat.PaintRotate),
                    "Paint": {
                        "Format": int(ot.PaintFormat.PaintVarSkew),
                        "Paint": {
                            "Format": int(ot.PaintFormat.PaintGlyph),
                            "Paint": {
                                "Format": int(ot.PaintFormat.PaintSolid),
                                "PaletteIndex": 2,
                                "Alpha": 0.5,
                            },
                            "Glyph": "glyph00011",
                        },
                        "xSkewAngle": -11.0,
                        "ySkewAngle": 5.0,
                        "VarIndexBase": 4,
                    },
                    "angle": 45.0,
                },
                "dx": 257.0,
                "dy": 258.0,
                "VarIndexBase": 5,
            },
        ],
    },
    "glyph00014": {
        "Format": int(ot.PaintFormat.PaintComposite),
        "SourcePaint": {
            "Format": int(ot.PaintFormat.PaintColrGlyph),
            "Glyph": "glyph00010",
        },
        "CompositeMode": "src_over",
        "BackdropPaint": {
            "Format": int(ot.PaintFormat.PaintTransform),
            "Paint": {
                "Format": int(ot.PaintFormat.PaintColrGlyph),
                "Glyph": "glyph00010",
            },
            "Transform": {
                "xx": 1.0,
                "yx": 0.0,
                "xy": 0.0,
                "yy": 1.0,
                "dx": 300.0,
                "dy": 0.0,
            },
        },
    },
    "glyph00015": {
        "Format": int(ot.PaintFormat.PaintGlyph),
        "Paint": {
            "Format": int(ot.PaintFormat.PaintSweepGradient),
            "ColorLine": {
                "Extend": "pad",
                "ColorStop": [
                    {
                        "StopOffset": 0.0,
                        "PaletteIndex": 3,
                        "Alpha": 1.0,
                    },
                    {
                        "StopOffset": 1.0,
                        "PaletteIndex": 5,
                        "Alpha": 1.0,
                    },
                ],
            },
            "centerX": 259,
            "centerY": 300,
            "startAngle": 45.0,
            "endAngle": 135.0,
        },
        "Glyph": "glyph00011",
    },
    "glyph00016": {
        "Format": int(ot.PaintFormat.PaintColrLayers),
        "Layers": [
            {
                "Format": int(ot.PaintFormat.PaintGlyph),
                "Paint": {
                    "Format": int(ot.PaintFormat.PaintVarSolid),
                    "PaletteIndex": 2,
                    "Alpha": 0.5,
                    "VarIndexBase": 6,
                },
                "Glyph": "glyph00011",
            },
            {
                "Format": int(ot.PaintFormat.PaintGlyph),
                "Paint": {
                    "Format": int(ot.PaintFormat.PaintVarLinearGradient),
                    "ColorLine": {
                        "Extend": "repeat",
                        "ColorStop": [
                            {
                                "StopOffset": 0.0,
                                "PaletteIndex": 3,
                                "Alpha": 1.0,
                                "VarIndexBase": 7,
                            },
                            {
                                "StopOffset": 0.5,
                                "PaletteIndex": 4,
                                "Alpha": 1.0,
                                "VarIndexBase": 8,
                            },
                            {
                                "StopOffset": 1.0,
                                "PaletteIndex": 5,
                                "Alpha": 1.0,
                                "VarIndexBase": 9,
                            },
                        ],
                    },
                    "x0": 1,
                    "y0": 2,
                    "x1": -3,
                    "y1": -4,
                    "x2": 5,
                    "y2": 6,
                    "VarIndexBase": 0xFFFFFFFF,
                },
                "Glyph": "glyph00012",
            },
        ],
    },
    # When PaintColrLayers contains more than 255 layers, we build a tree
    # of nested PaintColrLayers of max 255 items (NumLayers field is a uint8).
    # Below we test that unbuildColrV1 restores a flat list of layers without
    # nested PaintColrLayers.
    "glyph00017": {
        "Format": int(ot.PaintFormat.PaintColrLayers),
        "Layers": [
            {
                "Format": int(ot.PaintFormat.PaintGlyph),
                "Paint": {
                    "Format": int(ot.PaintFormat.PaintSolid),
                    "PaletteIndex": i,
                    "Alpha": 1.0,
                },
                "Glyph": "glyph{str(18 + i).zfill(5)}",
            }
            for i in range(256)
        ],
    },
}


def test_unbuildColrV1():
    layers, baseGlyphs = buildColrV1(TEST_COLOR_GLYPHS)
    colorGlyphs = unbuildColrV1(layers, baseGlyphs)
    assert colorGlyphs == TEST_COLOR_GLYPHS


def test_unbuildColrV1_noLayers():
    _, baseGlyphsV1 = buildColrV1(TEST_COLOR_GLYPHS)
    # Just looking to see we don't crash
    unbuildColrV1(None, baseGlyphsV1)


# ---------------------------------------------------------------------------
# Shared LayerList ranges: legal sharing must keep working, while a record
# whose range is not fully collected must report the actual range and must
# not be published as an empty substitute or as a neighbor's content.
# ---------------------------------------------------------------------------

_SHARED_OK_LAYERS = [
    {"Format": int(ot.PaintFormat.PaintSolid), "PaletteIndex": 11, "Alpha": 1.0},
    {"Format": int(ot.PaintFormat.PaintSolid), "PaletteIndex": 12, "Alpha": 1.0},
]

_MIXED_COLOR_GLYPHS = {
    # Two healthy glyphs that legally share the very same LayerList range.
    "okA": {"Format": int(ot.PaintFormat.PaintColrLayers), "Layers": _SHARED_OK_LAYERS},
    "okB": {"Format": int(ot.PaintFormat.PaintColrLayers), "Layers": _SHARED_OK_LAYERS},
    # Negative sample records; their index/count are corrupted after build.
    "badEmpty": {
        "Format": int(ot.PaintFormat.PaintColrLayers),
        "Layers": [
            {
                "Format": int(ot.PaintFormat.PaintSolid),
                "PaletteIndex": 21,
                "Alpha": 1.0,
            },
            {
                "Format": int(ot.PaintFormat.PaintSolid),
                "PaletteIndex": 22,
                "Alpha": 1.0,
            },
        ],
    },
    "badOverrun": {
        "Format": int(ot.PaintFormat.PaintColrLayers),
        "Layers": [
            {
                "Format": int(ot.PaintFormat.PaintSolid),
                "PaletteIndex": 31,
                "Alpha": 1.0,
            },
            {
                "Format": int(ot.PaintFormat.PaintSolid),
                "PaletteIndex": 32,
                "Alpha": 1.0,
            },
        ],
    },
}

_MIXED_GLYPH_ORDER = [".notdef", "okA", "okB", "badEmpty", "badOverrun"]


def _mixed_colr_tables(corrupt=True):
    layerList, baseGlyphList = buildColrV1(_MIXED_COLOR_GLYPHS, allowLayerReuse=True)
    colr = ot.COLR()
    colr.LayerList = layerList
    colr.BaseGlyphList = baseGlyphList
    records = {rec.BaseGlyph: rec for rec in baseGlyphList.BaseGlyphPaintRecord}
    layerCount = layerList.LayerCount
    if corrupt:
        # One declared layer starting exactly at the end of the list: the old
        # clamped slice produced a normal-looking empty PaintColrLayers dict.
        bad_empty = ot.Paint()
        bad_empty.Format = int(ot.PaintFormat.PaintColrLayers)
        bad_empty.NumLayers = 1
        bad_empty.FirstLayerIndex = layerCount
        records["badEmpty"].Paint = bad_empty

        # A range that runs past the collected layers.
        bad_overrun = ot.Paint()
        bad_overrun.Format = int(ot.PaintFormat.PaintColrLayers)
        bad_overrun.NumLayers = 4
        bad_overrun.FirstLayerIndex = layerCount - 1
        records["badOverrun"].Paint = bad_overrun
    return colr, records, layerCount


def _expected_ok_unbuild():
    return {
        "Format": int(ot.PaintFormat.PaintColrLayers),
        "Layers": [dict(layer) for layer in _SHARED_OK_LAYERS],
    }


def test_legal_shared_range_batch_and_single_agree():
    colr, records, layerCount = _mixed_colr_tables()
    layerList = colr.LayerList

    ok_a_single = unbuildColrGlyph(layerList, records["okA"])
    ok_b_single = unbuildColrGlyph(layerList, records["okB"])
    expected = _expected_ok_unbuild()
    assert ok_a_single == expected
    assert ok_b_single == expected

    # The direct per-glyph engine used by custom batch loops gives the same.
    unbuilder = LayerListUnbuilder(layerList.Paint)
    assert unbuilder.unbuildPaint(records["okA"].Paint, glyphName="okA") == expected

    batch, errors = unbuildColrV1Isolated(layerList, colr.BaseGlyphList)
    assert batch["okA"] == ok_a_single == expected
    assert batch["okB"] == ok_b_single == expected
    assert set(batch) == {"okA", "okB"}

    assert {error.glyphName for error in errors} == {"badEmpty", "badOverrun"}
    by_glyph = {error.glyphName: error for error in errors}
    assert all(isinstance(error, ColorLayerRangeError) for error in errors)
    for error in errors:
        assert error.availableRange == (0, layerCount)
        assert error.layerCount == layerCount
    assert by_glyph["badEmpty"].requestedRange == (layerCount, layerCount + 1)
    assert by_glyph["badOverrun"].requestedRange == (
        layerCount - 1,
        layerCount + 3,
    )
    # The diagnostics name the exact involved ranges.
    assert f"[{layerCount}, {layerCount + 1})" in str(by_glyph["badEmpty"])
    assert f"[0, {layerCount})" in str(by_glyph["badEmpty"])


def test_strict_batch_reports_first_bad_range_without_empty_substitute():
    colr, _, layerCount = _mixed_colr_tables()
    with pytest.raises(ColorLayerRangeError) as exc_info:
        unbuildColrV1(colr.LayerList, colr.BaseGlyphList)
    error = exc_info.value
    assert error.glyphName == "badEmpty"
    assert error.requestedRange == (layerCount, layerCount + 1)
    assert error.availableRange == (0, layerCount)

    # The isolated batch never publishes an empty substitute for bad glyphs.
    batch, errors = unbuildColrV1Isolated(colr.LayerList, colr.BaseGlyphList)
    assert "badEmpty" not in batch and "badOverrun" not in batch
    assert all(value != {"Format": 1, "Layers": []} for value in batch.values())
    assert len(errors) == 2


def test_single_bad_glyph_and_traversal_report_same_range():
    colr, records, layerCount = _mixed_colr_tables()
    with pytest.raises(ColorLayerRangeError) as exc_info:
        unbuildColrGlyph(colr.LayerList, records["badEmpty"])
    assert exc_info.value.glyphName == "badEmpty"
    assert exc_info.value.requestedRange == (layerCount, layerCount + 1)

    with pytest.raises(ColorLayerRangeError):
        unbuildColrGlyph(colr.LayerList, records["badOverrun"])

    visited = []
    with pytest.raises(ColorLayerRangeError) as traverse_exc:
        records["badEmpty"].Paint.traverse(colr, lambda paint: visited.append(paint))
    assert traverse_exc.value.requestedRange == (layerCount, layerCount + 1)
    # The root node itself is visited before its bad children are expanded.
    assert len(visited) == 1
    assert visited[0] is records["badEmpty"].Paint


def test_healthy_glyph_output_independent_of_access_order_and_bad_neighbor():
    colr, records, _ = _mixed_colr_tables()
    expected = _expected_ok_unbuild()

    orders = (
        ["okA", "okB", "badEmpty", "badOverrun"],
        ["badOverrun", "badEmpty", "okB", "okA"],
    )
    observed = []
    for order in orders:
        unbuilder = LayerListUnbuilder(colr.LayerList.Paint)
        per_glyph = {}
        for name in order:
            try:
                per_glyph[name] = unbuilder.unbuildPaint(
                    records[name].Paint, glyphName=name
                )
            except ColorLayerRangeError:
                per_glyph[name] = None
        observed.append(per_glyph)
        assert per_glyph["okA"] == expected
        assert per_glyph["okB"] == expected
        assert per_glyph["badEmpty"] is None
        assert per_glyph["badOverrun"] is None
    assert observed[0]["okA"] == observed[1]["okA"]
    assert observed[0]["okB"] == observed[1]["okB"]


def test_nested_colr_layers_bad_inner_range_reports_inner_range():
    inner_bad = ot.Paint()
    inner_bad.Format = int(ot.PaintFormat.PaintColrLayers)
    inner_bad.NumLayers = 2
    inner_bad.FirstLayerIndex = 5

    solid = ot.Paint()
    solid.Format = int(ot.PaintFormat.PaintSolid)
    solid.PaletteIndex = 7
    solid.Alpha = 1.0

    layer_list = ot.LayerList()
    layer_list.LayerCount = 2
    layer_list.Paint = [solid, inner_bad]

    root = ot.Paint()
    root.Format = int(ot.PaintFormat.PaintColrLayers)
    root.NumLayers = 1
    root.FirstLayerIndex = 1

    colr = ot.COLR()
    colr.LayerList = layer_list
    colr.BaseGlyphList = ot.BaseGlyphList()

    unbuilder = LayerListUnbuilder(layer_list.Paint)
    with pytest.raises(ColorLayerRangeError) as exc_info:
        unbuilder.unbuildPaint(root, glyphName="nested")
    error = exc_info.value
    assert error.glyphName == "nested"
    # The failure is the inner record's [5, 7) range, not the root's [1, 2).
    assert error.requestedRange == (5, 7)
    assert error.availableRange == (0, 2)


def _write_mixed_font(path):
    glyph_map = {name: index for index, name in enumerate(_MIXED_GLYPH_ORDER)}
    colr_table = buildCOLR(
        _MIXED_COLOR_GLYPHS, glyphMap=glyph_map, allowLayerReuse=True
    )
    table = colr_table.table
    records = {rec.BaseGlyph: rec for rec in table.BaseGlyphList.BaseGlyphPaintRecord}
    layer_count = table.LayerList.LayerCount

    bad_empty = ot.Paint()
    bad_empty.Format = int(ot.PaintFormat.PaintColrLayers)
    bad_empty.NumLayers = 1
    bad_empty.FirstLayerIndex = layer_count
    records["badEmpty"].Paint = bad_empty

    bad_overrun = ot.Paint()
    bad_overrun.Format = int(ot.PaintFormat.PaintColrLayers)
    bad_overrun.NumLayers = 4
    bad_overrun.FirstLayerIndex = layer_count - 1
    records["badOverrun"].Paint = bad_overrun

    font_builder = FontBuilder(1000, isTTF=True)
    font_builder.setupGlyphOrder(_MIXED_GLYPH_ORDER)
    font_builder.setupCharacterMap(
        {0x20 + i: name for i, name in enumerate(_MIXED_GLYPH_ORDER[1:])}
    )
    empty_glyph = TTGlyphPen(None).glyph()
    font_builder.setupGlyf({name: empty_glyph for name in _MIXED_GLYPH_ORDER})
    font_builder.setupHorizontalMetrics({name: (500, 0) for name in _MIXED_GLYPH_ORDER})
    font_builder.setupHorizontalHeader()
    font_builder.setupNameTable(
        {"familyName": "ColrSharedLayersNegative", "styleName": "Regular"}
    )
    font_builder.setupOS2()
    font_builder.setupPost()
    font_builder.font["COLR"] = colr_table
    font_builder.save(path)
    return path


def test_mixed_negative_font_roundtrip_batch_single_cli_and_subset(tmp_path):
    font_path = _write_mixed_font(tmp_path / "shared-negative.ttf")

    with TTFont(font_path) as font:
        colr = font["COLR"].table
        records = {
            rec.BaseGlyph: rec for rec in colr.BaseGlyphList.BaseGlyphPaintRecord
        }
        expected = _expected_ok_unbuild()

        assert unbuildColrGlyph(colr.LayerList, records["okA"]) == expected
        assert unbuildColrGlyph(colr.LayerList, records["okB"]) == expected

        batch, errors = unbuildColrV1Isolated(colr.LayerList, colr.BaseGlyphList)
        assert batch["okA"] == batch["okB"] == expected
        assert {error.glyphName for error in errors} == {
            "badEmpty",
            "badOverrun",
        }

        with pytest.raises(ColorLayerRangeError, match=r"\[6, 7\)"):
            unbuildColrV1(colr.LayerList, colr.BaseGlyphList)

    # The command-line unbuilder reports the range and exits non-zero rather
    # than printing an empty substitute.
    cli = subprocess.run(
        [sys.executable, "-m", "fontTools.colorLib.unbuilder", str(font_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert cli.returncode == 1
    assert "ColorLayerRangeError" in cli.stderr or "range [6, 7)" in cli.stderr

    # Targeted subsetting of only the healthy shared glyphs still succeeds and
    # keeps their exact expansion, even though the neighbor is corrupt.  Use
    # retain-gids so the stable glyph identities (and COLR keys) are kept.
    from fontTools.subset import Subsetter, Options

    healthy_out = tmp_path / "healthy-subset.ttf"
    with TTFont(font_path) as font:
        subsetter = Subsetter(options=Options(retain_gids=True, glyph_names=True))
        subsetter.populate(gids=[1, 2])  # okA, okB
        subsetter.subset(font)
        font.save(healthy_out)

    with TTFont(healthy_out) as subset_font:
        sub_colr = subset_font["COLR"].table
        sub_batch = unbuildColrV1(sub_colr.LayerList, sub_colr.BaseGlyphList)
        assert set(sub_batch) == {"okA", "okB"}
        assert sub_batch["okA"] == expected
        assert sub_batch["okB"] == expected

    # Asking the subsetter to retain the corrupt glyph must fail with the
    # precise range diagnostic and must not produce a delivered subset.
    with TTFont(font_path) as font:
        subsetter = Subsetter(options=Options(retain_gids=True, glyph_names=True))
        subsetter.populate(gids=[1, 2, 3])  # okA, okB, badEmpty
        with pytest.raises(ColorLayerRangeError, match=r"\[6, 7\)"):
            subsetter.subset(font)
