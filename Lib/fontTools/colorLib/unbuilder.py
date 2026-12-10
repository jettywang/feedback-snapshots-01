from fontTools.ttLib.tables import otTables as ot
from fontTools.ttLib.tables.otTables import validateColrLayerRange
from .errors import ColorLayerRangeError
from .table_builder import TableUnbuilder


def unbuildColrV1(layerList, baseGlyphList, *, strict=None):
    """Unbuild all COLRv1 base glyph paint trees into plain dicts.

    The returned mapping is keyed by base glyph name; each value is the
    unbuilt paint tree (the same representation accepted by
    :func:`fontTools.colorLib.builder.buildColrV1`).

    Shared ``LayerList`` ranges are resolved through the single
    :class:`LayerListUnbuilder`, so identical legal sharing stays identical.

    By default (``strict=None``) a present ``layerList`` is validated: a
    ``PaintColrLayers`` range that is not fully contained in the collected
    layers raises :class:`~fontTools.colorLib.errors.ColorLayerRangeError`
    describing the actual range instead of silently producing an empty or
    neighbor-contaminated group.  When ``layerList`` is ``None`` (the table
    has no LayerList, see fonttools#2438) the historical tolerant behavior is
    kept so callers that only have the BaseGlyphList still work.  Pass
    ``strict=False`` to force the legacy clamping behavior.
    """
    if layerList is None:
        layers = []
        if strict is None:
            strict = False
    else:
        layers = layerList.Paint
        if strict is None:
            strict = True

    unbuilder = LayerListUnbuilder(layers, strict=strict)
    return {
        rec.BaseGlyph: unbuilder.unbuildPaint(rec.Paint, glyphName=rec.BaseGlyph)
        for rec in baseGlyphList.BaseGlyphPaintRecord
    }


def unbuildColrGlyph(layerList, baseGlyphPaintRecord):
    """Unbuild a single ``BaseGlyphPaintRecord`` (single-glyph lookup).

    This is the per-glyph counterpart of :func:`unbuildColrV1`.  It resolves
    the shared ``LayerList`` with the same strict range validation, hence the
    result for a healthy glyph is exactly the value that
    :func:`unbuildColrV1` would produce for that record, regardless of damage
    in neighboring glyphs.
    """
    layers = layerList.Paint if layerList is not None else []
    unbuilder = LayerListUnbuilder(layers, strict=layerList is not None)
    return unbuilder.unbuildPaint(
        baseGlyphPaintRecord.Paint,
        glyphName=baseGlyphPaintRecord.BaseGlyph,
    )


def unbuildColrV1Isolated(layerList, baseGlyphList):
    """Unbuild every base glyph while isolating damaged layer ranges.

    Returns ``(colorGlyphs, errors)``:

    * ``colorGlyphs`` maps each healthy base glyph name to its unbuilt paint
      dict, the same value as :func:`unbuildColrV1` for that record;
    * ``errors`` is a list of
      :class:`~fontTools.colorLib.errors.ColorLayerRangeError` for the glyphs
      whose ``PaintColrLayers`` range is incomplete, each carrying the actual
      requested and available ranges.  No empty substitute is published for
      a failed glyph.

    This lets a batch consumer keep serving healthy glyphs (and compare them
    with single-glyph lookups) even when a neighbor record is corrupt.
    """
    layers = layerList.Paint if layerList is not None else []
    unbuilder = LayerListUnbuilder(layers, strict=layerList is not None)

    colorGlyphs = {}
    errors = []
    for rec in baseGlyphList.BaseGlyphPaintRecord:
        try:
            colorGlyphs[rec.BaseGlyph] = unbuilder.unbuildPaint(
                rec.Paint, glyphName=rec.BaseGlyph
            )
        except ColorLayerRangeError as error:
            errors.append(error)
    return colorGlyphs, errors


def _flatten_layers(lst):
    for paint in lst:
        if paint["Format"] == ot.PaintFormat.PaintColrLayers:
            yield from _flatten_layers(paint["Layers"])
        else:
            yield paint


class LayerListUnbuilder:
    def __init__(self, layers, *, strict=True):
        self.layers = layers
        self.strict = strict
        self._glyphName = None

        callbacks = {
            (
                ot.Paint,
                ot.PaintFormat.PaintColrLayers,
            ): self._unbuildPaintColrLayers,
        }
        self.tableUnbuilder = TableUnbuilder(callbacks)

    def unbuildPaint(self, paint, glyphName=None):
        assert isinstance(paint, ot.Paint)
        if glyphName is not None:
            self._glyphName = glyphName
        return self.tableUnbuilder.unbuild(paint)

    def _unbuildPaintColrLayers(self, source):
        assert source["Format"] == ot.PaintFormat.PaintColrLayers

        firstLayerIndex = source["FirstLayerIndex"]
        numLayers = source["NumLayers"]
        if self.strict:
            start, end = validateColrLayerRange(
                self.layers,
                firstLayerIndex,
                numLayers,
                glyphName=self._glyphName,
            )
        else:
            start = int(firstLayerIndex)
            end = start + int(numLayers)

        layers = list(
            _flatten_layers(
                [self.unbuildPaint(childPaint) for childPaint in self.layers[start:end]]
            )
        )

        if len(layers) == 1:
            return layers[0]

        return {"Format": source["Format"], "Layers": layers}


if __name__ == "__main__":
    from pprint import pprint
    import sys
    from fontTools.ttLib import TTFont

    try:
        fontfile = sys.argv[1]
    except IndexError:
        sys.exit("usage: fonttools colorLib.unbuilder FONTFILE")

    font = TTFont(fontfile)
    colr = font["COLR"]
    if colr.version < 1:
        sys.exit(f"error: No COLR table version=1 found in {fontfile}")

    try:
        colorGlyphs = unbuildColrV1(
            colr.table.LayerList,
            colr.table.BaseGlyphList,
        )
    except ColorLayerRangeError as error:
        print(f"error: {error}", file=sys.stderr)
        sys.exit(1)

    pprint(colorGlyphs)
