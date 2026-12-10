class ColorLibError(Exception):
    pass


class ColorLayerRangeError(ColorLibError):
    """A ``PaintColrLayers`` record references layers outside the collected
    ``LayerList``.

    The COLR ``LayerList`` is a flat, shared array of Paint tables; a
    ``PaintColrLayers`` record selects the half-open index range
    ``[FirstLayerIndex, FirstLayerIndex + NumLayers)``.  When that range is not
    fully contained in the layers that were actually collected, silently
    slicing the list would either publish an empty group or let the range run
    into layers belonging to another glyph.  This error reports the exact
    requested and available ranges instead of substituting empty content.

    Attributes:
        glyphName: name of the base glyph owning the paint tree (when known).
        firstLayerIndex: the record's ``FirstLayerIndex``.
        numLayers: the record's ``NumLayers``.
        layerCount: number of Paint layers available in the ``LayerList``.
    """

    def __init__(
        self,
        message=None,
        *,
        glyphName=None,
        firstLayerIndex=None,
        numLayers=None,
        layerCount=None,
    ):
        self.glyphName = glyphName
        self.firstLayerIndex = firstLayerIndex
        self.numLayers = numLayers
        self.layerCount = layerCount
        if message is None:
            start = firstLayerIndex if firstLayerIndex is not None else 0
            count = numLayers if numLayers is not None else 0
            end = start + count
            available = f"[0, {layerCount})" if layerCount is not None else "unknown"
            message = (
                f"PaintColrLayers references LayerList range [{start}, {end}) "
                f"but only {layerCount} layer(s) were collected "
                f"(available indices {available})"
            )
            if glyphName is not None:
                message = f"COLR glyph {glyphName!r}: {message}"
        super().__init__(message)

    @property
    def requestedRange(self):
        """The requested half-open ``[FirstLayerIndex, end)`` range."""
        if self.firstLayerIndex is None or self.numLayers is None:
            return None
        return (self.firstLayerIndex, self.firstLayerIndex + self.numLayers)

    @property
    def availableRange(self):
        """The available half-open range ``[0, LayerCount)``."""
        if self.layerCount is None:
            return None
        return (0, self.layerCount)
