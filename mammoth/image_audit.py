import io

import cobble


# Callback lifecycle stages, ordered so that a later stage implies every
# earlier stage was reached. "referenced" is recorded as soon as the document
# model element is visited, before any attempt to fetch the bytes.
STAGE_REFERENCED = "referenced"
# Bytes were made available to the converter for this reference.
STAGE_FETCHED = "fetched"
# The user-supplied image converter was entered.
STAGE_CONVERTING = "converting"
# The converter returned nodes, but they have not yet been checked for output.
STAGE_CONVERTED = "converted"
# The converter raised while handling this reference.
STAGE_FAILED = "failed"

# Where the bytes handed to a reference came from.
FETCH_SOURCE_SOURCE = "source"
FETCH_SOURCE_CACHE = "cache"


@cobble.data
class ImageResult(object):
    reference = cobble.field()
    content_type = cobble.field()
    # Farthest callback stage reached for this reference.
    stage = cobble.field()
    # Whether the bytes were made available to the converter for this
    # reference, either by reading the source or by reusing an earlier fetch.
    fetched = cobble.field(default=None)
    # "source" when the bytes were physically read for this reference, or
    # "cache" when they were reused from an earlier fetch of the same target.
    fetch_source = cobble.field(default=None)
    # Whether the bytes were physically read from the underlying source for
    # this reference. False when the bytes were reused from an earlier fetch.
    physically_read = cobble.field(default=None)
    # Number of times the underlying source has been read up to and including
    # this reference's fetch.
    physical_read_count = cobble.field(default=None)
    # Number of output nodes the converter returned for this reference.
    output_node_count = cobble.field(default=None)
    # Whether at least one output node for this reference reached the public
    # finished document.
    published = cobble.field(default=None)
    # The exception raised by the converter, if the stage is "failed".
    error = cobble.field(default=None)


class ImageAuditor(object):
    """Observes image handling, keeping one result per original reference.

    The same packaged image may legally be referenced from many places. Each
    reference gets its own ImageResult and therefore its own output decision;
    only the physical fetch is shared (when ``reuse_fetched`` is enabled), so
    the underlying source is read at most once per distinct target.
    """

    def __init__(self, reuse_fetched=True):
        self._reuse_fetched = reuse_fetched
        self._results = []
        self._by_identity = {}
        self._cache = {}
        self._physical_read_count = 0

    @property
    def physical_read_count(self):
        return self._physical_read_count

    def results(self):
        return list(self._results)

    def result_for(self, image):
        result = self._by_identity.get(id(image))
        if result is None:
            result = self._register(image)
        return result

    def wrap_image(self, image):
        if image.reference is None:
            return image
        result = self.result_for(image)
        original_open = image.open
        return image.copy(open=lambda: self._open_for(result, original_open))

    def wrap_convert_image(self, convert_image):
        def audited_convert_image(image):
            result = self.result_for(image)
            result.stage = STAGE_CONVERTING
            nodes = convert_image(self.wrap_image(image))
            result.stage = STAGE_CONVERTED
            result.output_node_count = len(nodes)
            return nodes

        return audited_convert_image

    def mark_failed(self, image, error):
        result = self.result_for(image)
        result.stage = STAGE_FAILED
        result.error = error

    def mark_published(self, image, nodes):
        result = self.result_for(image)
        result.published = bool(nodes)

    def _register(self, image):
        result = ImageResult(
            reference=image.reference,
            content_type=image.content_type,
            stage=STAGE_REFERENCED,
            fetched=False,
            fetch_source=None,
            physically_read=False,
            physical_read_count=0,
            output_node_count=0,
            published=False,
        )
        self._results.append(result)
        self._by_identity[id(image)] = result
        return result

    def _open_for(self, result, original_open):
        if self._reuse_fetched and result.reference.target in self._cache:
            data = self._cache[result.reference.target]
            result.fetched = True
            result.fetch_source = FETCH_SOURCE_CACHE
            result.physically_read = False
            result.physical_read_count = self._physical_read_count
            result.stage = STAGE_FETCHED
            return io.BytesIO(data)

        with original_open() as image_file:
            data = image_file.read()

        self._physical_read_count += 1
        result.fetched = True
        result.fetch_source = FETCH_SOURCE_SOURCE
        result.physically_read = True
        result.physical_read_count = self._physical_read_count
        result.stage = STAGE_FETCHED
        self._cache[result.reference.target] = data
        return io.BytesIO(data)
