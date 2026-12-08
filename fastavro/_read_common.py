import weakref

VERSION = 1
MAGIC = b"Obj" + chr(VERSION).encode()
SYNC_SIZE = 16

HEADER_SCHEMA = {
    "type": "record",
    "name": "org.apache.avro.file.Header",
    "fields": [
        {
            "name": "magic",
            "type": {"type": "fixed", "name": "magic", "size": len(MAGIC)},
        },
        {"name": "meta", "type": {"type": "map", "values": "bytes"}},
        {"name": "sync", "type": {"type": "fixed", "name": "sync", "size": SYNC_SIZE}},
    ],
}


class SchemaResolutionError(Exception):
    pass


# Largest single read used to skip an array/map block that declares its own
# byte length. Bounding it lets a multi-megabyte omittable block be skipped
# with a small, fixed memory footprint instead of materializing the block.
SKIP_CHUNK_SIZE = 1 << 20  # 1 MiB


class _SkipState:
    """Per-stream bookkeeping for skipping projected-out fields.

    A projected-out field is skipped rather than decoded. Two kinds of
    corruption can otherwise make such a skip silently lose data:

    * the skip runs to EOF (a truncated field / a short block read);
    * an in-band data byte is mistaken for a zero block terminator, so an
      array/map ends before all of its declared items were consumed and the
      fields that follow are read from the wrong position.

    The state tracks the skip depth (to support nested collections), whether
    EOF was hit during the skip, and - for the outermost skipped collection -
    the number of items declared by the block counts versus the number
    actually consumed. It is deliberately independent of ``seek``/``tell`` so
    it works with forward-only streams.
    """

    __slots__ = ("depth", "hit_eof", "expected_items", "seen_items", "__weakref__")

    def __init__(self):
        self.depth = 0
        self.hit_eof = False
        self.expected_items = 0
        self.seen_items = 0


_FALLBACK_STATES = weakref.WeakKeyDictionary()


def _skip_states(fo):
    state = getattr(fo, "_fastavro_skip_state", None)
    if state is not None:
        return state
    state = _SkipState()
    try:
        fo._fastavro_skip_state = state
        return state
    except (AttributeError, TypeError):
        # The stream does not allow arbitrary attributes. Keep the state for
        # the lifetime of the (weak-referenceable) stream in a side table so
        # depth and item counts still persist across the helper calls that make
        # up one skip.
        try:
            _FALLBACK_STATES[fo] = state
        except TypeError:
            # An unhashable/non-weakrefable stream cannot be tracked. The
            # binary reader always works with seekable or attribute-capable
            # streams, so this is best-effort and never reached in practice.
            pass
    return state


def begin_skip(fo):
    """Mark the start of skipping a projected-out value."""
    state = _skip_states(fo)
    if state.depth == 0:
        state.hit_eof = False
        state.expected_items = 0
        state.seen_items = 0
    state.depth += 1


def note_skip_eof(fo):
    """Record that a read reached EOF while a skip was in progress."""
    state = _skip_states(fo)
    if state.depth > 0:
        state.hit_eof = True


def expect_skip_items(fo, count):
    """Record items declared by a block of the outermost skipped collection."""
    state = _skip_states(fo)
    if state.depth == 1:
        state.expected_items += count


def note_skipped_item(fo):
    """Record one consumed item of the outermost skipped collection."""
    state = _skip_states(fo)
    if state.depth == 1:
        state.seen_items += 1


def end_skip(fo):
    """Close a skip and raise if its framing was violated."""
    state = _skip_states(fo)
    state.depth -= 1
    if state.depth > 0:
        return
    state.depth = 0
    hit_eof = state.hit_eof
    expected = state.expected_items
    seen = state.seen_items
    state.hit_eof = False
    state.expected_items = 0
    state.seen_items = 0
    try:
        _FALLBACK_STATES.pop(fo, None)
    except TypeError:
        # The stream cannot be weakly referenced, so it was never stored in
        # the fallback table (its state is transient and needs no cleanup).
        pass
    if hit_eof:
        raise EOFError("stream ended while skipping a projected-out field")
    if seen != expected:
        raise EOFError(
            "corrupt array/map while skipping a projected-out field: "
            f"expected {expected} items, consumed {seen}"
        )


def skip_block_bytes(fo, size):
    """Consume exactly ``size`` block bytes using bounded reads.

    A short read raises EOFError instead of letting the reader drift onto the
    field that follows the block.
    """
    remaining = size
    while remaining > 0:
        chunk = fo.read(min(remaining, SKIP_CHUNK_SIZE))
        if not chunk:
            raise EOFError(
                f"Expected {size} block bytes, stream ended with "
                f"{size - remaining} read"
            )
        remaining -= len(chunk)


def missing_codec_lib(codec, *libraries):
    def missing(fo):
        raise ValueError(
            f"{codec} codec is supported but you need to install one of the "
            + f"following libraries: {libraries}"
        )

    return missing
