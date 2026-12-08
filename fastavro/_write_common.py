def _is_appendable(file_like):
    if file_like.seekable() and file_like.tell() != 0:
        if "<stdout>" == getattr(file_like, "name", ""):
            # In OSX, sys.stdout is seekable and has a non-zero tell() but
            # we wouldn't want to append to a stdout. In the python REPL,
            # sys.stdout is named `<stdout>`
            return False
        if file_like.readable():
            return True
        else:
            raise ValueError(
                "When appending to an avro file you must use the "
                + "'a+' mode, not just 'a'"
            )
    else:
        return False


SYNC_SIZE = 16

# A zig-zag long is at most 10 bytes, so the count and size longs of one block
# header fit in 20 bytes. A small fixed window reads both in one syscall and is
# still tiny compared with the block payloads that are skipped via seek().
_HEADER_WINDOW = 32
_TRAILING_BLOCK = (
    "cannot append: the avro file contains trailing bytes that do not form a "
    "complete block, so its last block was not completely written"
)


def _decode_long(data, index):
    """Decode one Avro long starting at ``data[index]``.

    Returns ``(value, next_index)`` or raises :class:`EOFError` if the long is
    cut off by the end of ``data``.
    """
    n = 0
    shift = 0
    while True:
        if index >= len(data):
            raise EOFError("unexpected end of file while reading avro long")
        b = data[index]
        index += 1
        n |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
    return (n >> 1) ^ -(n & 1), index


def _validate_appendable(avro_reader):
    """Verify that an existing avro container is complete enough to append to.

    The container format is::

        header (count block_bytes sync_marker)*

    A valid file ends immediately after the sync marker of its last block
    (or right after the header when it contains no blocks). Anything else
    means a previous write was interrupted and appending would silently
    produce a file that can no longer be read, so an exception is raised.

    The scan reads only each block's small header and skips the payload with
    ``seek``, so memory use and the number of reads stay flat regardless of
    file size. It assumes the stream is positioned just past the header, as it
    is after constructing an :class:`~fastavro.read.reader`, and leaves the
    stream positioned at the end of the file.

    Parameters
    ----------
    avro_reader: reader
        A reader whose header has been parsed and whose stream is positioned
        right after that header.

    Raises
    ------
    ValueError
        If the file contains trailing bytes that do not form a complete
        block, including a partial sync marker or a truncated final block.
    """
    # The pure-python reader keeps the stream on ``decoder.fo`` while the
    # cython reader exposes it directly as ``fo``.
    decoder = getattr(avro_reader, "decoder", None)
    fo = decoder.fo if decoder is not None else avro_reader.fo
    sync_marker = avro_reader._header["sync"]

    # Capture the total length so every boundary can be checked explicitly
    # instead of relying on a read past the end raising an obscure error.
    start_position = fo.tell()
    fo.seek(0, 2)
    file_size = fo.tell()
    fo.seek(start_position)

    position = start_position
    while position < file_size:
        # Read enough to cover both header longs in a single fixed-size read.
        header = fo.read(_HEADER_WINDOW)
        if not header:
            raise ValueError(_TRAILING_BLOCK)

        try:
            num_records, consumed = _decode_long(header, 0)
            block_size, consumed = _decode_long(header, consumed)
        except EOFError:
            raise ValueError(_TRAILING_BLOCK)

        if num_records < 0 or block_size < 0:
            raise ValueError(_TRAILING_BLOCK)

        # The payload plus its trailing sync marker must both be fully present.
        payload_start = position + consumed
        if payload_start + block_size + SYNC_SIZE > file_size:
            raise ValueError(_TRAILING_BLOCK)

        # Skip the block payload without materializing it, then verify the
        # trailing sync marker. This needs exactly one seek and one small read
        # per block, regardless of how large the payload is.
        fo.seek(payload_start + block_size)
        marker = fo.read(SYNC_SIZE)
        if len(marker) != SYNC_SIZE:
            raise ValueError(
                "cannot append: the avro file ends in the middle of the last "
                "block, so the last block was not completely written"
            )
        if marker != sync_marker:
            raise ValueError(
                "cannot append: expected a sync marker at the end of a block "
                "but found different bytes; the file is corrupt"
            )
        position = payload_start + block_size + SYNC_SIZE

    # position == file_size: the file ends exactly on a block boundary, which
    # is the single state in which appending is safe.
    fo.seek(0, 2)
