import lz4
import io
import os
import builtins
import sys
import struct
import bisect
from ._frame import (  # noqa: F401
    compress,
    decompress,
    create_compression_context,
    compress_begin,
    compress_chunk,
    compress_flush,
    create_decompression_context,
    reset_decompression_context,
    decompress_chunk,
    get_frame_info,
    BLOCKSIZE_DEFAULT as _BLOCKSIZE_DEFAULT,
    BLOCKSIZE_MAX64KB as _BLOCKSIZE_MAX64KB,
    BLOCKSIZE_MAX256KB as _BLOCKSIZE_MAX256KB,
    BLOCKSIZE_MAX1MB as _BLOCKSIZE_MAX1MB,
    BLOCKSIZE_MAX4MB as _BLOCKSIZE_MAX4MB,
    __doc__ as _doc
)

__doc__ = _doc

try:
    import compression._common._streams as _compression  # Python 3.14
except ImportError:
    import _compression   # Python 3.9 - 3.13


BLOCKSIZE_DEFAULT = _BLOCKSIZE_DEFAULT
"""Specifier for the default block size.

Specifying ``block_size=lz4.frame.BLOCKSIZE_DEFAULT`` will instruct the LZ4
library to use the default maximum blocksize. This is currently equivalent to
`lz4.frame.BLOCKSIZE_MAX64KB`

"""

BLOCKSIZE_MAX64KB = _BLOCKSIZE_MAX64KB
"""Specifier for a maximum block size of 64 kB.

Specifying ``block_size=lz4.frame.BLOCKSIZE_MAX64KB`` will instruct the LZ4
library to create blocks containing a maximum of 64 kB of uncompressed data.

"""

BLOCKSIZE_MAX256KB = _BLOCKSIZE_MAX256KB
"""Specifier for a maximum block size of 256 kB.

Specifying ``block_size=lz4.frame.BLOCKSIZE_MAX256KB`` will instruct the LZ4
library to create blocks containing a maximum of 256 kB of uncompressed data.

"""

BLOCKSIZE_MAX1MB = _BLOCKSIZE_MAX1MB
"""Specifier for a maximum block size of 1 MB.

Specifying ``block_size=lz4.frame.BLOCKSIZE_MAX1MB`` will instruct the LZ4
library to create blocks containing a maximum of 1 MB of uncompressed data.

"""

BLOCKSIZE_MAX4MB = _BLOCKSIZE_MAX4MB
"""Specifier for a maximum block size of 4 MB.

Specifying ``block_size=lz4.frame.BLOCKSIZE_MAX4MB`` will instruct the LZ4
library to create blocks containing a maximum of 4 MB of uncompressed data.

"""

COMPRESSIONLEVEL_MIN = 0
"""Specifier for the minimum compression level.

Specifying ``compression_level=lz4.frame.COMPRESSIONLEVEL_MIN`` will
instruct the LZ4 library to use a compression level of 0

"""

COMPRESSIONLEVEL_MINHC = 3
"""Specifier for the minimum compression level for high compression mode.

Specifying ``compression_level=lz4.frame.COMPRESSIONLEVEL_MINHC`` will
instruct the LZ4 library to use a compression level of 3, the minimum for the
high compression mode.

"""

COMPRESSIONLEVEL_MAX = 16
"""Specifier for the maximum compression level.

Specifying ``compression_level=lz4.frame.COMPRESSIONLEVEL_MAX`` will
instruct the LZ4 library to use a compression level of 16, the highest
compression level available.

"""


class LZ4FrameCompressor(object):
    """Create a LZ4 frame compressor object.

    This object can be used to compress data incrementally.

    Args:
        block_size (int): Specifies the maximum blocksize to use.
            Options:

            - `lz4.frame.BLOCKSIZE_DEFAULT`: the lz4 library default
            - `lz4.frame.BLOCKSIZE_MAX64KB`: 64 kB
            - `lz4.frame.BLOCKSIZE_MAX256KB`: 256 kB
            - `lz4.frame.BLOCKSIZE_MAX1MB`: 1 MB
            - `lz4.frame.BLOCKSIZE_MAX4MB`: 4 MB

            If unspecified, will default to `lz4.frame.BLOCKSIZE_DEFAULT` which
            is equal to `lz4.frame.BLOCKSIZE_MAX64KB`.
        block_linked (bool): Specifies whether to use block-linked
            compression. If ``True``, the compression ratio is improved,
            especially for small block sizes. If ``False`` the blocks are
            compressed independently. The default is ``True``.
        compression_level (int): Specifies the level of compression used.
            Values between 0-16 are valid, with 0 (default) being the
            lowest compression (0-2 are the same value), and 16 the highest.
            Values above 16 will be treated as 16.
            Values between 4-9 are recommended. 0 is the default.
            The following module constants are provided as a convenience:

            - `lz4.frame.COMPRESSIONLEVEL_MIN`: Minimum compression (0)
            - `lz4.frame.COMPRESSIONLEVEL_MINHC`: Minimum high-compression (3)
            - `lz4.frame.COMPRESSIONLEVEL_MAX`: Maximum compression (16)

        content_checksum (bool): Specifies whether to enable checksumming of
            the payload content. If ``True``, a checksum of the uncompressed
            data is stored at the end of the compressed frame which is checked
            during decompression. The default is ``False``.
        block_checksum (bool): Specifies whether to enable checksumming of
            the content of each block. If ``True`` a checksum of the
            uncompressed data in each block in the frame is stored at the end
            of each block. If present, these checksums will be used to
            validate the data during decompression. The default is ``False``,
            meaning block checksums are not calculated and stored. This
            functionality is only supported if the underlying LZ4 library has
            version >= 1.8.0. Attempting to set this value to ``True`` with a
            version of LZ4 < 1.8.0 will cause a ``RuntimeError`` to be raised.
        auto_flush (bool): When ``False``, the LZ4 library may buffer data
            until a block is full. When ``True`` no buffering occurs, and
            partially full blocks may be returned. The default is ``False``.
        return_bytearray (bool): When ``False`` a ``bytes`` object is returned
            from the calls to methods of this class. When ``True`` a
            ``bytearray`` object will be returned. The default is ``False``.

    """

    def __init__(self,
                 block_size=BLOCKSIZE_DEFAULT,
                 block_linked=True,
                 compression_level=COMPRESSIONLEVEL_MIN,
                 content_checksum=False,
                 block_checksum=False,
                 auto_flush=False,
                 return_bytearray=False):
        self.block_size = block_size
        self.block_linked = block_linked
        self.compression_level = compression_level
        self.content_checksum = content_checksum
        if block_checksum and lz4.library_version_number() < 10800:
            raise RuntimeError(
                'Attempt to set block_checksum to True with LZ4 library'
                'version < 10800'
            )
        self.block_checksum = block_checksum
        self.auto_flush = auto_flush
        self.return_bytearray = return_bytearray
        self._context = None
        self._started = False

    def __enter__(self):
        # All necessary initialization is done in __init__
        return self

    def __exit__(self, exception_type, exception, traceback):
        self.block_size = None
        self.block_linked = None
        self.compression_level = None
        self.content_checksum = None
        self.block_checksum = None
        self.auto_flush = None
        self.return_bytearray = None
        self._context = None
        self._started = False

    def begin(self, source_size=0):
        """Begin a compression frame.

        The returned data contains frame header information. The data returned
        from subsequent calls to ``compress()`` should be concatenated with
        this header.

        Keyword Args:
            source_size (int): Optionally specify the total size of the
                uncompressed data. If specified, will be stored in the
                compressed frame header as an 8-byte field for later use
                during decompression. Default is 0 (no size stored).

        Returns:
            bytes or bytearray: frame header data

        """

        if self._started is False:
            self._context = create_compression_context()
            result = compress_begin(
                self._context,
                block_size=self.block_size,
                block_linked=self.block_linked,
                compression_level=self.compression_level,
                content_checksum=self.content_checksum,
                block_checksum=self.block_checksum,
                auto_flush=self.auto_flush,
                return_bytearray=self.return_bytearray,
                source_size=source_size,
            )
            self._started = True
            return result
        else:
            raise RuntimeError(
                "LZ4FrameCompressor.begin() called after already initialized"
            )

    def compress(self, data):  # noqa: F811
        """Compresses data and returns it.

        This compresses ``data`` (a ``bytes`` object), returning a bytes or
        bytearray object containing compressed data the input.

        If ``auto_flush`` has been set to ``False``, some of ``data`` may be
        buffered internally, for use in later calls to
        `LZ4FrameCompressor.compress()` and `LZ4FrameCompressor.flush()`.

        The returned data should be concatenated with the output of any
        previous calls to `compress()` and a single call to
        `compress_begin()`.

        Args:
            data (str, bytes or buffer-compatible object): data to compress

        Returns:
            bytes or bytearray: compressed data

        """
        if self._context is None:
            raise RuntimeError('compress called after flush()')

        if self._started is False:
            raise RuntimeError('compress called before compress_begin()')

        result = compress_chunk(
            self._context, data,
            return_bytearray=self.return_bytearray
        )

        return result

    def flush(self):
        """Finish the compression process.

        This returns a ``bytes`` or ``bytearray`` object containing any data
        stored in the compressor's internal buffers and a frame footer.

        The LZ4FrameCompressor instance may be reused after this method has
        been called to create a new frame of compressed data.

        Returns:
            bytes or bytearray: compressed data and frame footer.

        """
        result = compress_flush(
            self._context,
            end_frame=True,
            return_bytearray=self.return_bytearray
        )
        self._context = None
        self._started = False
        return result

    def reset(self):
        """Reset the `LZ4FrameCompressor` instance.

        This allows the `LZ4FrameCompression` instance to be reused after an
        error.

        """
        self._context = None
        self._started = False

    def has_context(self):
        """Return whether the compression context exists.

        Returns:
            bool: ``True`` if the compression context exists, ``False``
                otherwise.
        """
        return self._context is not None

    def started(self):
        """Return whether the compression frame has been started.

        Returns:
            bool: ``True`` if the compression frame has been started, ``False``
                otherwise.
        """
        return self._started


class LZ4FrameDecompressor(object):
    """Create a LZ4 frame decompressor object.

    This can be used to decompress data incrementally.

    For a more convenient way of decompressing an entire compressed frame at
    once, see `lz4.frame.decompress()`.

    Args:
        return_bytearray (bool): When ``False`` a bytes object is returned from
            the calls to methods of this class. When ``True`` a bytearray
            object will be returned. The default is ``False``.

    Attributes:
        eof (bool): ``True`` if the end-of-stream marker has been reached.
            ``False`` otherwise.
        unused_data (bytes): Data found after the end of the compressed stream.
            Before the end of the frame is reached, this will be ``b''``.
        needs_input (bool): ``False`` if the ``decompress()`` method can
            provide more decompressed data before requiring new uncompressed
            input. ``True`` otherwise.

    """

    def __init__(self, return_bytearray=False):
        self._context = create_decompression_context()
        self.eof = False
        self.needs_input = True
        self.unused_data = None
        self._unconsumed_data = b''
        self._return_bytearray = return_bytearray

    def __enter__(self):
        # All necessary initialization is done in __init__
        return self

    def __exit__(self, exception_type, exception, traceback):
        self._context = None
        self.eof = None
        self.needs_input = None
        self.unused_data = None
        self._unconsumed_data = None
        self._return_bytearray = None

    def reset(self):
        """Reset the decompressor state.

        This is useful after an error occurs, allowing reuse of the instance.

        """
        reset_decompression_context(self._context)
        self.eof = False
        self.needs_input = True
        self.unused_data = None
        self._unconsumed_data = b''

    def decompress(self, data, max_length=-1):  # noqa: F811
        """Decompresses part or all of an LZ4 frame of compressed data.

        The returned data should be concatenated with the output of any
        previous calls to `decompress()`.

        If ``max_length`` is non-negative, returns at most ``max_length`` bytes
        of decompressed data. If this limit is reached and further output can
        be produced, the `needs_input` attribute will be set to ``False``. In
        this case, the next call to `decompress()` may provide data as
        ``b''`` to obtain more of the output. In all cases, any unconsumed data
        from previous calls will be prepended to the input data.

        If all of the input ``data`` was decompressed and returned (either
        because this was less than ``max_length`` bytes, or because
        ``max_length`` was negative), the `needs_input` attribute will be set
        to ``True``.

        If an end of frame marker is encountered in the data during
        decompression, decompression will stop at the end of the frame, and any
        data after the end of frame is available from the `unused_data`
        attribute. In this case, the `LZ4FrameDecompressor` instance is reset
        and can be used for further decompression.

        Args:
            data (str, bytes or buffer-compatible object): compressed data to
                decompress

        Keyword Args:
            max_length (int): If this is non-negative, this method returns at
                most ``max_length`` bytes of decompressed data.

        Returns:
            bytes: Uncompressed data

        """
        if not isinstance(data, (bytes, bytearray)):
            data = memoryview(data).tobytes()

        if self._unconsumed_data:
            data = self._unconsumed_data + data

        decompressed, bytes_read, eoframe = decompress_chunk(
            self._context,
            data,
            max_length=max_length,
            return_bytearray=self._return_bytearray,
        )

        if bytes_read < len(data):
            if eoframe:
                self.unused_data = data[bytes_read:]
            else:
                self._unconsumed_data = data[bytes_read:]
                self.needs_input = False
        else:
            self._unconsumed_data = b''
            self.needs_input = True
            self.unused_data = None

        self.eof = eoframe

        return decompressed


_MODE_CLOSED = 0
_MODE_READ = 1
# Value 2 no longer used
_MODE_WRITE = 3


class LZ4FrameError(RuntimeError):
    """An LZ4 frame is structurally invalid or one of its blocks is damaged.

    This is a ``RuntimeError`` subclass so code that already catches
    ``RuntimeError`` around decompression keeps working.  Unlike a bare
    end-of-file result, an ``LZ4FrameError`` always identifies the frame
    location (block index and/or uncompressed offset range) that could not be
    read.
    """


_LZ4_FRAME_MAGIC = b'\x04\x22\x4d\x18'
_BLOCK_SIZE_MASK = 0x7FFFFFFF
_BLOCK_UNCOMPRESSED_FLAG = 0x80000000
_FRAME_VERSION_MASK = 0xC0
_FRAME_VERSION_VALUE = 0x40
_FLG_BLOCK_INDEPENDENCE = 0x20
_FLG_BLOCK_CHECKSUM = 0x10
_FLG_CONTENT_CHECKSUM = 0x08
_FLG_CONTENT_SIZE = 0x04
_FLG_DICT_ID = 0x01
_BD_BLOCK_MAX_SIZE_MASK = 0x70
# BD block-max-size id (bits 6..4) -> maximum uncompressed block size in bytes
_BLOCK_MAX_UNCOMPRESSED_BYTES = {
    4: 64 * 1024,
    5: 256 * 1024,
    6: 1024 * 1024,
    7: 4 * 1024 * 1024,
}
_DEFAULT_BLOCK_MAX_UNCOMPRESSED_BYTES = 64 * 1024


def _decode_block_output_length(header, block_bytes):
    """Decode one frame block (header + size field + payload + checksum).

    Returns the number of uncompressed bytes in the block.  The block is
    driven through the incremental decompressor with bounded output chunks so
    that highly compressible blocks (whose first ``2 * input`` destination
    estimate is far too small) are fully drained; a single ``max_length=-1``
    chunk call can otherwise stop after the first internal iteration.
    """
    decoder = LZ4FrameDecompressor()
    data = header + block_bytes
    total = 0
    while True:
        chunk = decoder.decompress(data, max_length=io.DEFAULT_BUFFER_SIZE)
        # The wrapper prepends any internally stashed compressed bytes, so
        # later calls only need an empty input to keep draining.
        data = b''
        total += len(chunk)
        if not chunk:
            return total


class _LZ4FrameBlock(object):
    """Physical and logical placement of one LZ4 frame block."""

    __slots__ = (
        'index', 'size_field_offset', 'data_offset', 'compressed_size',
        'stored_uncompressed', 'checksum_size', 'next_offset',
        'logical_start', 'logical_length', 'decode_error',
        'structural_error',
    )

    def __init__(self, index, size_field_offset, data_offset,
                 compressed_size, stored_uncompressed, checksum_size,
                 next_offset):
        self.index = index
        self.size_field_offset = size_field_offset
        self.data_offset = data_offset
        self.compressed_size = compressed_size
        self.stored_uncompressed = stored_uncompressed
        self.checksum_size = checksum_size
        self.next_offset = next_offset
        # Logical (uncompressed) placement, filled lazily by the index.
        self.logical_start = None
        self.logical_length = None
        self.decode_error = None
        self.structural_error = None

    def __repr__(self):
        return (
            '_LZ4FrameBlock(index={0}, size_field_offset={1}, '
            'compressed_size={2}, logical_start={3}, logical_length={4})'
        ).format(
            self.index, self.size_field_offset, self.compressed_size,
            self.logical_start, self.logical_length,
        )


class _LZ4FrameIndex(object):
    """A compact block index for a seekable LZ4 frame.

    The physical layout is recovered by walking the frame header and block
    size fields (a handful of small reads and seeks), so the index itself is
    O(number of blocks) small integers and never retains decompressed data.

    For block-independent frames each block can be decoded from its own
    boundary with a fresh decompression context, which lets a damaged block be
    reported without invalidating neighbouring complete ranges.  For
    block-linked frames blocks share a dictionary chain; such frames use the
    streaming seek path instead.
    """

    def __init__(self, fp, frame_start=0):
        self._fp = fp
        self.frame_start = frame_start
        self.header = b''
        self.header_length = 0
        self.block_independent = True
        self.block_checksum = False
        self.content_checksum = False
        self.content_size = None
        self.block_max_uncompressed = _DEFAULT_BLOCK_MAX_UNCOMPRESSED_BYTES
        self.blocks = []
        self.end_marker_offset = None
        self.content_checksum_offset = None
        self.frame_end = None
        self.file_size = None
        self.total_uncompressed = None
        self.damaged_blocks = []
        self.parse_error = None
        self._logical_map_built = False
        self._parse()

    def _read_at(self, offset, size):
        """Read exactly ``size`` bytes at absolute ``offset``."""
        self._fp.seek(offset, io.SEEK_SET)
        chunks = []
        remaining = size
        while remaining > 0:
            chunk = self._fp.read(remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b''.join(chunks)
        if len(data) != size:
            raise LZ4FrameError(
                'truncated LZ4 frame: wanted {0} byte(s) at physical offset '
                '{1}, only {2} available'.format(size, offset, len(data))
            )
        return data

    def _parse(self):
        fp = self._fp
        try:
            self.file_size = fp.seek(0, io.SEEK_END)
        except (OSError, ValueError, AttributeError, TypeError):
            self.file_size = None

        prefix = self._read_at(self.frame_start, 6)
        magic = prefix[:4]
        if magic != _LZ4_FRAME_MAGIC:
            raise LZ4FrameError(
                'invalid LZ4 frame magic {0!r} at physical offset {1}; '
                'expected {2!r}'.format(
                    magic, self.frame_start, _LZ4_FRAME_MAGIC
                )
            )

        flg = prefix[4]
        bd = prefix[5]
        if (flg & _FRAME_VERSION_MASK) != _FRAME_VERSION_VALUE:
            raise LZ4FrameError(
                'unsupported LZ4 frame version bits in FLG=0x{0:02x}'.format(flg)
            )

        self.block_independent = bool(flg & _FLG_BLOCK_INDEPENDENCE)
        self.block_checksum = bool(flg & _FLG_BLOCK_CHECKSUM)
        self.content_checksum = bool(flg & _FLG_CONTENT_CHECKSUM)
        has_content_size = bool(flg & _FLG_CONTENT_SIZE)
        has_dict_id = bool(flg & _FLG_DICT_ID)

        block_size_id = (bd & _BD_BLOCK_MAX_SIZE_MASK) >> 4
        self.block_max_uncompressed = _BLOCK_MAX_UNCOMPRESSED_BYTES.get(
            block_size_id, _DEFAULT_BLOCK_MAX_UNCOMPRESSED_BYTES
        )

        self.header_length = 7
        if has_content_size:
            content_size_bytes = self._read_at(
                self.frame_start + 6, 8
            )
            self.content_size = struct.unpack('<Q', content_size_bytes)[0]
            self.header_length += 8
        if has_dict_id:
            self.header_length += 4

        # The header checksum is the final header byte; reading the whole
        # header lets us replay it into a fresh decoder for a block.
        self.header = self._read_at(self.frame_start, self.header_length)

        pos = self.frame_start + self.header_length
        try:
            while True:
                size_field_offset = pos
                size_field = self._read_at(size_field_offset, 4)
                field_value = struct.unpack('<I', size_field)[0]
                block_size = field_value & _BLOCK_SIZE_MASK
                stored_uncompressed = bool(
                    field_value & _BLOCK_UNCOMPRESSED_FLAG
                )
                pos += 4

                if block_size == 0:
                    self.end_marker_offset = size_field_offset
                    pos = size_field_offset + 4
                    break

                data_offset = pos
                checksum_size = 4 if self.block_checksum else 0
                next_offset = data_offset + block_size + checksum_size

                block = _LZ4FrameBlock(
                    index=len(self.blocks),
                    size_field_offset=size_field_offset,
                    data_offset=data_offset,
                    compressed_size=block_size,
                    stored_uncompressed=stored_uncompressed,
                    checksum_size=checksum_size,
                    next_offset=next_offset,
                )
                self.blocks.append(block)
                pos = next_offset

                if self.file_size is not None and next_offset > self.file_size:
                    # Keep the block record (and every earlier healthy block)
                    # so ranges before the damage stay reachable; the damaged
                    # block itself is reported when accessed.
                    error = LZ4FrameError(
                        'LZ4 block #{0} at physical offset {1} declares {2} '
                        'payload byte(s), which runs past the end of the '
                        'container (size {3}); the block is truncated or its '
                        'size field is corrupted'.format(
                            block.index, size_field_offset, block_size,
                            self.file_size
                        )
                    )
                    block.structural_error = error
                    self.parse_error = error
                    break
        except LZ4FrameError as exc:
            # A short read while walking a later size field means the frame
            # is truncated or the walk lost sync after a corrupted size.
            self.parse_error = exc

        if self.parse_error is None:
            if self.content_checksum:
                self.content_checksum_offset = pos
                pos += 4
        self.frame_end = pos

    def build_logical_map(self):
        """Populate ``logical_start``/``logical_length`` for every block.

        For block-independent frames each block is decoded with a fresh
        decompression context fed only the frame header and that block, so a
        damaged block is recorded (and later reported on access) without
        preventing the lengths of the other blocks from being established.
        """
        if self._logical_map_built:
            return

        cursor = 0
        for block in self.blocks:
            block.logical_start = cursor
            if block.structural_error is not None:
                block.logical_length = None
                self.damaged_blocks.append(block.index)
                cursor += self.block_max_uncompressed
                continue

            # Decode every block through a fresh context fed only the frame
            # header and this block (plus its optional checksum).  For
            # block-independent frames this establishes the exact logical
            # length and validates block checksums; a failure is recorded and
            # reported lazily when the damaged range is accessed.
            try:
                block_bytes = self._read_at(
                    block.size_field_offset,
                    4 + block.compressed_size + block.checksum_size,
                )
                block.logical_length = _decode_block_output_length(
                    self.header, block_bytes
                )
                cursor += block.logical_length
            except Exception as exc:  # noqa: BLE001 - reported lazily on access
                block.decode_error = exc
                block.logical_length = None
                self.damaged_blocks.append(block.index)
                # The original uncompressed span of a damaged block cannot be
                # recovered from its corrupted bytes.  Python-LZ4 emits full
                # maximum-size blocks except the final one, so using the frame
                # block maximum keeps offsets of later healthy blocks aligned
                # for the supported preview layout.
                cursor += self.block_max_uncompressed

        self.total_uncompressed = (
            self.content_size if self.content_size is not None else cursor
        )
        self._logical_map_built = True

    def locate_block(self, target):
        """Return ``(block, skip)`` for absolute uncompressed offset ``target``."""
        if not self._logical_map_built:
            self.build_logical_map()

        starts = [block.logical_start if block.logical_start is not None else 0
                  for block in self.blocks]
        index = bisect.bisect_right(starts, target) - 1
        if index < 0:
            return self.blocks[0] if self.blocks else None, target
        block = self.blocks[index]
        if block.logical_length is not None:
            span = block.logical_length
        else:
            span = self.block_max_uncompressed
        skip = target - block.logical_start
        if skip < 0:
            skip = 0
        elif skip > span:
            skip = span
        return block, skip

    def describe_block_error(self, block, exc):
        return (
            'LZ4 block #{0} (physical offset {1}, uncompressed range starting '
            'at {2}) is damaged and cannot be decoded: {3}: {4}'.format(
                block.index,
                block.size_field_offset,
                block.logical_start,
                type(exc).__name__,
                exc,
            )
        )


class _HeaderPrefixedFile(object):
    """File-like wrapper that replays a saved LZ4 frame header first.

    The underlying stream is positioned at a block size field; this wrapper
    prepends the original frame header so a fresh decompression context can
    decode that block (and the blocks following it) from a block boundary.
    It never closes the wrapped stream.
    """

    def __init__(self, fp, header):
        self._fp = fp
        self._header = header

    def read(self, size=-1):
        if self._header:
            if size is None or size < 0:
                header, self._header = self._header, b''
                return header + self._fp.read()
            if size <= len(self._header):
                chunk = self._header[:size]
                self._header = self._header[size:]
                return chunk
            header, self._header = self._header, b''
            return header + self._fp.read(size - len(header))
        return self._fp.read(size)

    def seekable(self):
        return self._fp.seekable()

    def seek(self, offset, whence=io.SEEK_SET):
        return self._fp.seek(offset, whence)

    def tell(self):
        return self._fp.tell()

    def fileno(self):
        return self._fp.fileno()


class LZ4FrameFile(_compression.BaseStream):
    """A file object providing transparent LZ4F (de)compression.

    An LZ4FFile can act as a wrapper for an existing file object, or refer
    directly to a named file on disk.

    Note that LZ4FFile provides a *binary* file interface - data read is
    returned as bytes, and data to be written must be given as bytes.

    When opening a file for writing, the settings used by the compressor can be
    specified. The underlying compressor object is
    `lz4.frame.LZ4FrameCompressor`. See the docstrings for that class for
    details on compression options.

    Args:
        filename(str, bytes, PathLike, file object): can be either an actual
            file name (given as a str, bytes, or
            PathLike object), in which case the named file is opened, or it
            can be an existing file object to read from or write to.

    Keyword Args:
        mode(str): mode can be ``'r'`` for reading (default), ``'w'`` for
            (over)writing, ``'x'`` for creating exclusively, or ``'a'``
            for appending. These can equivalently be given as ``'rb'``,
            ``'wb'``, ``'xb'`` and ``'ab'`` respectively.
        return_bytearray (bool): When ``False`` a bytes object is returned from
            the calls to methods of this class. When ``True`` a ``bytearray``
            object will be returned. The default is ``False``.
        source_size (int): Optionally specify the total size of the
            uncompressed data. If specified, will be stored in the compressed
            frame header as an 8-byte field for later use during decompression.
            Default is ``0`` (no size stored). Only used for writing
            compressed files.
        block_size (int): Compressor setting. See
            `lz4.frame.LZ4FrameCompressor`.
        block_linked (bool): Compressor setting. See
            `lz4.frame.LZ4FrameCompressor`.
        compression_level (int): Compressor setting. See
            `lz4.frame.LZ4FrameCompressor`.
        content_checksum (bool): Compressor setting. See
            `lz4.frame.LZ4FrameCompressor`.
        block_checksum (bool): Compressor setting. See
            `lz4.frame.LZ4FrameCompressor`.
        auto_flush (bool): Compressor setting. See
            `lz4.frame.LZ4FrameCompressor`.

    """

    def __init__(self, filename=None, mode='r',
                 block_size=BLOCKSIZE_DEFAULT,
                 block_linked=True,
                 compression_level=COMPRESSIONLEVEL_MIN,
                 content_checksum=False,
                 block_checksum=False,
                 auto_flush=False,
                 return_bytearray=False,
                 source_size=0):

        self._fp = None
        self._closefp = False
        self._mode = _MODE_CLOSED
        self._frame_index = None
        self._frame_start = 0
        self._last_seek_pos = 0
        self._read_position_valid = True

        if mode in ('r', 'rb'):
            mode_code = _MODE_READ
        elif mode in ('w', 'wb', 'a', 'ab', 'x', 'xb'):
            mode_code = _MODE_WRITE
            self._compressor = LZ4FrameCompressor(
                block_size=block_size,
                block_linked=block_linked,
                compression_level=compression_level,
                content_checksum=content_checksum,
                block_checksum=block_checksum,
                auto_flush=auto_flush,
                return_bytearray=return_bytearray,
            )
            self._pos = 0
        else:
            raise ValueError('Invalid mode: {!r}'.format(mode))

        if sys.version_info > (3, 6):
            path_test = isinstance(filename, (str, bytes, os.PathLike))
        else:
            path_test = isinstance(filename, (str, bytes))

        if path_test is True:
            if 'b' not in mode:
                mode += 'b'
            self._fp = builtins.open(filename, mode)
            self._closefp = True
            self._mode = mode_code
        elif hasattr(filename, 'read') or hasattr(filename, 'write'):
            self._fp = filename
            self._mode = mode_code
        else:
            raise TypeError(
                'filename must be a str, bytes, file or PathLike object'
            )

        if self._mode == _MODE_READ:
            if hasattr(self._fp, 'tell'):
                try:
                    self._frame_start = self._fp.tell()
                except (OSError, ValueError):
                    self._frame_start = 0
            raw = _compression.DecompressReader(self._fp, LZ4FrameDecompressor)
            self._buffer = io.BufferedReader(raw)
            self._last_seek_pos = 0
            self._read_position_valid = True

        if self._mode == _MODE_WRITE:
            self._source_size = source_size
            self._fp.write(self._compressor.begin(source_size=source_size))

    def close(self):
        """Flush and close the file.

        May be called more than once without error. Once the file is
        closed, any other operation on it will raise a ValueError.
        """
        if self._mode == _MODE_CLOSED:
            return
        try:
            if self._mode == _MODE_READ:
                if self._buffer is not None:
                    self._buffer.close()
                self._buffer = None
                self._frame_index = None
            elif self._mode == _MODE_WRITE:
                self.flush()
                self._compressor = None
        finally:
            try:
                if self._closefp:
                    self._fp.close()
            finally:
                self._fp = None
                self._closefp = False
                self._mode = _MODE_CLOSED

    @property
    def closed(self):
        """Returns ``True`` if this file is closed.

        Returns:
            bool: ``True`` if the file is closed, ``False`` otherwise.

        """
        return self._mode == _MODE_CLOSED

    def fileno(self):
        """Return the file descriptor for the underlying file.

        Returns:
            file object: file descriptor for file.

        """
        self._check_not_closed()
        return self._fp.fileno()

    def seekable(self):
        """Return whether the file supports seeking.

        Returns:
            bool: ``True`` if the file supports seeking, ``False`` otherwise.

        """
        return self.readable() and self._buffer.seekable()

    def readable(self):
        """Return whether the file was opened for reading.

        Returns:
            bool: ``True`` if the file was opened for reading, ``False``
                otherwise.

        """
        self._check_not_closed()
        return self._mode == _MODE_READ

    def writable(self):
        """Return whether the file was opened for writing.

        Returns:
            bool: ``True`` if the file was opened for writing, ``False``
                otherwise.

        """
        self._check_not_closed()
        return self._mode == _MODE_WRITE

    def peek(self, size=-1):
        """Return buffered data without advancing the file position.

        Always returns at least one byte of data, unless at EOF. The exact
        number of bytes returned is unspecified.

        Returns:
            bytes: uncompressed data

        """
        self._check_readable_position()
        # Relies on the undocumented fact that BufferedReader.peek() always
        # returns at least one byte (except at EOF)
        return self._buffer.peek(size)

    def readall(self):
        chunks = bytearray()

        while True:
            data = self.read(io.DEFAULT_BUFFER_SIZE)
            chunks += data
            if not data:
                break

        return bytes(chunks)

    def read(self, size=-1):
        """Read up to ``size`` uncompressed bytes from the file.

        If ``size`` is negative or omitted, read until ``EOF`` is reached.
        Returns ``b''`` if the file is already at ``EOF``.

        Args:
            size(int): If non-negative, specifies the maximum number of
                uncompressed bytes to return.

        Returns:
            bytes: uncompressed data

        """
        self._check_readable_position()

        if size < 0 and sys.version_info >= (3, 10):
            return self.readall()
        return self._read_buffer(size)

    def read1(self, size=-1):
        """Read up to ``size`` uncompressed bytes.

        This method tries to avoid making multiple reads from the underlying
        stream.

        This method reads up to a buffer's worth of data if ``size`` is
        negative.

        Returns ``b''`` if the file is at EOF.

        Args:
            size(int): If non-negative, specifies the maximum number of
                uncompressed bytes to return.

        Returns:
            bytes: uncompressed data

        """
        self._check_readable_position()
        if size < 0:
            size = io.DEFAULT_BUFFER_SIZE
        try:
            return self._buffer.read1(size)
        except LZ4FrameError:
            raise
        except Exception as exc:
            raise self._wrap_decompress_error(exc) from exc

    def readline(self, size=-1):
        """Read a line of uncompressed bytes from the file.

        The terminating newline (if present) is retained. If size is
        non-negative, no more than size bytes will be read (in which case the
        line may be incomplete). Returns b'' if already at EOF.

        Args:
            size(int): If non-negative, specifies the maximum number of
                uncompressed bytes to return.

        Returns:
            bytes: uncompressed data

        """
        self._check_readable_position()
        return self._buffer.readline(size)

    def write(self, data):
        """Write a bytes object to the file.

        Returns the number of uncompressed bytes written, which is
        always the length of data in bytes. Note that due to buffering,
        the file on disk may not reflect the data written until close()
        is called.

        Args:
            data(bytes): uncompressed data to compress and write to the file

        Returns:
            int: the number of uncompressed bytes written to the file

        """
        if isinstance(data, (bytes, bytearray)):
            length = len(data)
        else:
            # accept any data that supports the buffer protocol
            data = memoryview(data)
            length = data.nbytes

        self._check_can_write()

        if not self._compressor.started():
            header = self._compressor.begin(source_size=self._source_size)
            self._fp.write(header)

        compressed = self._compressor.compress(data)
        self._fp.write(compressed)
        self._pos += length
        return length

    def flush(self):
        """Flush the file, keeping it open.

        May be called more than once without error. The file may continue
        to be used normally after flushing.
        """
        if self.writable() and self._compressor.has_context():
            self._fp.write(self._compressor.flush())
        self._fp.flush()

    def _get_frame_index(self):
        """Return the cached :class:`_LZ4FrameIndex`, building it lazily.

        Returns ``None`` when the underlying stream cannot be indexed
        (for example a non-seekable pipe), in which case the legacy emulated
        seek path is used.
        """
        if self._frame_index is not None:
            return self._frame_index
        fp = self._fp
        if fp is None or not hasattr(fp, 'seek') or not hasattr(fp, 'tell'):
            return None
        try:
            if not fp.seekable():
                return None
        except (OSError, ValueError, AttributeError):
            return None
        self._frame_index = _LZ4FrameIndex(fp, self._frame_start)
        return self._frame_index

    @staticmethod
    def _close_buffer_quietly(buffer):
        if buffer is None:
            return
        try:
            buffer.close()
        except Exception:
            pass

    def _check_readable_position(self):
        self._check_can_read()
        if self._buffer is None or not self._read_position_valid:
            raise LZ4FrameError(
                'the file position is unavailable after a failed seek; '
                'call seek() to a readable range before reading'
            )

    def _wrap_decompress_error(self, exc):
        position = None
        try:
            position = self._buffer.tell()
        except Exception:
            pass
        if isinstance(exc, LZ4FrameError):
            return exc
        return LZ4FrameError(
            'error while decompressing the LZ4 frame near uncompressed '
            'offset {0}: {1}: {2}'.format(
                position, type(exc).__name__, exc
            )
        )

    def _read_buffer(self, size):
        try:
            return self._buffer.read(size)
        except LZ4FrameError:
            raise
        except Exception as exc:
            raise self._wrap_decompress_error(exc) from exc

    def _build_stream_buffer_from_start(self):
        """Build a fresh BufferedReader with a full-frame streaming decoder."""
        self._fp.seek(self._frame_start, io.SEEK_SET)
        raw = _compression.DecompressReader(self._fp, LZ4FrameDecompressor)
        return io.BufferedReader(raw)

    def _build_block_buffer(self, block, skip):
        """Build a decoder chain anchored at ``block`` and skip ``skip`` bytes.

        The fresh decoder is fed the original frame header followed by the
        target block from its size field, so block-independent frames can be
        decoded without traversing any earlier (possibly damaged) block.
        """
        self._fp.seek(block.size_field_offset, io.SEEK_SET)
        prefixed = _HeaderPrefixedFile(self._fp, self._frame_index.header)
        raw = _compression.DecompressReader(prefixed, LZ4FrameDecompressor)
        # The fresh decoder's output starts at this block; report absolute
        # uncompressed coordinates through the standard tell()/seek() chain.
        raw._pos = block.logical_start if block.logical_start is not None else 0
        buffer = io.BufferedReader(raw)
        try:
            remaining = skip
            while remaining > 0:
                chunk = buffer.read(min(io.DEFAULT_BUFFER_SIZE, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
        except Exception:
            self._close_buffer_quietly(buffer)
            raise
        return buffer

    def _install_buffer(self, new_buffer, new_position):
        old_buffer = self._buffer
        self._buffer = new_buffer
        self._last_seek_pos = new_position
        self._read_position_valid = True
        self._close_buffer_quietly(old_buffer)

    def _recover_to_last_good_position(self):
        """Replace a chain whose positioning failed with a usable chain."""
        try:
            target = self._last_seek_pos
            index = self._get_frame_index()
            if index is not None and index.block_independent and index.blocks:
                index.build_logical_map()
                block, skip = index.locate_block(target)
                recovery = self._build_block_buffer(block, skip)
                self._install_buffer(recovery, recovery.tell())
            else:
                recovery = self._build_stream_buffer_from_start()
                recovery.seek(target, io.SEEK_SET)
                self._install_buffer(recovery, recovery.tell())
        except Exception:
            self._read_position_valid = False

    def _raise_seek_error(self, target, exc, block=None):
        if block is not None and getattr(block, 'decode_error', None) is not None:
            message = self._frame_index.describe_block_error(block, exc)
        else:
            message = (
                'seek to uncompressed offset {0} failed while reading the '
                'LZ4 frame: {1}: {2}'.format(
                    target, type(exc).__name__, exc
                )
            )
        raise LZ4FrameError(message) from exc

    def _seek_absolute(self, target):
        """Position the file at absolute uncompressed offset ``target``."""
        index = self._get_frame_index()

        if index is None:
            # Non-seekable/indexable underlying stream: keep the inherited
            # emulated seek behaviour.
            return self._buffer.seek(target, io.SEEK_SET)

        if not index.block_independent or not index.blocks:
            # Block-linked frames maintain a dictionary chain across blocks,
            # so random positioning is emulated from the frame start with a
            # fresh decoder.  Rebuilding the chain per seek keeps offsets and
            # decoder state consistent after an error.
            new_buffer = self._build_stream_buffer_from_start()
            try:
                position = new_buffer.seek(target, io.SEEK_SET)
            except Exception as exc:
                self._close_buffer_quietly(new_buffer)
                self._recover_to_last_good_position()
                self._raise_seek_error(target, exc)
            self._install_buffer(new_buffer, position)
            return position

        if target == 0 and index.blocks:
            # Rewinding to the start anchors the first block directly and
            # never needs the logical offset map or a full decode pass.
            block, skip = index.blocks[0], 0
        else:
            index.build_logical_map()
            block, skip = index.locate_block(target)
        try:
            if block is None:
                raise LZ4FrameError(
                    'no complete LZ4 block contains uncompressed offset {0}'
                    .format(target)
                )
            if block.structural_error is not None:
                raise block.structural_error
            if block.decode_error is not None:
                raise LZ4FrameError(
                    index.describe_block_error(block, block.decode_error)
                )
            new_buffer = self._build_block_buffer(block, skip)
            position = new_buffer.tell()
        except LZ4FrameError:
            self._recover_to_last_good_position()
            raise
        except Exception as exc:
            self._recover_to_last_good_position()
            self._raise_seek_error(target, exc, block)
        self._install_buffer(new_buffer, position)
        return position

    def seek(self, offset, whence=io.SEEK_SET):
        """Change the file position.

        The new position is specified by ``offset``, relative to the position
        indicated by ``whence``. Possible values for ``whence`` are:

        - ``io.SEEK_SET`` or 0: start of stream (default): offset must not be
          negative
        - ``io.SEEK_CUR`` or 1: current stream position
        - ``io.SEEK_END`` or 2: end of stream; offset must not be positive

        For seekable LZ4 frames a compact block index is built on the first
        seek.  Seeks then position the decoder at the containing frame block
        (block-independent frames are decoded from that block boundary), so
        repeated previews of the same range return identical bytes and random
        reads agree with sequential reads.  A damaged block raises
        :class:`LZ4FrameError` identifying the block/range; other complete
        ranges remain reachable by seeking to them.  Block-linked frames use
        the traditional emulated forward decode from the frame start.

        Returns the new absolute uncompressed file position.

        Args:
            offset(int): new position in the file
            whence(int): position with which ``offset`` is measured. Allowed
                values are 0, 1, 2. The default is 0 (start of stream).

        Returns:
            int: new file position

        """
        self._check_can_seek()

        if whence == io.SEEK_SET:
            if offset < 0:
                raise ValueError(
                    'negative seek value: {0!r}'.format(offset)
                )
            target = offset
        elif whence == io.SEEK_CUR:
            target = self.tell() + offset
            if target < 0:
                raise ValueError(
                    'negative seek value: {0!r}'.format(target)
                )
        elif whence == io.SEEK_END:
            index = self._get_frame_index()
            if index is None or not index.block_independent or not index.blocks:
                # Linked/unindexable frames learn their size by scanning to
                # end, exactly like the streaming reader.
                new_buffer = self._build_stream_buffer_from_start()
                try:
                    position = new_buffer.seek(offset, io.SEEK_END)
                except Exception as exc:
                    self._close_buffer_quietly(new_buffer)
                    self._recover_to_last_good_position()
                    self._raise_seek_error(offset, exc)
                self._install_buffer(new_buffer, position)
                return position
            index.build_logical_map()
            target = index.total_uncompressed + offset
            if target < 0:
                raise ValueError(
                    'negative seek value: {0!r}'.format(target)
                )
        else:
            raise ValueError('Invalid value for whence: {}'.format(whence))

        return self._seek_absolute(target)

    def tell(self):
        """Return the current file position.

        The returned position is the absolute offset in the *uncompressed*
        stream and stays consistent with :meth:`seek`, including after a
        failed seek (where it reports the last successfully reached
        position).

        Returns:
            int: file position

        """
        self._check_not_closed()
        if self._mode == _MODE_READ:
            if self._buffer is None or not self._read_position_valid:
                raise LZ4FrameError(
                    'current position is unavailable after a failed seek; '
                    'seek to a readable range first'
                )
            return self._buffer.tell()
        return self._pos


def open(filename, mode="rb",
         encoding=None,
         errors=None,
         newline=None,
         block_size=BLOCKSIZE_DEFAULT,
         block_linked=True,
         compression_level=COMPRESSIONLEVEL_MIN,
         content_checksum=False,
         block_checksum=False,
         auto_flush=False,
         return_bytearray=False,
         source_size=0):
    """Open an LZ4Frame-compressed file in binary or text mode.

    ``filename`` can be either an actual file name (given as a str, bytes, or
    PathLike object), in which case the named file is opened, or it can be an
    existing file object to read from or write to.

    The ``mode`` argument can be ``'r'``, ``'rb'`` (default), ``'w'``,
    ``'wb'``, ``'x'``, ``'xb'``, ``'a'``, or ``'ab'`` for binary mode, or
    ``'rt'``, ``'wt'``, ``'xt'``, or ``'at'`` for text mode.

    For binary mode, this function is equivalent to the `LZ4FrameFile`
    constructor: `LZ4FrameFile(filename, mode, ...)`.

    For text mode, an `LZ4FrameFile` object is created, and wrapped in an
    ``io.TextIOWrapper`` instance with the specified encoding, error handling
    behavior, and line ending(s).

    Args:
        filename (str, bytes, os.PathLike): file name or file object to open

    Keyword Args:
        mode (str): mode for opening the file
        encoding (str): the name of the encoding that will be used for
            encoding/deconging the stream. It defaults to
            ``locale.getpreferredencoding(False)``. See ``io.TextIOWrapper``
            for further details.
        errors (str): specifies how encoding and decoding errors are to be
            handled. See ``io.TextIOWrapper`` for further details.
        newline (str): controls how line endings are handled. See
            ``io.TextIOWrapper`` for further details.
        return_bytearray (bool): When ``False`` a bytes object is returned
            from the calls to methods of this class. When ``True`` a bytearray
            object will be returned. The default is ``False``.
        source_size (int): Optionally specify the total size of the
            uncompressed data. If specified, will be stored in the compressed
            frame header as an 8-byte field for later use during decompression.
            Default is 0 (no size stored). Only used for writing compressed
            files.
        block_size (int): Compressor setting. See
            `lz4.frame.LZ4FrameCompressor`.
        block_linked (bool): Compressor setting. See
            `lz4.frame.LZ4FrameCompressor`.
        compression_level (int): Compressor setting. See
            `lz4.frame.LZ4FrameCompressor`.
        content_checksum (bool): Compressor setting. See
            `lz4.frame.LZ4FrameCompressor`.
        block_checksum (bool): Compressor setting. See
            `lz4.frame.LZ4FrameCompressor`.
        auto_flush (bool): Compressor setting. See
            `lz4.frame.LZ4FrameCompressor`.

    """
    if 't' in mode:
        if 'b' in mode:
            raise ValueError('Invalid mode: %r' % (mode,))
    else:
        if encoding is not None:
            raise ValueError(
                "Argument 'encoding' not supported in binary mode"
            )
        if errors is not None:
            raise ValueError("Argument 'errors' not supported in binary mode")
        if newline is not None:
            raise ValueError("Argument 'newline' not supported in binary mode")

    _mode = mode.replace('t', '')

    binary_file = LZ4FrameFile(
        filename,
        mode=_mode,
        block_size=block_size,
        block_linked=block_linked,
        compression_level=compression_level,
        content_checksum=content_checksum,
        block_checksum=block_checksum,
        auto_flush=auto_flush,
        return_bytearray=return_bytearray,
        source_size=source_size,
    )

    if 't' in mode:
        return io.TextIOWrapper(binary_file, encoding, errors, newline)
    else:
        return binary_file
