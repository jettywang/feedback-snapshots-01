# Copyright (C) 2005  Michael Urman
#               2013  Christoph Reiter
#               2014  Ben Ockmore
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 2 of the License, or
# (at your option) any later version.

from typing import Union

from mutagen._util import MutagenError


def is_valid_frame_id(frame_id):
    return frame_id.isalnum() and frame_id.isupper()


class ID3SaveConfig(object):

    def __init__(self, v2_version=4, v23_separator=None):
        assert v2_version in (3, 4)
        self.v2_version = v2_version
        self.v23_separator = v23_separator


class error(MutagenError):
    pass


class ID3NoHeaderError(error, ValueError):
    pass


class ID3UnsupportedVersionError(error, NotImplementedError):
    pass


class ID3EncryptionUnsupportedError(error, NotImplementedError):
    pass


class ID3JunkFrameError(error):
    pass


class ID3FrameTruncatedError(error):
    """A frame declares more data than the tag body contains.

    Attributes:
        frame_id (text): the frame ID, or ``None`` if the header itself was
            incomplete
        frame_offset (int): offset of the frame header within the tag body
        declared_size (int): frame data size as declared in the frame header
        available_size (int): frame data bytes actually present in the tag
        missing_size (int): number of frame data bytes that are missing
        tag_size (int): total size of the tag body passed to the reader
        header_size (int): size of the frame header (10 or 6 bytes)
        body_offset (int or None): absolute file offset of the tag body, if
            known
    """

    def __init__(self, frame_id, frame_offset, declared_size,
                 available_size, tag_size, header_size=10, body_offset=None,
                 file_size=None, header_available=None,
                 declared_tag_size=None):
        self.frame_id = frame_id
        self.frame_offset = frame_offset
        self.declared_size = declared_size
        self.available_size = available_size
        self.missing_size = max(0, declared_size - available_size)
        self.tag_size = tag_size
        self.declared_tag_size = (tag_size if declared_tag_size is None
                                  else declared_tag_size)
        self.header_size = header_size
        self.body_offset = body_offset
        self.file_size = file_size
        self.header_available = header_available
        super().__init__(str(self))

    @property
    def file_offset(self):
        """Absolute offset of the frame data, or None if unknown."""

        if self.body_offset is None:
            return None
        return self.body_offset + self.frame_offset + self.header_size

    @property
    def frame_file_offset(self):
        """Absolute offset of the frame header, or None if unknown."""

        if self.body_offset is None:
            return None
        return self.body_offset + self.frame_offset

    def __str__(self):
        if self.header_available is not None:
            frame_id = self.frame_id or "<unknown>"
            message = (
                "truncated ID3 frame header %r at tag offset %d: only %d of "
                "%d header bytes are available (tag body is %d bytes)"
                % (frame_id, self.frame_offset, self.header_available,
                   self.header_size, self.tag_size))
            if self.body_offset is not None:
                start = self.frame_file_offset
                message += (
                    "; file offsets %d..%d, tag body ends at file offset %d"
                    % (start, start + self.header_size,
                       self.body_offset + self.declared_tag_size))
            if self.file_size is not None:
                message += "; file ends at offset %d" % self.file_size
            return message

        if self.frame_id is None:
            return (
                "truncated ID3 frame header at tag offset %d: %d bytes "
                "needed, %d available (tag body is %d bytes)"
                % (self.frame_offset, self.header_size, self.available_size,
                   self.tag_size))

        frame_start = self.frame_offset + self.header_size
        frame_end = frame_start + self.declared_size
        message = (
            "truncated ID3 frame %r at tag offset %d: declares %d data "
            "bytes (tag offsets %d..%d), but only %d are available and %d "
            "are missing (tag body is %d bytes)"
            % (self.frame_id, self.frame_offset, self.declared_size,
               frame_start, frame_end, self.available_size, self.missing_size,
               self.tag_size))

        if self.body_offset is not None:
            tag_end = self.body_offset + self.declared_tag_size
            message += (
                "; file offsets %d..%d, tag body ends at file offset %d"
                % (self.file_offset, self.file_offset + self.declared_size,
                   tag_end))

        if self.file_size is not None:
            message += "; file ends at offset %d" % self.file_size

        return message


class unsynch(object):
    @staticmethod
    def decode(value: bytes) -> bytes:
        fragments = bytearray(value).split(b'\xff')
        if len(fragments) > 1 and not fragments[-1]:
            raise ValueError('string ended unsafe')

        for f in fragments[1:]:
            if (not f) or (f[0] >= 0xE0):
                raise ValueError('invalid sync-safe string')

            if f[0] == 0x00:
                del f[0]

        return bytes(bytearray(b'\xff').join(fragments))

    @staticmethod
    def encode(value: bytes) -> bytes:
        fragments = bytearray(value).split(b'\xff')
        for f in fragments[1:]:
            if (not f) or (f[0] >= 0xE0) or (f[0] == 0x00):
                f.insert(0, 0x00)
        return bytes(bytearray(b'\xff').join(fragments))


class _BitPaddedMixin(object):

    def as_str(self, width=4, minwidth=4):
        return self.to_str(self, self.bits, self.bigendian, width, minwidth)

    @staticmethod
    def to_str(value: int, bits: int = 7, bigendian: bool = True,
               width: int = 4, minwidth: int = 4) -> bytes:
        mask = (1 << bits) - 1

        if width != -1:
            index = 0
            bytes_ = bytearray(width)
            try:
                while value:
                    bytes_[index] = value & mask
                    value >>= bits
                    index += 1
            except IndexError:
                raise ValueError('Value too wide (>%d bytes)' % width)
        else:
            # PCNT and POPM use growing integers
            # of at least 4 bytes (=minwidth) as counters.
            bytes_ = bytearray()
            append = bytes_.append
            while value:
                append(value & mask)
                value >>= bits
            bytes_ = bytes_.ljust(minwidth, b"\x00")

        if bigendian:
            bytes_.reverse()
        return bytes(bytes_)

    @staticmethod
    def has_valid_padding(value: Union[int, bytes], bits: int = 7) -> bool:
        """Whether the padding bits are all zero"""

        assert bits <= 8

        mask = (((1 << (8 - bits)) - 1) << bits)

        if isinstance(value, int):
            while value:
                if value & mask:
                    return False
                value >>= 8
        elif isinstance(value, bytes):
            for byte in bytearray(value):
                if byte & mask:
                    return False
        else:
            raise TypeError

        return True


class BitPaddedInt(int, _BitPaddedMixin):

    def __new__(cls, value, bits=7, bigendian=True):

        mask = (1 << (bits)) - 1
        numeric_value = 0
        shift = 0

        if isinstance(value, int):
            if value < 0:
                raise ValueError
            while value:
                numeric_value += (value & mask) << shift
                value >>= 8
                shift += bits
        elif isinstance(value, bytes):
            if bigendian:
                value = reversed(value)
            for byte in bytearray(value):
                numeric_value += (byte & mask) << shift
                shift += bits
        else:
            raise TypeError

        self = int.__new__(BitPaddedInt, numeric_value)

        self.bits = bits
        self.bigendian = bigendian
        return self


class ID3BadUnsynchData(error, ValueError):
    """Deprecated"""


class ID3BadCompressedData(error, ValueError):
    """Deprecated"""


class ID3TagError(error, ValueError):
    """Deprecated"""


class ID3Warning(error, UserWarning):
    """Deprecated"""
