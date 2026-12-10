#!/usr/bin/env python3
#
# Author:
#  Tamas Jos (@skelsec)
#

from minidump.streams.CommentStreamA import COMMENT_DECODE_ERROR


class CommentStreamW:
	"""
	MINIDUMP_COMMENT_STREAM_W (stream type 11).

	The on-disk payload is a little-endian UTF-16 byte buffer. ``data`` holds the
	decoded text (best effort) while ``raw`` always holds the exact bytes that
	belong to this record (``DataSize`` bytes read from the record's own ``Rva``).

	A truncated code unit (an odd number of bytes, e.g. only half of a wide
	character survived the dump) no longer aborts parsing. Such a record is marked
	corrupt through ``data == COMMENT_DECODE_ERROR`` while its original bytes stay
	available unchanged in ``raw``.
	"""
	def __init__(self):
		self.data: str = None
		self.raw: bytes = b''
		self.location = None
		self.decode_error = None

	@staticmethod
	def _encoding():
		return 'utf-16-le'

	@classmethod
	def from_bytes(cls, data, location=None):
		csw = cls()
		csw.raw = bytes(data) if data is not None else b''
		csw.location = location
		csw.data, csw.decode_error = cls._decode(csw.raw)
		return csw

	@classmethod
	def _decode(cls, raw):
		try:
			return raw.decode(cls._encoding()), None
		except UnicodeDecodeError as e:
			return COMMENT_DECODE_ERROR, e

	def to_bytes(self):
		return self.raw

	@staticmethod
	def parse(dir, buff):
		buff.seek(dir.Location.Rva)
		raw = buff.read(dir.Location.DataSize)
		return CommentStreamW.from_bytes(raw, dir.Location)

	@staticmethod
	async def aparse(dir, buff):
		await buff.seek(dir.Location.Rva)
		raw = await buff.read(dir.Location.DataSize)
		return CommentStreamW.from_bytes(raw, dir.Location)

	def read_raw(self, buff):
		"""Re-read the original bytes from this record's own Rva/DataSize."""
		if self.location is None:
			return self.raw
		buff.seek(self.location.Rva)
		return buff.read(self.location.DataSize)

	async def aread_raw(self, buff):
		if self.location is None:
			return self.raw
		await buff.seek(self.location.Rva)
		return await buff.read(self.location.DataSize)

	def __str__(self):
		return 'CommentW: %s' % self.data
