#!/usr/bin/env python3
#
# Author:
#  Tamas Jos (@skelsec)
#

# Marker returned (best-effort) when the raw bytes of a comment stream cannot be
# decoded according to the stream's documented encoding. Kept stable so callers
# can distinguish corrupt comments from missing ones and from empty ones.
COMMENT_DECODE_ERROR = '<COMMENT_DECODE_ERROR>'


class CommentStreamA:
	"""
	MINIDUMP_COMMENT_STREAM_A (stream type 10).

	The on-disk payload is a raw byte buffer. ``data`` holds the decoded text
	(best effort) while ``raw`` always holds the exact bytes that belong to this
	record (``DataSize`` bytes read from the record's own ``Rva``).

	Three states are kept visually distinct:
	  * the stream is absent from the directory -> the MinidumpFile attribute
	    stays ``None``;
	  * the stream exists but is empty (``DataSize == 0``) -> ``data == ''`` and
	    ``raw == b''``;
	  * the bytes cannot be decoded -> ``data`` becomes ``COMMENT_DECODE_ERROR``
	    while ``raw`` still contains the original, undamaged bytes.
	"""
	def __init__(self):
		self.data: str = None
		self.raw: bytes = b''
		self.location = None
		self.decode_error = None

	@staticmethod
	def _encoding():
		return 'utf-8'

	@classmethod
	def from_bytes(cls, data, location=None):
		csa = cls()
		csa.raw = bytes(data) if data is not None else b''
		csa.location = location
		csa.data, csa.decode_error = cls._decode(csa.raw)
		return csa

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
		return CommentStreamA.from_bytes(raw, dir.Location)

	@staticmethod
	async def aparse(dir, buff):
		await buff.seek(dir.Location.Rva)
		raw = await buff.read(dir.Location.DataSize)
		return CommentStreamA.from_bytes(raw, dir.Location)

	def read_raw(self, buff):
		"""
		Re-reads the original, undecoded bytes straight from the source buffer.

		The seek is always to this record's own ``Rva`` and exactly
		``DataSize`` bytes are read, so a truncated/empty record can never pick
		up bytes belonging to a neighbouring comment.
		"""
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
		return 'CommentA: %s' % self.data
