#!/usr/bin/env python3
#
# Helpers for reporting which parts of a minidump are actually present.
#
# A stream directory entry is only a claim about where a stream lives.  A dump
# can end before the claimed bytes were written, so every consumer needs to
# distinguish "the declaration exists" from "the bytes exist".  These helpers
# keep that distinction in one place and never reuse state between dumps.

from minidump.exceptions import MinidumpStreamTruncatedException

STREAM_STATUS_COMPLETE = 'complete'
STREAM_STATUS_PARTIAL = 'partial'
STREAM_STATUS_UNAVAILABLE = 'unavailable'


def get_file_size(buff):
	"""Return the size of a seekable file-like object, or None if unknown."""
	try:
		pos = buff.tell()
	except Exception:
		return None
	try:
		buff.seek(0, 2)
		size = buff.tell()
	except Exception:
		return None
	try:
		buff.seek(pos, 0)
	except Exception:
		pass
	return size


async def aget_file_size(buff):
	"""Async counterpart of get_file_size.

	Some external handles expose ``tell`` synchronously and ``seek``
	asynchronously; both are accepted.
	"""
	try:
		pos = buff.tell()
		if hasattr(pos, '__await__'):
			pos = await pos
	except Exception:
		return None
	try:
		await buff.seek(0, 2)
		size = buff.tell()
		if hasattr(size, '__await__'):
			size = await size
	except Exception:
		return None
	try:
		await buff.seek(pos, 0)
	except Exception:
		pass
	return size


def available_size(file_size, rva, declared_size):
	"""Bytes of a declared range that can really be read from the file."""
	if declared_size is None:
		return 0
	if declared_size < 0:
		return 0
	if file_size is None:
		# The stream object may still be seekable but expose no size.  Callers
		# fall back to the short-read result in that case.
		return declared_size
	if rva is None or rva < 0 or rva > file_size:
		return 0
	return min(declared_size, file_size - rva)


def make_error(scope, code, message, **details):
	item = {
		'scope': scope,
		'code': code,
		'message': message,
	}
	for key, value in details.items():
		if value is not None:
			item[key] = value
	return item


class StreamReport:
	"""Availability report for one stream directory entry."""

	def __init__(self, stream_type, rva=None, declared_size=None, available=None):
		self.stream_type = stream_type
		self.rva = rva
		self.declared_size = declared_size
		self.available_size = available
		self.complete = True
		self.errors = []
		self.warnings = []

	def get_missing_bytes(self):
		if self.declared_size is None or self.available_size is None:
			return 0
		return max(0, self.declared_size - self.available_size)

	def clamp_to(self, limit, reason):
		if limit is None or self.available_size is None:
			return
		if limit < self.available_size:
			borrowed = self.available_size - limit
			self.available_size = limit
			self.add_error('stream_range_overlap', reason,
				borrowed_bytes=borrowed)

	def add_error(self, code, message, **details):
		payload = dict(
			stream=getattr(self.stream_type, 'name', str(self.stream_type)),
			rva=self.rva, declared_size=self.declared_size,
			available_size=self.available_size,
			missing_bytes=self.get_missing_bytes())
		payload.update(details)
		self.errors.append(make_error('stream', code, message, **payload))
		self.complete = False

	@property
	def status(self):
		if (self.declared_size or 0) > 0 and (self.available_size or 0) == 0:
			return STREAM_STATUS_UNAVAILABLE
		if self.complete:
			return STREAM_STATUS_COMPLETE
		if (self.available_size or 0) > 0:
			return STREAM_STATUS_PARTIAL
		return STREAM_STATUS_UNAVAILABLE

	def to_dict(self):
		return {
			'stream': getattr(self.stream_type, 'name', str(self.stream_type)),
			'status': self.status,
			'complete': self.complete,
			'rva': self.rva,
			'declared_size': self.declared_size,
			'available_size': self.available_size,
			'missing_bytes': self.get_missing_bytes(),
			'errors': list(self.errors),
			'warnings': list(self.warnings),
		}

	def __str__(self):
		return '%s: %s (%s of %s bytes at RVA %s)' % (
			getattr(self.stream_type, 'name', str(self.stream_type)),
			self.status, self.available_size, self.declared_size,
			'0x%x' % self.rva if isinstance(self.rva, int) else self.rva)


def read_exact(buff, size, scope=None, **details):
	"""Read size bytes or raise instead of inventing zero values."""
	if size is None or size < 0:
		raise MinidumpStreamTruncatedException(
			'invalid read size', scope=scope, expected=size, available=0, **details)
	data = buff.read(size)
	if len(data) != size:
		raise MinidumpStreamTruncatedException(
			'short read', scope=scope, expected=size, available=len(data), **details)
	return data


async def aread_exact(buff, size, scope=None, **details):
	"""Async counterpart of read_exact."""
	if size is None or size < 0:
		raise MinidumpStreamTruncatedException(
			'invalid read size', scope=scope, expected=size, available=0, **details)
	data = await buff.read(size)
	if len(data) != size:
		raise MinidumpStreamTruncatedException(
			'short read', scope=scope, expected=size, available=len(data), **details)
	return data


class MinidumpReport:
	"""Aggregated availability for a single parsed dump."""

	OVERALL_COMPLETE = 'complete'
	OVERALL_PARTIAL = 'partial'
	OVERALL_UNAVAILABLE = 'unavailable'

	def __init__(self):
		self.streams = {}
		self.errors = []
		self.header_error = None
		self.file_size = None
		self.directory_error = None

	def add_stream(self, stream_type, rva=None, declared_size=None, available=None):
		name = getattr(stream_type, 'name', str(stream_type))
		existing = self.streams.get(name)
		if existing is not None:
			# Keep the first declaration; later directories with the same
			# stream type describe a duplicate and must not overwrite the
			# availability already established for the record that is read.
			return existing
		report = StreamReport(stream_type, rva=rva,
			declared_size=declared_size, available=available)
		if available is not None and declared_size is not None and available < declared_size:
			report.add_error('stream_truncated',
				'stream declares more bytes than the file contains',
				missing_bytes=declared_size - available)
		self.streams[name] = report
		return report

	def add_error(self, error):
		self.errors.append(error)

	def refresh(self):
		self.errors = []
		for report in self.streams.values():
			self.errors.extend(report.errors)
		return self.errors

	@property
	def status(self):
		if self.header_error is not None:
			return self.OVERALL_UNAVAILABLE
		if self.directory_error is not None:
			return self.OVERALL_PARTIAL if self.streams else self.OVERALL_UNAVAILABLE
		if not self.streams:
			return self.OVERALL_COMPLETE
		statuses = [report.status for report in self.streams.values()]
		if all(status == STREAM_STATUS_COMPLETE for status in statuses):
			return self.OVERALL_COMPLETE
		if any(status in (STREAM_STATUS_COMPLETE, STREAM_STATUS_PARTIAL) for status in statuses):
			return self.OVERALL_PARTIAL
		return self.OVERALL_UNAVAILABLE

	@property
	def complete(self):
		return self.status == self.OVERALL_COMPLETE

	def get_stream(self, stream_type):
		name = getattr(stream_type, 'name', str(stream_type))
		return self.streams.get(name)

	def to_dict(self):
		self.refresh()
		return {
			'status': self.status,
			'complete': self.complete,
			'file_size': self.file_size,
			'header_error': self.header_error,
			'directory_error': self.directory_error,
			'streams': {name: report.to_dict() for name, report in self.streams.items()},
			'errors': list(self.errors),
		}

	def __str__(self):
		lines = ['== Minidump availability ==', 'Status: %s' % self.status]
		if self.file_size is not None:
			lines.append('File size: %s' % self.file_size)
		if self.header_error is not None:
			lines.append('Header: %s' % self.header_error.get('message'))
		if self.directory_error is not None:
			lines.append('Directory: %s' % self.directory_error.get('message'))
		for name, report in self.streams.items():
			lines.append(str(report))
			for error in report.errors:
				lines.append('  - %s: %s' % (error.get('code'), error.get('message')))
		return '\n'.join(lines)
