#!/usr/bin/env python3
#
# Author:
#  Tamas Jos (@skelsec)
#

import io
import sys
import enum
import struct
import logging

from minidump.header import MinidumpHeader
from minidump.aminidumpreader import AMinidumpFileReader
from minidump.streams import *
from minidump.common_structs import *
from minidump.constants import MINIDUMP_STREAM_TYPE
from minidump.directory import MINIDUMP_DIRECTORY
from minidump.diagnostics import MinidumpReport, aget_file_size, available_size


class _BufferedHandle:
	"""Thin async wrapper around a synchronous file-like object."""

	def __init__(self, handle):
		self._handle = handle

	async def read(self, n = -1):
		return self._handle.read(n)

	async def seek(self, n, beg = 0):
		return self._handle.seek(n, beg)

	def tell(self):
		return self._handle.tell()

	def fileno(self):
		return self._handle.fileno()


async def _call(value):
	"""Await a value when the underlying handle is asynchronous."""
	if hasattr(value, '__await__'):
		return await value
	return value


class AsyncFile:
	def __init__(self, filename):
		self.filename = filename
		self.fhandle = open(filename, 'rb')

	async def read(self, n = -1):
		return self.fhandle.read(n)

	async def seek(self, n, beg = 0):
		return self.fhandle.seek(n, beg)

	def tell(self):
		return self.fhandle.tell()

	def size(self):
		import os
		return os.fstat(self.fhandle.fileno()).st_size


class AMinidumpFile:
	def __init__(self):
		self.filename = None
		self.file_handle = None
		self.header = None
		self.directories = []

		self.threads_ex = None
		self.threads = None
		self.modules = None
		self.memory_segments = None
		self.memory_segments_64 = None
		self.sysinfo = None
		self.comment_a = None
		self.comment_w = None
		self.exception = None
		self.handles = None
		self.unloaded_modules = None
		self.misc_info = None
		self.memory_info = None
		self.thread_info = None

		self.report = MinidumpReport()
		self.exceptions = []
		self._owns_handle = False

	@staticmethod
	async def parse(filename):
		mf = AMinidumpFile()
		mf.filename = filename
		mf.file_handle = AsyncFile(filename)
		mf._owns_handle = True
		await mf._parse()
		return mf

	@staticmethod
	async def parse_external(file_handle, filename = ''):
		"""
		External file handle must be an object that exposes basic file IO functionality
		that you'd get by python's file buffer (read, seek, tell etc.)
		"""
		mf = AMinidumpFile()
		mf.filename = filename
		mf.file_handle = file_handle
		await mf._parse()
		return mf

	@staticmethod
	async def parse_bytes(data):
		return await AMinidumpFile.parse_buff(io.BytesIO(data))

	@staticmethod
	async def parse_buff(buffer):
		mf = AMinidumpFile()
		# io.BytesIO returns bytes synchronously.  Wrap it so the asynchronous
		# readers can keep calling ``await buff.read()`` without special cases.
		mf.file_handle = _BufferedHandle(buffer)
		await mf._parse()
		return mf

	def get_reader(self):
		return AMinidumpFileReader(self)

	def close(self):
		"""Close the file handle only when this instance opened it."""
		if self.file_handle is None or not self._owns_handle:
			return
		handle = getattr(self.file_handle, '_handle', self.file_handle)
		try:
			handle.close()
		except Exception:
			pass

	def __enter__(self):
		return self

	def __exit__(self, exc_type, exc, tb):
		self.close()
		return False

	@property
	def complete(self):
		return self.report.complete

	@property
	def status(self):
		return self.report.status

	def get_stream_report(self, stream_type):
		return self.report.get_stream(stream_type)

	def get_availability(self):
		return self.report.to_dict()

	def get_exception_record(self, thread_id=None):
		if self.exception is None:
			return None
		for record in self.exception.exception_records:
			if thread_id is None or record.ThreadId == thread_id:
				return record
		return None

	def get_thread(self, thread_id):
		if self.threads is None:
			return None
		for thread in self.threads.threads:
			if thread.ThreadId == thread_id:
				return thread
		return None

	async def _parse(self):
		self.report = MinidumpReport()
		self.exceptions = []
		self._owns_handle = False
		self.report.file_size = await aget_file_size(self.file_handle)
		try:
			await self.__parse_header()
		except Exception as exc:
			self.report.header_error = {
				'scope': 'header',
				'code': 'header_unreadable',
				'message': str(exc) or exc.__class__.__name__,
				'file_size': self.report.file_size,
			}
			raise
		await self.__parse_directories()
		self.report.refresh()

	async def __parse_header(self):
		self.header = await MinidumpHeader.aparse(self.file_handle)
		for i in range(0, self.header.NumberOfStreams):
			offset = self.header.StreamDirectoryRva + i * 12
			await _call(self.file_handle.seek(offset, 0))
			raw = await _call(self.file_handle.read(12))
			if len(raw) != 12:
				self.report.directory_error = {
					'scope': 'directory',
					'code': 'directory_truncated',
					'message': 'stream directory ends before all declared entries are stored',
					'directory_rva': self.header.StreamDirectoryRva,
					'declared_streams': self.header.NumberOfStreams,
					'loaded_streams': len(self.directories),
					'entry_index': i,
					'entry_rva': offset,
					'expected': 12,
					'available': len(raw),
				}
				break
			minidump_dir = await MINIDUMP_DIRECTORY.aparse(_BufferedHandle(io.BytesIO(raw)))

			if minidump_dir:
				self.directories.append(minidump_dir)
			else:
				user_stream_type_value = int.from_bytes(raw[:4], byteorder = 'little', signed = False)
				logging.debug('Found Unknown UserStream directory Type: %x' % (user_stream_type_value))

	async def __parse_directories(self):
		for dir in self.directories:
			if dir.StreamType == MINIDUMP_STREAM_TYPE.UnusedStream:
				logging.debug('Found UnusedStream @%x Size: %d' % (dir.Location.Rva, dir.Location.DataSize))
				continue # Reserved. Do not use this enumeration value.
			elif dir.StreamType == MINIDUMP_STREAM_TYPE.ReservedStream0:
				logging.debug('Found ReservedStream0 @%x Size: %d' % (dir.Location.Rva, dir.Location.DataSize))
				continue # Reserved. Do not use this enumeration value.
			elif dir.StreamType == MINIDUMP_STREAM_TYPE.ReservedStream1:
				logging.debug('Found ReservedStream1 @%x Size: %d' % (dir.Location.Rva, dir.Location.DataSize))
				continue # Reserved. Do not use this enumeration value.

			report = self.__begin_stream_report(dir)
			if (dir.Location is not None and report.declared_size and
					report.available_size == 0):
				report.errors.append({
					'scope': 'stream',
					'code': 'stream_missing',
					'message': 'stream bytes are outside the file',
					'stream': getattr(dir.StreamType, 'name', str(dir.StreamType)),
					'rva': dir.Location.Rva,
					'declared_size': dir.Location.DataSize,
					'available_size': 0,
					'file_size': self.report.file_size,
				})
				report.complete = False
				continue
			try:
				await self.__parse_stream(dir, report)
			except Exception as exc:
				self.__fail_stream(report, dir, exc)

	def __begin_stream_report(self, dir):
		declared = None
		available = None
		if dir.Location is not None:
			declared = dir.Location.DataSize
			available = available_size(self.report.file_size,
				dir.Location.Rva, declared)
		report = self.report.add_stream(dir.StreamType,
			rva=dir.Location.Rva if dir.Location else None,
			declared_size=declared, available=available)
		if dir.Location is not None and available is not None:
			limit = self.__range_limit(dir.Location.Rva)
			if limit is not None and dir.Location.Rva + available > limit:
				report.clamp_to(max(0, limit - dir.Location.Rva),
					"stream range reaches into another stream's bytes")
		return report

	def __range_limit(self, rva):
		starts = [entry.Location.Rva for entry in self.directories
			if entry.Location is not None and entry.Location.Rva > rva]
		return min(starts) if starts else None

	def __fail_stream(self, report, dir, exc):
		from minidump.exceptions import MinidumpStreamTruncatedException
		report.complete = False
		details = {
			'scope': 'stream',
			'code': 'stream_parse_error',
			'message': str(exc) or exc.__class__.__name__,
			'stream': getattr(dir.StreamType, 'name', str(dir.StreamType)),
			'rva': dir.Location.Rva if dir.Location else None,
			'declared_size': dir.Location.DataSize if dir.Location else None,
			'available_size': report.available_size,
		}
		if isinstance(exc, MinidumpStreamTruncatedException):
			details['code'] = 'stream_truncated'
			details['expected'] = exc.expected
			details['available'] = exc.available
			for key, value in exc.details.items():
				if value is not None:
					details[key] = value
		report.errors.append(details)

	async def __parse_stream(self, dir, report):
		if dir.StreamType == MINIDUMP_STREAM_TYPE.ThreadListStream:
			logging.debug('Found ThreadListStream @%x Size: %d' % (dir.Location.Rva, dir.Location.DataSize))
			self.threads = await MinidumpThreadList.aparse(dir, self.file_handle,
				file_size=self.report.file_size,
				available_limit=report.available_size)
			if not self.threads.complete:
				report.complete = False
				report.errors.extend(self.threads.errors)
		elif dir.StreamType == MINIDUMP_STREAM_TYPE.ModuleListStream:
			logging.debug('Found ModuleListStream @%x Size: %d' % (dir.Location.Rva, dir.Location.DataSize))
			self.modules = await MinidumpModuleList.aparse(dir, self.file_handle)
		elif dir.StreamType == MINIDUMP_STREAM_TYPE.MemoryListStream:
			logging.debug('Found MemoryListStream @%x Size: %d' % (dir.Location.Rva, dir.Location.DataSize))
			self.memory_segments = await MinidumpMemoryList.aparse(dir, self.file_handle)
		elif dir.StreamType == MINIDUMP_STREAM_TYPE.SystemInfoStream:
			logging.debug('Found SystemInfoStream @%x Size: %d' % (dir.Location.Rva, dir.Location.DataSize))
			self.sysinfo = await MinidumpSystemInfo.aparse(dir, self.file_handle,
				file_size=self.report.file_size,
				available_limit=report.available_size)
			if not self.sysinfo.complete:
				report.complete = False
				report.errors.extend(self.sysinfo.errors)
		elif dir.StreamType == MINIDUMP_STREAM_TYPE.ThreadExListStream:
			logging.debug('Found ThreadExListStream @%x Size: %d' % (dir.Location.Rva, dir.Location.DataSize))
			self.threads_ex = await MinidumpThreadExList.aparse(dir, self.file_handle)
		elif dir.StreamType == MINIDUMP_STREAM_TYPE.Memory64ListStream:
			logging.debug('Found Memory64ListStream @%x Size: %d' % (dir.Location.Rva, dir.Location.DataSize))
			self.memory_segments_64 = await MinidumpMemory64List.aparse(dir, self.file_handle)
		elif dir.StreamType == MINIDUMP_STREAM_TYPE.CommentStreamA:
			logging.debug('Found CommentStreamA @%x Size: %d' % (dir.Location.Rva, dir.Location.DataSize))
			self.comment_a = await CommentStreamA.aparse(dir, self.file_handle)
		elif dir.StreamType == MINIDUMP_STREAM_TYPE.CommentStreamW:
			logging.debug('Found CommentStreamW @%x Size: %d' % (dir.Location.Rva, dir.Location.DataSize))
			self.comment_w = await CommentStreamW.aparse(dir, self.file_handle)
		elif dir.StreamType == MINIDUMP_STREAM_TYPE.ExceptionStream:
			logging.debug('Found ExceptionStream @%x Size: %d' % (dir.Location.Rva, dir.Location.DataSize))
			self.exception = await ExceptionList.aparse(dir, self.file_handle,
				file_size=self.report.file_size,
				available_limit=report.available_size)
			if self.sysinfo is not None:
				self.exception.architecture = self.sysinfo.ProcessorArchitecture
			self.exceptions.append(self.exception)
			if not self.exception.is_complete:
				report.complete = False
				for error in self.exception.errors:
					if error not in report.errors:
						report.errors.append(error)
		elif dir.StreamType == MINIDUMP_STREAM_TYPE.HandleDataStream:
			logging.debug('Found HandleDataStream @%x Size: %d' % (dir.Location.Rva, dir.Location.DataSize))
			self.handles = await MinidumpHandleDataStream.aparse(dir, self.file_handle)
		elif dir.StreamType == MINIDUMP_STREAM_TYPE.FunctionTableStream:
			logging.debug('Found FunctionTableStream @%x Size: %d' % (dir.Location.Rva, dir.Location.DataSize))
			logging.debug('Parsing of this stream type is not yet implemented!')
		elif dir.StreamType == MINIDUMP_STREAM_TYPE.UnloadedModuleListStream:
			logging.debug('Found UnloadedModuleListStream @%x Size: %d' % (dir.Location.Rva, dir.Location.DataSize))
			self.unloaded_modules = await MinidumpUnloadedModuleList.aparse(dir, self.file_handle)
		elif dir.StreamType == MINIDUMP_STREAM_TYPE.MiscInfoStream:
			logging.debug('Found MiscInfoStream @%x Size: %d' % (dir.Location.Rva, dir.Location.DataSize))
			self.misc_info = await MinidumpMiscInfo.aparse(dir, self.file_handle)
		elif dir.StreamType == MINIDUMP_STREAM_TYPE.MemoryInfoListStream:
			logging.debug('Found MemoryInfoListStream @%x Size: %d' % (dir.Location.Rva, dir.Location.DataSize))
			self.memory_info = await MinidumpMemoryInfoList.aparse(dir, self.file_handle)
		elif dir.StreamType == MINIDUMP_STREAM_TYPE.ThreadInfoListStream:
			logging.debug('Found ThreadInfoListStream @%x Size: %d' % (dir.Location.Rva, dir.Location.DataSize))
			self.thread_info = await MinidumpThreadInfoList.aparse(dir, self.file_handle)
		elif dir.StreamType == MINIDUMP_STREAM_TYPE.SystemMemoryInfoStream:
			logging.debug('Found SystemMemoryInfoStream @%x Size: %d' % (dir.Location.Rva, dir.Location.DataSize))
			logging.debug('SystemMemoryInfoStream parsing is not implemented (Missing documentation)')
		elif dir.StreamType == MINIDUMP_STREAM_TYPE.JavaScriptDataStream:
			logging.debug('Found JavaScriptDataStream @%x Size: %d' % (dir.Location.Rva, dir.Location.DataSize))
			logging.debug('JavaScriptDataStream parsing is not implemented (Missing documentation)')
		elif dir.StreamType == MINIDUMP_STREAM_TYPE.ProcessVmCountersStream:
			logging.debug('Found ProcessVmCountersStream @%x Size: %d' % (dir.Location.Rva, dir.Location.DataSize))
			logging.debug('ProcessVmCountersStream parsing is not implemented (Missing documentation)')
		elif dir.StreamType == MINIDUMP_STREAM_TYPE.TokenStream:
			logging.debug('Found TokenStream @%x Size: %d' % (dir.Location.Rva, dir.Location.DataSize))
			logging.debug('TokenStream parsing is not implemented (Missing documentation)')
		else:
			logging.debug('Found Unknown Stream! Type: %s @%x Size: %d' % (dir.StreamType.name, dir.Location.Rva, dir.Location.DataSize))

	def __str__(self):
		t = "== Minidump File ==\n"
		t += str(self.report) + '\n'

		if self.header:
			t += str(self.header) + '\n'

		if self.sysinfo:
			t += str(self.sysinfo) + '\n'

		if self.directories is not None:
			for directory in self.directories:
				t += str(directory) + '\n'

		if self.modules and hasattr(self.modules, "modules"):
			for module in self.modules.modules:
				t += str(module) + '\n'

		if self.memory_segments and hasattr(self.memory_segments, "memory_segments"):
			for segment in self.memory_segments.memory_segments:
				t += str(segment) + '\n'

		if self.memory_segments_64 is not None:
			if hasattr(self.memory_segments_64, '__iter__'):
				for segment in self.memory_segments_64:
					t += str(segment) + '\n'
			elif hasattr(self.memory_segments_64, "memory_segments_64") and hasattr(self.memory_segments_64.memory_segments_64, '__iter__'):
				for segment in self.memory_segments_64.memory_segments_64:
					t += str(segment) + '\n'

		return t
