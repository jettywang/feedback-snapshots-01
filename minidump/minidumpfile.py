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
from typing import List

from minidump.header import MinidumpHeader
from minidump.minidumpreader import MinidumpFileReader
from minidump.streams import *
from minidump.common_structs import *
from minidump.constants import MINIDUMP_STREAM_TYPE
from minidump.directory import MINIDUMP_DIRECTORY
from minidump.streams.SystemInfoStream import PROCESSOR_ARCHITECTURE
from minidump.structures.peb import PEB
from minidump.diagnostics import MinidumpReport, get_file_size, available_size


class MinidumpFile:
	def __init__(self):
		self.filename:str = None
		self.file_handle = None
		self.header:MinidumpHeader = None
		self.directories: List[MINIDUMP_DIRECTORY] = []

		self.threads_ex:MinidumpThreadExList = None
		self.threads:MinidumpThreadList = None
		self.modules:MinidumpModuleList = None
		self.memory_segments:MinidumpMemoryList = None
		self.memory_segments_64:MinidumpMemory64List = None
		self.sysinfo:MinidumpSystemInfo = None
		self.comment_a:CommentStreamA = None
		self.comment_w:CommentStreamW = None
		self.exception:ExceptionList = None
		self.handles:MinidumpHandleDataStream = None
		self.unloaded_modules:MinidumpUnloadedModuleList = None
		self.misc_info:MinidumpMiscInfo = None
		self.memory_info:MinidumpMemoryInfoList = None
		self.thread_info:MinidumpThreadInfoList = None

		self.peb:PEB = None
		self.report:MinidumpReport = MinidumpReport()
		self.exceptions = []
		self._owns_handle = False

	@staticmethod
	def parse(filename):
		mf = MinidumpFile()
		mf.filename = filename
		mf.file_handle = open(filename, 'rb')
		mf._owns_handle = True
		mf._parse()
		return mf

	@staticmethod
	def parse_external(file_handle, filename = ''):
		"""
		External file handle must be an object that exposes basic file IO functionality
		that you'd get by python's file buffer (read, seek, tell etc.)
		"""
		mf = MinidumpFile()
		mf.filename = filename
		mf.file_handle = file_handle
		mf._parse()
		return mf

	@staticmethod
	def parse_bytes(data):
		return MinidumpFile.parse_buff(io.BytesIO(data))

	@staticmethod
	def parse_buff(buffer):
		mf = MinidumpFile()
		mf.file_handle = buffer
		mf._parse()
		return mf

	def get_reader(self):
		return MinidumpFileReader(self)

	def close(self):
		"""Close the underlying file handle if this instance owns it.

		Handles supplied through ``parse_external``/``parse_buff`` remain the
		caller's responsibility and are deliberately left open.
		"""
		if self.file_handle is None or not self._owns_handle:
			return
		try:
			self.file_handle.close()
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
		"""Return a JSON-friendly snapshot of what this dump really contains."""
		return self.report.to_dict()

	def get_exception_record(self, thread_id=None):
		"""Return the exception record for this dump only, or None."""
		if self.exception is None:
			return None
		for record in self.exception.exception_records:
			if thread_id is None or record.ThreadId == thread_id:
				return record
		return None

	def get_thread(self, thread_id):
		"""Look up a thread by id inside this dump only."""
		if self.threads is None:
			return None
		for thread in self.threads.threads:
			if thread.ThreadId == thread_id:
				return thread
		return None

	def _parse(self):
		self.report = MinidumpReport()
		self.report.file_size = get_file_size(self.file_handle)
		try:
			self.__parse_header()
		except Exception as exc:
			self.report.header_error = {
				'scope': 'header',
				'code': 'header_unreadable',
				'message': str(exc) or exc.__class__.__name__,
				'file_size': self.report.file_size,
			}
			raise
		self.__parse_directories()
		try:
			self.__parse_peb()
		except Exception as e:
			logging.exception('PEB parsing error!')

	def __parse_header(self):
		self.header = MinidumpHeader.parse(self.file_handle)
		for i in range(0, self.header.NumberOfStreams):
			offset = self.header.StreamDirectoryRva + i * 12
			self.file_handle.seek(offset, 0)
			raw = self.file_handle.read(12)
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
			minidump_dir = MINIDUMP_DIRECTORY.parse(io.BytesIO(raw))

			if minidump_dir:
				self.directories.append(minidump_dir)
			else:
				user_stream_type_value = int.from_bytes(raw[:4], byteorder = 'little', signed = False)
				logging.debug('Found Unknown UserStream directory Type: %x' % (user_stream_type_value))

	def __parse_directories(self):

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
				# The directory points at a region that is not in this file.
				# Parsing it would read the wrong bytes (or none at all), so
				# leave the stream object absent and keep the error local.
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
				self.__parse_stream(dir, report)
			except Exception as exc:
				self.__fail_stream(report, dir, exc)

		try:
			self.__parse_thread_context()
		except Exception as e:
			logging.exception('Thread context parsing error!')
		self.report.refresh()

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
		# Keep a per-directory view even when the same stream type appears
		# twice: the parser below writes the object, and errors belong to the
		# directory entry that produced them.
		if dir.Location is not None and available is not None:
			limit = self.__range_limit(dir.Location.Rva)
			if limit is not None and dir.Location.Rva + available > limit:
				# Never treat the next stream's bytes as this stream's data.
				report.clamp_to(max(0, limit - dir.Location.Rva),
					"stream range reaches into another stream's bytes")
		return report

	def __range_limit(self, rva):
		"""Start RVA of the nearest stream that begins after this one."""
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

	def __parse_stream(self, dir, report):
		if dir.StreamType == MINIDUMP_STREAM_TYPE.ThreadListStream:
			logging.debug('Found ThreadListStream @%x Size: %d' % (dir.Location.Rva, dir.Location.DataSize))
			self.threads = MinidumpThreadList.parse(dir, self.file_handle)
		elif dir.StreamType == MINIDUMP_STREAM_TYPE.ModuleListStream:
			logging.debug('Found ModuleListStream @%x Size: %d' % (dir.Location.Rva, dir.Location.DataSize))
			self.modules = MinidumpModuleList.parse(dir, self.file_handle)
		elif dir.StreamType == MINIDUMP_STREAM_TYPE.MemoryListStream:
			logging.debug('Found MemoryListStream @%x Size: %d' % (dir.Location.Rva, dir.Location.DataSize))
			self.memory_segments = MinidumpMemoryList.parse(dir, self.file_handle)
		elif dir.StreamType == MINIDUMP_STREAM_TYPE.SystemInfoStream:
			logging.debug('Found SystemInfoStream @%x Size: %d' % (dir.Location.Rva, dir.Location.DataSize))
			self.sysinfo = MinidumpSystemInfo.parse(dir, self.file_handle,
				file_size=self.report.file_size,
				available_limit=report.available_size)
			if not self.sysinfo.complete:
				report.complete = False
				for error in self.sysinfo.errors:
					if error not in report.errors:
						report.errors.append(error)
		elif dir.StreamType == MINIDUMP_STREAM_TYPE.ThreadExListStream:
			logging.debug('Found ThreadExListStream @%x Size: %d' % (dir.Location.Rva, dir.Location.DataSize))
			self.threads_ex = MinidumpThreadExList.parse(dir, self.file_handle)
		elif dir.StreamType == MINIDUMP_STREAM_TYPE.Memory64ListStream:
			logging.debug('Found Memory64ListStream @%x Size: %d' % (dir.Location.Rva, dir.Location.DataSize))
			self.memory_segments_64 = MinidumpMemory64List.parse(dir, self.file_handle)
		elif dir.StreamType == MINIDUMP_STREAM_TYPE.CommentStreamA:
			logging.debug('Found CommentStreamA @%x Size: %d' % (dir.Location.Rva, dir.Location.DataSize))
			self.comment_a = CommentStreamA.parse(dir, self.file_handle)
		elif dir.StreamType == MINIDUMP_STREAM_TYPE.CommentStreamW:
			logging.debug('Found CommentStreamW @%x Size: %d' % (dir.Location.Rva, dir.Location.DataSize))
			self.comment_w = CommentStreamW.parse(dir, self.file_handle)
		elif dir.StreamType == MINIDUMP_STREAM_TYPE.ExceptionStream:
			logging.debug('Found ExceptionStream @%x Size: %d' % (dir.Location.Rva, dir.Location.DataSize))
			self.exception = ExceptionList.parse(dir, self.file_handle,
				file_size=self.report.file_size,
				available_limit=report.available_size)
			if self.sysinfo is not None:
				self.exception.architecture = self.sysinfo.ProcessorArchitecture
			self.exceptions.append(self.exception)
			report = self.get_stream_report(dir.StreamType)
			if report is not None and not self.exception.is_complete:
				report.complete = False
				for error in self.exception.errors:
					if error not in report.errors:
						report.errors.append(error)
		elif dir.StreamType == MINIDUMP_STREAM_TYPE.HandleDataStream:
			logging.debug('Found HandleDataStream @%x Size: %d' % (dir.Location.Rva, dir.Location.DataSize))
			self.handles = MinidumpHandleDataStream.parse(dir, self.file_handle)
		elif dir.StreamType == MINIDUMP_STREAM_TYPE.FunctionTableStream:
			logging.debug('Found FunctionTableStream @%x Size: %d' % (dir.Location.Rva, dir.Location.DataSize))
			logging.debug('Parsing of this stream type is not yet implemented!')
		elif dir.StreamType == MINIDUMP_STREAM_TYPE.UnloadedModuleListStream:
			logging.debug('Found UnloadedModuleListStream @%x Size: %d' % (dir.Location.Rva, dir.Location.DataSize))
			self.unloaded_modules = MinidumpUnloadedModuleList.parse(dir, self.file_handle)
		elif dir.StreamType == MINIDUMP_STREAM_TYPE.MiscInfoStream:
			logging.debug('Found MiscInfoStream @%x Size: %d' % (dir.Location.Rva, dir.Location.DataSize))
			self.misc_info = MinidumpMiscInfo.parse(dir, self.file_handle)
		elif dir.StreamType == MINIDUMP_STREAM_TYPE.MemoryInfoListStream:
			logging.debug('Found MemoryInfoListStream @%x Size: %d' % (dir.Location.Rva, dir.Location.DataSize))
			self.memory_info = MinidumpMemoryInfoList.parse(dir, self.file_handle)
		elif dir.StreamType == MINIDUMP_STREAM_TYPE.ThreadInfoListStream:
			logging.debug('Found ThreadInfoListStream @%x Size: %d' % (dir.Location.Rva, dir.Location.DataSize))
			self.thread_info = MinidumpThreadInfoList.parse(dir, self.file_handle)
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

	def __parse_thread_context(self):
		if not self.sysinfo or not self.threads:
			return
		from minidump.exceptions import MinidumpStreamTruncatedException
		for thread in self.threads.threads:
			thread.ContextObject = None
			thread.ContextComplete = None
			thread.ContextError = None
			if thread.ThreadContext is None:
				thread.ContextComplete = None
				thread.ContextError = 'thread has no context descriptor'
				continue
			rva = thread.ThreadContext.Rva
			declared = thread.ThreadContext.DataSize
			if rva is None or declared is None or declared == 0:
				# The dump simply did not include this thread's context.
				# That is a documented optional stream, not lost data.
				thread.ContextComplete = None
				thread.ContextError = 'thread context not included'
				continue
			if (self.report.file_size is not None and
					(rva > self.report.file_size or rva + declared > self.report.file_size)):
				thread.ContextComplete = False
				thread.ContextError = 'thread context is outside the file'
				continue
			try:
				self.file_handle.seek(rva)
				data = self.file_handle.read(declared)
				if len(data) != declared:
					thread.ContextComplete = False
					thread.ContextError = 'thread context was truncated'
					continue
				chunk = io.BytesIO(data)
				if self.sysinfo.ProcessorArchitecture == PROCESSOR_ARCHITECTURE.AMD64:
					thread.ContextObject = CONTEXT.parse(chunk)
				elif self.sysinfo.ProcessorArchitecture == PROCESSOR_ARCHITECTURE.INTEL:
					thread.ContextObject = WOW64_CONTEXT.parse(chunk)
				else:
					thread.ContextComplete = None
					thread.ContextError = 'thread context parser not available for this architecture'
					continue
				thread.ContextComplete = True
			except MinidumpStreamTruncatedException:
				thread.ContextObject = None
				thread.ContextComplete = False
				thread.ContextError = 'thread context was truncated'
			except Exception:
				thread.ContextObject = None
				thread.ContextComplete = False
				thread.ContextError = 'thread context could not be parsed'
		self.__record_thread_context_availability()

	def __record_thread_context_availability(self):
		from minidump.constants import MINIDUMP_STREAM_TYPE
		missing = [thread for thread in self.threads.threads
			if getattr(thread, 'ContextComplete', None) is False]
		if not missing:
			return
		report = self.get_stream_report(MINIDUMP_STREAM_TYPE.ThreadListStream)
		if report is None:
			return
		report.complete = False
		report.errors.append({
			'scope': 'ThreadListStream',
			'code': 'thread_context_incomplete',
			'message': 'one or more thread contexts are not fully present',
			'declared_size': report.declared_size,
			'available_size': report.available_size,
			'thread_ids': [thread.ThreadId for thread in missing],
			'record_errors': [
				{'ThreadId': thread.ThreadId,
				 'error': thread.ContextError,
				 'context_rva': thread.ThreadContext.Rva if thread.ThreadContext else None,
				 'context_size': thread.ThreadContext.DataSize if thread.ThreadContext else None}
				for thread in missing],
		})

	def __parse_peb(self):
		if not self.sysinfo or not self.threads:
			return
		if not self.threads.threads:
			return
		if self.modules is None:
			return
		if self.memory_segments is None and self.memory_segments_64 is None:
			return
		self.peb = PEB.from_minidump(self)
		


	def __str__(self):
		t = '== Minidump File ==\n'
		t += str(self.report) + '\n'
		t += str(self.header)
		if self.sysinfo is not None:
			t += str(self.sysinfo)
		for dir in self.directories:
			t += str(dir) + '\n'
		if self.modules is not None:
			for mod in self.modules.modules:
				t += str(mod) + '\n'
		if self.memory_segments is not None:
			for segment in self.memory_segments.memory_segments:
				t+= str(segment) + '\n'

		if self.memory_segments_64 is not None:
			for segment in self.memory_segments_64.memory_segments:
				t+= str(segment) + '\n'

		return t
