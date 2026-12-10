#!/usr/bin/env python3
#
# Author:
#  Tamas Jos (@skelsec)
#
import io
from minidump.common_structs import *
from minidump.diagnostics import available_size, read_exact, STREAM_STATUS_COMPLETE
from minidump.exceptions import MinidumpStreamTruncatedException
from minidump.streams.MemoryListStream import MINIDUMP_MEMORY_DESCRIPTOR

# https://msdn.microsoft.com/en-us/library/windows/desktop/ms680515(v=vs.85).aspx
class MINIDUMP_THREAD_LIST:
	def __init__(self):
		self.NumberOfThreads = None
		self.Threads = []

	def to_bytes(self):
		t = len(self.Threads).to_bytes(4, byteorder = 'little', signed = False)
		for th in self.Threads:
			t += th.to_bytes()
		return t

	@staticmethod
	def parse(buff):
		mtl = MINIDUMP_THREAD_LIST()
		mtl.NumberOfThreads = int.from_bytes(read_exact(buff, 4, scope='ThreadListStream'), byteorder = 'little', signed = False)
		for _ in range(mtl.NumberOfThreads):
			mtl.Threads.append(MINIDUMP_THREAD.parse(buff))
		return mtl

# https://msdn.microsoft.com/en-us/library/windows/desktop/ms680517(v=vs.85).aspx
class MINIDUMP_THREAD:
	def __init__(self):
		self.ThreadId = None
		self.SuspendCount = None
		self.PriorityClass = None
		self.Priority = None
		self.Teb = None
		self.Stack = None
		self.ThreadContext = None

	def to_bytes(self):
		t  = self.ThreadId.value.to_bytes(4, byteorder = 'little', signed = False)
		t += self.SuspendCount.to_bytes(4, byteorder = 'little', signed = False)
		t += self.PriorityClass.to_bytes(4, byteorder = 'little', signed = False)
		t += self.Priority.to_bytes(4, byteorder = 'little', signed = False)
		t += self.Teb.to_bytes(8, byteorder = 'little', signed = False)
		t += self.Stack.to_bytes()
		t += self.ThreadContext.to_bytes()
		return t

	@staticmethod
	def parse(buff):
		mt = MINIDUMP_THREAD()
		mt.ThreadId = int.from_bytes(read_exact(buff, 4, scope='ThreadListStream'), byteorder = 'little', signed = False)
		mt.SuspendCount = int.from_bytes(read_exact(buff, 4, scope='ThreadListStream'), byteorder = 'little', signed = False)
		mt.PriorityClass = int.from_bytes(read_exact(buff, 4, scope='ThreadListStream'), byteorder = 'little', signed = False)
		mt.Priority = int.from_bytes(read_exact(buff, 4, scope='ThreadListStream'), byteorder = 'little', signed = False)
		mt.Teb = int.from_bytes(read_exact(buff, 8, scope='ThreadListStream'), byteorder = 'little', signed = False)
		mt.Stack = MINIDUMP_MEMORY_DESCRIPTOR.parse(buff)
		mt.ThreadContext = MINIDUMP_LOCATION_DESCRIPTOR.parse(buff)

		return mt

	@staticmethod
	def get_header():
		return [
			'ThreadId',
			'SuspendCount',
			'PriorityClass',
			'Priority',
			'Teb',
			#'Stack',
			#'ThreadContext',
		]

	def to_row(self):
		return [
			hex(self.ThreadId),
			str(self.SuspendCount),
			str(self.PriorityClass),
			str(self.Priority),
			hex(self.Teb),
			#self.Stack,
			#self.ThreadContext,
		]

class MinidumpThreadList:
	def __init__(self):
		self.threads = []
		self.rva = None
		self.declared_size = None
		self.available_size = None
		self.complete = False
		self.errors = []
		self.declared_thread_count = None
		self.loaded_thread_count = 0

	@staticmethod
	def _load(dir, data, available, declared):
		t = MinidumpThreadList()
		t.rva = dir.Location.Rva
		t.declared_size = declared
		t.available_size = available
		chunk = io.BytesIO(data)
		try:
			number = int.from_bytes(read_exact(chunk, 4, scope='ThreadListStream'),
				byteorder='little', signed=False)
		except MinidumpStreamTruncatedException as exc:
			t.errors.append({
				'scope': 'ThreadListStream',
				'code': 'thread_list_truncated',
				'message': 'thread table ends before the header is complete',
				'rva': t.rva, 'declared_size': t.declared_size,
				'available_size': t.available_size,
				'expected': exc.expected, 'available': exc.available,
			})
			return t
		except Exception as exc:
			t.errors.append({
				'scope': 'ThreadListStream',
				'code': 'thread_list_unreadable',
				'message': str(exc) or exc.__class__.__name__,
				'rva': t.rva, 'declared_size': t.declared_size,
				'available_size': t.available_size,
			})
			return t
		t.declared_thread_count = number
		for index in range(number):
			try:
				t.threads.append(MINIDUMP_THREAD.parse(chunk))
			except MinidumpStreamTruncatedException as exc:
				t.errors.append({
					'scope': 'ThreadListStream',
					'code': 'thread_list_truncated',
					'message': 'thread table ends before all declared entries are stored',
					'rva': t.rva, 'declared_size': t.declared_size,
					'available_size': t.available_size,
					'expected': exc.expected, 'available': exc.available,
					'loaded_thread_count': len(t.threads),
					'entry_index': index,
				})
				break
		t.loaded_thread_count = len(t.threads)
		t.complete = (t.loaded_thread_count == t.declared_thread_count and
			t.available_size >= t.declared_size and not t.errors)
		if t.loaded_thread_count != t.declared_thread_count:
			t.errors.append({
				'scope': 'ThreadListStream',
				'code': 'thread_list_count_mismatch',
				'message': 'fewer thread entries were loaded than declared',
				'rva': t.rva, 'declared_thread_count': t.declared_thread_count,
				'loaded_thread_count': t.loaded_thread_count,
			})
		return t

	@staticmethod
	def parse(dir, buff, file_size=None, available_limit=None):
		declared = dir.Location.DataSize
		available = available_size(file_size, dir.Location.Rva, declared)
		if available is None:
			available = declared
		if available_limit is not None:
			available = min(available, available_limit)
		available = min(available, declared)
		buff.seek(dir.Location.Rva)
		data = buff.read(available)
		if len(data) < available:
			available = len(data)
		return MinidumpThreadList._load(dir, data, available, declared)

	@staticmethod
	async def aparse(dir, buff, file_size=None, available_limit=None):
		declared = dir.Location.DataSize
		available = available_size(file_size, dir.Location.Rva, declared)
		if available is None:
			available = declared
		if available_limit is not None:
			available = min(available, available_limit)
		available = min(available, declared)
		await buff.seek(dir.Location.Rva)
		data = await buff.read(available)
		if len(data) < available:
			available = len(data)
		return MinidumpThreadList._load(dir, data, available, declared)

	def to_table(self):
		t = []
		t.append(MINIDUMP_THREAD.get_header())
		for thread in self.threads:
			t.append(thread.to_row())
		return t

	def __str__(self):
		return 'ThreadList\n' + construct_table(self.to_table())