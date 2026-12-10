#!/usr/bin/env python3
#
# Author:
#  Tamas Jos (@skelsec)
#
# TODO: implement this better, the ExceptionInformation definition is missing on msdn :(

import io
import enum
from typing import List
from minidump.common_structs import *
from minidump.diagnostics import (STREAM_STATUS_COMPLETE, STREAM_STATUS_PARTIAL,
	STREAM_STATUS_UNAVAILABLE, read_exact)
from minidump.exceptions import MinidumpStreamTruncatedException

# Size of the fixed part of MINIDUMP_EXCEPTION_STREAM.  Kept explicit so a
# short stream can be detected before any record is turned into an object.
MINIDUMP_EXCEPTION_STREAM_SIZE = 4 + 4 + (4 + 4 + 8 + 8 + 4 + 4 + 15*8) + 8

# ContextDescriptor is MINIDUMP_LOCATION_DESCRIPTOR, whose two fields are
# written as separate reads; the descriptor itself is still exact.

# https://msdn.microsoft.com/en-us/library/windows/desktop/ms680368(v=vs.85).aspx
class MINIDUMP_EXCEPTION_STREAM:
	def __init__(self):
		self.ThreadId:int = None
		self.alignment:int = None
		self.ExceptionRecord:MINIDUMP_EXCEPTION = None
		self.ThreadContext:MINIDUMP_LOCATION_DESCRIPTOR = None
		self.complete = True
		self.ThreadContextComplete = None
		self.ThreadContextError = None

	@staticmethod
	def parse(buff):
		mes = MINIDUMP_EXCEPTION_STREAM()
		mes.ThreadId = int.from_bytes(read_exact(buff, 4, scope='ExceptionStream'), byteorder = 'little', signed = False)
		mes.alignment = int.from_bytes(read_exact(buff, 4, scope='ExceptionStream'), byteorder = 'little', signed = False)
		mes.ExceptionRecord = MINIDUMP_EXCEPTION.parse(buff)
		mes.ThreadContext = MINIDUMP_LOCATION_DESCRIPTOR.parse(buff)
		mes.complete = True
		mes.ThreadContextComplete = None
		mes.ThreadContextError = None
		return mes

	def mark_context_unavailable(self, message):
		self.ThreadContextComplete = False
		self.ThreadContextError = message

	def __str__(self):
		t  = '== MINIDUMP_EXCEPTION_STREAM ==\n'
		t += 'ThreadId: %s\n' % self.ThreadId
		# t += 'alignment: %s\n' % self.alignment
		t += 'ExceptionRecord:\n %s\n' % str(self.ExceptionRecord)
		t += 'ThreadContext: %s\n' % str(self.ThreadContext)
		return t

	@staticmethod
	def get_header():
		return [
			'ThreadId',
			*MINIDUMP_EXCEPTION.get_header()
		]


	def to_row(self):
		return [
			'0x%08x' % self.ThreadId,
			*self.ExceptionRecord.to_row()
		]


class ExceptionCode(enum.Enum):
	# Not a real exception code, it's just a placeholder to prevent the parser from raising an error
	EXCEPTION_UNKNOWN               = 'EXCEPTION_UNKNOWN_CHECK_RAW'
	EXCEPTION_NONE 					= 0x00

	# Linux SIG values (for crashpad generated dumps)
	EXCEPTION_SIGHUP    			= 0x00000001    # Hangup (POSIX)
	EXCEPTION_SIGINT    			= 0x00000002    # Terminal interrupt (ANSI)
	EXCEPTION_SIGQUIT   			= 0x00000003    # Terminal quit (POSIX)
	EXCEPTION_SIGILL    			= 0x00000004    # Illegal instruction (ANSI)
	EXCEPTION_SIGTRAP   			= 0x00000005    # Trace trap (POSIX)
	EXCEPTION_SIGIOT    			= 0x00000006    # IOT Trap (4.2 BSD)
	EXCEPTION_SIGBUS    			= 0x00000007    # BUS error (4.2 BSD)
	EXCEPTION_SIGFPE    			= 0x00000008    # Floating point exception (ANSI)
	EXCEPTION_SIGKILL   			= 0x00000009    # Kill(can't be caught or ignored) (POSIX)
	EXCEPTION_SIGUSR1   			= 0x0000000A   # User defined signal 1 (POSIX)
	EXCEPTION_SIGSEGV   			= 0x0000000B   # Invalid memory segment access (ANSI)
	EXCEPTION_SIGUSR2   			= 0x0000000C   # User defined signal 2 (POSIX)
	EXCEPTION_SIGPIPE   			= 0x0000000D   # Write on a pipe with no reader, Broken pipe (POSIX)
	EXCEPTION_SIGALRM   			= 0x0000000E   # Alarm clock (POSIX)
	EXCEPTION_SIGTERM   			= 0x0000000F   # Termination (ANSI)
	EXCEPTION_SIGSTKFLT 			= 0x00000010   # Stack fault
	EXCEPTION_SIGCHLD   			= 0x00000011   # Child process has stopped or exited, changed (POSIX)
	EXCEPTION_SIGCONTV  			= 0x00000012   # Continue executing, if stopped (POSIX)
	EXCEPTION_SIGSTOP   			= 0x00000013   # Stop executing(can't be caught or ignored) (POSIX)
	EXCEPTION_SIGTSTP   			= 0x00000014   # Terminal stop signal (POSIX)
	EXCEPTION_SIGTTIN   			= 0x00000015   # Background process trying to read, from TTY (POSIX)
	EXCEPTION_SIGTTOU   			= 0x00000016   # Background process trying to write, to TTY (POSIX)
	EXCEPTION_SIGURG    			= 0x00000017   # Urgent condition on socket (4.2 BSD)
	EXCEPTION_SIGXCPU   			= 0x00000018   # CPU limit exceeded (4.2 BSD)
	EXCEPTION_SIGXFSZ   			= 0x00000019   # File size limit exceeded (4.2 BSD)
	EXCEPTION_SIGVTALRM 			= 0x0000001A   # Virtual alarm clock (4.2 BSD)
	EXCEPTION_SIGPROF   			= 0x0000001B   # Profiling alarm clock (4.2 BSD)
	EXCEPTION_SIGWINCH  			= 0x0000001C   # Window size change (4.3 BSD, Sun)
	EXCEPTION_SIGIO     			= 0x0000001D   # I/O now possible (4.2 BSD)
	EXCEPTION_SIGPWR    			= 0x0000001E   # Power failure restart (System V)

	# Standard Windows exception values
	EXCEPTION_ACCESS_VIOLATION 		= 0xC0000005 	# The thread tried to read from or write to a virtual address for which it does not have the appropriate access.
	EXCEPTION_ARRAY_BOUNDS_EXCEEDED = 0xC000008C 	# The thread tried to access an array element that is out of bounds and the underlying hardware supports bounds checking.
	EXCEPTION_BREAKPOINT 			= 0x80000003 	# A breakpoint was encountered.
	EXCEPTION_DATATYPE_MISALIGNMENT = 0x80000002 	# The thread tried to read or write data that is misaligned on hardware that does not provide alignment. For example, 16-bit values must be aligned on 2-byte boundaries; 32-bit values on 4-byte boundaries, and so on.
	EXCEPTION_FLT_DENORMAL_OPERAND 	= 0xC000008D 	# One of the operands in a floating-point operation is denormal. A denormal value is one that is too small to represent as a standard floating-point value.
	EXCEPTION_FLT_DIVIDE_BY_ZERO 	= 0xC000008E	# The thread tried to divide a floating-point value by a floating-point divisor of zero.
	EXCEPTION_FLT_INEXACT_RESULT 	= 0xC000008F	# The result of a floating-point operation cannot be represented exactly as a decimal fraction.
	EXCEPTION_FLT_INVALID_OPERATION = 0xC0000090	# This exception represents any floating-point exception not included in this list.
	EXCEPTION_FLT_OVERFLOW 			= 0xC0000091 	# The exponent of a floating-point operation is greater than the magnitude allowed by the corresponding type.
	EXCEPTION_FLT_STACK_CHECK 		= 0xC0000092	# The stack overflowed or underflowed as the result of a floating-point operation.
	EXCEPTION_FLT_UNDERFLOW 		= 0xC0000093	# The exponent of a floating-point operation is less than the magnitude allowed by the corresponding type.
	EXCEPTION_ILLEGAL_INSTRUCTION 	= 0xC000001D	# The thread tried to execute an invalid instruction.
	EXCEPTION_IN_PAGE_ERROR 		= 0xC0000006	# The thread tried to access a page that was not present, and the system was unable to load the page. For example, this exception might occur if a network connection is lost while running a program over the network.
	EXCEPTION_INT_DIVIDE_BY_ZERO 	= 0xC0000094	# The thread tried to divide an integer value by an integer divisor of zero.
	EXCEPTION_INT_OVERFLOW 			= 0xC0000095	# The result of an integer operation caused a carry out of the most significant bit of the result.
	EXCEPTION_INVALID_DISPOSITION 	= 0xC0000026	# An exception handler returned an invalid disposition to the exception dispatcher. Programmers using a high-level language such as C should never encounter this exception.
	EXCEPTION_NONCONTINUABLE_EXCEPTION =0xC0000025  # The thread tried to continue execution after a noncontinuable exception occurred.
	EXCEPTION_PRIV_INSTRUCTION 		= 0xC0000096	# The thread tried to execute an instruction whose operation is not allowed in the current machine mode.
	EXCEPTION_SINGLE_STEP 			= 0x80000004	# A trace trap or other single-instruction mechanism signaled that one instruction has been executed.
	EXCEPTION_STACK_OVERFLOW 		= 0xC00000FD	# The thread used up its stack.

#https://msdn.microsoft.com/en-us/library/windows/desktop/ms680367(v=vs.85).aspx
class MINIDUMP_EXCEPTION:
	EXCEPTION_MAXIMUM_PARAMETERS = 15

	def __init__(self):
		self.ExceptionCode = None
		self.ExceptionFlags = None
		self.ExceptionRecord = None
		self.ExceptionAddress = None
		self.NumberParameters = None
		self.__unusedAlignment = None
		self.ExceptionInformation = []
		self.ExceptionCode_raw = None

	@staticmethod
	def parse(buff):
		me = MINIDUMP_EXCEPTION()
		me.ExceptionCode_raw = int.from_bytes(read_exact(buff, 4, scope='ExceptionStream'), byteorder = 'little', signed = False)
		try:
			me.ExceptionCode = ExceptionCode(me.ExceptionCode_raw)
		except:
			me.ExceptionCode = ExceptionCode.EXCEPTION_UNKNOWN

		me.ExceptionFlags = int.from_bytes(read_exact(buff, 4, scope='ExceptionStream'), byteorder = 'little', signed = False)
		me.ExceptionRecord = int.from_bytes(read_exact(buff, 8, scope='ExceptionStream'), byteorder = 'little', signed = False)
		me.ExceptionAddress = int.from_bytes(read_exact(buff, 8, scope='ExceptionStream'), byteorder = 'little', signed = False)
		me.NumberParameters = int.from_bytes(read_exact(buff, 4, scope='ExceptionStream'), byteorder = 'little', signed = False)
		me.__unusedAlignment = int.from_bytes(read_exact(buff, 4, scope='ExceptionStream'), byteorder = 'little', signed = False)
		for _ in range(MINIDUMP_EXCEPTION.EXCEPTION_MAXIMUM_PARAMETERS):
			me.ExceptionInformation.append(int.from_bytes(read_exact(buff, 8, scope='ExceptionStream'), byteorder = 'little', signed = False))

		me.ExceptionInformation = me.ExceptionInformation[:me.NumberParameters]
		return me

	def __str__(self):
		t  = '== MINIDUExceptionInformationMP_EXCEPTION ==\n'
		t += "ExceptionCode : %s\n" % self.ExceptionCode
		t += "ExceptionFlags : %s\n" % self.ExceptionFlags
		t += "ExceptionRecord : %s\n" % self.ExceptionRecord
		t += "ExceptionAddress : 0x%x\n" % self.ExceptionAddress
		t += "NumberParameters : %s\n" % self.NumberParameters
		# t += "__unusedAlignment : %s\n" % self.__unusedAlignment
		t += "ExceptionInformation : %s\n" % ";".join("0x%x" % info for info in self.ExceptionInformation)
		return t

	@staticmethod
	def get_header():
		return [
			'ExceptionCode',
			'ExceptionFlags',
			'ExceptionRecord',
			'ExceptionAddress',
			'ExceptionInformation'
		]


	def to_row(self):
		return [
			str(self.ExceptionCode),
			'0x%08x' % self.ExceptionFlags,
			'0x%08x' % self.ExceptionRecord,
			'0x%08x' % self.ExceptionAddress,
			str(self.ExceptionInformation)
		]


class ExceptionList:
	"""Exception records read from one dump.

	The class deliberately holds no state that outlives an instance: a dump
	whose exception stream was not fully written must not expose a thread id
	that was observed in another dump.
	"""

	STATUS_COMPLETE = STREAM_STATUS_COMPLETE
	STATUS_PARTIAL = STREAM_STATUS_PARTIAL
	STATUS_UNAVAILABLE = STREAM_STATUS_UNAVAILABLE

	def __init__(self):
		self.exception_records:List[MINIDUMP_EXCEPTION_STREAM] = []
		self.declared_size = None
		self.available_size = None
		self.rva = None
		self.complete = True
		self.errors = []
		self.warnings = []
		self.architecture = None

	@property
	def status(self):
		available = self.available_size if self.available_size is not None else self.declared_size
		if (self.declared_size or 0) == 0:
			return self.STATUS_UNAVAILABLE
		if (available or 0) == 0:
			return self.STATUS_UNAVAILABLE
		if self.complete:
			return self.STATUS_COMPLETE
		if self.exception_records:
			return self.STATUS_PARTIAL
		return self.STATUS_PARTIAL if (available or 0) > 0 else self.STATUS_UNAVAILABLE

	def add_error(self, code, message, available=None, declared=None, record_index=None, byte_offset=None, **details):
		error = {
			'scope': 'ExceptionStream',
			'code': code,
			'message': message,
			'rva': self.rva,
			'declared_size': self.declared_size if declared is None else declared,
			'available_size': self.available_size if available is None else available,
			'record_index': record_index,
			'byte_offset': byte_offset,
		}
		for key, value in details.items():
			if value is not None:
				error[key] = value
		self.errors.append(error)
		self.complete = False

	def get_missing_bytes(self):
		if self.declared_size is None or self.available_size is None:
			return 0
		return max(0, self.declared_size - self.available_size)

	@staticmethod
	def _parse_records(chunk, data_size):
		t = ExceptionList()
		offset = 0
		while offset < data_size:
			remaining = data_size - offset
			if remaining < MINIDUMP_EXCEPTION_STREAM_SIZE:
				t.add_error('exception_record_truncated',
					'exception stream ends before a full record was stored',
					available=data_size, declared=data_size, byte_offset=offset,
					missing_bytes=MINIDUMP_EXCEPTION_STREAM_SIZE - remaining)
				break
			try:
				mes = MINIDUMP_EXCEPTION_STREAM.parse(chunk)
			except MinidumpStreamTruncatedException as exc:
				t.add_error('exception_record_truncated',
					'exception record could not be read completely',
					available=data_size, declared=data_size, byte_offset=offset,
					record_index=len(t.exception_records))
				break
			offset = chunk.tell()
			# a minidump exception stream is usually padded with zeroes, so a
			# record with EXCEPTION_NONE marks the end of the real chain.  If
			# the whole zero-padded region was cut we already raised above.
			if mes.ExceptionRecord.ExceptionCode == ExceptionCode.EXCEPTION_NONE:
				break
			t.exception_records.append(mes)
		return t

	@staticmethod
	def parse(dir, buff, file_size=None, available_limit=None):
		from minidump.diagnostics import available_size
		t = ExceptionList()
		t.rva = dir.Location.Rva
		t.declared_size = dir.Location.DataSize
		t.available_size = available_size(file_size, t.rva, t.declared_size)
		if t.available_size is None:
			t.available_size = t.declared_size
		if available_limit is not None:
			t.available_size = min(t.available_size, available_limit)
		if t.declared_size is not None:
			t.available_size = min(t.available_size, t.declared_size)
		if t.available_size < t.declared_size:
			t.add_error('exception_stream_truncated',
				'exception stream is only partially present in the file',
				missing_bytes=t.declared_size - t.available_size)
		try:
			buff.seek(t.rva)
			data = buff.read(t.available_size)
		except Exception as exc:
			t.add_error('exception_stream_unreadable', str(exc))
			t.available_size = 0
			return t
		if len(data) < t.available_size:
			t.available_size = len(data)
			t.add_error('exception_stream_short_read',
				'fewer bytes were read than the stream declares')
		chunk = io.BytesIO(data)
		parsed = ExceptionList._parse_records(chunk, len(data))
		t.exception_records = parsed.exception_records
		t.errors.extend(parsed.errors)
		t.complete = (t.complete and parsed.complete and
			t.available_size >= t.declared_size)
		t._validate_contexts(file_size, buff)
		return t

	@staticmethod
	async def aparse(dir, buff, file_size=None, available_limit=None):
		from minidump.diagnostics import available_size
		t = ExceptionList()
		t.rva = dir.Location.Rva
		t.declared_size = dir.Location.DataSize
		t.available_size = available_size(file_size, t.rva, t.declared_size)
		if t.available_size is None:
			t.available_size = t.declared_size
		if available_limit is not None:
			t.available_size = min(t.available_size, available_limit)
		if t.declared_size is not None:
			t.available_size = min(t.available_size, t.declared_size)
		if t.available_size < t.declared_size:
			t.add_error('exception_stream_truncated',
				'exception stream is only partially present in the file',
				missing_bytes=t.declared_size - t.available_size)
		try:
			await buff.seek(t.rva)
			data = await buff.read(t.available_size)
		except Exception as exc:
			t.add_error('exception_stream_unreadable', str(exc))
			t.available_size = 0
			return t
		if len(data) < t.available_size:
			t.available_size = len(data)
			t.add_error('exception_stream_short_read',
				'fewer bytes were read than the stream declares')
		chunk = io.BytesIO(data)
		parsed = ExceptionList._parse_records(chunk, len(data))
		t.exception_records = parsed.exception_records
		t.errors.extend(parsed.errors)
		t.complete = (t.complete and parsed.complete and
			t.available_size >= t.declared_size)
		t._validate_contexts(file_size)
		return t

	def _validate_contexts(self, file_size, buff=None):
		"""Check each record's ThreadContext against the bytes actually present.

		Context validity is tracked per record and never folded into the
		exception record's own fields: a record can be complete while the
		context it points at is missing from the file.
		"""
		for record in self.exception_records:
			context = record.ThreadContext
			record.ThreadContextComplete = None
			record.ThreadContextError = None
			if context is None or context.Rva is None or context.DataSize is None:
				# Optional context omitted by the writer.
				continue
			if context.DataSize == 0:
				continue
			if file_size is not None and (context.Rva > file_size or
					context.Rva + context.DataSize > file_size):
				record.ThreadContextComplete = False
				record.ThreadContextError = 'context bytes are outside the file'
				continue
			if buff is not None:
				try:
					pos = buff.tell()
					result = buff.seek(context.Rva)
					if hasattr(result, '__await__'):
						record.ThreadContextComplete = True
						continue
					data = buff.read(context.DataSize)
					if hasattr(data, '__await__'):
						record.ThreadContextComplete = True
						continue
					buff.seek(pos, 0)
					if len(data) != context.DataSize:
						record.ThreadContextComplete = False
						record.ThreadContextError = 'context bytes are truncated'
						continue
				except Exception as exc:
					record.ThreadContextComplete = False
					record.ThreadContextError = 'context bytes are unreadable: %s' % exc
					continue
			record.ThreadContextComplete = True
		for index, record in enumerate(self.exception_records):
			if record.ThreadContextError:
				self.errors.append({
					'scope': 'ExceptionStream',
					'code': 'exception_context_unavailable',
					'message': record.ThreadContextError,
					'rva': self.rva,
					'declared_size': self.declared_size,
					'available_size': self.available_size,
					'record_index': index,
					'record_thread_id': record.ThreadId,
					'context_rva': (record.ThreadContext.Rva
						if record.ThreadContext is not None else None),
					'context_declared_size': (record.ThreadContext.DataSize
						if record.ThreadContext is not None else None),
					'file_size': file_size,
				})
		return self.get_context_status()

	def get_context(self, record_index=0, reader=None, parse=False):
		"""Return the stored thread context for a record, or None.

		This never falls back to another dump: the bytes must live at the
		descriptor's RVA inside the same file that produced this list.
		"""
		if not self.exception_records:
			return None
		record = self.exception_records[record_index]
		context = record.ThreadContext
		if context is None or context.Rva is None or context.DataSize is None:
			return None
		if context.DataSize == 0:
			return None
		if reader is None:
			return context
		if getattr(record, 'ThreadContextComplete', None) is not True:
			return None
		try:
			file_size = reader.get_file_size() if hasattr(reader, 'get_file_size') else None
			if file_size is not None:
				if context.Rva > file_size or context.Rva + context.DataSize > file_size:
					return None
			handle = reader.get_handler() if hasattr(reader, 'get_handler') else reader.file_handle
			pos = handle.tell()
			handle.seek(context.Rva)
			data = handle.read(context.DataSize)
			handle.seek(pos, 0)
			if len(data) != context.DataSize:
				return None
			if not parse:
				return data
			from minidump.streams.ContextStream import CONTEXT, WOW64_CONTEXT
			chunk = io.BytesIO(data)
			architecture = getattr(self, 'architecture', None)
			if architecture is None:
				return data
			try:
				value = getattr(architecture, 'value', architecture)
				if value == 9:  # AMD64
					return CONTEXT.parse(chunk)
				if value == 0:  # INTEL
					return WOW64_CONTEXT.parse(chunk)
			except Exception:
				return None
			return data
		except Exception:
			return None

	def get_context_status(self, record_index=None):
		"""Context availability is a separate question from record availability.

		With no index this returns the worst status across all records.
		"""
		if not self.exception_records:
			return self.STATUS_UNAVAILABLE
		records = self.exception_records if record_index is None else [self.exception_records[record_index]]
		statuses = []
		for record in records:
			if getattr(record, 'ThreadContextComplete', None) is True:
				statuses.append(self.STATUS_COMPLETE)
			elif getattr(record, 'ThreadContextError', None):
				statuses.append(self.STATUS_PARTIAL)
			elif getattr(record, 'ThreadContextComplete', None) is False:
				statuses.append(self.STATUS_PARTIAL)
			else:
				statuses.append(self.STATUS_UNAVAILABLE)
		if all(status == self.STATUS_COMPLETE for status in statuses):
			return self.STATUS_COMPLETE
		if any(status != self.STATUS_UNAVAILABLE for status in statuses):
			return self.STATUS_PARTIAL
		return self.STATUS_UNAVAILABLE

	@property
	def context_status(self):
		return self.get_context_status()

	@property
	def is_complete(self):
		"""Records are complete and no declared context bytes were lost.

		A record that simply carries no context descriptor is reported as
		``context_status == unavailable`` but does not make the stream itself
		incomplete: nothing that was declared failed to materialise.
		"""
		if self.status != self.STATUS_COMPLETE:
			return False
		return self.get_context_status() != self.STATUS_PARTIAL

	@property
	def records_complete(self):
		return self.status == self.STATUS_COMPLETE

	def to_table(self):
		t = []
		t.append(MINIDUMP_EXCEPTION_STREAM.get_header())
		for ex_record in self.exception_records:
			t.append(ex_record.to_row())
		return t

	def __str__(self):
		if not self.exception_records:
			return '== ExceptionList ==\nNo complete exception record. Status: %s (%s/%s bytes at RVA %s)\n' % (
				self.status, self.available_size, self.declared_size,
				'0x%x' % self.rva if isinstance(self.rva, int) else self.rva)
		return '== ExceptionList ==\n' + construct_table(self.to_table())
