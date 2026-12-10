"""Synthetic minidump builder for memory-range acceptance checks.

Hand-encodes just enough of the MINIDUMP format (header, stream directory,
SystemInfo, empty ModuleList, and either a MemoryList or Memory64List) to be
parsed by the library. The memory payload layout is controllable so a caller
can truncate the file inside a range and/or overlap two descriptors.
"""
import io
import struct

from minidump.constants import MINIDUMP_STREAM_TYPE
from minidump.streams.SystemInfoStream import PROCESSOR_ARCHITECTURE, PRODUCT_TYPE, PLATFORM_ID


def _u16(v):
	return struct.pack('<H', v)


def _u32(v):
	return struct.pack('<I', v)


def _u64(v):
	return struct.pack('<Q', v)


def system_info_blob(arch = PROCESSOR_ARCHITECTURE.AMD64):
	buff = io.BytesIO()
	buff.write(_u16(arch.value))
	buff.write(_u16(9))
	buff.write(_u16(0x8664))
	buff.write(bytes([1]))
	buff.write(bytes([PRODUCT_TYPE.VER_NT_WORKSTATION.value]))
	buff.write(_u32(10) + _u32(0) + _u32(19045))
	buff.write(_u32(PLATFORM_ID.VER_PLATFORM_WIN32_NT.value))
	buff.write(_u32(0))
	buff.write(_u16(0) + _u16(0))
	buff.write(b'\x00' * 16)
	return buff.getvalue()


def build_minidump(ranges, *, memory64 = False, truncate_at = None,
		memory_list_rva = None):
	"""
	ranges: sequence of (virtual_address, bytes) pairs, in descriptor order.

	For MemoryListStream each descriptor carries its own file RVA.
	For Memory64ListStream bytes are laid out back-to-back from BaseRva.

	``truncate_at`` cuts the final file to that length (simulating a dump whose
	tail never reached disk). ``memory_list_rva`` overrides the RVA written in
	MemoryList descriptors, which lets a test make two ranges share bytes.
	"""
	ranges = list(ranges)
	stream_types = [
		MINIDUMP_STREAM_TYPE.SystemInfoStream,
		MINIDUMP_STREAM_TYPE.ModuleListStream,
		MINIDUMP_STREAM_TYPE.Memory64ListStream if memory64 else MINIDUMP_STREAM_TYPE.MemoryListStream,
	]

	cursor = 32 + 12 * len(stream_types)
	sysinfo = system_info_blob()
	sysinfo_rva = cursor
	cursor += len(sysinfo)

	module_list = _u32(0)
	module_list_rva = cursor
	cursor += len(module_list)

	if memory64:
		table_size = 16 + 16 * len(ranges)
		base_rva = cursor + table_size
		table = _u64(len(ranges)) + _u64(base_rva)
		payload = b''
		for _va, data in ranges:
			table += _u64(_va) + _u64(len(data))
			payload += data
		memory = table + payload
	else:
		table_size = 4 + 16 * len(ranges)
		data_start = cursor + table_size
		table = _u32(len(ranges))
		payload = io.BytesIO()
		offset = data_start
		explicit = list(memory_list_rva) if memory_list_rva is not None else None
		for index, (va, data) in enumerate(ranges):
			if explicit is not None:
				file_rva = explicit[index]
			else:
				file_rva = offset
			table += _u64(va) + _u32(len(data)) + _u32(file_rva)
			payload.write(data)
			offset += len(data)
		memory = table + payload.getvalue()
	memory_rva = cursor

	directory = _u32(MINIDUMP_STREAM_TYPE.SystemInfoStream.value) + _u32(len(sysinfo)) + _u32(sysinfo_rva)
	directory += _u32(MINIDUMP_STREAM_TYPE.ModuleListStream.value) + _u32(len(module_list)) + _u32(module_list_rva)
	directory += _u32(stream_types[2].value) + _u32(len(memory)) + _u32(memory_rva)

	header = b'MDMP' + _u16(1) + _u16(0) + _u32(len(stream_types))
	header += _u32(32) + _u32(0) + _u32(0) + _u64(0)

	data = header + directory + sysinfo + module_list + memory
	if truncate_at is not None:
		data = data[:truncate_at]
	return data
