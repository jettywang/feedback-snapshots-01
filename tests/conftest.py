import struct

import pytest

from minidump.constants import MINIDUMP_STREAM_TYPE

COMMENT_A = MINIDUMP_STREAM_TYPE.CommentStreamA.value
COMMENT_W = MINIDUMP_STREAM_TYPE.CommentStreamW.value
HEADER_SIZE = 32
DIR_ENTRY_SIZE = 12


def build_minidump(entries):
	"""
	Build a minimal but valid minidump from ``(stream_type, raw_bytes)`` entries.

	The directory and each data blob are laid out exactly as on disk, which lets
	the tests exercise real Rva/DataSize handling (including adjacent records).
	"""
	number_of_streams = len(entries)
	stream_directory_rva = HEADER_SIZE
	data_rva = stream_directory_rva + number_of_streams * DIR_ENTRY_SIZE

	directory = b''
	blob = b''
	current_rva = data_rva
	for stream_type, data in entries:
		# UTF-16 streams naturally live on even offsets; emulate the padding a real
		# producer would insert when the running offset is odd.
		if stream_type == COMMENT_W and current_rva % 2:
			blob += b'\x00'
			current_rva += 1
		rva = current_rva
		directory += struct.pack('<III', stream_type, len(data), rva)
		blob += data
		current_rva += len(data)

	header = b'MDMP'
	header += struct.pack('<H', 1)                  # Version
	header += struct.pack('<H', 1)                  # ImplementationVersion
	header += struct.pack('<I', number_of_streams)
	header += struct.pack('<I', stream_directory_rva)
	header += struct.pack('<I', 0)                  # CheckSum
	header += struct.pack('<I', 0)                  # TimeDateStamp
	header += struct.pack('<I', 0)                  # Flags
	header += b'\x00' * (HEADER_SIZE - len(header))

	return header + directory + blob


@pytest.fixture
def make_dump(tmp_path):
	def _make(entries, name='sample.dmp'):
		path = tmp_path / name
		path.write_bytes(build_minidump(entries))
		return path
	return _make
