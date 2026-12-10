import ctypes
import ctypes.util
import gc
import os
import platform
import struct
import time

from minidump.minidumpfile import MinidumpFile
from minidump.constants import MINIDUMP_STREAM_TYPE

COMMENT_A = MINIDUMP_STREAM_TYPE.CommentStreamA.value
COMMENT_W = MINIDUMP_STREAM_TYPE.CommentStreamW.value

HEADER_SIZE = 32
DIR_ENTRY_SIZE = 12
_PROC_PIDTASKINFO = 4
# struct proc_taskinfo: pti_virtual_size (uint64) then pti_resident_size (uint64).
_RESIDENT_OFFSET = 8


def build_minidump(entries):
	number = len(entries)
	dir_rva = HEADER_SIZE
	data_rva = dir_rva + number * DIR_ENTRY_SIZE
	directory = b''
	blob = b''
	current = data_rva
	for stream_type, data in entries:
		if stream_type == COMMENT_W and current % 2:
			blob += b'\x00'
			current += 1
		directory += struct.pack('<III', stream_type, len(data), current)
		blob += data
		current += len(data)
	header = b'MDMP' + struct.pack('<HHIIIII', 1, 1, number, dir_rva, 0, 0, 0)
	header += b'\x00' * (HEADER_SIZE - len(header))
	return header + directory + blob


class _TaskInfo(ctypes.Structure):
	_fields_ = [('_opaque', ctypes.c_byte * 496)]


def current_rss_mib():
	"""Return the process' current resident set size in MiB, cross-platform."""
	if platform.system() == 'Darwin':
		libproc = ctypes.CDLL(ctypes.util.find_library('proc'))
		info = _TaskInfo()
		rc = libproc.proc_pidinfo(
			os.getpid(), _PROC_PIDTASKINFO, 0,
			ctypes.byref(info), ctypes.sizeof(info),
		)
		if rc == ctypes.sizeof(info):
			resident = ctypes.c_uint64.from_address(
				ctypes.addressof(info) + _RESIDENT_OFFSET
			).value
			return resident / (1024 * 1024)
	if os.path.exists('/proc/self/status'):  # pragma: no cover - linux
		with open('/proc/self/status') as fh:
			for line in fh:
				if line.startswith('VmRSS:'):
					return int(line.split()[1]) / 1024.0
	# Last-resort fallback (KiB on Linux, bytes on macOS).
	import resource
	divisor = 1024 * 1024 if platform.system() == 'Darwin' else 1024
	return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / divisor


def test_thousand_healthy_comments_are_fast_and_lean():
	count = 1000
	entries = []
	for i in range(count):
		entries.append((COMMENT_A, ('comment-a-%04d' % i).encode('ascii')))
		entries.append((COMMENT_W, ('comment-w-%04d' % i).encode('utf-16-le')))
	blob = build_minidump(entries)

	gc.collect()
	rss_before = current_rss_mib()
	start = time.perf_counter()
	mf = MinidumpFile.parse_bytes(blob)
	elapsed = time.perf_counter() - start
	rss_after = current_rss_mib()

	assert len(mf.comments) == 2 * count
	assert mf.comment_a.data == 'comment-a-0000'
	assert mf.comment_w.data == 'comment-w-0000'

	assert elapsed < 4.0, 'parsing took %.3fs (>4s)' % elapsed

	extra = rss_after - rss_before
	assert extra <= 12.0, 'extra RSS %.2f MiB exceeds 12 MiB' % extra
