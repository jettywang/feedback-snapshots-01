"""Acceptance checks for attributed, non-overlapping memory-range reads.

Reproduces feedback scenario 78155: two adjacent virtual ranges are advertised
in full, but the second one's bytes are only half present in the dump file.
Reading the missing tail must fail with an error scoped to that range instead
of returning bytes borrowed from the first (healthy) range. Healthy ranges keep
their real values, and sequential and random access agree on the trustworthy
extent.
"""
import asyncio
import io

import pytest

from minidump.aminidumpfile import AMinidumpFile, AsyncFile
from minidump.exceptions import (
	MinidumpMemoryAddressError,
	MinidumpMemoryRangeError,
	MinidumpMemoryTruncatedError,
)
from minidump.minidumpfile import MinidumpFile

from tests.synthmem import build_minidump


FIRST_VA = 0x10000000
SECOND_VA = 0x10001000
FIRST = bytes((i * 7) & 0xFF for i in range(0x1000))
SECOND = bytes((0xFF - (i & 0xFF)) for i in range(0x1000))
SECOND_STORED = 0x800   # only the first half of the second range is on disk


def damaged_dump(*, memory64 = False):
	data = build_minidump([(FIRST_VA, FIRST), (SECOND_VA, SECOND)], memory64 = memory64)
	# The second range's payload is the tail of the file; cut it halfway.
	return data[:-len(SECOND) + SECOND_STORED]


def healthy_dump(*, memory64 = False):
	return build_minidump([(FIRST_VA, FIRST), (SECOND_VA, SECOND)], memory64 = memory64)


def _static_async_file(data):
	handle = AsyncFile.__new__(AsyncFile)
	handle.filename = ''
	handle.fhandle = io.BytesIO(data)
	return handle


@pytest.mark.parametrize('memory64', [False, True])
def test_descriptors_keep_their_real_ranges(memory64):
	data = damaged_dump(memory64 = memory64)
	reader = MinidumpFile.parse_bytes(data).get_reader()

	first, second = reader.memory_segments
	assert (first.start_virtual_address, first.end_virtual_address) == (FIRST_VA, FIRST_VA + 0x1000)
	assert (second.start_virtual_address, second.end_virtual_address) == (SECOND_VA, SECOND_VA + 0x1000)
	assert first.file_size == len(FIRST)
	assert second.file_size == SECOND_STORED
	assert first.truncated is False
	assert second.truncated is True
	assert second.missing_size == len(SECOND) - SECOND_STORED
	# The file-backed ranges never overlap.
	assert first.file_range[1] <= second.file_range[0]


@pytest.mark.parametrize('memory64', [False, True])
def test_healthy_range_returns_original_bytes(memory64):
	reader = MinidumpFile.parse_bytes(healthy_dump(memory64 = memory64)).get_reader()
	assert reader.read(FIRST_VA, len(FIRST)) == FIRST
	assert reader.read(SECOND_VA, len(SECOND)) == SECOND
	assert reader.read(FIRST_VA + 0x123, 0x40) == FIRST[0x123:0x163]


@pytest.mark.parametrize('memory64', [False, True])
def test_truncated_tail_is_attributed_not_borrowed(memory64):
	reader = MinidumpFile.parse_bytes(damaged_dump(memory64 = memory64)).get_reader()

	# The stored prefix is returned verbatim and is NOT the neighbouring range.
	assert reader.read(SECOND_VA, 0x100) == SECOND[:0x100]
	# The two synthetic ranges are byte-disjoint, so this guards against the
	# original bug where the tail was served from the first range's file bytes.
	assert reader.read(SECOND_VA, 0x100) != FIRST[:0x100]

	with pytest.raises(MinidumpMemoryTruncatedError) as excinfo:
		reader.read(SECOND_VA + 0x1000 - 0x40, 0x40)
	error = excinfo.value
	assert error.segment.start_virtual_address == SECOND_VA
	assert error.segment is reader.memory_segments[1]
	assert error.segment_start_virtual_address == SECOND_VA

	# Reading exactly to the stored end is allowed; one byte further is not.
	assert reader.read(SECOND_VA + SECOND_STORED - 0x10, 0x10) == SECOND[SECOND_STORED - 0x10:SECOND_STORED]
	with pytest.raises(MinidumpMemoryTruncatedError):
		reader.read(SECOND_VA + SECOND_STORED - 0x10, 0x11)


@pytest.mark.parametrize('memory64', [False, True])
def test_sequential_and_random_reads_share_trusted_range(memory64):
	data = damaged_dump(memory64 = memory64)
	reader = MinidumpFile.parse_bytes(data).get_reader()
	second = reader.memory_segments[1]

	# Random, address-addressed reads succeed for every wholly stored range.
	for offset in (0, 0x100, SECOND_STORED - 16):
		assert reader.read(SECOND_VA + offset, 16) == SECOND[offset:offset + 16]

	# Sequential extraction over the same segment yields exactly the prefix.
	buffered = reader.get_buffered_reader()
	buffered.move(SECOND_VA)
	sequential = buffered.read(-1)
	assert sequential == SECOND[:SECOND_STORED]
	assert buffered.tell() == second.start_virtual_address + second.available_size

	# The trust boundary is identical either way.
	trusted_end = second.available_range[1]
	assert trusted_end == SECOND_VA + SECOND_STORED
	with pytest.raises(MinidumpMemoryTruncatedError):
		reader.read(trusted_end, 1)


@pytest.mark.parametrize('memory64', [False, True])
def test_address_outside_any_range_is_reported_as_such(memory64):
	reader = MinidumpFile.parse_bytes(healthy_dump(memory64 = memory64)).get_reader()
	with pytest.raises(MinidumpMemoryAddressError):
		reader.read(0xDEAD0000, 0x10)
	with pytest.raises(MinidumpMemoryAddressError):
		reader.read(FIRST_VA + 0x3000, 0x10)


@pytest.mark.parametrize('memory64', [False, True])
def test_read_crossing_declared_boundary_is_a_range_error(memory64):
	reader = MinidumpFile.parse_bytes(healthy_dump(memory64 = memory64)).get_reader()
	with pytest.raises(MinidumpMemoryRangeError):
		# Straddles the boundary: first range ends at FIRST_VA + 0x1000.
		reader.read(FIRST_VA + 0xFF8, 0x10)


@pytest.mark.parametrize('memory64', [False, True])
def test_search_stays_within_file_backed_bytes(memory64):
	data = damaged_dump(memory64 = memory64)
	reader = MinidumpFile.parse_bytes(data).get_reader()

	# A pattern that exists only in the first range is reported only there.
	unique = FIRST[0x10:0x30]
	hits = reader.search(unique)
	assert hits
	assert all(FIRST_VA <= hit < FIRST_VA + 0x1000 for hit in hits)

	# Searching for second-range bytes never returns addresses past the stored
	# prefix - the missing tail is not silently sourced from elsewhere.
	tail_only = SECOND[SECOND_STORED - 8:SECOND_STORED]
	for hit in reader.search(tail_only):
		assert SECOND_VA <= hit < SECOND_VA + SECOND_STORED


def test_two_descriptors_pointing_at_same_bytes_do_not_alias():
	# Both descriptors claim the same file RVA; the first range's data must not
	# leak into the second (which was never written).
	# Both descriptors point at the first range's payload bytes.
	data = build_minidump([(FIRST_VA, FIRST), (SECOND_VA, SECOND)])
	first_data_rva = MinidumpFile.parse_bytes(data).memory_segments.memory_segments[0].start_file_address
	data = build_minidump([(FIRST_VA, FIRST), (SECOND_VA, SECOND)],
			memory_list_rva = (first_data_rva, first_data_rva))
	reader = MinidumpFile.parse_bytes(data).get_reader()
	first, second = reader.memory_segments

	# The overlapping tail is clipped: only one segment may own those bytes.
	assert first.file_range[1] <= second.file_range[0] or second.file_range[1] <= first.file_range[0]
	assert second.file_size == 0

	# The first range (which owns the bytes) still reads correctly.
	assert reader.read(FIRST_VA, len(FIRST)) == FIRST
	# The second range has no bytes of its own and must not borrow them.
	with pytest.raises(MinidumpMemoryTruncatedError):
		reader.read(SECOND_VA, 0x10)


@pytest.mark.parametrize('memory64', [False, True])
def test_async_reader_matches_sync(memory64):
	data = damaged_dump(memory64 = memory64)
	sync_reader = MinidumpFile.parse_bytes(data).get_reader()

	async def scenario():
		amf = await AMinidumpFile.parse_external(_static_async_file(data))
		async_reader = amf.get_reader()

		assert await async_reader.read(FIRST_VA, len(FIRST)) == FIRST
		assert await async_reader.read(SECOND_VA, 0x100) == SECOND[:0x100]
		assert await async_reader.read(SECOND_VA, 0x100) != FIRST[:0x100]

		with pytest.raises(MinidumpMemoryTruncatedError) as async_error:
			await async_reader.read(SECOND_VA + 0x800, 0x10)
		with pytest.raises(MinidumpMemoryTruncatedError) as sync_error:
			sync_reader.read(SECOND_VA + 0x800, 0x10)
		assert async_error.value.available_size == sync_error.value.available_size
		assert async_error.value.segment_start_virtual_address == sync_error.value.segment_start_virtual_address

		async_buffered = async_reader.get_buffered_reader()
		await async_buffered.move(SECOND_VA)
		assert await async_buffered.read(-1) == SECOND[:SECOND_STORED]

	asyncio.run(scenario())


@pytest.mark.parametrize('memory64', [False, True])
def test_sequential_extraction_memory_is_bounded(memory64):
	# A healthy 64 MiB control range, read in chunks: extra heap must stay well
	# below the 16 MiB budget because the buffered reader no longer caches.
	size = 64 * 1024 * 1024
	data = build_minidump([(FIRST_VA, b'\xAB' * size)], memory64 = memory64)
	reader = MinidumpFile.parse_bytes(data).get_reader()

	import tracemalloc
	buffered = reader.get_buffered_reader()
	buffered.move(FIRST_VA)
	tracemalloc.start()
	before = tracemalloc.get_traced_memory()[0]
	total = 0
	chunk = 1024 * 1024
	while buffered.current_position < buffered.current_segment.end_address:
		remaining = buffered.current_segment.end_address - buffered.current_position
		block = buffered.read(min(chunk, remaining))
		total += len(block)
	current, peak = tracemalloc.get_traced_memory()
	tracemalloc.stop()
	assert total == size
	assert (peak - before) < 16 * 1024 * 1024
