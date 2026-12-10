
import io

from minidump.exceptions import (
	MinidumpMemoryAddressError,
	MinidumpMemoryRangeError,
	MinidumpMemoryTruncatedError,
)

# https://msdn.microsoft.com/en-us/library/windows/desktop/ms680383(v=vs.85).aspx
class MINIDUMP_LOCATION_DESCRIPTOR:
	def __init__(self):
		self.DataSize = None
		self.Rva = None

	def get_size(self):
		return 8

	def to_bytes(self):
		t = self.DataSize.to_bytes(4, byteorder = 'little', signed = False)
		t += self.Rva.to_bytes(4, byteorder = 'little', signed = False)
		return t

	@staticmethod
	def parse(buff):
		mld = MINIDUMP_LOCATION_DESCRIPTOR()
		mld.DataSize = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		mld.Rva = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		return mld

	@staticmethod
	async def aparse(buff):
		mld = MINIDUMP_LOCATION_DESCRIPTOR()
		t = await buff.read(4)
		mld.DataSize = int.from_bytes(t, byteorder = 'little', signed = False)
		t = await buff.read(4)
		mld.Rva = int.from_bytes(t, byteorder = 'little', signed = False)
		return mld

	def __str__(self):
		t = 'Size: %s File offset: %s' % (self.DataSize, self.Rva)
		return t

class MINIDUMP_LOCATION_DESCRIPTOR64:
	def __init__(self):
		self.DataSize = None
		self.Rva = None

	def get_size(self):
		return 16

	def to_bytes(self):
		t = self.DataSize.to_bytes(8, byteorder = 'little', signed = False)
		t += self.Rva.to_bytes(8, byteorder = 'little', signed = False)
		return t

	@staticmethod
	def parse(buff):
		mld = MINIDUMP_LOCATION_DESCRIPTOR64()
		mld.DataSize = int.from_bytes(buff.read(8), byteorder = 'little', signed = False)
		mld.Rva = int.from_bytes(buff.read(8), byteorder = 'little', signed = False)
		return mld

	def __str__(self):
		t = 'Size: %s File offset: %s' % (self.DataSize, self.Rva)
		return t

class MINIDUMP_STRING:
	def __init__(self):
		self.Length = None
		self.Buffer = None

	@staticmethod
	def parse(buff):
		ms = MINIDUMP_STRING()
		ms.Length = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		ms.Buffer = buff.read(ms.Length)
		return ms

	@staticmethod
	async def aparse(buff):
		ms = MINIDUMP_STRING()
		t = await buff.read(4)
		ms.Length = int.from_bytes(t, byteorder = 'little', signed = False)
		ms.Buffer = await buff.read(ms.Length)
		return ms

	@staticmethod
	def get_from_rva(rva, buff):
		pos = buff.tell()
		buff.seek(rva, 0)
		ms = MINIDUMP_STRING.parse(buff)
		buff.seek(pos, 0)
		try:
			return ms.Buffer.decode('utf-16-le')
		except:
			return '<STRING_DECODE_FAILED>'

	@staticmethod
	async def aget_from_rva(rva, buff):
		pos = buff.tell()
		await buff.seek(rva, 0)
		ms = await MINIDUMP_STRING.aparse(buff)
		await buff.seek(pos, 0)
		try:
			return ms.Buffer.decode('utf-16-le')
		except:
			return '<STRING_DECODE_FAILED>'

class MinidumpMemorySegment:
	"""
	One virtual memory range described by a dump's memory list.

	Two coordinate systems are kept side by side and never conflated:

	* ``start_virtual_address`` .. ``end_virtual_address`` is the range the
	  dump declares for the process' address space (``size`` bytes);
	* ``start_file_address`` .. ``end_file_address`` is the range that is
	  actually backed by bytes in the dump file.

	The two can disagree when a dump is truncated: the descriptor may still
	declare the full range while only a prefix of its bytes exists on disk.
	Reads therefore clamp against ``end_file_address`` and raise a scoped
	:class:`MinidumpMemoryTruncatedError` instead of ever borrowing bytes from
	a neighbouring segment.
	"""

	def __init__(self):
		self.start_virtual_address = None
		self.size = None
		self.end_virtual_address = None
		self.start_file_address = None
		# Number of bytes of this segment that truly exist in the file.
		# None means "trust the declaration" and is only used by hand-built
		# objects; parsing always fills it in.
		self.file_size = None
		self.end_file_address = None

	@staticmethod
	def parse_mini(memory_decriptor, buff = None):
		"""
		memory_descriptor: MINIDUMP_MEMORY_DESCRIPTOR
		buff: optional file_handle used to validate the file-backed extent
		"""
		mms = MinidumpMemorySegment()
		mms.start_virtual_address = memory_decriptor.StartOfMemoryRange
		mms.size = memory_decriptor.DataSize
		mms.start_file_address = memory_decriptor.Rva
		mms.end_virtual_address = mms.start_virtual_address + mms.size
		mms._set_file_size(buff)
		return mms

	@staticmethod
	def parse_full(memory_decriptor, rva, buff = None):
		mms = MinidumpMemorySegment()
		mms.start_virtual_address = memory_decriptor.StartOfMemoryRange
		mms.size = memory_decriptor.DataSize
		mms.start_file_address = rva
		mms.end_virtual_address = mms.start_virtual_address + mms.size
		mms._set_file_size(buff)
		return mms

	def finalize_extent(self, file_size):
		"""
		Clamps the file-backed extent against both the real file length and the
		start of the next memory range's bytes.

		Dump memory descriptors are meant to describe disjoint byte ranges, but
		a malformed dump can point two descriptors at the same file area (or
		leave a gap). Truncating each segment at the next segment's start keeps
		the coordinates honest: a segment can only ever serve the bytes that
		were written for it.
		"""
		if self.start_file_address is None:
			return
		declared = self.size if self.size is not None else 0
		limit = declared
		if file_size is not None:
			limit = min(limit, max(0, file_size - self.start_file_address))
		self.file_size = max(0, limit)
		self.end_file_address = self.start_file_address + self.file_size

	def _set_file_size(self, buff):
		"""
		Determines how many bytes at ``start_file_address`` really belong to
		this segment.

		The stream parser has already clipped ``size`` for ordinary memory
		lists; Memory64List ranges, however, are laid out back-to-back and a
		truncated file can end inside a later range. Clamping against the file
		length keeps the missing tail attributed to the segment that lacks it
		instead of silently wrapping into whatever follows it.
		"""
		declared = self.size if self.size is not None else 0
		if buff is None or self.start_file_address is None:
			self.file_size = declared
		else:
			try:
				file_size = _buffer_length(buff)
			except Exception:
				file_size = None
			if file_size is None:
				self.file_size = declared
			else:
				available = file_size - self.start_file_address
				self.file_size = max(0, min(declared, available))
		self.end_file_address = (self.start_file_address or 0) + self.file_size

	def inrange(self, virt_addr):
		if virt_addr >= self.start_virtual_address and virt_addr < self.end_virtual_address:
			return True
		return False

	@property
	def declared_size(self):
		return self.size

	@property
	def declared_range(self):
		return (self.start_virtual_address, self.end_virtual_address)

	@property
	def file_range(self):
		start = self.start_file_address or 0
		return (start, self.end_file_address if self.end_file_address is not None
				else start + self.available_size)

	@property
	def available_size(self):
		"""Total number of bytes of this segment that exist in the file."""
		return self.file_size if self.file_size is not None else self.size

	@property
	def available_range(self):
		"""Virtual range that can be trusted to hold this segment's bytes."""
		return (self.start_virtual_address,
				self.start_virtual_address + (self.available_size or 0))

	@property
	def truncated(self):
		"""True when fewer bytes are stored than the segment declares."""
		return self.available_size < (self.size or 0)

	@property
	def missing_size(self):
		return max(0, (self.size or 0) - self.available_size)

	def available_at(self, virtual_address):
		"""Number of contiguous file-backed bytes starting at the VA."""
		offset = virtual_address - self.start_virtual_address
		if offset < 0:
			return 0
		file_size = self.file_size if self.file_size is not None else self.size
		return max(0, file_size - offset)

	def _check_request(self, virtual_address, size):
		"""Validates a virtual range and its file backing; raises scoped errors."""
		if virtual_address < self.start_virtual_address or \
				virtual_address >= self.end_virtual_address:
			raise MinidumpMemoryAddressError(
				'Virtual address 0x%x is not inside segment [0x%x, 0x%x)' % (
					virtual_address, self.start_virtual_address,
					self.end_virtual_address),
				segment = self, virtual_address = virtual_address, size = size)
		if size < 0:
			raise MinidumpMemoryRangeError(
				'Negative read size: %d' % size,
				segment = self, virtual_address = virtual_address, size = size)

		if virtual_address + size > self.end_virtual_address:
			raise MinidumpMemoryRangeError(
				'Read [0x%x, 0x%x) crosses the declared end 0x%x of the '
				'segment starting at 0x%x' % (
					virtual_address, virtual_address + size,
					self.end_virtual_address, self.start_virtual_address),
				segment = self, virtual_address = virtual_address, size = size,
				file_range = (self.start_file_address, self.end_file_address),
				available_size = self.available_at(virtual_address),
				declared_size = self.size)

		available = self.available_at(virtual_address)
		if size > available:
			raise MinidumpMemoryTruncatedError(
				'Virtual range [0x%x, 0x%x) of the segment starting at 0x%x is '
				'only partially backed by the dump: %d of %d requested bytes '
				'available at virtual address 0x%x (file offset 0x%x)' % (
					virtual_address, virtual_address + size,
					self.start_virtual_address, available, size,
					virtual_address + available,
					self.file_offset(virtual_address)),
				segment = self, virtual_address = virtual_address, size = size,
				file_range = (self.start_file_address, self.end_file_address),
				available_size = available, declared_size = self.size)

	def file_offset(self, virtual_address):
		return self.start_file_address + (virtual_address - self.start_virtual_address)

	def read(self, virtual_address, size, file_handler):
		self._check_request(virtual_address, size)
		pos = file_handler.tell()
		file_handler.seek(self.file_offset(virtual_address), 0)
		data = file_handler.read(size)
		file_handler.seek(pos, 0)
		if len(data) != size:
			raise MinidumpMemoryTruncatedError(
				'Short read from the segment starting at 0x%x: got %d of %d '
				'bytes at file offset 0x%x' % (
					self.start_virtual_address, len(data), size,
					self.file_offset(virtual_address)),
				segment = self, virtual_address = virtual_address, size = size,
				file_range = (self.start_file_address, self.end_file_address),
				available_size = len(data), declared_size = self.size)
		return data

	async def aread(self, virtual_address, size, file_handler):
		self._check_request(virtual_address, size)
		pos = file_handler.tell()
		await file_handler.seek(self.file_offset(virtual_address), 0)
		data = await file_handler.read(size)
		await file_handler.seek(pos, 0)
		if len(data) != size:
			raise MinidumpMemoryTruncatedError(
				'Short read from the segment starting at 0x%x: got %d of %d '
				'bytes at file offset 0x%x' % (
					self.start_virtual_address, len(data), size,
					self.file_offset(virtual_address)),
				segment = self, virtual_address = virtual_address, size = size,
				file_range = (self.start_file_address, self.end_file_address),
				available_size = len(data), declared_size = self.size)
		return data

	def search(self, pattern, file_handler, find_first = False, chunksize = 50*1024):
		"""
		Scans only the file-backed prefix of this segment.

		Bytes past ``end_file_address`` do not exist for this segment and are
		never reported as matches, even if they happen to contain a pattern in
		a neighbouring range's bytes.
		"""
		file_size = self.file_size if self.file_size is not None else (self.size or 0)
		if not pattern:
			return []
		if len(pattern) > file_size:
			return []
		chunksize = chunksize or 50*1024
		chunksize = max(1, min(chunksize, file_size))

		pos = file_handler.tell()
		fl = []
		offset = 0
		try:
			file_handler.seek(self.start_file_address or 0, 0)
			overlap = len(pattern) - 1
			carry = b''
			while offset < file_size:
				want = min(chunksize, file_size - offset)
				chunk = file_handler.read(want)
				if not chunk:
					break
				data = carry + chunk
				base = self.start_virtual_address + offset - len(carry)
				scan_from = 0
				while True:
					marker = data.find(pattern, scan_from)
					if marker == -1:
						break
					fl.append(base + marker)
					if find_first:
						return fl
					scan_from = marker + 1
				carry = data[-overlap:] if overlap else b''
				offset += len(chunk)
		finally:
			file_handler.seek(pos, 0)
		return fl

	async def asearch(self, pattern, file_handler, find_first = False, chunksize = 50*1024):
		file_size = self.file_size if self.file_size is not None else (self.size or 0)
		if not pattern:
			return []
		if len(pattern) > file_size:
			return []
		chunksize = chunksize or 50*1024
		chunksize = max(1, min(chunksize, file_size))

		pos = file_handler.tell()
		fl = []
		offset = 0
		try:
			await file_handler.seek(self.start_file_address or 0, 0)
			overlap = len(pattern) - 1
			carry = b''
			while offset < file_size:
				want = min(chunksize, file_size - offset)
				chunk = await file_handler.read(want)
				if not chunk:
					break
				data = carry + chunk
				base = self.start_virtual_address + offset - len(carry)
				scan_from = 0
				while True:
					marker = data.find(pattern, scan_from)
					if marker == -1:
						break
					fl.append(base + marker)
					if find_first:
						return fl
					scan_from = marker + 1
				carry = data[-overlap:] if overlap else b''
				offset += len(chunk)
		finally:
			await file_handler.seek(pos, 0)
		return fl

	@staticmethod
	def get_header():
		t = [
			'VA Start',
			'RVA',
			'Size',
		]
		return t

	def to_row(self):
		t = [
			hex(self.start_virtual_address),
			hex(self.start_file_address),
			hex(self.size)
		]
		return t

	def __str__(self):
		return 'VA Start: %s, RVA: %s, Size: %s' % (hex(self.start_virtual_address), hex(self.start_file_address), hex(self.size))


def _buffer_length(buff):
	"""Best-effort total length of a seekable file-like object."""
	if hasattr(buff, 'getbuffer'):
		return len(buff.getbuffer())
	if isinstance(getattr(buff, 'fhandle', None), io.IOBase):
		# AsyncFile wraps a synchronous handle; measuring through the wrapper
		# would schedule a coroutine that is never awaited.
		return _buffer_length(buff.fhandle)
	try:
		pos = buff.tell()
	except Exception:
		return None
	try:
		buff.seek(0, io.SEEK_END)
		length = buff.tell()
	except Exception:
		length = None
	finally:
		try:
			buff.seek(pos, 0)
		except Exception:
			pass
	return length


def finalize_segment_extents(segments, buff = None, file_size = None):
	"""
	Assigns each segment its real, file-backed extent.

	The extent is bounded by the segment's declared size, the actual file
	length, and the start of the next segment's bytes. A segment can therefore
	only ever serve the bytes written for it - never a neighbour's.
	"""
	segments = list(segments)
	if file_size is None and buff is not None:
		file_size = _buffer_length(buff)
	for segment in segments:
		segment.finalize_extent(file_size)

	# Walk in file order; each segment is clipped at the start of the next
	# segment's bytes. Ties (several descriptors claiming the same bytes) are
	# broken by descriptor order: the first claimant keeps the bytes, later
	# ones get an empty extent and cannot alias the earlier range's data.
	previous_end = None
	for segment in sorted(segments, key = lambda item: item.start_file_address or 0):
		if segment.start_file_address is None:
			continue
		if previous_end is not None and previous_end > segment.start_file_address:
			segment.file_size = 0
			segment.end_file_address = segment.start_file_address
		previous_end = segment.end_file_address if previous_end is None \
			else max(previous_end, segment.end_file_address)


def hexdump( src, length=16, sep='.', start = 0):
	'''
	@brief Return {src} in hex dump.
	@param[in] length	{Int} Nb Bytes by row.
	@param[in] sep		{Char} For the text part, {sep} will be used for non ASCII char.
	@return {Str} The hexdump

	@note Full support for python2 and python3 !
	'''
	result = [];

	# Python3 support
	try:
		xrange(0,1);
	except NameError:
		xrange = range;

	for i in xrange(0, len(src), length):
		subSrc = src[i:i+length];
		hexa = '';
		isMiddle = False;
		for h in xrange(0,len(subSrc)):
			if h == length/2:
				hexa += ' ';
			h = subSrc[h];
			if not isinstance(h, int):
				h = ord(h);
			h = hex(h).replace('0x','');
			if len(h) == 1:
				h = '0'+h;
			hexa += h+' ';
		hexa = hexa.strip(' ');
		text = '';
		for c in subSrc:
			if not isinstance(c, int):
				c = ord(c);
			if 0x20 <= c < 0x7F:
				text += chr(c);
			else:
				text += sep;
		if start == 0:
			result.append(('%08x:  %-'+str(length*(2+1)+1)+'s  |%s|') % (i, hexa, text));
		else:
			result.append(('%08x(+%04x):  %-'+str(length*(2+1)+1)+'s  |%s|') % (start+i, i, hexa, text));
	return '\n'.join(result);

def construct_table(lines, separate_head=True):
	"""Prints a formatted table given a 2 dimensional array"""
	#Count the column width
	widths = []
	for line in lines:
			for i,size in enumerate([len(x) for x in line]):
					while i >= len(widths):
							widths.append(0)
					if size > widths[i]:
							widths[i] = size

	#Generate the format string to pad the columns
	print_string = ""
	for i,width in enumerate(widths):
			print_string += "{" + str(i) + ":" + str(width) + "} | "
	if (len(print_string) == 0):
			return
	print_string = print_string[:-3]

	#Print the actual data
	t = ''
	for i,line in enumerate(lines):
			t += print_string.format(*line) + '\n'
			if (i == 0 and separate_head):
					t += "-"*(sum(widths)+3*(len(widths)-1)) + '\n'

	return t
