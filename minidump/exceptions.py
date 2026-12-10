
class MinidumpException(Exception):
	"""Generic Exception from minidump module"""
	pass

class MinidumpHeaderSignatureMismatchException(Exception):
	"""Header signature was not correct"""
	pass

class MinidumpHeaderFlagsException(Exception):
	"""Header flags value was not correct"""
	pass

class MinidumpMemoryError(MinidumpException):
	"""
	Base class for errors that are attributed to one concrete memory segment.

	The location fields make the failure self-describing: callers can tell
	which virtual range was requested, which part of the dump file backs the
	segment, and how many bytes are actually available there.
	"""
	def __init__(self, message, segment = None, virtual_address = None,
			size = None, file_range = None, available_size = None,
			declared_size = None):
		super().__init__(message)
		self.segment = segment
		self.virtual_address = virtual_address
		self.size = size
		self.file_range = file_range
		self.available_size = available_size
		self.declared_size = declared_size
		self.segment_start_virtual_address = getattr(segment, 'start_virtual_address', None)
		self.segment_end_virtual_address = getattr(segment, 'end_virtual_address', None)
		self.segment_start_file_address = getattr(segment, 'start_file_address', None)

class MinidumpMemoryAddressError(MinidumpMemoryError):
	"""The virtual address is not covered by any memory segment of the dump."""
	pass

class MinidumpMemoryRangeError(MinidumpMemoryError):
	"""The requested virtual range crosses the declared boundaries of a segment."""
	pass

class MinidumpMemoryTruncatedError(MinidumpMemoryError):
	"""
	The requested virtual range belongs to a segment but its bytes are not
	present in the dump file.

	The missing tail is attributed to this segment only; it must never be
	filled from a neighbouring segment's file bytes.
	"""
	pass

# Backwards/forwards friendly aliases.
MinidumpAddressNotInMemoryError = MinidumpMemoryAddressError
MinidumpMemoryReadError = MinidumpMemoryRangeError
