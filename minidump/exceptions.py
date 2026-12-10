
class MinidumpException(Exception):
	"""Generic Exception from minidump module"""
	pass

class MinidumpHeaderSignatureMismatchException(Exception):
	"""Header signature was not correct"""
	pass

class MinidumpHeaderFlagsException(Exception):
	"""Header flags value was not correct"""
	pass
class MinidumpStreamTruncatedException(MinidumpException):
	"""A structure could not be read because the backing bytes are missing."""
	def __init__(self, message, scope=None, expected=None, available=None, **details):
		super().__init__(message)
		self.scope = scope
		self.expected = expected
		self.available = available
		self.details = details
