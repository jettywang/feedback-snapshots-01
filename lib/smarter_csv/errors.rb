# frozen_string_literal: true

module SmarterCSV
  class Error < StandardError; end # new code should rescue this instead

  # Reader:
  class SmarterCSVException < Error; end # for backwards compatibility
  class HeaderSizeMismatch < SmarterCSVException; end
  class IncorrectOption < SmarterCSVException; end
  class ValidationError < SmarterCSVException; end

  class DuplicateHeaders < SmarterCSVException
    attr_reader :headers

    def initialize(message, headers = [])
      super(message)
      @headers = headers
    end
  end

  class MissingKeys < SmarterCSVException # previously known as MissingHeaders
    attr_reader :keys

    def initialize(message, keys = [])
      super(message)
      @keys = keys
    end
  end

  class EmptyFileError < SmarterCSVException; end
  class NoColSepDetected < SmarterCSVException; end
  class KeyMappingError < SmarterCSVException; end
  class MalformedCSV < SmarterCSVException; end
  class FieldSizeLimitExceeded < SmarterCSVException; end

  # Writer:
  class InvalidInputData < SmarterCSVException; end

  # Appender:
  # Raised when an incoming record carries keys that do not map to the
  # columns declared by the existing file's header.
  class IncompatibleColumns < SmarterCSVException
    attr_reader :keys

    def initialize(message, keys = [])
      super(message)
      @keys = keys
    end
  end

  # Raised when the existing file's tail cannot be proven to end on a
  # complete logical record (e.g. an unclosed quoted field, dangling bytes
  # after the last row separator).
  class IncompleteRecord < SmarterCSVException; end

  # Raised when the file changed between the boundary pre-check and the
  # actual write (size, inode, or mtime moved under us).
  class FileChangedDuringAppend < SmarterCSVException; end

  # Bad-row quarantine:
  class TooManyBadRows < SmarterCSVException; end
end
