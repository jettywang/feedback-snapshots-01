# frozen_string_literal: true

##
# Structured errors for inspecting a .gem container.
#
# A .gem has two nested framing layers that must be validated
# independently:
#
# * the outer TAR container whose members are +metadata.gz+,
#   +data.tar.gz+ and +checksums.yaml.gz+ (and possibly signatures);
# * the gzip stream carried by each compressed outer member, and the TAR
#   archive inside +data.tar.gz+.
#
# A truncation at the outer layer (a header block or the declared member
# data/padding is missing) must not be reported as a gzip failure, and a
# truncated gzip stream must not be blamed on the outer TAR.  The 512-byte
# block padding between a member's data and the next header is normal TAR
# framing and is never an error.

class Gem::Package
  ##
  # Base class for package structure failures with a known layer and, when
  # applicable, the outer TAR member that was being read.

  class StructureError < FormatError
    ##
    # Which framing layer failed: +:outer_tar+ or +:inner_gzip+.

    attr_reader :layer

    ##
    # Name of the outer TAR member being read when the failure was detected
    # (for example +"data.tar.gz"+), or +nil+ when it is unknown.

    attr_reader :member

    ##
    # Byte offset in the package source where the failing structure starts
    # (the member header offset for outer failures, the member data offset
    # for inner failures).

    attr_reader :offset

    def initialize(message, source = nil, layer: nil, member: nil, offset: nil)
      @layer = layer
      @member = member
      @offset = offset

      super(message, source)
    end
  end

  ##
  # Raised when the outer TAR container does not contain a complete member:
  # a header block is shorter than 512 bytes, or the stream ends before the
  # number of data bytes declared by the header (plus block padding) has
  # been read.
  #
  # This is distinct from a gzip stream that is itself incomplete inside a
  # fully present outer member.

  class TruncatedMemberError < StructureError
    ##
    # Number of payload bytes declared by the member header.

    attr_reader :declared_size

    ##
    # Number of payload bytes actually available before the underlying
    # stream ended.

    attr_reader :available_size

    ##
    # Byte offset of the member's first data byte (immediately after its
    # 512-byte header).

    attr_reader :data_offset

    def initialize(message, source = nil, member: nil, offset: nil,
                   declared_size: nil, available_size: nil, data_offset: nil)
      @declared_size = declared_size
      @available_size = available_size
      @data_offset = data_offset

      super(message, source, layer: :outer_tar, member: member, offset: offset)
    end
  end

  ##
  # Raised when the gzip stream inside a complete outer TAR member did not
  # finish (truncated compressed data or a missing gzip terminator).  The
  # outer member's declared bytes and padding were fully readable.

  class TruncatedGzipError < StructureError
    ##
    # The inner archive stage that failed: +:gzip+ for the compressed
    # stream itself or +:inner_tar+ for the TAR carried by +data.tar.gz+.

    attr_reader :stage

    def initialize(message, source = nil, member: nil, offset: nil, stage: :gzip)
      @stage = stage

      super(message, source, layer: :inner_gzip, member: member, offset: offset)
    end
  end
end
