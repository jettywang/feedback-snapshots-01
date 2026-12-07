# frozen_string_literal: true

# Reads an IO in fixed-size binary chunks and reports the physical read
# position after every read, independently of what the parser or consumer have
# done with the bytes.
class ByteChunker
  attr_reader :read_pos

  def initialize(io, chunk_size)
    raise ArgumentError, 'chunk_size must be positive' unless chunk_size.positive?

    @io = io
    @chunk_size = chunk_size
    @read_pos = io.pos
  end

  # @return [String, nil] the next binary chunk, or nil at EOF
  def read_chunk
    chunk = @io.read(@chunk_size)
    return nil if chunk.nil? || chunk.empty?

    chunk = chunk.dup.force_encoding(Encoding::BINARY)
    @read_pos += chunk.bytesize
    chunk
  end

  def eof?
    @io.eof?
  end
end

# A strict forward-only view over a readable IO. It delegates reads but raises
# on any seek/re-wind, modelling a pipe/socket/S3 GET stream whose bytes cannot
# be revisited once consumed.
class ForwardOnlyIO
  class SeekNotSupported < StandardError; end

  def initialize(io)
    @io = io
  end

  def read(size)
    @io.read(size)
  end

  def pos
    @io.pos
  end

  def eof?
    @io.eof?
  end

  def seek(*)
    raise SeekNotSupported, 'forward-only stream cannot seek back'
  end

  def rewind
    raise SeekNotSupported, 'forward-only stream cannot rewind'
  end
end
