# frozen_string_literal: true
# Exception-branch allocation behavior for a bad recursive extension followed
# by a large outer message. The trailing outer bin-string is synthesized by a
# chunked IO on demand, so the tail is never materialized as one Ruby String
# and the decoder only buffers a bounded chunk. The external RSS runner
# (memory_rss.py) measures the process peak via wait4(2).
require "json"
require "msgpack"

tail_mb = Integer(ARGV[0] || 1)
chunk_bytes = Integer(ARGV[1] || 4096)
tail_len = tail_mb * 1024 * 1024

TYPE = 0x40
factory = MessagePack::Factory.new
factory.register_type(TYPE, Object, recursive: true, unpacker: ->(u) { u.read })

# Bad first message: ext8 type 0x40, payload 3 bytes = truncated array3
# (only two elements inside the declared frame).
BAD_PREFIX = "\xc7\x03\x40\x93\x01\x02".b

class TailIO
  def initialize(prefix, tail_len, chunk_size)
    @prefix = prefix
    @tail_len = tail_len
    @chunk_size = chunk_size
    @pos = 0
    @tail_sent = 0
    @header = ("\xc6".b + [tail_len].pack("N")).b
    @total = prefix.bytesize + @header.bytesize + tail_len
  end

  def readpartial(maxlen, out = nil)
    return nil if @pos >= @total

    want = [maxlen, @chunk_size].min
    chunk = +"".b
    while chunk.bytesize < want && @pos < @total
      if @pos < @prefix.bytesize
        take = [want - chunk.bytesize, @prefix.bytesize - @pos].min
        chunk << @prefix.byteslice(@pos, take)
        @pos += take
      elsif @pos < @prefix.bytesize + @header.bytesize
        hp = @pos - @prefix.bytesize
        take = [want - chunk.bytesize, @header.bytesize - hp].min
        chunk << @header.byteslice(hp, take)
        @pos += take
      else
        take = [want - chunk.bytesize, @tail_len - @tail_sent].min
        chunk << ("x" * take)
        @tail_sent += take
        @pos += take
      end
    end
    return nil if chunk.empty?

    if out
      out.replace(chunk)
      out
    else
      chunk
    end
  end
end

GC.start
io = TailIO.new(BAD_PREFIX, tail_len, chunk_bytes)
unpacker = factory.unpacker(io)
raised = nil
begin
  unpacker.read
rescue StandardError => e
  raised = e.class.name
end
unpacker = nil
io = nil
GC.start

stat = GC.stat
puts JSON.generate(
  tail_mb: tail_mb,
  chunk_bytes: chunk_bytes,
  error: raised,
  heap_allocated_pages: stat[:heap_allocated_pages],
  heap_peak_pages: stat[:heap_peak_pages],
  total_allocated_objects: stat[:total_allocated_objects],
)
