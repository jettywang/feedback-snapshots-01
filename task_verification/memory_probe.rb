# frozen_string_literal: true
# Error-branch workload for the B30 header+item boundary fix.
# Driven by memory_rss.py which measures the child peak RSS via wait4(2).
# Bundle variant is selected by the caller via -I load path.
require 'msgpack'
require 'json'

mode = ENV['MP_MEM_MODE'] || 'bad'   # bad | good | idle
iters = (ENV['MP_MEM_ITERS'] || '100000').to_i
gc_every = (ENV['MP_GC_EVERY'] || '2000').to_i
variant = ENV['MP_VARIANT'] || 'unknown'

# 93 01 92 01 : outer array(3), member 1 = integer 1, member 2 = half inner
# array(2) whose second element never arrives.
BAD = "\x93\x01\x92\x01".b
GOOD = MessagePack.pack([1, 2, { 'a' => [3, 4] }]).freeze

GC.start

if mode == 'idle'
  # Only require msgpack and warm the VM.
elsif mode == 'good'
  iters.times do |i|
    unpacker = MessagePack::Unpacker.new
    unpacker.feed(GOOD)
    size = unpacker.read_array_header
    size.times { unpacker.read }
    GC.start if i % gc_every == 0
  end
else
  iters.times do |i|
    unpacker = MessagePack::Unpacker.new
    unpacker.feed(BAD)
    begin
      size = unpacker.read_array_header
      size.times { unpacker.read }
    rescue EOFError, MessagePack::UnpackError
      # Clear, expected terminal error for the half-read inner member.
    end
    # Release the unpacker (and any retained partial stack) immediately;
    # periodic GC keeps peak RSS representative of the error branch.
    unpacker = nil
    GC.start if i % gc_every == 0
  end
end

GC.start
GC.compact rescue nil
GC.start

stat = GC.stat
puts JSON.generate(variant: variant, mode: mode, iters: iters,
                   heap_allocated_pages: stat[:heap_allocated_pages],
                   heap_peak_pages: stat[:heap_peak_pages],
                   total_allocated_objects: stat[:total_allocated_objects])
