# frozen_string_literal: true
# Before/after probe for the B1 spill sample. Loads whatever
# lib/msgpack/msgpack.bundle the runner resolves.
require "msgpack"

TYPE = 0x40
counter = { calls: 0 }
factory = MessagePack::Factory.new
factory.register_type(TYPE, Object, recursive: true,
  unpacker: ->(u) { counter[:calls] += 1; u.read })

# c7 03 40 | 93 01 02 | 2a : truncated array3 (2 elements in-frame)
# followed by outer fixint 42.
sample = "\xc7\x03\x40\x93\x01\x02\x2a".b
puts "bundle: #{MessagePack::VERSION} (#{$LOADED_FEATURES.grep(/msgpack\.bundle/).first})"
puts "sample hex: #{sample.unpack1('H*')}"

# One-shot entry (Factory#load == MessagePack.unpack path for a String).
begin
  obj = factory.load(sample)
  puts "one-shot result: #{obj.inspect}  callbacks=#{counter[:calls]}  -> SPILL/NO ERROR"
rescue StandardError => e
  puts "one-shot raised: #{e.class}: #{e.message}  callbacks=#{counter[:calls]}"
end

# Streaming entry with recovery read.
counter[:calls] = 0
u = factory.unpacker
u.feed(sample)
begin
  first = u.read
  rem = u.buffer.size
  puts "stream read#1: #{first.inspect} callbacks=#{counter[:calls]} consumed=#{sample.bytesize - rem} remaining=#{rem}"
  begin
    second = u.read
    puts "stream read#2: #{second.inspect} (outer tail consumed as another message)"
  rescue StandardError => e
    puts "stream read#2 raised: #{e.class}: #{e.message}"
  end
rescue StandardError => e
  rem = u.buffer.size
  puts "stream read#1 raised: #{e.class}: #{e.message} callbacks=#{counter[:calls]} consumed=#{sample.bytesize - rem} remaining=#{rem}"
  begin
    puts "stream recovery read: #{u.read.inspect}"
  rescue StandardError => e2
    puts "stream recovery raised: #{e2.class}: #{e2.message}"
  end
end
