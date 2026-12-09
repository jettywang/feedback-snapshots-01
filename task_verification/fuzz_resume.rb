# frozen_string_literal: true
# Randomized every-cut resume fuzz for the B30 header/item boundary fix.
# For each random nested container, cut the packed bytes at every position,
# drive the header+item consumer, and on EOF feed the remaining suffix once
# and retry the same member; the reassembled container must equal the original
# and the buffer must end exactly at the boundary.
require 'msgpack'

def build(depth, rng)
  if depth <= 0 || rng.rand < 0.4
    case rng.rand(7)
    when 0 then rng.rand(0..1000)
    when 1 then rng.rand(-1000..1000)
    when 2 then 's' * rng.rand(0..30)
    when 3 then rng.rand.positive? ? true : false
    when 4 then nil
    when 5 then rng.rand(0.0..100.0)
    else [rng.rand(0..255)].pack('C')
    end
  elsif rng.rand < 0.5
    Array.new(rng.rand(0..5)) { build(depth - 1, rng) }
  else
    h = {}
    rng.rand(0..5).times { |i| h["k#{i}"] = build(depth - 1, rng) }
    h
  end
end

def read_one_resumable(u, tail)
  loop do
    return u.read
  rescue EOFError
    raise if tail[0].nil? || tail[0].empty?
    u.feed(tail[0]); tail[0] = +''
  end
end

rng = Random.new(20261209)
trials = 40
cuts_checked = 0
errors = []
trials.times do |t|
  obj = [build(3, rng), build(2, rng), { 'a' => [1, 2, 3], 'b' => { 'c' => build(2, rng) } }]
  data = MessagePack.pack(obj)
  (1...data.bytesize).each do |cut|
    cuts_checked += 1
    u = MessagePack::Unpacker.new
    u.feed(data.byteslice(0, cut))
    tail = [data.byteslice(cut, data.bytesize - cut)]
    begin
      n = u.read_array_header
    rescue EOFError
      u.feed(tail[0]); tail[0] = +''
      n = u.read_array_header
    end
    begin
      got = n.times.map { read_one_resumable(u, tail) }
      raise "mismatch trial=#{t} cut=#{cut}: #{got.inspect[0, 100]} != #{obj.inspect[0, 100]}" if got != obj
      raise "leftover #{u.buffer.size} trial=#{t} cut=#{cut}" if u.buffer.size != 0
    rescue => e
      errors << "trial=#{t} cut=#{cut} len=#{data.bytesize}: #{e.class}: #{e.message}"
      break
    end
  end
end
puts "fuzz trials=#{trials} cuts=#{cuts_checked} errors=#{errors.size}"
errors.first(10).each { |e| puts "  #{e}" }
exit(errors.empty? ? 0 : 1)
