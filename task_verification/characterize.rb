# Characterization of pristine vs fixed behavior for the B30 contract.
require 'msgpack'

def rss_kb
  File.read('/proc/self/status')[/VmRSS:\s+(\d+)/, 1]&.to_i rescue nil
end

# Build a rich nested container used as the "complete container" equivalence fixture.
OBJ = [
  [1, 2, 3],
  {"a" => 1, "b" => [true, false, nil, "x"], "c" => {"d" => [1.5, -7]}},
  "ledger-entries",
  [{"id" => 1, "fields" => [10, 20]}, {"id" => 2, "fields" => []}],
  70000,
].freeze

def itemized_array(data)
  u = MessagePack::Unpacker.new
  u.feed(data)
  n = u.read_array_header
  items = n.times.map { u.read }
  [n, items, u.buffer.size]
end

def itemized_map(data)
  u = MessagePack::Unpacker.new
  u.feed(data)
  n = u.read_map_header
  h = {}
  n.times { k = u.read; h[k] = u.read }
  [n, h, u.buffer.size]
end

puts "== A. complete equivalence =="
data = MessagePack.pack(OBJ)
whole = MessagePack.unpack(data)
n, items, rem = itemized_array(data)
puts "array: header_n=#{n} equal=#{items == whole} residual=#{rem} sizes=#{items.size}/#{whole.size}"

map_obj = {"accounts" => OBJ, "meta" => {"ok" => [1, 2]}, "empty" => {}}
mdata = MessagePack.pack(map_obj)
mn, mgot, mrem = itemized_map(mdata)
puts "map: header_n=#{mn} equal=#{mgot == map_obj} residual=#{mrem}"

# concatenated independent docs after a complete itemized container
cat = data + MessagePack.pack({"next" => true}) + MessagePack.pack([9])
u = MessagePack::Unpacker.new; u.feed(cat)
n2 = u.read_array_header
got = n2.times.map { u.read }
rest1 = u.read
rest2 = u.read
puts "concat: batch_equal=#{got == whole} next1=#{rest1.inspect} next2=#{rest2.inspect} residual=#{u.buffer.size}"

puts "\n== B. truncation patterns (single fed prefix; consumer loop tracks delivered) =="
def drive_array_prefix(prefix, declared_outer = nil)
  u = MessagePack::Unpacker.new
  u.feed(prefix)
  out = {delivered: [], error: nil, header_n: nil, remaining_after: nil}
  begin
    out[:header_n] = u.read_array_header
    out[:header_consumed_remaining] = u.buffer.size
    out[:header_n].times do |i|
      begin
        out[:delivered] << u.read
      rescue => e
        out[:error] = [e.class.name, e.message]
        out[:failed_at_index] = i
        out[:remaining_after_error] = u.buffer.size
        break
      end
    end
  rescue => e
    out[:header_error] = [e.class.name, e.message]
    out[:remaining_after_header_error] = u.buffer.size
  end
  out
end

patterns = {
  "outer header byte only (0x93)" => "\x93".b,
  "outer header + one scalar" => "\x93\x01".b,
  "inner array header + 1 of 2 elems" => "\x93\x01\x92\x01".b,                 # outer3: 1, inner[1,_]
  "inner array cut at last elem missing" => MessagePack.pack([[1,2,3], 99]).byteslice(0, 5), # 92 93 01 02 03
  "inner str body truncated" => "\x92\xa5abc".b,                              # outer2: fixstr5 "abc" only 3
  "uint16 body truncated" => "\x92\xcd\x01".b,                                # cd needs 2 bytes, 1 present
  "map inner value truncated" => "\x81\xa1k\x93\x01\x02".b,                   # map1 k="k", value array3 with 2
  "invalid 0xc1 inside" => "\x93\x01\xc1\x02".b,
}
patterns.each do |name, bytes|
  r = drive_array_prefix(bytes)
  puts "#{name}: #{r.inspect}"
end

puts "\n== C. after-error independence on SAME unpacker (good doc appended) =="
# bad prefix whose failure leaves buffer empty; append a good independent doc
bad = "\x93\x01\x92\x01".b  # truncated inner; buffer exhausted at EOF
u = MessagePack::Unpacker.new; u.feed(bad)
n = u.read_array_header
delivered = []
begin
  n.times { delivered << u.read }
rescue => e
  puts "bad loop raised #{e.class}: #{e.message}; delivered=#{delivered.inspect}"
end
puts "remaining before append=#{u.buffer.size}"
u.feed(MessagePack.pack({"ledger" => [1,2,3]}))
begin
  good = u.read
  puts "same-unpacker next read after append: #{good.inspect} (class #{good.class})"
rescue => e
  puts "same-unpacker next read raised #{e.class}: #{e.message}"
end
# fresh unpacker
puts "fresh unpacker good doc: #{MessagePack.unpack(MessagePack.pack({'ledger'=>[1,2,3]})).inspect}"
# reset then read appended? (reset clears buffer, so append AFTER reset)
u2 = MessagePack::Unpacker.new; u2.feed(bad)
begin; u2.read_array_header; 3.times { u2.read }; rescue => e; puts "u2 bad: #{e.class}"; end
u2.reset
u2.feed(MessagePack.pack([10,20]))
puts "after reset+feed: #{u2.read.inspect}"

puts "\n== D. repeated error determinism (no feed) =="
u3 = MessagePack::Unpacker.new; u3.feed("\x93\x01\x92\x01".b)
u3.read_array_header
3.times do |i|
  begin; u3.read; puts "read#{i} returned unexpectedly"; rescue => e; puts "read#{i} #{e.class}"; end
end
