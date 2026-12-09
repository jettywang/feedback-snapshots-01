# frozen_string_literal: true
# Independent acceptance harness for SS-261208-B08
# (Ruby MessagePack text-key encoding failure and symbolization lifecycle).
#
# Run with the frozen environment:
#   bash .feedback/ruby-env.sh task_verification/acceptance.rb
#
# It checks, for BOTH the record-wise entry (MessagePack.unpack / Unpacker#read)
# and the streaming entry (Unpacker#each / feed_each), across whole-buffer and
# chunked feeds and the key_cache/freeze options:
#   * valid normal non-ASCII text keys keep their Symbol semantics/encoding;
#   * raw binary (bin) keys keep their ASCII-8BIT bytes (symbolized as binary
#     symbols under symbolize_keys, Strings otherwise);
#   * malformed UTF-8 text keys raise one stable EncodingError; the failed map
#     is never delivered and the already-delivered prefix stays readable;
#   * after a short alternating loop the reachable-object counts return to
#     baseline (GC) and the process peak RSS extra is reported (the <12 MiB
#     budget is measured by measure_rss.py against an idle baseline child).

require 'msgpack'
require 'objspace'
require 'json'
require 'fiddle'

$failures = []
def check(name, condition, detail = nil)
  if condition
    puts "PASS  #{name}"
  else
    $failures << name
    puts "FAIL  #{name}#{detail ? " -- #{detail}" : ''}"
  end
end

def rss_mib
  libc = Fiddle.dlopen(nil)
  getrusage = Fiddle::Function.new(libc['getrusage'], [Fiddle::TYPE_INT, Fiddle::TYPE_VOIDP], Fiddle::TYPE_INT)
  buf = +"\0" * 256
  raise 'getrusage failed' unless getrusage.call(0, buf) == 0
  raw = buf[32, 8].unpack1('q')
  raw / (1024.0 * 1024.0) # macOS ru_maxrss is bytes
end

COMMON_KEYS = ['clé', '日本語キー', 'données', 'ångström', 'ключ'].freeze

def valid_record(i)
  h = {}
  COMMON_KEYS.each_with_index { |k, j| h[k] = i * 10 + j }
  h['ascii_key'] = [i, "value_#{i % 16}"]
  h['nested_é'] = { 'inner_日本語' => i }
  h
end

def valid_bytes(i) = MessagePack.pack(valid_record(i % 256))

# Synthetic claimed-UTF-8 text keys that are not valid UTF-8, in several
# wire encodings and byte patterns.
BAD_KEY_BYTES = [
  [0xa2, 0x6b, 0xff].pack('C*'),          # fixstr len2: k + 0xFF
  [0xd9, 0x03, 0x61, 0x80, 0xfe].pack('C*'), # str8 len3
  [0xa3, 0xff, 0xfe, 0xfd].pack('C*'),     # fixstr len3
  [0xda, 0x00, 0x02, 0xff, 0x80].pack('C*') # str16 len2
].freeze

def bad_map_bytes(seed) = [0x81].pack('C*') + BAD_KEY_BYTES[seed % BAD_KEY_BYTES.size] + [0x01].pack('C*')

def alternating_stream(seed, valid_per_batch = 24, prefix_maps = 4)
  parts = Array.new(valid_per_batch) { |i| valid_bytes(seed * 1000 + i) }
  prefix = Array.new(prefix_maps) { |i| MessagePack.pack({ "prefix_#{i}_é" => i, 'ok' => true }) }
  (parts + prefix).join.b + bad_map_bytes(seed)
end

def drain_read(data, chunk = nil, **options)
  unpacker = MessagePack::Unpacker.new(**options)
  delivered = []
  if chunk.nil?
    unpacker.feed(data)
    loop { delivered << unpacker.read }
  else
    off = 0
    while off < data.bytesize
      unpacker.feed(data.byteslice(off, chunk))
      off += chunk
      loop do
        begin
          delivered << unpacker.read
        rescue EOFError
          break
        end
      end
    end
    loop { delivered << unpacker.read }
  end
  [delivered, nil]
rescue => e
  [delivered, e]
end

def drain_each(data, chunk = nil, **options)
  unpacker = MessagePack::Unpacker.new(**options)
  delivered = []
  if chunk.nil?
    unpacker.feed(data)
    unpacker.each { |obj| delivered << obj }
  else
    data.bytes.each_slice(chunk || 1) do |slice|
      unpacker.feed_each(slice.pack('C*')) { |obj| delivered << obj }
    end
  end
  [delivered, nil]
rescue => e
  [delivered, e]
end

# ---------------------------------------------------------------- functional
puts '== functional alignment =='
matrix_failures = 0
[0, 1, 2, 3, 4, 5].each do |seed|
  data = alternating_stream(seed)
  scenarios = [
    ['unpack-read-whole', -> { drain_read(data, symbolize_keys: true) }],
    ['each-whole',        -> { drain_each(data, symbolize_keys: true) }],
    ['read-chunk1',       -> { drain_read(data, 1, symbolize_keys: true) }],
    ['read-chunk7',       -> { drain_read(data, 7, symbolize_keys: true) }],
    ['read-chunk37',      -> { drain_read(data, 37, symbolize_keys: true) }],
    ['each-chunk1',       -> { drain_each(data, 1, symbolize_keys: true) }],
    ['each-chunk5',       -> { drain_each(data, 5, symbolize_keys: true) }],
    ['cache-read',        -> { drain_read(data, 5, symbolize_keys: true, key_cache: true) }],
    ['cache-each',        -> { drain_each(data, symbolize_keys: true, key_cache: true) }],
    ['freeze-each',       -> { drain_each(data, symbolize_keys: true, freeze: true) }],
    ['io-each',           -> {
      require 'stringio'
      u = MessagePack::Unpacker.new(StringIO.new(data), symbolize_keys: true)
      out = []
      begin
        u.each { |o| out << o }
        [out, nil]
      rescue => e
        [out, e]
      end
    }],
  ]
  scenarios.each do |name, block|
    delivered, err = block.call
    prefix_count = 24 + 4
    ok = err.is_a?(EncodingError) &&
         err.message.include?('invalid symbol') &&
         delivered.size == prefix_count &&
         delivered.all? { |o| o.is_a?(Hash) && o.keys.all? { |k| k.is_a?(Symbol) } }
    unless ok
      matrix_failures += 1
      puts "  MATRIX FAIL seed=#{seed} #{name}: err=#{err.class}:#{err.message[0, 70] if err} delivered=#{delivered.size}"
    end
  end
end
check('invalid-text error/prefix alignment across all entries/chunks/options', matrix_failures.zero?,
      "#{matrix_failures} scenario failures")

# Valid non-ASCII key symbol semantics, one-shot and byte-chunked read.
sample = MessagePack.pack({ '日本語' => 1, 'clé' => 2, 'ascii' => 3 })
one = MessagePack.unpack(sample, symbolize_keys: true)
check('valid non-ASCII text keys symbolize with UTF-8 encoding (unpack)',
      one == { :日本語 => 1, :clé => 2, :ascii => 3 } &&
      one.keys.find { |k| k == :日本語 }.encoding == Encoding::UTF_8)
chunked = drain_read(sample, 1, symbolize_keys: true).first
check('valid non-ASCII keys survive byte-chunked #read alignment',
      chunked.size == 1 && chunked.first == one &&
      chunked.first.keys.map { |k| k.encoding.name }.uniq.sort == %w[US-ASCII UTF-8].sort)

# Binary key classification (upstream symbolize semantics preserved).
bin_data = [0x82, 0xc4, 0x02, 0x80, 0xff, 0x01, 0xa1, 0x63, 0x02].pack('C*')
bin_sym = MessagePack.unpack(bin_data, symbolize_keys: true)
check('binary keys keep raw bytes as ASCII-8BIT symbols under symbolize_keys',
      bin_sym.keys.first.is_a?(Symbol) &&
      bin_sym.keys.first.encoding == Encoding::ASCII_8BIT &&
      bin_sym.keys.first.to_s.bytes == [0x80, 0xff] && bin_sym[:c] == 2,
      bin_sym.inspect)
bin_str = MessagePack.unpack(bin_data)
check('binary keys stay ASCII-8BIT Strings without symbolize_keys',
      bin_str.keys.first.is_a?(String) && bin_str.keys.first.encoding == Encoding::ASCII_8BIT,
      bin_str.inspect)
ascii_bin = [0x81, 0xc4, 0x05].pack('C*') + 'hello' + [0x01].pack('C*')
check('ASCII-only binary keys still round-trip to ordinary symbols',
      MessagePack.unpack(ascii_bin, symbolize_keys: true) == { :hello => 1 })

# Chunked #read must reassemble containers (the EOF-stack alignment regression).
map_bytes = [0x82, 0xa1, 0x61, 0x01, 0xa1, 0x62, 0x02].pack('C*')
u = MessagePack::Unpacker.new(symbolize_keys: true)
u.feed(map_bytes.byteslice(0, 3))
e1 = begin; u.read; nil; rescue EOFError; :eof; end
u.feed(map_bytes.byteslice(3, 3))
e2 = begin; u.read; nil; rescue EOFError; :eof; end
last = (u.feed(map_bytes.byteslice(6, 1)); u.read)
check('chunked #read keeps the open map across EOF and returns it whole',
      e1 == :eof && e2 == :eof && last == { :a => 1, :b => 2 }, "e1=#{e1} e2=#{e2} last=#{last.inspect}")

# A failed map is never delivered and the prefix objects stay readable.
stream = alternating_stream(0)
got = []
u = MessagePack::Unpacker.new(symbolize_keys: true)
raised = nil
begin
  u.feed(stream)
  u.each { |o| got << o }
rescue EncodingError => e
  raised = e
end
check('failed map is not delivered; prefix remains readable',
      raised.is_a?(EncodingError) && got.size == 28 &&
      got.first.is_a?(Hash) && got.last.keys.all? { |k| k.is_a?(Symbol) },
      "raised=#{raised.class if raised} got=#{got.size}")

# ------------------------------------------------------------- memory cycle
puts '== short alternating lifecycle loop =='
def reachable_counts
  3.times { GC.start }
  {
    symbol: ObjectSpace.each_object(Symbol).count,
    string: ObjectSpace.each_object(String).count,
    hash: ObjectSpace.each_object(Hash).count,
    array: ObjectSpace.each_object(Array).count,
    live_slots: GC.stat[:heap_live_slots],
  }
end

# Warm up the fixed common-key tables so baseline is post-warmup.
3.times { |c| drain_each(alternating_stream(c, 8, 2), symbolize_keys: true) rescue nil }
GC.start; GC.start
base = reachable_counts
rss_base = rss_mib

CYCLES = Integer(ENV['CYCLES'] || 40)
delivered_valid = 0
CYCLES.times do |c|
  # alternate healthy non-ASCII batches and synthetic encoding exceptions,
  # driving both entries and both whole/chunked styles.
  if c.even?
    data = Array.new(24) { |i| valid_bytes(c * 24 + i) }.join.b
    out, err = drain_each(data, symbolize_keys: true)
    delivered_valid += out.size unless err
    chunk = (c % 2 == 0 ? nil : 13)
    out2, err2 = drain_read(data, chunk, symbolize_keys: true)
    delivered_valid += out2.size unless err2
  else
    data = alternating_stream(c, 24, 4)
    out, err = drain_each(data, (c % 3 == 0 ? 1 : nil), symbolize_keys: true)
    raise "unexpected error in bad cycle #{c}: #{err.class}" unless err.is_a?(EncodingError)
    delivered_valid += out.size
    out2, err2 = drain_read(data, 7, symbolize_keys: true)
    raise "unexpected chunked error in bad cycle #{c}: #{err2.class}" unless err2.is_a?(EncodingError)
    delivered_valid += out2.size
  end
end
GC.start; GC.start; GC.start
after = reachable_counts
rss_peak = rss_mib

delta = {
  delta_symbol: after[:symbol] - base[:symbol],
  delta_string: after[:string] - base[:string],
  delta_hash: after[:hash] - base[:hash],
  delta_array: after[:array] - base[:array],
  delta_live_slots: after[:live_slots] - base[:live_slots],
}
puts JSON.generate({
  cycles: CYCLES,
  delivered_valid_records: delivered_valid,
  baseline: base,
  after: after,
  deltas: delta,
  rss_peak_mib: rss_peak.round(2),
  rss_measured_from_mib: rss_base.round(2),
  ruby: RUBY_VERSION,
  msgpack: MessagePack::VERSION,
  bundle: $LOADED_FEATURES.grep(/msgpack\/msgpack\.bundle/).first,
})

object_baseline_ok = delta[:delta_symbol] <= 8 &&
                      delta[:delta_string] <= 256 &&
                      delta[:delta_hash] <= 256 &&
                      delta[:delta_array] <= 256 &&
                      delta[:delta_live_slots] <= 8192
check('reachable object counts return to baseline after the short loop', object_baseline_ok,
      delta.inspect)

puts '== summary =='
if $failures.empty?
  puts 'ACCEPTANCE PASS'
  exit 0
else
  puts "ACCEPTANCE FAIL: #{$failures.size} failing check(s): #{$failures.inspect}"
  exit 1
end
