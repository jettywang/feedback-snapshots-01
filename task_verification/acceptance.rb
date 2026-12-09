# frozen_string_literal: true
# FB-20261209-SS-B30 acceptance probe.
#
# Contract (from the task prompt):
#  1. Complete containers delivered through read_array_header/read_map_header
#     item-by-item have the same element count and boundaries as whole read.
#  2. An incomplete inner member is never reported as a completed container;
#     the caller observes the number of members actually delivered, the true
#     remaining consumption position and a clear error.
#  3. Parsing independent documents after a bad one is unaffected.
#  4. Streaming resume after feeding the missing tail keeps exact boundaries.
#
# Run: bash .feedback/ruby-env.sh task_verification/acceptance.rb
require 'msgpack'

$failures = []
$checks = 0

def check(label, condition, detail = nil)
  $checks += 1
  if condition
    puts "PASS  #{label}"
  else
    $failures << [label, detail]
    puts "FAIL  #{label}#{detail ? " -- #{detail}" : ''}"
  end
end

def pack_hex(hex)
  hex.gsub(/\s+/, '').scan(/../).map { |b| b.to_i(16) }.pack('C*')
end

# Read one member, transparently feeding the single remaining suffix once if
# the parser reports truncation. Models a streaming consumer whose missing
# bytes arrive later. Each u.read is retried as its own call so an already
# delivered map key is never re-read.
def read_resumable(u, tail_holder)
  loop do
    return u.read
  rescue EOFError
    raise if tail_holder[0].nil? || tail_holder[0].empty?
    u.feed(tail_holder[0])
    tail_holder[0] = +''
  end
end

# Drive the canonical consumer pattern: read container header (size first),
# then read exactly that many members one by one. Returns an observation
# hash with delivered members, progress and the terminal error.
def drive_header_consumer(bytes, header_kind: :array, bytewise_feed: false)
  u = MessagePack::Unpacker.new
  if bytewise_feed
    bytes.each_byte { |b| u.feed([b].pack('C')) }
  else
    u.feed(bytes)
  end

  obs = { header_size: nil, delivered: [], error: nil, error_class: nil,
          failed_index: nil, remaining_after_error: nil, finished: false }
  begin
    obs[:header_size] = header_kind == :array ? u.read_array_header : u.read_map_header
    if header_kind == :map
      obs[:header_size].times do
        k = u.read
        obs[:delivered] << [k, u.read]
      end
    else
      obs[:header_size].times { obs[:delivered] << u.read }
    end
    obs[:finished] = true
    obs[:residual_after_complete] = u.buffer.size
  rescue => e
    obs[:error] = e.message
    obs[:error_class] = e.class
    obs[:remaining_after_error] = u.buffer.size rescue nil
  end
  obs[:unpacker] = u
  obs
end

# ---------------------------------------------------------------------------
# Group 1: complete containers -- itemized header delivery == whole read
# ---------------------------------------------------------------------------
puts '== Group 1: complete container equivalence =='

containers = {
  'empty array'        => [],
  'fixarray scalars'   => [1, 2, 3],
  'array16'            => (1..20).to_a,
  'array32'            => (1..70_000).to_a,
  'nested arrays/maps' => [[1, 2, 3], { 'a' => [true, false, nil, 'x'], 'b' => { 'c' => [1.5, -7] } }, 'ledger'],
  'ledger batch'       => [
    { 'id' => 1, 'fields' => [10, 20] },
    { 'id' => 2, 'fields' => [] },
    { 'id' => 3, 'fields' => [99, { 'k' => 'v' }] }
  ],
}

containers.each do |name, obj|
  data = MessagePack.pack(obj)
  whole = MessagePack.unpack(data)

  a = drive_header_consumer(data, header_kind: :array)
  check("#{name}: array header count matches", a[:header_size] == obj.size,
        "header=#{a[:header_size]} size=#{obj.size}")
  check("#{name}: array itemized values equal whole read", a[:delivered] == whole,
        "got=#{a[:delivered].inspect[0, 120]} want=#{whole.inspect[0, 120]}")
  check("#{name}: array boundary consumed exactly", a[:finished] && a[:residual_after_complete] == 0,
        "residual=#{a[:residual_after_complete]} err=#{a[:error_class]}")

  mobj = { 'accounts' => obj, 'meta' => { 'ok' => [1, 2] }, 'empty' => {} }
  mdata = MessagePack.pack(mobj)
  mwhole = MessagePack.unpack(mdata)
  m = drive_header_consumer(mdata, header_kind: :map)
  mgot = Hash[m[:delivered]]
  check("#{name}: map header count matches", m[:header_size] == mobj.size,
        "header=#{m[:header_size]} size=#{mobj.size}")
  check("#{name}: map itemized key/values equal whole read", mgot == mwhole,
        "got=#{mgot.inspect[0, 120]}")
  check("#{name}: map boundary consumed exactly", m[:finished] && m[:residual_after_complete] == 0,
        "residual=#{m[:residual_after_complete]} err=#{m[:error_class]}")
end

# Header width variants explicitly (fix / 16 / 32) with boundary checks.
[0x9f, 0xdc, 0xdd].each do |tag|
  if tag == 0x9f
    payload = Array.new(15) { |i| i }
    bytes = [tag].pack('C') + payload.map { |v| [v].pack('C') }.join
  elsif tag == 0xdc
    payload = (1..300).to_a
    bytes = [tag].pack('C') + [payload.size].pack('n') + payload.map { |v| MessagePack.pack(v) }.join
  else
    payload = (1..70_000).to_a
    bytes = [tag].pack('C') + [payload.size].pack('N') + payload.map { |v| MessagePack.pack(v) }.join
  end
  obs = drive_header_consumer(bytes, header_kind: :array)
  check("array header tag 0x#{tag.to_s(16)} count+values+boundary",
        obs[:finished] && obs[:header_size] == payload.size && obs[:delivered] == payload &&
          obs[:residual_after_complete] == 0,
        obs[:error_class] ? "#{obs[:error_class]} #{obs[:error]}" : "n=#{obs[:header_size]} residual=#{obs[:residual_after_complete]}")
end

# Concatenated independent documents after an itemized complete container.
batch = containers['ledger batch']
stream = MessagePack.pack(batch) + MessagePack.pack({ 'next' => true }) + MessagePack.pack([9])
u = MessagePack::Unpacker.new
u.feed(stream)
n = u.read_array_header
items = n.times.map { u.read }
doc1 = u.read
doc2 = u.read
check('concatenated: batch items intact', items == batch)
check('concatenated: following independent docs decode', doc1 == { 'next' => true } && doc2 == [9])
check('concatenated: exact end boundary', u.buffer.size == 0, "remaining=#{u.buffer.size}")

# Feeding each byte as a separate feed call must reach the same terminal boundary.
obs_byte = drive_header_consumer(MessagePack.pack(containers['nested arrays/maps']), bytewise_feed: true)
check('bytewise feed: same itemized result and boundary',
      obs_byte[:finished] && obs_byte[:delivered] == containers['nested arrays/maps'] &&
        obs_byte[:residual_after_complete] == 0,
      obs_byte[:error_class] ? "#{obs_byte[:error_class]}" : nil)

# ---------------------------------------------------------------------------
# Group 2: truncated / malformed inner members -> clear terminal error
# ---------------------------------------------------------------------------
puts '== Group 2: bad inner members raise clear errors =='

bad_cases = {
  'outer header truncated (no bytes)'        => [''.b, :array_header_eof, :array],
  'outer array header byte only'             => [pack_hex('93'), :item_eof, :array],
  'outer header + one scalar, rest missing'  => [pack_hex('93 01'), :item_eof, :array],
  'inner array header + one of two'          => [pack_hex('93 01 92 01'), :item_eof, :array],
  'inner array declares 3, two present'      => [pack_hex('92 93 01 02'), :item_eof, :array],
  'inner fixstr declares 5, three present'   => [pack_hex('92 A5 61 62 63'), :item_eof, :array],
  'inner str16 length half present'          => [pack_hex('92 DA 00'), :item_eof, :array],
  'uint16 body cut'                          => [pack_hex('92 CD 01'), :item_eof, :array],
  'uint32 body cut'                          => [pack_hex('92 CE 00 00'), :item_eof, :array],
  'map key/value truncated inside value'     => [pack_hex('81 A1 6B 93 01 02'), :map_value_eof, :map],
  'invalid byte 0xc1 inside array'           => [pack_hex('93 01 C1 02'), :invalid, :array],
  '0xc1 at header position'                  => [pack_hex('C1 01'), :header_invalid, :array],
  'array header where map header expected'  => [pack_hex('81'), :wrong_header_type, :array],
}

bad_cases.each do |name, (bytes, kind, hkind)|
  obs = drive_header_consumer(bytes, header_kind: hkind)
  case kind
  when :invalid
    check("#{name}: MalformedFormatError", obs[:error_class] == MessagePack::MalformedFormatError,
          "got #{obs[:error_class]} #{obs[:error]}")
  when :header_invalid
    # The header reader reports the undefined 0xc1 as an unexpected type and
    # keeps the byte bookmarked; the following #read then reports malformed.
    check("#{name}: header raises UnpackError family",
          obs[:error_class] && obs[:error_class] <= MessagePack::UnpackError,
          "got #{obs[:error_class]} #{obs[:error]}")
    follow_up = begin
      obs[:unpacker].read
      nil
    rescue => e
      e
    end
    check("#{name}: bookmarked byte makes next read raise MalformedFormatError",
          follow_up.is_a?(MessagePack::MalformedFormatError), "got #{follow_up.class}")
  when :wrong_header_type
    hobs = begin
      uu = MessagePack::Unpacker.new; uu.feed(bytes); uu.read_array_header; nil
    rescue => e
      e
    end
    check("#{name}: clear UnexpectedTypeError", hobs.is_a?(MessagePack::UnexpectedTypeError),
          "got #{hobs.class}")
  when :array_header_eof
    check("#{name}: EOFError at header", obs[:header_size].nil? && obs[:error_class] == EOFError,
          "got #{obs[:error_class]}")
  else
    check("#{name}: EOFError at incomplete member", obs[:error_class] == EOFError,
          "got #{obs[:error_class]} #{obs[:error]}")
    check("#{name}: not marked finished", obs[:finished] == false)
    check("#{name}: delivered count never exceeds declared header",
          obs[:header_size].nil? || obs[:delivered].size <= obs[:header_size],
          "delivered=#{obs[:delivered].size} header=#{obs[:header_size]}")
    check("#{name}: reported remaining position is a non-negative integer",
          obs[:remaining_after_error].is_a?(Integer) && obs[:remaining_after_error] >= 0,
          "remaining=#{obs[:remaining_after_error].inspect}")
  end
end

# Exact narrative shape: outer batch of 3 ledger members; member 1 is an inner
# array cut in half. The consumer stops at the bad member with the fully
# delivered prefix and never records the batch as complete.
narrative = pack_hex('93 01 92 01')
obs = drive_header_consumer(narrative)
check('narrative: header declares 3 ledger members', obs[:header_size] == 3)
check('narrative: exactly the complete prefix member was delivered', obs[:delivered] == [1],
      obs[:delivered].inspect)
check('narrative: failure is explicit EOFError', obs[:error_class] == EOFError)
check('narrative: batch is NOT recorded as fully read', obs[:finished] == false)
check('narrative: true remaining position reported', obs[:remaining_after_error] == 0,
      obs[:remaining_after_error].inspect)

# Repeated reads after the error without new bytes stay at the same terminal
# state (deterministic unique terminal state, no forged object).
u = MessagePack::Unpacker.new
u.feed(pack_hex('93 01 92 01'))
u.read_array_header
u.read # first member 1
repeat_results = 3.times.map do
  begin
    u.read; :returned
  rescue EOFError
    :eof
  rescue => e
    e.class
  end
end
check('post-error repeated reads deterministically raise EOF', repeat_results == [:eof, :eof, :eof],
      repeat_results.inspect)

# ---------------------------------------------------------------------------
# Group 3: independent documents after a bad object are unaffected
# ---------------------------------------------------------------------------
puts '== Group 3: independent documents after corruption =='

good_docs = [
  { 'ledger' => [1, 2, 3] },
  [10, 20, 30],
  'next-account',
  42,
]
good_bytes = good_docs.map { |d| MessagePack.pack(d) }.join

check('fresh MessagePack.unpack after bad cases works',
      MessagePack.unpack(MessagePack.pack(good_docs[0])) == good_docs[0])

u_new = MessagePack::Unpacker.new
u_new.feed(good_bytes)
after_fresh = good_docs.map { u_new.read }
check('new Unpacker reads all independent docs', after_fresh == good_docs, after_fresh.inspect)

u_reset = MessagePack::Unpacker.new
u_reset.feed(pack_hex('93 01 92 01'))
begin
  u_reset.read_array_header
  3.times { u_reset.read }
rescue EOFError
  nil
end
u_reset.reset
u_reset.feed(MessagePack.pack(good_docs[0]))
check('reset after truncation yields a clean independent document',
      u_reset.read == good_docs[0])
check('reset clears consumption position', u_reset.buffer.size == 0)

bad_then_good = pack_hex('C1') + MessagePack.pack('ok')
u_bad = MessagePack::Unpacker.new
u_bad.feed(bad_then_good)
begin
  u_bad.read_array_header
  check('0xc1 header raises', false)
rescue MessagePack::UnpackError => e
  check('0xc1 header raises UnpackError family', e.is_a?(MessagePack::UnpackError), e.class)
end
begin
  u_bad.read
  check('0xc1 retained byte then read raises MalformedFormatError', false)
rescue MessagePack::MalformedFormatError
  check('0xc1 retained byte then read raises MalformedFormatError', true)
end
u_again = MessagePack::Unpacker.new
u_again.feed(MessagePack.pack('ok'))
check('independent unpacker after invalid-byte case decodes', u_again.read == 'ok')

# ---------------------------------------------------------------------------
# Group 4: streaming resume -- missing tail arrives later, exact boundaries
# ---------------------------------------------------------------------------
puts '== Group 4: resume after feeding the missing tail =='

resume_objects = [
  [[1, 2, 3], 99],
  [['abc', 'def'], 99],
  [{ 'k' => [1, 2, 3] }, 'end'],
  [1, { 'a' => [10, 20], 'b' => 'x' }, [3]],
  { 'a' => [1, 2], 'b' => { 'c' => 'deep' } },
]

resume_objects.each do |obj|
  data = MessagePack.pack(obj)
  header_kind = obj.is_a?(Hash) ? :map : :array
  cuts = [1, 2, 3, 4, 5, data.bytesize / 2, data.bytesize - 1].uniq.select { |c| c > 0 && c < data.bytesize }
  cuts.each do |cut|
    prefix = data.byteslice(0, cut)
    tail_holder = [data.byteslice(cut, data.bytesize - cut)]
    u = MessagePack::Unpacker.new
    u.feed(prefix)

    begin
      n = header_kind == :array ? u.read_array_header : u.read_map_header
    rescue EOFError
      # The container header itself was split across the cut: deliver the
      # suffix and retry the header with its cached head byte/bookmark.
      u.feed(tail_holder[0])
      tail_holder[0] = +''
      n = header_kind == :array ? u.read_array_header : u.read_map_header
      if header_kind == :array
        items = n.times.map { read_resumable(u, tail_holder) }
      else
        items = {}
        n.times { items[read_resumable(u, tail_holder)] = read_resumable(u, tail_holder) }
      end
      check("resume cut=#{cut} #{obj.class} header-split: exact object", items == obj,
            "got=#{items.inspect[0, 100]} want=#{obj.inspect[0, 100]}")
      check("resume cut=#{cut} header-split: boundary exact", u.buffer.size == 0,
            "remaining=#{u.buffer.size}")
      next
    end

    if header_kind == :array
      items = n.times.map { read_resumable(u, tail_holder) }
    else
      items = {}
      n.times { items[read_resumable(u, tail_holder)] = read_resumable(u, tail_holder) }
    end
    label = "resume cut=#{cut} #{obj.inspect[0, 24]}"
    check("#{label}: exact object after resume", items == obj,
          "got=#{items.inspect[0, 120]} want=#{obj.inspect[0, 120]}")
    check("#{label}: buffer fully consumed at boundary", u.buffer.size == 0,
          "remaining=#{u.buffer.size}")
  end
end

puts
if $failures.empty?
  puts "ACCEPTANCE PASS: #{$checks} checks, 0 failures"
  exit 0
else
  puts "ACCEPTANCE FAIL: #{$failures.size} failures / #{$checks} checks"
  $failures.each { |label, detail| puts "  - #{label}#{detail ? " (#{detail})" : ''}" }
  exit 1
end
