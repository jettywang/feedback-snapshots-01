# frozen_string_literal: true

# Dynamic verification for the recursive-extension boundary fix.
#
# The application registers a recursive MessagePack extension whose unpacker
# reads the inner MessagePack from the SAME streaming Unpacker. This script
# builds small samples at several nesting depths and input segmentations, runs
# them through the one-shot and streaming entry points, and records:
#   * the number of extension callbacks,
#   * the actual consumed byte range (fed bytes - still-readable buffer),
#   * the raised exception (if any) and whether the following outer message
#     stays intact and recoverable.
#
# Run:  bash .feedback/ruby-env.sh task_verification/boundary_samples.rb
# Writes task_verification/results.json and exits non-zero on invariant failure.

require "json"
require "time"
require "msgpack"

ROOT = File.expand_path("..", __dir__)
OUT_JSON = File.join(__dir__, "results.json")
TYPE = 0x40

# A recursive extension envelope: the wire payload is exactly one inner
# MessagePack value (the application's "inner MessagePack").
class Box
  attr_reader :value

  def initialize(value)
    @value = value
  end

  def ==(other)
    other.is_a?(Box) && @value == other.value
  end
end

# Two-value recursive extension matching the README Point pattern: one callback
# performs several #read calls and consumes the whole payload.
Point = Struct.new(:x, :y)

class CallbackRecorder
  attr_accessor :calls
  attr_reader :events

  def initialize
    @calls = 0
    @events = []
  end

  def wrap_proc(&block)
    rec = self
    ->(unpacker) do
      rec.calls += 1
      before = unpacker.buffer.size
      result = block.call(unpacker)
      after = unpacker.buffer.size
      rec.events << { before_readable: before, after_readable: after, consumed_by_callback: before - after }
      result
    end
  end
end

def build_box_factory(recorder)
  factory = MessagePack::Factory.new
  factory.register_type(
    TYPE,
    Box,
    packer: ->(box, packer) { packer.write(box.value) },
    unpacker: recorder.wrap_proc { |u| Box.new(u.read) },
    recursive: true,
  )
  factory
end

def build_point_factory(recorder)
  factory = MessagePack::Factory.new
  factory.register_type(
    0x41,
    Point,
    packer: ->(point, packer) { packer.write(point.x); packer.write(point.y) },
    unpacker: recorder.wrap_proc { |u| Point.new(u.read, u.read) },
    recursive: true,
  )
  factory
end

def factory_for(sample, recorder)
  if sample[:builder] == :point
    build_point_factory(recorder)
  else
    build_box_factory(recorder)
  end
end

# Minimal MessagePack wire builders for hand-crafted samples.
def ext_frame(type, payload)
  t = [type].pack("c")
  case payload.bytesize
  when 1 then "\xd4".b + t + payload
  when 2 then "\xd5".b + t + payload
  when 4 then "\xd6".b + t + payload
  when 8 then "\xd7".b + t + payload
  when 16 then "\xd8".b + t + payload
  when 0..0 then "\xc7".b + [0].pack("C") + t + payload
  when 0...0xff then "\xc7".b + [payload.bytesize].pack("C") + t + payload
  when 0...0xffff then "\xc8".b + [payload.bytesize].pack("n") + t + payload
  else "\xc9".b + [payload.bytesize].pack("N") + t + payload
  end
end

def wrap_layers(seed, depth, type: TYPE)
  payload = seed
  depth.times { payload = ext_frame(type, payload) }
  payload
end

def slice_chunks(data, scheme, cut_points = [])
  case scheme
  when "whole" then [data]
  when "byte" then data.bytes.map { |b| b.chr.force_encoding(Encoding::ASCII_8BIT) }
  when "fixed3" then data.bytes.each_slice(3).map { |a| a.pack("C*") }
  when "fixed7" then data.bytes.each_slice(7).map { |a| a.pack("C*") }
  when "header_cuts"
    points = (cut_points + [data.bytesize]).uniq.sort
    start = 0
    points.map do |p|
      chunk = data[start...p]
      start = p
      chunk
    end.reject(&:empty?)
  else raise ArgumentError, "unknown scheme #{scheme}"
  end
end

def range_of(unpacker, total)
  remaining = unpacker.buffer.size
  { consumed: total - remaining, remaining: remaining }
end

def describe_error(error)
  { class: error.class.name, message: error.message }
end

# Driver 1: one-shot String entry (Factory#load / MessagePack.unpack path:
# feed_reference + full_unpack).
def run_one_shot(factory, data, recorder)
  calls_before = recorder.calls
  unpacker = factory.unpacker
  unpacker.feed(data)
  result = {}
  begin
    value = unpacker.full_unpack
    result[:outcome] = "ok"
    result[:value] = inspect_value(value)
  rescue StandardError => e
    result[:outcome] = "error"
    result[:error] = describe_error(e)
  end
  result[:range_after_settle] = range_of(unpacker, data.bytesize)
  result[:callback_calls] = recorder.calls - calls_before
  result
end

# Driver 2: streaming Unpacker#read on the fully fed buffer, then one extra
# read to prove the next outer message is still there.
def run_stream_read(factory, data, recorder)
  calls_before = recorder.calls
  unpacker = factory.unpacker
  unpacker.feed(data)
  first = {}
  begin
    first[:outcome] = "ok"
    first[:value] = inspect_value(unpacker.read)
  rescue StandardError => e
    first[:outcome] = "error"
    first[:error] = describe_error(e)
  end
  first[:range] = range_of(unpacker, data.bytesize)

  second = {}
  begin
    second[:outcome] = "ok"
    second[:value] = inspect_value(unpacker.read)
  rescue StandardError => e
    second[:outcome] = "error"
    second[:error] = describe_error(e)
  end
  second[:range] = range_of(unpacker, data.bytesize)

  {
    entry: "stream_read",
    first: first,
    recovery_read: second,
    callback_calls: recorder.calls - calls_before,
    callback_events: recorder.events.last(recorder.calls - calls_before),
  }
end

# Driver 3: streaming Unpacker#each over the fed buffer.
def run_stream_each(factory, data, recorder)
  calls_before = recorder.calls
  unpacker = factory.unpacker
  unpacker.feed(data)
  yielded = []
  error = nil
  begin
    unpacker.each { |value| yielded << inspect_value(value) }
  rescue StandardError => e
    error = describe_error(e)
  end
  {
    entry: "stream_each",
    yielded: yielded,
    error: error,
    range_after_settle: range_of(unpacker, data.bytesize),
    callback_calls: recorder.calls - calls_before,
  }
end

# Driver 4: chunked String feeds (all segments delivered before parsing),
# using the streaming read driver.
def run_segmented_read(factory, data, scheme, cut_points, recorder)
  calls_before = recorder.calls
  unpacker = factory.unpacker
  chunks = slice_chunks(data, scheme, cut_points)
  chunks.each { |chunk| unpacker.feed(chunk) }
  first = {}
  begin
    first[:outcome] = "ok"
    first[:value] = inspect_value(unpacker.read)
  rescue StandardError => e
    first[:outcome] = "error"
    first[:error] = describe_error(e)
  end
  first[:range] = range_of(unpacker, data.bytesize)
  recovery = {}
  begin
    recovery[:outcome] = "ok"
    recovery[:value] = inspect_value(unpacker.read)
  rescue StandardError => e
    recovery[:outcome] = "error"
    recovery[:error] = describe_error(e)
  end
  recovery[:range] = range_of(unpacker, data.bytesize)
  {
    entry: "segmented_read(#{scheme},#{chunks.size} chunks)",
    chunks: chunks.size,
    first: first,
    recovery_read: recovery,
    callback_calls: recorder.calls - calls_before,
  }
end

# Driver 5: genuine on-demand streaming through a duck-typed IO whose
# readpartial serves the byte stream in small segments.
class ChunkedIO
  def initialize(data, chunk_size)
    @data = data
    @chunk_size = chunk_size
    @pos = 0
    @pulled = 0
  end

  attr_reader :pos, :pulled

  def readpartial(maxlen, out = nil)
    return nil if @pos >= @data.bytesize

    n = [maxlen, @chunk_size, @data.bytesize - @pos].min
    chunk = @data[@pos, n].b
    @pos += n
    @pulled += n
    if out
      out.replace(chunk)
      out
    else
      chunk
    end
  end
end

def run_chunked_io(factory, data, chunk_size, recorder)
  calls_before = recorder.calls
  io = ChunkedIO.new(data, chunk_size)
  unpacker = factory.unpacker(io)
  first = {}
  begin
    first[:outcome] = "ok"
    first[:value] = inspect_value(unpacker.read)
  rescue StandardError => e
    first[:outcome] = "error"
    first[:error] = describe_error(e)
  end
  recovery = {}
  begin
    recovery[:outcome] = "ok"
    recovery[:value] = inspect_value(unpacker.read)
  rescue StandardError => e
    recovery[:outcome] = "error"
    recovery[:error] = describe_error(e)
  end
  {
    entry: "chunked_io(#{chunk_size}B)",
    first: first,
    recovery_read: recovery,
    io_pulled: io.pulled,
    buffer_remaining: unpacker.buffer.size,
    callback_calls: recorder.calls - calls_before,
  }
end

def inspect_value(value)
  case value
  when Box then { "Box" => inspect_value(value.value) }
  when Point then { "Point" => [value.x, value.y] }
  when Set then { "Set" => value.map { |v| inspect_value(v) } }
  when Array then value.map { |v| inspect_value(v) }
  when Hash then value.to_h.transform_keys { |k| inspect_value(k) }.transform_values { |v| inspect_value(v) }
  when String then value.encoding == Encoding::ASCII_8BIT && value.match?(/[^\x20-\x7e]/) ? value.unpack1("H*") : value
  else value
  end
rescue StandardError
  value.class.name
end

# ---------------------------------------------------------------------------
# Sample catalog
# ---------------------------------------------------------------------------

TAIL_INT = [0x2a].pack("C")            # outer message #2: fixint 42
TAIL_STRING = MessagePack.pack("Z")    # outer message #2: fixstr "Z" (a1 5a)
TAIL_MAP = MessagePack.pack({ "ok" => true }) # outer message #2: map1

def healthy_catalog
  samples = []

  h1_msg = build_box_factory(CallbackRecorder.new).dump(Box.new([1, 2, 3]))
  h1_stream = h1_msg + TAIL_INT
  samples << {
    id: "H1-depth1-array+int-tail", depth: 1, kind: :healthy,
    data: h1_stream, one_shot_data: h1_msg, cut_points: [3, 7],
    expect_first: { "Box" => [1, 2, 3] }, expect_recovery: 42, callbacks: 1,
  }

  h2_msg = build_box_factory(CallbackRecorder.new).dump(Box.new(Box.new([7, 8])))
  h2_stream = h2_msg + TAIL_MAP
  samples << {
    id: "H2-depth2-nested+map-tail", depth: 2, kind: :healthy,
    data: h2_stream, one_shot_data: h2_msg, cut_points: [3, 10],
    expect_first: { "Box" => { "Box" => [7, 8] } },
    expect_recovery: { "ok" => true }, callbacks: 2,
  }

  h3_msg = build_box_factory(CallbackRecorder.new).dump(Box.new(Box.new(Box.new("deep"))))
  h3_stream = h3_msg + MessagePack.pack([9, 9])
  samples << {
    id: "H3-depth3-string+array-tail", depth: 3, kind: :healthy,
    data: h3_stream, one_shot_data: h3_msg, cut_points: [3, 8, 13],
    expect_first: { "Box" => { "Box" => { "Box" => "deep" } } },
    expect_recovery: [9, 9], callbacks: 3,
  }

  point_msg = build_point_factory(CallbackRecorder.new).dump(Point.new(12, 34))
  point_stream = point_msg + TAIL_STRING
  samples << {
    id: "H4-point-two-reads+string-tail", depth: 1, kind: :healthy, builder: :point,
    data: point_stream, one_shot_data: point_msg, cut_points: [3],
    expect_first: { "Point" => [12, 34] }, expect_recovery: "Z", callbacks: 1,
  }

  samples
end

def bad_catalog
  samples = []

  # B1: inner fixarray3 declares 3 elements but only 2 are inside the ext
  # payload; the following outer fixint 42 used to be swallowed as element 3.
  b1 = ext_frame(TYPE, [0x93, 0x01, 0x02].pack("C*")) + TAIL_INT
  samples << {
    id: "B1-truncated-array3-spills-int", depth: 1, kind: :bad,
    data: b1, cut_points: [3, 6],
    frame_end: 6, tail_offset: 6,
    expect_error_class: "EOFError", expect_recovery: 42, callbacks: 1,
  }

  # B2: same shape but the adjacent outer object is a fixstr "Z"; it used to
  # become the inner array's last item as well.
  b2 = ext_frame(TYPE, [0x93, 0x01, 0x02].pack("C*")) + TAIL_STRING
  samples << {
    id: "B2-truncated-array3-spills-string", depth: 1, kind: :bad,
    data: b2, cut_points: [3, 6],
    frame_end: 6, tail_offset: 6,
    expect_error_class: "EOFError", expect_recovery: "Z", callbacks: 1,
  }

  # B3: array16 header is cut after its first length byte; the blocked bulk
  # header read must leave the stream exactly at the frame end after cleanup.
  # The 2-byte payload selects fixext2 (d5 <type> <2 payload bytes>).
  b3 = ext_frame(TYPE, [0xdc, 0x00].pack("C*")) + TAIL_INT
  samples << {
    id: "B3-partial-array16-header", depth: 1, kind: :bad,
    data: b3, cut_points: [2, 4],
    frame_end: 4, tail_offset: 4,
    expect_error_class: "EOFError", expect_recovery: 42, callbacks: 1,
  }

  # B4: an invalid byte (0xc1) inside the payload is a malformed format error.
  b4 = ext_frame(TYPE, [0xc1].pack("C")) + TAIL_INT
  samples << {
    id: "B4-invalid-byte-in-payload", depth: 1, kind: :bad,
    data: b4, cut_points: [2, 3],
    frame_end: 3, tail_offset: 3,
    expect_error_class: "MessagePack::MalformedFormatError", expect_recovery: 42, callbacks: 1,
  }

  # B5/B6: the truncation lives at nesting depth 2/3; every level's callback
  # runs once and the outermost frame boundary still protects the tail.
  seed2 = [0x93, 0x01, 0x02].pack("C*")
  b5 = wrap_layers(seed2, 2) + TAIL_INT
  outer_len = ext_frame(TYPE, ext_frame(TYPE, seed2)).bytesize
  samples << {
    id: "B5-depth2-truncated-inner", depth: 2, kind: :bad,
    data: b5, cut_points: [3, 9],
    frame_end: outer_len, tail_offset: outer_len,
    expect_error_class: "EOFError", expect_recovery: 42, callbacks: 2,
  }

  seed3 = [0x93, 0x01].pack("C*")
  b6 = wrap_layers(seed3, 3) + TAIL_INT
  outer_len3 = ext_frame(TYPE, ext_frame(TYPE, ext_frame(TYPE, seed3))).bytesize
  samples << {
    id: "B6-depth3-truncated-inner", depth: 3, kind: :bad,
    data: b6, cut_points: [3, 7, 12],
    frame_end: outer_len3, tail_offset: outer_len3,
    expect_error_class: "EOFError", expect_recovery: 42, callbacks: 3,
  }

  # B7: fixext1 frame header present but its declared payload byte is absent
  # (stream ends); the callback sees EOF and no outer tail exists.
  b7 = [0xd4, TYPE].pack("CC")
  samples << {
    id: "B7-missing-payload-byte", depth: 1, kind: :bad,
    data: b7, cut_points: [2],
    frame_end: 2, tail_offset: 2,
    expect_error_class: "EOFError", expect_recovery: nil, callbacks: 1, no_recovery: true,
  }

  samples
end

# ---------------------------------------------------------------------------
# Execution and assertions
# ---------------------------------------------------------------------------

SCHEMES = %w[whole byte fixed3 fixed7 header_cuts]
failures = []
records = { generated_at: Time.now.utc.iso8601, ruby: RUBY_VERSION, msgpack_version: MessagePack::VERSION, samples: [] }

def check!(condition, message, failures)
  return if condition

  failures << message
  puts "  ASSERT FAIL: #{message}"
end

def summarize_run(run)
  if run.key?(:first)
    f = run[:first]
    r = run[:recovery_read]
    fr = f[:range] || {}
    rr = r[:range] || {}
    "first=#{f[:outcome]}#{f[:error] ? "(#{f[:error][:class]})" : "(#{f[:value].inspect})"} " \
      "consumed=#{fr[:consumed]}/rem=#{fr[:remaining]} " \
      "recovery=#{r[:outcome]}#{r[:error] ? "(#{r[:error][:class]})" : "(#{r[:value].inspect})"} " \
      "rec_consumed=#{rr[:consumed]}/rem=#{rr[:remaining]}"
  elsif run.key?(:yielded)
    "yielded=#{run[:yielded].inspect} error=#{run[:error] ? run[:error][:class] : nil} " \
      "range=#{run[:range_after_settle].inspect}"
  elsif run.key?(:outcome) && run.key?(:range_after_settle)
    "#{run[:outcome]} value=#{run[:value].inspect} error=#{run[:error]&.fetch(:class)} range=#{run[:range_after_settle].inspect}"
  else
    run.inspect
  end
end

puts "== Recursive extension boundary samples =="
puts "msgpack #{MessagePack::VERSION} on #{RUBY_ENGINE} #{RUBY_VERSION} (#{RUBY_PLATFORM})"

(healthy_catalog + bad_catalog).each do |sample|
  puts "\n-- #{sample[:id]}  (#{sample[:data].bytesize} bytes: #{sample[:data].unpack1('H*')})"
  sample_record = { id: sample[:id], depth: sample[:depth], kind: sample[:kind], bytes: sample[:data].bytesize, hex: sample[:data].unpack1("H*"), runs: [] }

  # Fresh factory + recorder per entry driver so callback counts are exact.
  {
    "one_shot" => lambda do |factory, data, rec|
      run_one_shot(factory, data, rec)
    end,
    "stream_read" => ->(factory, data, rec) { run_stream_read(factory, data, rec) },
    "stream_each" => ->(factory, data, rec) { run_stream_each(factory, data, rec) },
  }.each do |name, driver|
    rec = CallbackRecorder.new
    factory = factory_for(sample, rec)
    input = name == "one_shot" ? (sample[:one_shot_data] || sample[:data]) : sample[:data]
    run = driver.call(factory, input, rec)
    run[:driver] = name
    sample_record[:runs] << run
    puts "  [#{name}] callbacks=#{run[:callback_calls]} #{summarize_run(run)}"
  end

  SCHEMES.each do |scheme|
    rec = CallbackRecorder.new
    run = run_segmented_read(factory_for(sample, rec), sample[:data], scheme, sample[:cut_points] || [], rec)
    sample_record[:runs] << run
    puts "  [#{run[:entry]}] callbacks=#{run[:callback_calls]} #{summarize_run(run)}"
  end

  [1, 4, 16].each do |chunk|
    rec = CallbackRecorder.new
    run = run_chunked_io(factory_for(sample, rec), sample[:data], chunk, rec)
    sample_record[:runs] << run
    puts "  [#{run[:entry]}] callbacks=#{run[:callback_calls]} pulled=#{run[:io_pulled]} buf=#{run[:buffer_remaining]} #{summarize_run(run)}"
  end

  records[:samples] << sample_record

  # ---- invariants shared by every segmentation of this sample ----
  segmented = sample_record[:runs].select { |r| r[:entry]&.start_with?("segmented_read") }
  check!(segmented.size == SCHEMES.size, "#{sample[:id]}: expected #{SCHEMES.size} segmented runs", failures)

  if sample[:kind] == :healthy
    segmented.each do |run|
      first = run[:first]
      check!(first[:outcome] == "ok", "#{sample[:id]} #{run[:entry]}: healthy first read failed: #{first[:error]}", failures)
      check!(first[:value] == sample[:expect_first], "#{sample[:id]} #{run[:entry]}: first value #{first[:value].inspect} != #{sample[:expect_first].inspect}", failures)
      check!(run[:recovery_read][:outcome] == "ok", "#{sample[:id]} #{run[:entry]}: recovery failed: #{run[:recovery_read][:error]}", failures)
      check!(run[:recovery_read][:value] == sample[:expect_recovery], "#{sample[:id]} #{run[:entry]}: recovery value #{run[:recovery_read][:value].inspect} != #{sample[:expect_recovery].inspect}", failures)
      check!(run[:callback_calls] == sample[:callbacks], "#{sample[:id]} #{run[:entry]}: callbacks #{run[:callback_calls]} != #{sample[:callbacks]}", failures)
      check!(run[:recovery_read][:range][:remaining] == 0, "#{sample[:id]} #{run[:entry]}: trailing bytes remain #{run[:recovery_read][:range]}", failures)
    end
    # one-shot and each also succeed with the expected object
    one = sample_record[:runs].find { |r| r[:driver] == "one_shot" }
    check!(one && one[:outcome] == "ok" && one[:value] == sample[:expect_first], "#{sample[:id]} one_shot mismatch: #{one.inspect}", failures)
    each_run = sample_record[:runs].find { |r| r[:driver] == "stream_each" }
    check!(each_run && each_run[:error].nil? && each_run[:yielded].first == sample[:expect_first], "#{sample[:id]} each mismatch: #{each_run.inspect}", failures)
  else
    segmented.each do |run|
      first = run[:first]
      check!(first[:outcome] == "error", "#{sample[:id]} #{run[:entry]}: bad sample returned #{first[:value].inspect} (boundary not enforced)", failures)
      check!(first[:error]&.fetch(:class) == sample[:expect_error_class], "#{sample[:id]} #{run[:entry]}: error #{first[:error]&.fetch(:class)} != #{sample[:expect_error_class]}", failures)
      # The failing read must stop exactly at the declared ext frame end.
      check!(first[:range][:consumed] == sample[:frame_end], "#{sample[:id]} #{run[:entry]}: consumed #{first[:range][:consumed]} != frame_end #{sample[:frame_end]} (#{first[:range]})", failures)
      check!(first[:range][:remaining] == sample[:data].bytesize - sample[:frame_end], "#{sample[:id]} #{run[:entry]}: remaining #{first[:range][:remaining]}", failures)
      check!(run[:callback_calls] == sample[:callbacks], "#{sample[:id]} #{run[:entry]}: callbacks #{run[:callback_calls]} != #{sample[:callbacks]}", failures)
      rec = run[:recovery_read]
      if sample[:no_recovery]
        check!(rec[:outcome] == "error", "#{sample[:id]} #{run[:entry]}: expected recovery EOF at stream end", failures)
      else
        check!(rec[:outcome] == "ok", "#{sample[:id]} #{run[:entry]}: outer tail not recoverable: #{rec[:error]}", failures)
        check!(rec[:value] == sample[:expect_recovery], "#{sample[:id]} #{run[:entry]}: recovered #{rec[:value].inspect} != #{sample[:expect_recovery].inspect}", failures)
        check!(rec[:range][:remaining] == 0, "#{sample[:id]} #{run[:entry]}]: outer tail left unconsumed #{rec[:range]}", failures)
      end
    end

    one = sample_record[:runs].find { |r| r[:driver] == "one_shot" }
    check!(one && one[:outcome] == "error" && one[:error][:class] == sample[:expect_error_class], "#{sample[:id]} one_shot should raise #{sample[:expect_error_class]}: #{one.inspect}", failures)
    each_run = sample_record[:runs].find { |r| r[:driver] == "stream_each" }
    check!(each_run && each_run[:error]&.fetch(:class) == sample[:expect_error_class], "#{sample[:id]} each should raise #{sample[:expect_error_class]}: #{each_run.inspect}", failures)

    # Chunked IO drivers must also reject and preserve/recover the tail.
    sample_record[:runs].select { |r| r[:entry]&.start_with?("chunked_io") }.each do |run|
      check!(run[:first][:outcome] == "error", "#{sample[:id]} #{run[:entry]}: IO bad sample did not raise", failures)
      check!(run[:first][:error][:class] == sample[:expect_error_class], "#{sample[:id]} #{run[:entry]}: IO error class #{run[:first][:error][:class]}", failures)
      next if sample[:no_recovery]
      check!(run[:recovery_read][:outcome] == "ok" && run[:recovery_read][:value] == sample[:expect_recovery],
             "#{sample[:id]} #{run[:entry]}: IO recovery failed: #{run[:recovery_read].inspect}", failures)
    end
  end
end

File.write(OUT_JSON, JSON.pretty_generate(records))
puts "\nWrote #{OUT_JSON}"

if failures.empty?
  puts "ALL SAMPLE INVARIANTS PASSED (#{records[:samples].size} samples x #{SCHEMES.size} segmentations + drivers)"
  exit 0
else
  puts "\n#{failures.size} ASSERTION FAILURE(S):"
  failures.each { |f| puts " - #{f}" }
  exit 1
end
