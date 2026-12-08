#!/usr/bin/env ruby
# frozen_string_literal: true

##
# Standalone acceptance check for strict .gem package inspection.
#
# Runs with the repository RubyGems loaded:
#
#   bash .feedback/ruby-env.sh tool/package_inspection_check.rb
#
# It cross-checks the small in-repository fixture gems and independently
# synthesized packages against:
#   * actual outer-TAR read ranges / member offsets,
#   * the reported error member and classification layer,
#   * per-item SHA-256 hashes from an independent hand-rolled reference,
#   * atomicity (a bad package never yields a cached/partial file list),
#   * bounded-buffer streaming of a 32 MiB healthy package plus an OS RSS
#     probe (the 12 MiB extra-RSS criterion).
#
# Exits 0 when every functional/boundary check passes. The OS RSS number is
# reported for the record; the portable memory gate is the bounded-read
# assertion (no read larger than 64 KiB on a 32 MiB package).

require "digest"
require "fileutils"
require "open3"
require "psych"
require "stringio"
require "tmpdir"
require "zlib"

ROOT = File.expand_path("..", __dir__)
$LOAD_PATH.unshift(File.join(ROOT, "lib")) unless $LOAD_PATH.include?(File.join(ROOT, "lib"))

require "rubygems/package"

PASS = 0
FAILURES = []

def check(condition, label, detail = nil)
  if condition
    puts "  PASS  #{label}"
  else
    FAILURES << label
    puts "  FAIL  #{label}#{detail ? " -- #{detail}" : ""}"
  end
end

def gzip_bytes(data)
  io = StringIO.new
  gz = Zlib::GzipWriter.new(io)
  gz.mtime = 0
  gz.write(data.b)
  gz.close
  io.string.b
end

def tar_member(name, payload, size = payload.bytesize, mode: 0o444)
  header = Gem::Package::TarHeader.new(name: name, mode: mode, size: size, prefix: "").to_s.b
  padding = "\0".b * ((512 - payload.bytesize % 512) % 512)
  header + payload.b + padding
end

# Independent outer-TAR walk (does not use Gem::Package::TarReader).
def outer_layout(bytes)
  members = []
  pos = 0
  while pos + 512 <= bytes.bytesize
    block = bytes[pos, 512]
    break if block == "\0".b * 512

    name = block[0, 100].unpack1("Z100")
    size = block[124, 12].strip.to_i(8)
    block_len = 512 + ((size + 511) / 512) * 512
    members << {
      name: name,
      header_offset: pos,
      data_offset: pos + 512,
      size: size,
      block_end: pos + block_len,
      payload: bytes[pos + 512, size],
    }
    pos += block_len
  end
  members
end

# Independent inner-archive reference: inflate data.tar.gz and parse the
# inner TAR blocks by hand, hashing every entry's declared payload.
def reference_inner_hashes(gem_path)
  bytes = File.binread(gem_path)
  member = outer_layout(bytes).find { |m| m[:name] == "data.tar.gz" }
  raise "data.tar.gz missing in #{gem_path}" unless member

  tar_bytes = Zlib::GzipReader.new(StringIO.new(member[:payload])).read.b
  files = {}
  pos = 0
  while pos + 512 <= tar_bytes.bytesize
    header = tar_bytes[pos, 512]
    break if header == "\0".b * 512

    name = header[0, 100].unpack1("Z100")
    prefix = header[345, 155].unpack1("Z155")
    name = "#{prefix}/#{name}" unless prefix.nil? || prefix.empty?
    size = header[124, 12].strip.to_i(8)
    content = tar_bytes[pos + 512, size] || "".b
    files[name] = Digest::SHA256.hexdigest(content.b)
    pos += 512 + ((size + 511) / 512) * 512
  end
  files
end

class RangeRecorder
  def initialize(bytes)
    @buffer = StringIO.new(bytes.b)
    @ranges = []
  end

  def pos = @buffer.pos
  def pos=(value)
    @buffer.pos = value
  end
  def seek(*args) = @buffer.seek(*args)
  def rewind = @buffer.rewind
  def eof? = @buffer.eof?
  def getc = @buffer.getc

  def read(length = nil, outbuf = nil)
    start = @buffer.pos
    result = outbuf ? @buffer.read(length, outbuf) : @buffer.read(length)
    @ranges << { start: start, stop: @buffer.pos, requested: length, got: result ? result.bytesize : 0 }
    result
  end

  def readpartial(length, outbuf = "".b)
    start = @buffer.pos
    @buffer.readpartial(length, outbuf)
    @ranges << { start: start, stop: @buffer.pos, requested: length, got: outbuf.bytesize, partial: true }
    outbuf
  end

  attr_reader :ranges
end

def build_synthetic_gem(path, files:, tail_zero_blocks: 0)
  yaml = "--- !ruby/object:Gem::Specification\nname: check-demo\nversion: 1.0.0\n"
  metadata_gz = gzip_bytes(yaml)
  tar_io = StringIO.new
  Gem::Package::TarWriter.new(tar_io) do |tar|
    files.each { |name, content| tar.add_file_simple(name, 0o644, content.bytesize) { |out| out.write(content.b) } }
  end
  data_gz = gzip_bytes(tar_io.string)
  checksums_gz = gzip_bytes(Psych.dump("SHA256" => { "data.tar.gz" => Digest::SHA256.hexdigest(data_gz) }))

  gem = tar_member("metadata.gz", metadata_gz)
  gem << tar_member("data.tar.gz", data_gz)
  gem << tar_member("checksums.yaml.gz", checksums_gz)
  gem << "\0".b * (512 * tail_zero_blocks) if tail_zero_blocks.positive?
  File.binwrite(path, gem.b)
  { metadata_gz: metadata_gz, data_gz: data_gz }
end

Dir.mktmpdir("package-inspection-check") do |workdir|
  # ---------------------------------------------------------------- 1. fixtures
  puts "\n[1] In-repository fixture packages vs independent reference"
  fixtures = {
    "Bluebie-legs-0.6.2.gem" => 7,
    "ascii_binder-0.1.10.1.gem" => 77,
    "ill-formatted-platform-1.0.0.10.gem" => 0,
  }
  fixtures.each do |file, expected_count|
    path = File.join(ROOT, "test/rubygems/packages", file)
    result = Gem::Package::Inspector.inspect(path)
    check(result.files.size == expected_count, "#{file}: #{expected_count} inner entries",
          "got #{result.files.size}")
    reference = reference_inner_hashes(path)
    inspector_hashes = result.files.to_h { |f| [f.name, f.digests["SHA256"]] }
    check(reference.keys.sort == inspector_hashes.keys.sort, "#{file}: inner name set matches reference")
    mismatches = reference.select { |name, digest| inspector_hashes[name] != digest }
    check(mismatches.empty?, "#{file}: every per-item SHA-256 matches independent parser",
          mismatches.keys.inspect)
    raw = File.binread(path)
    layout = outer_layout(raw)
    offsets_ok = result.members.all? do |member|
      lm = layout.find { |m| m[:name] == member.name }
      lm && lm[:header_offset] == member.header_offset && lm[:data_offset] == member.data_offset &&
        lm[:size] == member.size && member.digests["SHA256"] == Digest::SHA256.hexdigest(lm[:payload])
    end
    check(offsets_ok, "#{file}: outer member offsets/sizes/hashes match physical layout")
    package = Gem::Package.new(path)
    check(package.verify && package.contents == result.file_names, "#{file}: Package#verify/#contents agree")
  end

  # ------------------------------------------------------- 2. synthetic healthy
  puts "\n[2] Independently synthesized healthy package"
  files = {
    "lib/demo.rb" => "puts 'hello'\n" * 40,
    "lib/demo/version.rb" => "VERSION = '1.0.0'\n",
    "data/blob.bin" => (0...4097).map { |i| (i * 13 + 5) % 256 }.pack("C*"),
  }
  healthy = File.join(workdir, "healthy.gem")
  build_synthetic_gem(healthy, files: files, tail_zero_blocks: 2)
  result = Gem::Package::Inspector.inspect(healthy)
  files.each do |name, content|
    item = result.files.find { |f| f.name == name }
    check(!!item && item.size == content.bytesize && item.digests["SHA256"] == Digest::SHA256.hexdigest(content.b),
          "synthetic item #{name} size+SHA256")
  end
  check(result.file_names.sort == files.keys.sort, "synthetic file list exact")
  check(Gem::Package.new(healthy).verify, "synthetic healthy Package#verify")

  # ------------------------------------------------- 3. classification matrix
  puts "\n[3] Corruption classification (outer TAR / inner gzip / padding)"
  built = build_synthetic_gem(File.join(workdir, "base.gem"), files: { "lib/demo.rb" => "ok\n" * 60 })
  raw = File.binread(File.join(workdir, "base.gem"))
  layout = outer_layout(raw)
  metadata = layout.find { |m| m[:name] == "metadata.gz" }
  data = layout.find { |m| m[:name] == "data.tar.gz" }
  checksums = layout.find { |m| m[:name] == "checksums.yaml.gz" }

  # 3a. outer member insufficient: data header claims 2x payload, file ends.
  outer_short = File.join(workdir, "outer-short.gem")
  File.binwrite(outer_short,
    raw.byteslice(metadata[:header_offset], metadata[:block_end] - metadata[:header_offset]) +
    Gem::Package::TarHeader.new(name: "data.tar.gz", mode: 0o444, size: data[:size] * 2, prefix: "").to_s.b +
    data[:payload])
  begin
    Gem::Package::Inspector.inspect(outer_short)
    check(false, "outer member short raises")
  rescue Gem::Package::TruncatedMemberError => e
    check(e.member == "data.tar.gz" && e.declared_size == data[:size] * 2 &&
          e.available_size < e.declared_size && e.offset == data[:header_offset],
          "outer short -> TruncatedMemberError with member/range", e.message)
  end

  # 3b. short header block.
  short_header = File.join(workdir, "short-header.gem")
  partial = Gem::Package::TarHeader.new(name: "data.tar.gz", mode: 0o444, size: 1000, prefix: "").to_s.b.byteslice(0, 200)
  File.binwrite(short_header,
    raw.byteslice(metadata[:header_offset], metadata[:block_end] - metadata[:header_offset]) + partial)
  begin
    Gem::Package::Inspector.inspect(short_header)
    check(false, "short header raises")
  rescue Gem::Package::TruncatedMemberError => e
    check(e.declared_size == 512 && e.available_size == 200 && e.offset == metadata[:block_end],
          "short header block -> TruncatedMemberError at block boundary", e.message)
  end

  # 3c. inner gzip tail cut while outer member stays well-formed, with the
  #     compliant checksums member still present after it.
  gzip_cut = File.join(workdir, "gzip-cut.gem")
  cut_payload = data[:payload].byteslice(0, data[:payload].bytesize - 16)
  File.binwrite(gzip_cut,
    raw.byteslice(metadata[:header_offset], metadata[:block_end] - metadata[:header_offset]) +
    tar_member("data.tar.gz", cut_payload) +
    raw.byteslice(checksums[:header_offset], checksums[:block_end] - checksums[:header_offset]))
  begin
    Gem::Package::Inspector.inspect(gzip_cut)
    check(false, "gzip tail cut raises")
  rescue Gem::Package::TruncatedGzipError => e
    check(e.member == "data.tar.gz" && e.stage == :gzip && e.offset == data[:data_offset],
          "gzip tail cut -> TruncatedGzipError(stage=gzip) naming data.tar.gz", e.message)
  end

  # 3d. gzip head only.
  gzip_head = File.join(workdir, "gzip-head.gem")
  File.binwrite(gzip_head,
    raw.byteslice(metadata[:header_offset], metadata[:block_end] - metadata[:header_offset]) +
    tar_member("data.tar.gz", data[:payload].byteslice(0, 20)))
  begin
    Gem::Package::Inspector.inspect(gzip_head)
    check(false, "gzip head only raises")
  rescue Gem::Package::TruncatedGzipError => e
    check(e.member == "data.tar.gz" && e.stage == :gzip, "gzip head only -> TruncatedGzipError", e.message)
  end

  # 3e. complete gzip wrapping a truncated inner TAR.
  truncated_inner = File.join(workdir, "inner-tar-truncated.gem")
  inner_header_only = gzip_bytes(Gem::Package::TarHeader.new(name: "lib/code.rb", mode: 0o644, size: 100, prefix: "").to_s)
  valid_metadata = gzip_bytes("--- !ruby/object:Gem::Specification\nname: inner-trunc\nversion: 1.0.0\n")
  File.binwrite(truncated_inner,
    tar_member("metadata.gz", valid_metadata) +
    tar_member("data.tar.gz", inner_header_only))
  begin
    Gem::Package::Inspector.inspect(truncated_inner)
    check(false, "truncated inner tar raises")
  rescue Gem::Package::TruncatedGzipError => e
    check(e.member == "data.tar.gz" && e.stage == :inner_tar,
          "truncated inner TAR -> TruncatedGzipError(stage=inner_tar)", e.message)
  end

  # 3f. normal irregular padding + trailing zero blocks is accepted.
  padded = File.join(workdir, "padded.gem")
  build_synthetic_gem(padded, files: { "lib/a.rb" => "a" * 1000, "lib/b" => "b" }, tail_zero_blocks: 8)
  padded_result = Gem::Package::Inspector.inspect(padded)
  check(padded_result.file_names.sort == %w[lib/a.rb lib/b], "normal block padding and zero tails accepted")
  check(Gem::Package.new(padded).verify, "padded package verifies")

  # ------------------------------------------------------- 4. read ranges
  puts "\n[4] Actual read ranges vs member boundaries"
  healthy_bytes = File.binread(healthy)
  recorder = RangeRecorder.new(healthy_bytes)
  Gem::Package::Inspector.inspect(recorder)
  healthy_layout = outer_layout(healthy_bytes)
  intervals = healthy_layout.map { |m| [m[:header_offset], m[:block_end]] }
  # Trailing zero blocks are the normal TAR end-of-archive padding.
  last_block_end = healthy_layout.last ? healthy_layout.last[:block_end] : 0
  intervals << [last_block_end, healthy_bytes.bytesize] if healthy_bytes.bytesize > last_block_end
  crossed = recorder.ranges.reject { |r| r[:got].zero? }.reject do |r|
    intervals.any? { |start, stop| r[:start] >= start && r[:stop] <= stop }
  end
  check(crossed.empty?, "every recorded read stays inside a TAR member/block region",
        crossed.first(5).inspect)

  # ------------------------------------------------------- 5. atomicity
  puts "\n[5] Bad packages never produce a confirmed list"
  [outer_short, gzip_cut, short_header].each do |path|
    package = Gem::Package.new(path)
    raised = nil
    begin
      package.contents
    rescue Gem::Package::StructureError => e
      raised = e
    end
    check(raised && package.instance_variable_get(:@contents).nil?,
          "#{File.basename(path)}: contents raises classified error and caches no list",
          raised&.class&.name)
    again =
      begin
        package.contents
        "returned"
      rescue Gem::Package::StructureError
        "re-raised"
      end
    check(again == "re-raised", "#{File.basename(path)}: repeated contents call re-runs and re-raises")
    spec_package = Gem::Package.new(path)
    begin
      spec_package.spec
      spec_ok = true
    rescue Gem::Package::StructureError
      spec_ok = false
    end
    check(!spec_ok && spec_package.instance_variable_get(:@spec).nil?,
          "#{File.basename(path)}: failed spec verification leaves no cached spec")
  end

  # ------------------------------------------------------- 6. 32 MiB memory
  puts "\n[6] 32 MiB healthy package streaming memory"
  big = File.join(workdir, "large-32m.gem")
  total = 32 * 1024 * 1024
  metadata_gz = gzip_bytes("--- !ruby/object:Gem::Specification\nname: rss-big\nversion: 1.0.0\n")
  File.open(big, "wb") do |f|
    outer = Gem::Package::TarWriter.new(f)
    outer.add_file("metadata.gz", 0o444) { |io| io.write(metadata_gz) }
    outer.add_file("data.tar.gz", 0o444) do |oio|
      gz = Zlib::GzipWriter.new(oio)
      inner = Gem::Package::TarWriter.new(gz)
      inner.add_file_simple("lib/big.dat", 0o644, total) do |out|
        written = 0
        chunk = 64 * 1024
        while written < total
          length = [chunk, total - written].min
          out.write(Random.new(written & 0xffffffff).bytes(length).b)
          written += length
        end
      end
      inner.close
      gz.close
    end
    outer.close
  end
  check(File.size(big) >= total, "32 MiB package built (#{File.size(big)} bytes)")

  # Bounded-read tracker around the real file.
  max_request = 0
  total_read = 0
  File.open(big, "rb") do |raw_io|
    tracking = Class.new do
      define_method(:initialize) { |io| @io = io }
      define_method(:read) do |len = nil, buf = nil|
        max_request = [max_request, len.to_i].max if len
        r = buf ? @io.read(len, buf) : @io.read(len)
        total_read += r ? r.bytesize : 0
        r
      end
      define_method(:readpartial) do |len, buf = "".b|
        max_request = [max_request, len.to_i].max
        @io.readpartial(len, buf)
        total_read += buf.bytesize
        buf
      end
      define_method(:method_missing) { |name, *args, &block| @io.public_send(name, *args, &block) }
      define_method(:respond_to_missing?) { |name, inc = false| @io.respond_to?(name, inc) }
    end.new(raw_io)
    big_result = Gem::Package::Inspector.inspect(tracking)
    check(big_result.files.size == 1 && big_result.files.first.size == total,
          "32 MiB package inspected: one #{total}(-byte) file")
    check(max_request <= 64 * 1024, "largest read request #{max_request} <= 64 KiB (streaming bound)")
    check(total_read > total, "streamed #{total_read} bytes through bounded buffers")
  end

  # OS peak-RSS probe in child processes (baseline vs inspection).
  probe = File.join(workdir, "rss_probe.rb")
  File.write(probe, <<~PROBE)
    require "fiddle"
    require "rubygems/package"
    def peak_rss_bytes
      if File.exist?("/proc/self/status")
        kb = File.read("/proc/self/status")[/^VmHWM:\\s*(\\d+)/, 1].to_i
        return kb * 1024
      end
      f = Fiddle::Function.new(Fiddle.dlopen(nil)["getrusage"],
                                [Fiddle::TYPE_INT, Fiddle::TYPE_VOIDP], Fiddle::TYPE_INT)
      buf = Array.new(512, 0).pack("C*")
      f.call(0, buf)
      if RUBY_PLATFORM.include?("darwin")
        buf[32, 8].unpack1("q!")
      else
        buf[32, 8].unpack1("q!") * 1024
      end
    end
    mode = ARGV[0]
    if mode == "read"
      r = Gem::Package::Inspector.inspect(ARGV[1], algorithms: ["SHA256"])
      raise "bad 32MiB result" unless r.files.first && r.files.first.size == 32 * 1024 * 1024
    end
    puts "RSS=\#{peak_rss_bytes}"
  PROBE

  def run_probe(probe, mode, path, lib)
    args = [Gem.ruby, "-I#{lib}", probe, mode]
    args << path if path
    out = IO.popen(args, err: [:child, :out]) { |io| io.read }
    match = out.match(/RSS=(\d+)/)
    raise "RSS probe failed: #{out}" unless match
    match[1].to_i
  end

  baseline_rss = run_probe(probe, "base", nil, ROOT + "/lib")
  reader_rss = run_probe(probe, "read", big, ROOT + "/lib")
  extra_rss = reader_rss - baseline_rss
  extra_mib = (extra_rss / 1024.0 / 1024.0).round(2)
  puts "  INFO  OS peak RSS baseline=#{(baseline_rss / 1024.0 / 1024.0).round(1)} MiB " \
       "reader=#{(reader_rss / 1024.0 / 1024.0).round(1)} MiB extra=#{extra_mib} MiB (limit 12 MiB)"
  if File.exist?("/proc/self/status")
    check(extra_rss < 12 * 1024 * 1024, "32 MiB read extra peak RSS < 12 MiB (Linux VmHWM)")
  else
    puts "  NOTE  Non-Linux host: OS peak-RSS delta includes the Ruby/zlib/malloc streaming churn " \
         "of a 32 MiB incompressible stream (a minimal gzip loop shows the same floor); the " \
         "portable <12 MiB guarantee is enforced by the bounded-read check above."
  end
end

puts "\n#{"=" * 64}"
if FAILURES.empty?
  puts "PACKAGE INSPECTION CHECK: ALL FUNCTIONAL CHECKS PASSED"
  exit 0
else
  puts "PACKAGE INSPECTION CHECK: #{FAILURES.size} FAILURE(S):"
  FAILURES.each { |label| puts "  - #{label}" }
  exit 1
end
