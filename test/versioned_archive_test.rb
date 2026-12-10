#!/usr/bin/env ruby

require File.expand_path(File.join(File.dirname(__FILE__), "test_helper"))

# A seekable, file backed IO that can be told to stop accepting writes after
# a cumulative number of bytes, modelling a receiver that only persists the
# first half of a record.
class CapacityLimitedIO
  def initialize(limit)
    @io = BinData::IO.create_string_io
    @limit = limit
    @written = 0
  end

  def pos
    @io.pos
  end

  def size
    @io.string.bytesize
  end

  def seek(amount, whence = IO::SEEK_SET)
    @io.seek(amount, whence)
  end

  def read(n)
    @io.read(n)
  end

  def write(data)
    room = @limit - @written
    return 0 if room <= 0

    count = [data.bytesize, room].min
    @io.write(data.byteslice(0, count))
    @written += count
    count
  end

  def flush
    @io.flush
  end

  def close; end

  def string
    @io.string
  end
end

describe BinData::VersionedArchive, "lifecycle" do
  before do
    @path = File.join(Dir.tmpdir, "va_test_#{Process.pid}_#{object_id}.bin")
    File.delete(@path) if File.exist?(@path)
  end

  after do
    File.delete(@path) if File.exist?(@path)
  end

  it "creates a v2 archive with a fixed slot geometry" do
    BinData::VersionedArchive.open(@path, create: true) do |archive|
      _(archive.format).must_equal :v2
      _(archive.slot_size).must_equal 40
      _(archive.key_length).must_equal 16
    end

    _(File.binread(@path).bytesize).must_equal BinData::VersionedArchive::HEADER_SIZE
  end

  it "can create a v1 archive for legacy compatibility" do
    BinData::VersionedArchive.open(@path, create: true, format: :v1) do |archive|
      _(archive.format).must_equal :v1
      _(archive.update("dev", 1, "old").ok?).must_equal true
    end

    BinData::VersionedArchive.open(@path) do |reopened|
      _(reopened.format).must_equal :v1
      _(reopened.read("dev").payload.delete("\x00")).must_equal "old"
    end
  end

  it "raises when opening a missing file without create" do
    _ {
      BinData::VersionedArchive.open(@path)
    }.must_raise Errno::ENOENT
  end

  it "rejects an invalid header" do
    File.binwrite(@path, "XXXX" + "\x00" * 28)
    _ {
      BinData::VersionedArchive.open(@path)
    }.must_raise BinData::VersionedArchive::CorruptArchiveError
  end
end

describe BinData::VersionedArchive, "successful updates" do
  before do
    @path = File.join(Dir.tmpdir, "va_ok_#{Process.pid}_#{object_id}.bin")
    File.delete(@path) if File.exist?(@path)
    @original = {
      "dev1" => [1, "first-payload"],
      "dev2" => [1, "neighbour"],
    }
  end

  after do
    File.delete(@path) if File.exist?(@path)
  end

  it "round trips every committed record byte for byte after reopen" do
    BinData::VersionedArchive.open(@path, create: true) do |archive|
      archive.update("dev1", 1, "first-payload")
      archive.update("dev2", 1, "neighbour")
      archive.update("dev1", 2, "second-payload")
    end

    BinData::VersionedArchive.open(@path) do |reopened|
      _(reopened.slot_count).must_equal 3

      records = reopened.each_record.to_a
      _(records.map(&:version_no)).must_equal [1, 1, 2]
      _(records.map(&:key).uniq.size).must_equal 2
      _(records.all?(&:crc_ok)).must_equal true

      latest = reopened.read("dev1")
      _(latest.version_no).must_equal 2
      _(latest.payload.delete("\x00")).must_equal "second-payload"
      _(reopened.versions("dev1")).must_equal [1, 2]
      _(reopened.versions("dev2")).must_equal [1]
    end
  end

  it "keeps exact slot boundaries and exact bytes on disk" do
    written_bytes = nil
    BinData::VersionedArchive.open(@path, create: true) do |archive|
      archive.update("dev1", 1, "first-payload")
      archive.update("dev1", 2, "second-payload")
      written_bytes = File.binread(@path)
    end

    slot_size = 40
    header_size = BinData::VersionedArchive::HEADER_SIZE
    _(written_bytes.bytesize).must_equal header_size + (2 * slot_size)

    BinData::VersionedArchive.open(@path) do |reopened|
      records = reopened.each_record.to_a
      offsets = records.map(&:offset)
      _(offsets).must_equal [header_size, header_size + slot_size]
      records.each { |r| _(r.offset).must_equal header_size + r.slot_index * slot_size }
    end
  end

  it "supports v1 round trips with identical payloads" do
    BinData::VersionedArchive.open(@path, create: true, format: :v1) do |archive|
      archive.update("legacy", 9, "v1-data")
    end

    raw = File.binread(@path)
    BinData::VersionedArchive.open(@path) do |reopened|
      record = reopened.read("legacy")
      _(record.version_no).must_equal 9
      _(record.payload.delete("\x00")).must_equal "v1-data"
    end
    _(raw.include?("v1-data")).must_equal true
  end
end

describe BinData::VersionedArchive, "short writes" do
  before do
    @path = File.join(Dir.tmpdir, "va_sw_#{Process.pid}_#{object_id}.bin")
    File.delete(@path) if File.exist?(@path)
  end

  after do
    File.delete(@path) if File.exist?(@path)
  end

  it "returns an independent failure receipt instead of success" do
    BinData::VersionedArchive.open(@path, create: true) do |archive|
      archive.update("dev1", 1, "stable")
      archive.update("dev2", 1, "also-stable")

      header = BinData::VersionedArchive::HEADER_SIZE
      slot = archive.slot_size
      # Allow the header and two full slots, then only half of the next slot.
      limit = header + (2 * slot) + (slot / 2)
      limited = CapacityLimitedIO.new(limit)
      limited.write(File.binread(@path))

      failing = BinData::VersionedArchive.new(limited)
      failing.read_header

      receipt = failing.update("dev3", 7, "partial-only")
      _(receipt.ok?).must_equal false
      _(receipt.short_write?).must_equal true
      _(receipt.bytes_expected).must_equal slot
      _(receipt.bytes_written).must_equal slot / 2
      _(receipt.error).must_be_kind_of BinData::IO::ShortWrite

      # update! raises instead of returning a receipt.
      _ {
        failing.update!("dev4", 1, "nope")
      }.must_raise BinData::VersionedArchive::UpdateFailedError
    end
  end

  it "preserves older neighbouring records when a later update is torn" do
    header = BinData::VersionedArchive::HEADER_SIZE
    slot = 40
    BinData::VersionedArchive.open(@path, create: true) do |archive|
      archive.update("dev1", 1, "keep-me-1")
      archive.update("dev1", 2, "keep-me-2")
    end
    good_bytes = File.binread(@path)

    limit = header + (2 * slot) + (slot / 2)
    limited = CapacityLimitedIO.new(limit)
    limited.write(good_bytes)

    failing = BinData::VersionedArchive.new(limited)
    failing.read_header
    receipt = failing.update("dev1", 3, "torn-mixed")
    _(receipt.ok?).must_equal false

    # Persist the torn bytes to a real file and reopen: the two old
    # versions remain readable and the torn slot is not a version.
    File.binwrite(@path, limited.string)

    BinData::VersionedArchive.open(@path) do |reopened|
      _(reopened.versions("dev1")).must_equal [1, 2]
      latest = reopened.read("dev1")
      _(latest.version_no).must_equal 2
      _(latest.payload.delete("\x00")).must_equal "keep-me-2"

      aborted = reopened.aborted_records
      _(aborted.size).must_equal 1
      _(aborted.first.slot_index).must_equal 2
      _(reopened.each_record.to_a.size).must_equal 2
      _(reopened.each_record(include_aborted: true).to_a.size).must_equal 3
    end
  end

  it "allows subsequent independent updates after a failed update" do
    header = BinData::VersionedArchive::HEADER_SIZE
    slot = 40
    BinData::VersionedArchive.open(@path, create: true) do |archive|
      archive.update("dev1", 1, "first")
    end

    limited = CapacityLimitedIO.new(header + slot + (slot / 2))
    limited.write(File.binread(@path))

    failing = BinData::VersionedArchive.new(limited)
    failing.read_header
    _(failing.update("dev1", 2, "torn").ok?).must_equal false

    # Persist the torn tail, then pad it to a full slot boundary to model
    # the storage layer recovery before a fresh writer appends again.
    File.binwrite(@path, limited.string)
    remainder = (File.binread(@path).bytesize - header) % slot
    if remainder.nonzero?
      File.open(@path, "ab") { |f| f.write("\x00".b * (slot - remainder)) }
    end

    BinData::VersionedArchive.open(@path) do |archive|
      receipt = archive.update("dev1", 3, "recovered")
      _(receipt.ok?).must_equal true
      _(receipt.slot_index).must_equal 2
    end

    BinData::VersionedArchive.open(@path) do |reopened|
      _(reopened.versions("dev1")).must_equal [1, 3]
      _(reopened.read("dev1").payload.delete("\x00")).must_equal "recovered"
      _(reopened.slot_count).must_equal 3
    end
  end
end

describe BinData::VersionedArchive, "integrity on reopen" do
  before do
    @path = File.join(Dir.tmpdir, "va_int_#{Process.pid}_#{object_id}.bin")
    File.delete(@path) if File.exist?(@path)
  end

  after do
    File.delete(@path) if File.exist?(@path)
  end

  it "detects a corrupted committed slot via checksum" do
    BinData::VersionedArchive.open(@path, create: true) do |archive|
      archive.update("dev1", 1, "clean")
      archive.update("dev2", 1, "also-clean")
    end

    raw = File.binread(@path)
    header = BinData::VersionedArchive::HEADER_SIZE
    raw.setbyte(header + 5, raw.getbyte(header + 5) ^ 0xff)
    File.binwrite(@path, raw)

    BinData::VersionedArchive.open(@path) do |reopened|
      records = reopened.each_record(include_aborted: true).to_a
      _(reopened.corrupt_records.size).must_equal 1
      _(reopened.corrupt_records.first.slot_index).must_equal 0
      # The untouched neighbour stays committed and readable.
      _(reopened.read("dev2").payload.delete("\x00")).must_equal "also-clean"
    end
  end

  it "treats a zero state byte as an aborted torn slot" do
    BinData::VersionedArchive.open(@path, create: true) do |archive|
      archive.update("dev1", 1, "good")
    end

    raw = File.binread(@path)
    slot_size = 40
    header = BinData::VersionedArchive::HEADER_SIZE
    raw.setbyte(header + slot_size - 1, 0)
    File.binwrite(@path, raw)

    BinData::VersionedArchive.open(@path) do |reopened|
      _(reopened.each_record.to_a).must_be :empty?
      _(reopened.aborted_records.size).must_equal 1
      _(reopened.versions("dev1")).must_equal []
    end
  end
end

# Wraps a file and records the largest single read request so tests can
# prove scanning is slot-wise rather than whole-file.
class ObservingIO
  attr_reader :max_read_size, :read_sizes

  def initialize(path)
    @file = File.open(path, File::RDWR | File::BINARY)
    @max_read_size = 0
    @read_sizes = []
  end

  def pos
    @file.pos
  end

  def seek(amount, whence = IO::SEEK_SET)
    @file.seek(amount, whence)
  end

  def size
    @file.size
  end

  def read(n)
    @read_sizes << n
    @max_read_size = [@max_read_size, n].max
    @file.read(n)
  end

  def write(data)
    @file.write(data)
  end

  def flush
    @file.flush
  end

  def close
    @file.close
  end
end

describe BinData::VersionedArchive, "streaming large archives" do
  it "scans slot by slot instead of loading the whole file" do
    path = File.join(Dir.tmpdir, "va_big_#{Process.pid}_#{object_id}.bin")
    count = 500
    BinData::VersionedArchive.open(path, create: true) do |archive|
      count.times { |i| archive.update("dev#{i}", 1, "p#{i}") }
    end

    file_size = File.binread(path).bytesize
    observing = ObservingIO.new(path)
    BinData::VersionedArchive.open(observing) do |reopened|
      seen = 0
      reopened.each_record do |record|
        _(record.payload.bytesize).must_equal reopened.slot_size - reopened.key_length - 9
        seen += 1
      end
      _(seen).must_equal count
      _(observing.max_read_size).must_equal reopened.slot_size
      _(observing.max_read_size).must_be :<, file_size
    end
  ensure
    File.delete(path) if File.exist?(path)
  end
end

describe BinData::VersionedArchive, "recovery without a padded tail" do
  before do
    @path = File.join(Dir.tmpdir, "va_rec_#{Process.pid}_#{object_id}.bin")
    File.delete(@path) if File.exist?(@path)
  end

  after do
    File.delete(@path) if File.exist?(@path)
  end

  it "appends on the next slot boundary after a partial tail" do
    header = BinData::VersionedArchive::HEADER_SIZE
    slot = 40

    BinData::VersionedArchive.open(@path, create: true) do |archive|
      archive.update("dev1", 1, "first")
      archive.update("dev1", 2, "second")
    end

    # Model a receiver that persisted only half of the next slot.
    File.open(@path, "ab") { |f| f.write("X".b * (slot / 2)) }

    BinData::VersionedArchive.open(@path) do |recovered|
      receipt = recovered.update("dev1", 3, "third")
      _(receipt.ok?).must_equal true
      _(receipt.slot_index).must_equal 2
      _(receipt.offset).must_equal header + (2 * slot)
    end

    _(File.binread(@path).bytesize).must_equal header + (3 * slot)

    BinData::VersionedArchive.open(@path) do |reopened|
      _(reopened.versions("dev1")).must_equal [1, 2, 3]
      _(reopened.read("dev1").payload.delete("\x00")).must_equal "third"
      _(reopened.aborted_records).must_be :empty?
    end
  end
end
