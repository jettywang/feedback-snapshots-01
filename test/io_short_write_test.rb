#!/usr/bin/env ruby

require File.expand_path(File.join(File.dirname(__FILE__), "test_helper"))

# An IO that deliberately accepts fewer bytes than requested.  +limit+ is
# the maximum number of bytes any single #write call may accept.  Once the
# cumulative total reaches +fails_after+, subsequent writes raise the
# configured error to model a full device / closed pipe.
class FlakyIO
  attr_reader :written, :calls

  def initialize(limit: nil, fails_after: nil, error: IOError.new("device full"))
    @buf = String.new.force_encoding(Encoding::BINARY)
    @limit = limit
    @fails_after = fails_after
    @error = error
    @raise_error = false
    @written = 0
    @calls = 0
    @pos = 0
  end

  def pos
    @buf.bytesize
  end

  def seek(amount, whence = IO::SEEK_SET)
    case whence
    when IO::SEEK_SET then @pos = amount
    when IO::SEEK_CUR then @pos += amount
    when IO::SEEK_END then @pos = @buf.bytesize + amount
    end
    @pos
  end

  def read(n)
    @buf.byteslice(@pos, n).tap { |data| @pos += data&.size || 0 }
  end

  def write(data)
    @calls += 1
    raise @error if @raise_error

    available = data.bytesize
    if @fails_after
      available = [available, @fails_after - @written].min
    end
    available = [available, @limit].min if @limit

    chunk = data.byteslice(0, available)
    if @pos >= @buf.bytesize
      @buf << chunk
      @pos = @buf.bytesize
    else
      @buf[@pos, chunk.bytesize] = chunk
      @pos += chunk.bytesize
    end
    @written += chunk.bytesize
    chunk.bytesize
  end

  # Models the stream breaking entirely (closed pipe, ejected media).
  def fail_now!
    @raise_error = true
  end

  def flush; end

  def value
    @buf
  end
end

describe BinData::IO::RawIO, "when the underlying stream short writes" do
  it "retries until the whole string is written" do
    flaky = FlakyIO.new(limit: 3)
    io = BinData::IO::Write.new(flaky)

    io.writebytes("abcdefghij")
    io.flush

    _(flaky.value).must_equal "abcdefghij"
    _(flaky.calls).must_equal 4
  end

  it "raises ShortWrite when the stream cannot accept any more bytes" do
    flaky = FlakyIO.new(limit: 4, fails_after: 7)
    io = BinData::IO::Write.new(flaky)

    error = assert_raises(BinData::IO::ShortWrite) do
      io.writebytes("abcdefghij")
    end
    _(error.bytes_expected).must_equal 10
    _(error.bytes_written).must_equal 7
    _(flaky.value).must_equal "abcdefg"
  end

  it "raises ShortWrite when write returns zero" do
    flaky = Object.new
    flaky.define_singleton_method(:write) { |_data| 0 }
    flaky.define_singleton_method(:pos) { 0 }
    flaky.define_singleton_method(:flush) {}

    io = BinData::IO::Write.new(flaky)
    _ { io.writebytes("x" * 8) }.must_raise BinData::IO::ShortWrite
  end

  it "keeps the logical position accurate across retried writes" do
    flaky = FlakyIO.new(limit: 2)
    raw = BinData::IO::RawIO.new(flaky)

    raw.write("abcdef")
    _(raw.offset).must_equal 6
    raw.write("gh")
    _(raw.offset).must_equal 8
    _(flaky.value).must_equal "abcdefgh"
  end

  it "propagates a checksummed record write failure through BinData records" do
    class ShortWriteRecord < BinData::Record
      endian :big
      uint32 :a
      string :b, read_length: 8
    end

    flaky = FlakyIO.new(limit: 3, fails_after: 5)
    record = ShortWriteRecord.new(a: 42, b: "abcdefgh")

    _ { record.write(flaky) }.must_raise BinData::IO::ShortWrite
    _(flaky.value.bytesize).must_equal 5
  end
end
