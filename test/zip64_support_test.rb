# frozen_string_literal: true

require_relative 'test_helper'
require 'digest'
require 'tmpdir'

class Zip64SupportTest < Minitest::Test
  TEST_FILE = File.join(File.dirname(__FILE__), 'data', 'zip64-sample.zip')

  def test_open_zip64_file
    zip_file = ::Zip::File.open(TEST_FILE)
    assert(!zip_file.nil?)
    assert(zip_file.entries.count == 2)
    test_rb = zip_file.entries.find { |x| x.name == 'test.rb' }
    assert(test_rb.size == 482)
    assert(test_rb.compressed_size == 229)
  end

  # Some generators write Zip64 placeholder sizes (0xFFFFFFFF) plus a Zip64
  # extra field in local headers even for small files, while the central
  # directory records plain 32-bit sizes. Both representations must locate
  # the same members, whether read individually or streamed in bulk.
  def test_small_file_with_zip64_local_header_reads_same_as_plain_sizes
    with_sample(:healthy) do |zip64_path|
      with_sample(:none) do |plain_path|
        assert_equal digests_by_entry(plain_path), digests_by_entry(zip64_path)
        assert_equal digests_by_entry(plain_path), digests_by_stream(zip64_path)
      end
    end
  end

  # The central directory carries plain sizes, so the archive still opens and
  # lists both members; the truncated local Zip64 extra field only surfaces
  # when the member itself is read.
  def test_truncated_zip64_extra_raises_on_read
    with_sample(:truncated) do |path|
      ::Zip::File.open(path) do |zip_file|
        assert_equal(2, zip_file.entries.count)
        assert_equal(ENTRY_DATA['small.txt'].bytesize, zip_file.find_entry('small.txt').size)

        error = assert_raises(::Zip::Zip64Error) { zip_file.read('small.txt') }
        assert_kind_of(::Zip::Error, error)
        assert_match(/Zip64 extra field/, error.message)
        # Healthy members are unaffected.
        assert_equal(ENTRY_DATA['plain.txt'], zip_file.read('plain.txt'))
      end

      # Streaming reads must not silently skip the remaining members either.
      assert_raises(::Zip::Zip64Error) do
        ::Zip::InputStream.open(path) do |stream|
          stream.read while stream.get_next_entry
        end
      end
    end
  end

  def test_missing_zip64_extra_raises_on_read
    with_sample(:missing) do |path|
      ::Zip::File.open(path) do |zip_file|
        assert_equal(2, zip_file.entries.count)

        error = assert_raises(::Zip::Zip64Error) { zip_file.read('small.txt') }
        assert_match(/Zip64 extra field/, error.message)
      end

      assert_raises(::Zip::Zip64Error) do
        ::Zip::InputStream.open(path) do |stream|
          stream.read while stream.get_next_entry
        end
      end
    end
  end

  # Placeholder sizes in the central directory without a complete Zip64 extra
  # field are not healthy sizes: the archive must not open as if nothing is
  # wrong.
  def test_truncated_zip64_extra_in_central_directory_raises_on_open
    with_sample(:truncated, cdir: true) do |path|
      error = assert_raises(::Zip::Zip64Error) { ::Zip::File.open(path) }
      assert_match(/Zip64 extra field/, error.message)
    end
  end

  def test_missing_zip64_extra_in_central_directory_raises_on_open
    with_sample(:missing, cdir: true) do |path|
      assert_raises(::Zip::Zip64Error) { ::Zip::File.open(path) }
    end
  end

  # Rejecting a bogus placeholder size must not attempt to buffer the
  # 4 GiB it claims to hold.
  def test_rejected_zip64_extra_stays_within_memory_budget
    skip('RSS measurement is not supported on this platform.') unless rss_available?

    with_sample(:healthy) { |path| ::Zip::File.open(path) { |zf| zf.read('small.txt') } }
    with_sample(:missing) do |path|
      GC.start
      before = current_rss_kb
      ::Zip::File.open(path) do |zip_file|
        assert_raises(::Zip::Zip64Error) { zip_file.read('small.txt') }
      end
      GC.start
      growth = current_rss_kb - before
      assert_operator(growth, :<=, 16 * 1024, "RSS grew by #{growth} KiB")
    end
  end

  ENTRY_DATA = {
    'small.txt' => 'hello zip64 world ' * 4,
    'plain.txt' => 'totally normal entry ' * 3
  }.freeze
  private_constant :ENTRY_DATA

  private

  # Builds a small two-entry archive on disk. The first entry can carry Zip64
  # placeholder sizes (0xFFFFFFFF) in its local header even though it is
  # small; `mode` shapes its local Zip64 extra field:
  #   :none      - no Zip64 anywhere (plain 32-bit local header)
  #   :healthy   - complete Zip64 extra field holding both sizes
  #   :truncated - Zip64 extra field cut short before the compressed size
  #   :missing   - placeholder sizes but no Zip64 extra field at all
  # With `cdir: true` the placeholder sizes and extra field move to the
  # central directory entry instead, and the local header stays plain.
  def build_sample(path, mode, cdir: false)
    names = ENTRY_DATA.keys
    crcs = ENTRY_DATA.transform_values { |data| Zlib.crc32(data) }
    zip64 = mode != :none

    local = +''.b
    offsets = {}
    names.each_with_index do |name, index|
      data = ENTRY_DATA[name]
      offsets[name] = local.bytesize
      use_zip64 = zip64 && index.zero? && !cdir
      extra = use_zip64 ? zip64_extra(mode, data) : ''.b
      local << [0x04034B50, 20, 0, 0, 0, 0x21, crcs[name],
                use_zip64 ? 0xFFFFFFFF : data.bytesize,
                use_zip64 ? 0xFFFFFFFF : data.bytesize,
                name.bytesize, extra.bytesize].pack('VvvvvvVVVvv')
      local << name << extra << data
    end

    cdir_buf = +''.b
    names.each_with_index do |name, index|
      data = ENTRY_DATA[name]
      use_zip64 = zip64 && index.zero? && cdir
      extra = use_zip64 ? zip64_extra(mode, data) : ''.b
      cdir_buf << [0x02014B50, 20, 0, 20, 0, 0, 0, 0x21, crcs[name],
                   use_zip64 ? 0xFFFFFFFF : data.bytesize,
                   use_zip64 ? 0xFFFFFFFF : data.bytesize,
                   name.bytesize, extra.bytesize, 0, 0, 0, 0,
                   offsets[name]].pack('VCCvvvvvVVVvvvvvVV')
      cdir_buf << name << extra
    end

    eocd = [0x06054B50, 0, 0, names.size, names.size,
            cdir_buf.bytesize, local.bytesize, 0].pack('VvvvvVVv')
    File.binwrite(path, local + cdir_buf + eocd)
  end

  def zip64_extra(mode, data)
    case mode
    when :healthy
      ["\x01\x00".b, 16, data.bytesize, data.bytesize].pack('a2vQ<Q<')
    when :truncated
      # Declares room for both sizes but only the original size is preserved.
      ["\x01\x00".b, 16, data.bytesize].pack('a2vQ<')
    when :missing
      ''.b
    end
  end

  def with_sample(mode, cdir: false)
    Dir.mktmpdir do |dir|
      path = File.join(dir, 'sample.zip')
      build_sample(path, mode, cdir: cdir)
      yield path
    end
  end

  def digests_by_entry(path)
    ::Zip::File.open(path) do |zip_file|
      zip_file.entries.to_h { |entry| [entry.name, Digest::SHA256.hexdigest(zip_file.read(entry))] }
    end
  end

  def digests_by_stream(path)
    ::Zip::InputStream.open(path) do |stream|
      {}.tap do |digests|
        while (entry = stream.get_next_entry)
          digests[entry.name] = Digest::SHA256.hexdigest(stream.read)
        end
      end
    end
  end

  def rss_available?
    !current_rss_kb.nil?
  end

  def current_rss_kb
    # `maxrss` is reported in bytes on macOS and in KiB elsewhere.
    if Process.respond_to?(:getrusage)
      maxrss = Process.getrusage(:self).maxrss
      return /darwin/i.match?(RbConfig::CONFIG['host_os']) ? maxrss / 1024 : maxrss
    end

    rss = `ps -o rss= -p #{Process.pid}`.to_i
    rss.positive? ? rss : nil
  rescue NotImplementedError, StandardError
    nil
  end
end
