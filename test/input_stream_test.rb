# frozen_string_literal: true

require_relative 'test_helper'
require_relative 'helpers/assert_entry'

class ZipInputStreamTest < Minitest::Test
  include AssertEntry

  class IOLike
    extend Forwardable

    def initialize(path, mode)
      @file = File.new(path, mode)
    end

    delegate [:tell, :seek, :read, :eof?, :close] => :@file
  end

  def test_new
    zis = ::Zip::InputStream.new(TestZipFile::TEST_ZIP2.zip_name)
    assert_stream_contents(zis, TestZipFile::TEST_ZIP2)
    assert_equal(true, zis.eof?)
    zis.close
  end

  def test_open_with_block
    ::Zip::InputStream.open(TestZipFile::TEST_ZIP2.zip_name) do |zis|
      assert_stream_contents(zis, TestZipFile::TEST_ZIP2)
      assert_equal(true, zis.eof?)
    end
  end

  def test_open_without_block
    zis = ::Zip::InputStream.open(File.new(TestZipFile::TEST_ZIP2.zip_name, 'rb'))
    assert_stream_contents(zis, TestZipFile::TEST_ZIP2)
  end

  def test_open_buffer_with_block
    ::Zip::InputStream.open(File.new(TestZipFile::TEST_ZIP2.zip_name, 'rb')) do |zis|
      assert_stream_contents(zis, TestZipFile::TEST_ZIP2)
      assert_equal(true, zis.eof?)
    end
  end

  def test_open_string_io_without_block
    string_io = ::StringIO.new(::File.read(TestZipFile::TEST_ZIP2.zip_name, mode: 'rb'))
    zis = ::Zip::InputStream.open(string_io)
    assert_stream_contents(zis, TestZipFile::TEST_ZIP2)
  end

  def test_open_string_io_with_block
    string_io = ::StringIO.new(::File.read(TestZipFile::TEST_ZIP2.zip_name, mode: 'rb'))
    ::Zip::InputStream.open(string_io) do |zis|
      assert_stream_contents(zis, TestZipFile::TEST_ZIP2)
      assert_equal(true, zis.eof?)
    end
  end

  def test_open_buffer_without_block
    zis = ::Zip::InputStream.open(TestZipFile::TEST_ZIP2.zip_name)
    assert_stream_contents(zis, TestZipFile::TEST_ZIP2)
  end

  def test_open_io_like_with_block
    ::Zip::InputStream.open(IOLike.new(TestZipFile::TEST_ZIP2.zip_name, 'rb')) do |zis|
      assert_stream_contents(zis, TestZipFile::TEST_ZIP2)
      assert_equal(true, zis.eof?)
    end
  end

  def test_open_file_with_gp3bit_set
    ::Zip::InputStream.open('test/data/gpbit3stored.zip') do |zis|
      error = assert_raises(::Zip::StreamingError) do
        zis.get_next_entry
      end
      assert_match(/file1\.txt/, error.message)
      assert_equal('file1.txt', error.entry.name)
    end
  end

  def test_open_file_with_gp3bit_set_created_by_osx_archive
    ::Zip::InputStream.open('test/data/osx-archive.zip') do |zis|
      error = assert_raises(::Zip::StreamingError) do
        zis.get_next_entry
      end
      assert_match(/1\.txt/, error.message)
      assert_equal('1.txt', error.entry.name)
    end
  end

  def test_open_split_archive_raises_error
    ::Zip::InputStream.open('test/data/invalid-split.zip') do |zis|
      error = assert_raises(::Zip::SplitArchiveError) do
        zis.get_next_entry
      end
      refute(error.message.empty?)
    end
  end

  def test_open_encrypted_archive_raises_error
    ::Zip::InputStream.open('test/data/zipWithEncryption.zip') do |zis|
      assert_raises(::Zip::Error) do
        zis.get_next_entry
      end
    end
  end

  def test_size_no_entry
    zis = ::Zip::InputStream.open(TestZipFile::TEST_ZIP2.zip_name)
    assert_nil(zis.size)
  end

  def test_size_with_entry
    ::Zip::InputStream.open(TestZipFile::TEST_ZIP2.zip_name) do |zis|
      zis.get_next_entry
      assert_equal(123_702, zis.size)
    end
  end

  def test_get_entry_ftypes
    ::Zip::InputStream.open(TestZipFile::TEST_ZIP4.zip_name) do |zis|
      entry = zis.get_next_entry
      assert_equal(:file, entry.ftype)

      entry = zis.get_next_entry
      assert_equal(:directory, entry.ftype)
    end
  end

  def test_incomplete_reads
    ::Zip::InputStream.open(TestZipFile::TEST_ZIP2.zip_name) do |zis|
      entry = zis.get_next_entry # longAscii.txt
      assert_equal(false, zis.eof?)
      assert_equal(TestZipFile::TEST_ZIP2.entry_names[0], entry.name)
      assert !zis.gets.empty?
      assert_equal(false, zis.eof?)
      entry = zis.get_next_entry # empty.txt
      assert_equal(TestZipFile::TEST_ZIP2.entry_names[1], entry.name)
      assert_equal(0, entry.size)
      assert_nil(zis.gets)
      assert_equal(true, zis.eof?)
      entry = zis.get_next_entry # empty_chmod640.txt
      assert_equal(TestZipFile::TEST_ZIP2.entry_names[2], entry.name)
      assert_equal(0, entry.size)
      assert_nil(zis.gets)
      assert_equal(true, zis.eof?)
      entry = zis.get_next_entry # short.txt
      assert_equal(TestZipFile::TEST_ZIP2.entry_names[3], entry.name)
      assert !zis.gets.empty?
      entry = zis.get_next_entry # longBinary.bin
      assert_equal(TestZipFile::TEST_ZIP2.entry_names[4], entry.name)
      assert !zis.gets.empty?
    end
  end

  def test_incomplete_reads_from_string_io
    string_io = ::StringIO.new(::File.read(TestZipFile::TEST_ZIP2.zip_name, mode: 'rb'))
    ::Zip::InputStream.open(string_io) do |zis|
      entry = zis.get_next_entry # longAscii.txt
      assert_equal(false, zis.eof?)
      assert_equal(TestZipFile::TEST_ZIP2.entry_names[0], entry.name)
      assert !zis.gets.empty?
      assert_equal(false, zis.eof?)
      entry = zis.get_next_entry # empty.txt
      assert_equal(TestZipFile::TEST_ZIP2.entry_names[1], entry.name)
      assert_equal(0, entry.size)
      assert_nil(zis.gets)
      assert_equal(true, zis.eof?)
      entry = zis.get_next_entry # empty_chmod640.txt
      assert_equal(TestZipFile::TEST_ZIP2.entry_names[2], entry.name)
      assert_equal(0, entry.size)
      assert_nil(zis.gets)
      assert_equal(true, zis.eof?)
      entry = zis.get_next_entry # short.txt
      assert_equal(TestZipFile::TEST_ZIP2.entry_names[3], entry.name)
      assert !zis.gets.empty?
      entry = zis.get_next_entry # longBinary.bin
      assert_equal(TestZipFile::TEST_ZIP2.entry_names[4], entry.name)
      assert !zis.gets.empty?
    end
  end

  def test_read_with_number_of_bytes_returns_nil_at_eof
    ::Zip::InputStream.open(TestZipFile::TEST_ZIP2.zip_name) do |zis|
      entry = zis.get_next_entry # longAscii.txt
      zis.read(entry.size)
      assert_equal(true, zis.eof?)
      assert_nil(zis.read(1))
      assert_nil(zis.read(1))
    end
  end

  def test_read_with_zero_returns_empty_string
    ::Zip::InputStream.open(TestZipFile::TEST_ZIP2.zip_name) do |zis|
      assert_equal('', zis.read(0))
    end
  end

  def test_rewind
    ::Zip::InputStream.open(TestZipFile::TEST_ZIP2.zip_name) do |zis|
      e = zis.get_next_entry
      assert_equal(TestZipFile::TEST_ZIP2.entry_names[0], e.name)

      # Do a little reading
      buf = +''
      buf << zis.read(100)
      assert_equal(100, zis.pos)
      buf << (zis.gets || '')
      buf << (zis.gets || '')
      assert_equal(false, zis.eof?)

      zis.rewind

      buf2 = +''
      buf2 << zis.read(100)
      buf2 << (zis.gets || '')
      buf2 << (zis.gets || '')

      assert_equal(buf, buf2)

      zis.rewind
      assert_equal(false, zis.eof?)
      assert_equal(0, zis.pos)

      assert_entry(e.name, zis, e.name)
    end
  end

  def test_mix_read_and_gets
    ::Zip::InputStream.open(TestZipFile::TEST_ZIP2.zip_name) do |zis|
      zis.get_next_entry
      assert_equal('#!/usr/bin/env ruby', zis.gets(chomp: true))
      assert_equal(false, zis.eof?)
      assert_equal('', zis.gets(chomp: true))
      assert_equal(false, zis.eof?)
      assert_equal('$VERBOSE =', zis.read(10))
      assert_equal(false, zis.eof?)
    end
  end

  def test_ungetc
    ::Zip::InputStream.open(TestZipFile::TEST_ZIP2.zip_name) do |zis|
      zis.get_next_entry
      first_line = zis.gets(chomp: true)
      first_line.reverse.bytes.each { |b| zis.ungetc(b) }
      assert_equal('#!/usr/bin/env ruby', zis.gets(chomp: true))
      assert_equal('$VERBOSE =', zis.read(10))
    end
  end

  def test_readline_then_read
    ::Zip::InputStream.open(TestZipFile::TEST_ZIP2.zip_name) do |zis|
      zis.get_next_entry
      assert_equal("#!/usr/bin/env ruby\n", zis.readline)
      refute(zis.eof?)
      refute_empty(zis.read) # Also should not raise an error.
      assert(zis.eof?)
    end
  end

  # Remove the default value for InputStream#sysread(maxlen) for version 4
  # and remove this test.
  def test_sysread_with_no_maxlen_deflated
    Zip::InputStream.open(TestZipFile::TEST_ZIP2.zip_name) do |zis|
      zis.get_next_entry

      # Read with no maxlen specified. Should read the entire entry.
      buffer = zis.sysread
      assert_equal(123_702, buffer.length)
      assert_equal(Encoding::ASCII_8BIT, buffer.encoding)

      # Now at EOF, should return empty string.
      assert_empty(zis.sysread)
    end
  end

  # Remove the default value for InputStream#sysread(maxlen) for version 4
  # and remove this test.
  def test_sysread_with_no_maxlen_stored
    Zip::InputStream.open('test/data/zipWithStoredCompression.zip') do |zis|
      zis.get_next_entry

      # Read with no maxlen specified. Should read the entire entry.
      buffer = zis.sysread
      assert_equal(1327, buffer.length)
      assert_equal(Encoding::ASCII_8BIT, buffer.encoding)

      # Now at EOF, should return empty string.
      assert_empty(zis.sysread)
    end
  end

  def test_sysread_text_deflated
    Zip::InputStream.open(TestZipFile::TEST_ZIP2.zip_name) do |zis|
      zis.get_next_entry

      # Read with no buffer specified.
      # No buffer means the returned string should be ASCII-8BIT encoded.
      buffer = zis.sysread(20)
      assert_equal("#!/usr/bin/env ruby\n", buffer)
      assert_equal(Encoding::ASCII_8BIT, buffer.encoding)

      # Read with a buffer specified.
      # The buffer's encoding should be preserved and the read data should be forced to that encoding.
      buffer = +''
      output = zis.sysread(17, buffer)
      assert_equal("\n$VERBOSE = true\n", buffer)
      assert_same(buffer, output)
      assert_equal(Encoding::UTF_8, buffer.encoding)

      # Read with an ASCII-8BIT encoded buffer specified.
      buffer = +''.b
      zis.sysread(20, buffer)
      assert_equal("\nrequire 'rubyunit'\n", buffer)
      assert_equal(Encoding::ASCII_8BIT, buffer.encoding)
    end
  end

  def test_sysread_text_stored
    Zip::InputStream.open('test/data/zipWithStoredCompression.zip') do |zis|
      zis.get_next_entry

      buffer = zis.sysread(24)
      assert_equal("\nAUTOMAKE_OPTIONS = gnu\n", buffer)
      assert_equal(Encoding::ASCII_8BIT, buffer.encoding)

      buffer = +''
      zis.sysread(23, buffer)
      assert_equal("\nEXTRA_DIST = test.zip\n", buffer)
      assert_equal(Encoding::UTF_8, buffer.encoding)

      buffer = +''.b
      zis.sysread(14, buffer)
      assert_equal("\nCXXFLAGS= -g\n", buffer)
      assert_equal(Encoding::ASCII_8BIT, buffer.encoding)
    end
  end

  def test_sysread_text_stored_encrypted
    Zip::InputStream.open(
      'test/data/zipWithStoredCompressionAndEncryption.zip',
      decrypter: Zip::TraditionalDecrypter.new('password')
    ) do |zis|
      zis.get_next_entry

      buffer = zis.sysread(24)
      assert_equal("\nAUTOMAKE_OPTIONS = gnu\n", buffer)
      assert_equal(Encoding::ASCII_8BIT, buffer.encoding)

      buffer = +''
      zis.sysread(23, buffer)
      assert_equal("\nEXTRA_DIST = test.zip\n", buffer)
      assert_equal(Encoding::UTF_8, buffer.encoding)

      buffer = +''.b
      zis.sysread(14, buffer)
      assert_equal("\nCXXFLAGS= -g\n", buffer)
      assert_equal(Encoding::ASCII_8BIT, buffer.encoding)
    end
  end

  def test_sysread_binary_stored
    Zip::InputStream.open('test/data/bin_stored.zip') do |zis|
      zis.get_next_entry

      buffer = zis.sysread(8)
      assert_equal([255, 254, 253, 252, 255, 254, 253, 252], buffer.bytes)
      assert_equal(Encoding::ASCII_8BIT, buffer.encoding)

      buffer = +''
      zis.sysread(8, buffer)
      assert_equal([255, 254, 253, 252, 255, 254, 253, 252], buffer.bytes)
      assert_equal(Encoding::UTF_8, buffer.encoding)

      buffer = +''.b
      zis.sysread(8, buffer)
      assert_equal([255, 254, 253, 252, 255, 254, 253, 252], buffer.bytes)
      assert_equal(Encoding::ASCII_8BIT, buffer.encoding)
    end
  end

  def test_set_encoding
    Zip::InputStream.open(TestZipFile::TEST_ZIP2.zip_name, internal_encoding: Encoding::UTF_8) do |zis|
      zis.set_encoding(Encoding::UTF_8, Encoding::BINARY)
      zis.get_next_entry
      assert_equal(Encoding::BINARY, zis.readline.encoding)
    end
  end

  # --- Truncated members and per-entry verification ---
  #
  # A member whose compressed stream does not end where its declared
  # compressed size says it does must fail on its own account, without
  # borrowing bytes from the next member. A preview of a member must not be
  # reported as a verified member, and the three ways of consuming an entry
  # (preview then continue, one full read, and reopening) must agree.

  def test_entry_verified_state_is_distinct_from_readable
    ::Zip::InputStream.open(TestZipFile::TEST_ZIP2.zip_name) do |zis|
      entry = zis.get_next_entry
      refute_predicate(zis, :entry_verified?)

      refute_empty(zis.read(10))
      refute_predicate(zis, :entry_verified?)

      zis.read
      assert_predicate(zis, :entry_verified?)
    end
  end

  def test_entry_verified_after_single_full_read
    ::Zip::InputStream.open(TestZipFile::TEST_ZIP2.zip_name) do |zis|
      zis.get_next_entry
      zis.read
      assert_predicate(zis, :entry_verified?)
    end
  end

  def test_truncated_member_fails_without_affecting_next_member
    with_truncated_middle_member do |path|
      ::Zip::InputStream.open(path) do |zis|
        first = zis.get_next_entry
        assert_equal('a.txt', first.name)
        assert_equal('A' * 20_000, zis.read)
        assert_predicate(zis, :entry_verified?)

        middle = zis.get_next_entry
        assert_equal('b.txt', middle.name)

        error = assert_raises(::Zip::EntryVerificationError) { zis.read }
        assert_equal(middle, error.entry)
        refute_predicate(zis, :entry_verified?)

        # The failure belongs to b.txt alone; the entry after it can still be
        # located from its own local header and read in full.
        last = zis.get_next_entry
        assert_equal('c.txt', last.name)
        assert_equal('C' * 10_000, zis.read)
        assert_predicate(zis, :entry_verified?)
      end
    end
  end

  def test_preview_then_continue_matches_one_full_read
    with_truncated_middle_member do |path|
      previewed = read_all_members(path, preview: 32)
      whole = read_all_members(path, preview: nil)

      assert_equal(whole, previewed)
      assert_equal(:error, whole['b.txt'])
      assert_equal(:error, previewed['b.txt'])
    end
  end

  def test_reopening_agrees_with_streaming_about_truncated_member
    with_truncated_middle_member do |path|
      outcome = read_all_members(path, preview: nil)

      ::Zip::File.open(path) do |zf|
        %w[a.txt b.txt c.txt].each do |name|
          entry = zf.find_entry(name)
          case outcome[name]
          when :ok
            assert_equal(read_expected(name), zf.read(entry))
          when :error
            assert_raises(::Zip::EntryVerificationError) { zf.read(entry) }
          end
        end
      end
    end
  end

  def test_truncated_member_does_not_consume_next_member_bytes
    # The middle member's compressed data is short but its local header still
    # declares the full length, so its declared end runs past where the next
    # member actually starts. Streaming must not seek into the next member
    # from that bad offset, and the next member must still be readable when
    # accessed on its own.
    with_truncated_middle_member(shorten_declared_size: false) do |path|
      ::Zip::InputStream.open(path) do |zis|
        first = zis.get_next_entry
        assert_equal('a.txt', first.name)
        zis.read
        assert_predicate(zis, :entry_verified?)

        middle = zis.get_next_entry
        assert_equal('b.txt', middle.name)
        assert_raises(::Zip::EntryVerificationError) { zis.read }
      end

      ::Zip::File.open(path) do |zf|
        assert_equal('C' * 10_000, zf.read('c.txt'))
      end
    end
  end

  def test_preview_of_damaged_member_does_not_read_into_next_member
    # A preview of the damaged middle member, and the error that follows it,
    # must consume no bytes beyond the member's own declared compressed data.
    # Otherwise the decompressor can take the start of the next member's
    # header, and the next member can no longer be found afterwards.
    with_truncated_middle_member(shorten_declared_size: false) do |path|
      ::Zip::InputStream.open(path) do |zis|
        zis.get_next_entry
        zis.read
        middle = zis.get_next_entry
        assert_equal('b.txt', middle.name)

        archive_io = zis.instance_variable_get(:@archive_io)
        data_start = archive_io.tell
        declared_end = data_start + middle.compressed_size

        # The preview can come from the member's own deflate data (which
        # inflates further than the damaged stream's declared length), but it
        # must never be taken from c.txt's header.
        preview = zis.read(1)
        refute_nil(preview)
        assert_operator(archive_io.tell, :<=, declared_end)

        assert_raises(::Zip::EntryVerificationError) { zis.read }
        assert_equal(declared_end, archive_io.tell)
      end
    end
  end

  # Builds a three entry archive in `test/data/generated`, where the middle
  # entry's deflate stream is missing its final bytes. With
  # `shorten_declared_size` (the default) the declared compressed size is
  # shortened to match, making it a self-contained truncated stream. Without
  # it, the declared size still claims the full length, so where the next
  # member begins disagrees with it.
  def with_truncated_middle_member(shorten_declared_size: true)
    path = 'test/data/generated/truncated_member.zip'
    write_truncated_zip(path, shorten_declared_size: shorten_declared_size)
    yield path
  ensure
    FileUtils.rm_f(path)
  end

  def read_expected(name)
    { 'a.txt' => 'A' * 20_000, 'b.txt' => 'B' * 8_000, 'c.txt' => 'C' * 10_000 }[name]
  end

  # Reads every member of `path` with a Zip::InputStream, optionally taking a
  # preview of `preview` bytes before reading the rest. Returns a hash of
  # member name to :ok or :error (with the verified state recorded).
  def read_all_members(path, preview:)
    result = {}
    ::Zip::InputStream.open(path) do |zis|
      while (entry = zis.get_next_entry)
        begin
          zis.read(preview) if preview
          zis.read
          result[entry.name] = :ok if zis.entry_verified?
        rescue ::Zip::EntryVerificationError
          result[entry.name] = :error
          break
        end
      end
    end
    result
  end

  def write_truncated_zip(path, shorten_declared_size:)
    contents = {
      'a.txt' => 'A' * 20_000,
      'b.txt' => 'B' * 8_000,
      'c.txt' => 'C' * 10_000
    }

    body = +''.b
    cdir = +''.b
    contents.each_with_index do |(name, data), index|
      offset = body.bytesize
      compressed = raw_deflate(data)
      if index == 1
        declared = shorten_declared_size ? compressed.bytesize - 8 : compressed.bytesize
        compressed = compressed[0, compressed.bytesize - 8]
      else
        declared = compressed.bytesize
      end

      body << local_header(name, data, compressed, declared)
      cdir << cdir_header(name, data, declared, offset)
    end

    cdir_offset = body.bytesize
    body << cdir
    body << [0x06054b50, 0, 0, contents.size, contents.size, cdir.bytesize, cdir_offset, 0]
            .pack('VvvvvVVv')

    FileUtils.mkdir_p(File.dirname(path))
    File.binwrite(path, body)
  end

  def raw_deflate(data)
    deflater = ::Zlib::Deflate.new(::Zlib::DEFAULT_COMPRESSION, -::Zlib::MAX_WBITS)
    compressed = deflater.deflate(data, ::Zlib::FINISH)
    deflater.close
    compressed
  end

  def local_header(name, data, compressed, declared_compressed_size)
    name = name.b
    [
      0x04034b50, 20, 0, ::Zip::COMPRESSION_METHOD_DEFLATE, 0, 0,
      ::Zlib.crc32(data), declared_compressed_size, data.bytesize, name.bytesize, 0
    ].pack('VvvvvvVVVvv') + name + compressed
  end

  def cdir_header(name, data, declared_compressed_size, offset)
    name = name.b
    [
      0x02014b50, 52, 3, 20, 0, ::Zip::COMPRESSION_METHOD_DEFLATE, 0, 0,
      ::Zlib.crc32(data), declared_compressed_size, data.bytesize,
      name.bytesize, 0, 0, 0, 0, 0o100644 << 16, offset
    ].pack('VCCvvvvvVVVvvvvvVV') + name
  end
end
