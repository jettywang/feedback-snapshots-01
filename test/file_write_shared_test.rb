# frozen_string_literal: true

require_relative 'test_helper'

class FileWriteSharedTest < Minitest::Test
  SOURCE_A = 'test/data/generated/shared_source_a.zip'
  SOURCE_B = 'test/data/generated/shared_source_b.zip'

  OUTPUT_A = 'test/data/generated/shared_output_a.zip'
  OUTPUT_B = 'test/data/generated/shared_output_b.zip'

  # Placeholder extra fields the source archives carry, none of which may
  # survive into a shared archive. A shared archive may keep its own
  # shared-attributes record; nothing else.
  PLACEHOLDER_EXTRA_FIELDS =
    %i[zip64 ntfs iunix oldunix aes unknown universaltime].freeze

  def setup
    FileUtils.rm_f([OUTPUT_A, OUTPUT_B])
  end

  def teardown
    FileUtils.rm_f([OUTPUT_A, OUTPUT_B])
  end

  def approved_metadata_a
    {
      'plans/overview.txt' => { mtime: Time.new(2020, 1, 2, 12, 0, 0), permissions: 0o750 },
      'plans/notes.txt' => { mtime: Time.new(2020, 2, 3, 13, 0, 0),
                             atime: Time.new(2020, 2, 4, 14, 0, 0),
                             permissions: 0o640 }
    }
  end

  def approved_metadata_b
    {
      'report.txt' => { mtime: Time.new(2020, 3, 4, 15, 0, 0), permissions: 0o604 }
    }
  end

  def test_write_shared_returns_destination
    assert_equal OUTPUT_A,
                 ::Zip::File.write_shared(SOURCE_A, OUTPUT_A, approved_metadata_a)
  end

  def test_source_archives_contain_placeholder_extra_fields
    assert_placeholder_fields(SOURCE_A, %i[zip64 iunix universaltime])
    assert_placeholder_fields(SOURCE_B, %i[zip64 ntfs unknown])
  end

  def test_source_archive_is_left_intact
    ::Zip::File.open(SOURCE_A) do |zf|
      before = snapshot(zf)
      ::Zip::File.write_shared(SOURCE_A, OUTPUT_A, approved_metadata_a)
      zf.commit
      assert_equal before, snapshot(zf)
    end
  end

  def test_content_is_preserved_exactly
    write_both

    [SOURCE_A, OUTPUT_A].each_slice(2).each do |source, output|
      source_entries = read_with_file(source)
      output_entries = read_with_file(output)
      assert_equal source_entries.map { |e| e[:name] }, output_entries.map { |e| e[:name] }

      output_entries.each do |entry|
        expected = ::Zip::File.open(source) { |zf| zf.read(entry[:name]) }
        actual = ::Zip::File.open(output) { |zf| zf.read(entry[:name]) }
        assert_equal expected, actual, "content of #{entry[:name]} changed"
      end
    end
  end

  def test_shared_archive_keeps_only_names_content_and_approved_metadata
    write_both

    [OUTPUT_A, OUTPUT_B].each do |output|
      ::Zip::File.open(output) do |zf|
        zf.each do |entry|
          leaked = entry.extra.keys & PLACEHOLDER_EXTRA_FIELDS
          assert_empty leaked, "shared entry #{entry.name} still has #{leaked.inspect}"
        end
      end
    end
  end

  def test_c_dir_and_stream_entries_agree
    write_both

    [OUTPUT_A, OUTPUT_B].each do |output|
      file_entries = read_with_file(output)
      stream_entries = read_with_stream(output)
      assert_equal file_entries.size, stream_entries.size

      file_entries.zip(stream_entries).each do |file_entry, stream_entry|
        assert_equal file_entry[:name], stream_entry[:name]
        assert_equal file_entry[:time], stream_entry[:time]
        assert_optional_equal file_entry[:atime], stream_entry[:atime]
        assert_optional_equal file_entry[:ctime], stream_entry[:ctime]
        assert_optional_equal file_entry[:unix_perms], stream_entry[:unix_perms]
        assert_equal file_entry[:extra_fields], stream_entry[:extra_fields]
      end
    end
  end

  def test_times_are_the_approved_ones_via_both_readers
    write_both

    assert_shared_metadata(read_with_file(OUTPUT_A), approved_metadata_a)
    assert_shared_metadata(read_with_stream(OUTPUT_A), approved_metadata_a)
    assert_shared_metadata(read_with_file(OUTPUT_B), approved_metadata_b)
    assert_shared_metadata(read_with_stream(OUTPUT_B), approved_metadata_b)
  end

  def test_permissions_are_the_approved_ones_via_both_readers
    write_both

    assert_approved_permissions(read_with_file(OUTPUT_A), approved_metadata_a)
    assert_approved_permissions(read_with_stream(OUTPUT_A), approved_metadata_a)
    assert_approved_permissions(read_with_file(OUTPUT_B), approved_metadata_b)
    assert_approved_permissions(read_with_stream(OUTPUT_B), approved_metadata_b)
  end

  def test_entries_without_approved_metadata_have_no_extension_records
    output = 'test/data/generated/shared_no_metadata.zip'
    ::Zip::File.write_shared(SOURCE_B, output)

    [read_with_file(output), read_with_stream(output)].each do |entries|
      entries.each do |entry|
        assert_empty entry[:extra_fields], "#{entry[:name]} should have no extra fields"
        assert_nil entry[:unix_perms]
      end
    end

    assert system("unzip -tqq #{output}"), 'shared archive should still be readable externally'
  ensure
    FileUtils.rm_f(output)
  end

  def test_unapproved_permissions_are_not_published
    write_both

    entry = read_with_file(OUTPUT_B).find { |e| e[:name] == 'assets/placeholder.txt' }
    refute_nil entry
    assert_nil entry[:unix_perms]
  end

  def test_external_unzip_extracts_approved_content_and_permissions
    write_both

    [OUTPUT_A, OUTPUT_B].each do |output|
      assert(system("unzip -tqq #{output}"), "#{output} failed unzip integrity check")
      assert_approved_extraction(output)
    end
  end

  def test_symlink_entries_are_skipped
    source = 'test/data/generated/shared_symlink_source.zip'
    ::Zip::File.open(source, create: true) do |zf|
      entry = ::Zip::Entry.new(nil, 'link')
      entry.instance_variable_set(:@ftype, :symlink)
      entry.unix_perms = 0o777
      zf.get_output_stream(entry) { |os| os << 'target.txt' }
    end

    output = 'test/data/generated/shared_symlink_output.zip'
    capture_io { ::Zip::File.write_shared(source, output) }

    ::Zip::File.open(output) { |zf| assert_empty zf.entries }
  ensure
    FileUtils.rm_f([source, output])
  end

  def test_destination_can_be_the_source_archive
    source = 'test/data/generated/shared_in_place.zip'
    FileUtils.cp(SOURCE_B, source)
    ::Zip::File.write_shared(source, source, 'report.txt' => { mtime: Time.new(2020, 3, 4, 15, 0, 0) })

    entries = read_with_file(source)
    assert_equal %w[report.txt assets/placeholder.txt], entries.map { |e| e[:name] }
    assert_equal "Report placeholder content.\n",
                 ::Zip::File.open(source) { |zf| zf.read('report.txt') }
  ensure
    FileUtils.rm_f(source)
  end

  def test_metadata_can_be_keyed_by_entry
    source_entry = ::Zip::File.open(SOURCE_B, &:entries).find { |e| e.name == 'report.txt' }
    output = 'test/data/generated/shared_entry_keyed.zip'
    ::Zip::File.write_shared(SOURCE_B, output, source_entry => %i[mtime])

    entry = read_with_file(output).find { |e| e[:name] == 'report.txt' }
    expected = ::Zip::File.open(SOURCE_B) { |zf| zf.find_entry('report.txt').time.to_i }
    assert_equal expected, entry[:time]
  ensure
    FileUtils.rm_f(output)
  end

  def test_destination_can_be_an_io
    output = StringIO.new
    ::Zip::File.write_shared(SOURCE_B, output, approved_metadata_b)

    entries = read_with_stream_from_io(StringIO.new(output.string))
    assert_equal 2, entries.size
    assert_equal 'report.txt', entries.first[:name]
  end

  def test_approve_by_type_uses_the_entry_values
    output = 'test/data/generated/shared_approve_by_type.zip'
    ::Zip::File.write_shared(SOURCE_A, output, 'plans/notes.txt' => %i[atime ctime])

    source_entry = ::Zip::File.open(SOURCE_A) { |zf| zf.find_entry('plans/notes.txt') }
    entry = read_with_file(output).find { |e| e[:name] == 'plans/notes.txt' }
    assert_equal source_entry.atime.to_i, entry[:atime]
    assert_equal source_entry.ctime.to_i, entry[:ctime]
    assert_nil entry[:unix_perms]
  ensure
    FileUtils.rm_f(output)
  end

  private

  def write_both
    ::Zip::File.write_shared(SOURCE_A, OUTPUT_A, approved_metadata_a)
    ::Zip::File.write_shared(SOURCE_B, OUTPUT_B, approved_metadata_b)
  end

  def snapshot(zf)
    zf.entries.map do |entry|
      [entry.name, entry.extra.keys.sort, entry.unix_perms, entry.comment,
       entry.external_file_attributes]
    end
  end

  def assert_placeholder_fields(source, expected)
    fields = []
    ::Zip::File.open(source) { |zf| zf.each { |entry| fields.concat(entry.extra.keys) } }
    missing = expected - fields
    assert_empty missing, "#{source} is missing placeholder fields #{missing.inspect}"
  end

  def read_with_file(output)
    ::Zip::File.open(output) { |zf| zf.entries.map { |entry| entry_attributes(entry) } }
  end

  def read_with_stream(output)
    entries = []
    ::Zip::InputStream.open(output) do |zis|
      while (entry = zis.get_next_entry)
        entries << entry_attributes(entry)
      end
    end
    entries
  end

  def read_with_stream_from_io(io)
    entries = []
    ::Zip::InputStream.open(io) do |zis|
      while (entry = zis.get_next_entry)
        entries << entry_attributes(entry)
      end
    end
    entries
  end

  def entry_attributes(entry)
    {
      name: entry.name,
      time: entry.time && entry.time.to_i,
      atime: entry.atime && entry.atime.to_i,
      ctime: entry.ctime && entry.ctime.to_i,
      unix_perms: entry.unix_perms,
      extra_fields: entry.extra.keys.sort
    }
  end

  def assert_shared_metadata(entries, metadata)
    metadata.each do |name, expected|
      entry = entries.find { |candidate| candidate[:name] == name }
      refute_nil entry, "shared archive is missing #{name}"

      assert_equal expected[:mtime].to_i, entry[:time]
      assert_optional_equal expected[:atime]&.to_i, entry[:atime]
      assert_includes entry[:extra_fields], :sharedattributes
    end
  end

  def assert_optional_equal(expected, actual)
    if expected.nil?
      assert_nil actual
    else
      assert_equal expected, actual
    end
  end

  def assert_approved_permissions(entries, metadata)
    metadata.each do |name, expected|
      next unless expected.key?(:permissions)

      entry = entries.find { |candidate| candidate[:name] == name }
      refute_nil entry, "shared archive is missing #{name}"
      assert_equal expected[:permissions], entry[:unix_perms]
    end
  end

  def assert_approved_extraction(output)
    Dir.mktmpdir do |dir|
      assert(system("unzip -q #{output} -d #{dir}"), "could not extract #{output}")

      case output
      when OUTPUT_A
        assert_equal "Overview placeholder content.\n",
                     ::File.read(::File.join(dir, 'plans/overview.txt'))
        assert_equal "Notes placeholder content.\n",
                     ::File.read(::File.join(dir, 'plans/notes.txt'))
        assert_equal 0o750, ::File.stat(::File.join(dir, 'plans/overview.txt')).mode & 0o777
        assert_equal 0o640, ::File.stat(::File.join(dir, 'plans/notes.txt')).mode & 0o777
      else
        assert_equal "Report placeholder content.\n", ::File.read(::File.join(dir, 'report.txt'))
        assert_equal 0o604, ::File.stat(::File.join(dir, 'report.txt')).mode & 0o777
      end
    end
  end
end
