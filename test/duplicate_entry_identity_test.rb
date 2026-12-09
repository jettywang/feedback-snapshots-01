# frozen_string_literal: true

require_relative 'test_helper'

# Regression coverage for FB-20261209-SS-B20: archives may contain several
# records that share a display name (including the `name` vs `name/`
# normalization that EntrySet's name key applies). A checker that picks
# members by central-directory write order must see the same Entry objects
# in that physical order, with each entry's type and bytes belonging to that
# same record. A damaged directory record stays at its own position and fails
# explicitly when opened; a healthy same-name neighbour must never be returned
# in its place.
class DuplicateEntryIdentityTest < Minitest::Test
  LH_SIG = 0x04034b50
  CD_SIG = 0x02014b50
  EOCD_SIG = 0x06054b50

  def setup
    Zip.reset!
    Zip.allow_duplicate_entry_names = true
  end

  def teardown
    Zip.reset!
  end

  # Build a minimal STORED zip from raw record specs. Each spec may override
  # the local/central name, the cdir local-header offset, or corrupt the
  # local header magic after assembly.
  def build_zip(specs)
    out = StringIO.new
    locals = []

    specs.each do |spec|
      name = spec[:name].to_s.dup
      name << '/' if spec[:dir] && !name.end_with?('/')
      local_name = spec[:local_name] || name
      data = (spec[:data] || '').b

      if spec[:drop_local]
        locals << { offset: spec[:forced_offset] || out.tell }
        next
      end

      offset = out.tell
      locals << { offset: offset }
      out << [spec[:local_sig] || LH_SIG, 20, 0, Zip::Entry::STORED, 0, 0x21,
              Zlib.crc32(data), data.bytesize, data.bytesize,
              local_name.bytesize, 0].pack('VvvvvvVVVvv')
      out << local_name.b
      out << data.b
      out << (spec[:pad] || '').b
    end

    cd_offset = out.tell
    specs.each_with_index do |spec, index|
      name = spec[:name].to_s.dup
      name << '/' if spec[:dir] && !name.end_with?('/')
      cdir_name = spec[:cdir_name] || name
      data = (spec[:data] || '').b
      offset = spec[:cdir_offset] || locals[index][:offset]
      external =
        if spec.key?(:cdir_external)
          spec[:cdir_external]
        elsif spec[:cdir_ftype] == :file || (!spec[:dir] && spec[:cdir_ftype].nil?)
          ((0o100000 | 0o0644) << 16)
        else
          ((0o040000 | 0o0755) << 16)
        end

      out << [spec[:cdir_sig] || CD_SIG, 20, 3, 20, 0, Zip::Entry::STORED,
              0, 0x21, Zlib.crc32(data), data.bytesize, data.bytesize,
              cdir_name.bytesize, 0, 0, 0, 0, external, offset].pack(
        'VCCvvvvvVVVvvvvvVV'
      )
      out << cdir_name.b
    end

    cd_size = out.tell - cd_offset
    count = specs.size
    out << [EOCD_SIG, 0, 0, count, count, cd_size, cd_offset, 0].pack('VvvvvVVv')
    blob = out.string.force_encoding(Encoding::ASCII_8BIT)

    specs.each_with_index do |spec, index|
      next unless spec[:corrupt_local_magic]

      offset = locals[index][:offset]
      blob[offset, 4] = "\x00\x00\x00\x00".b
    end

    blob
  end

  def read_bytes(zf, entry)
    zf.get_input_stream(entry, &:read)
  end

  def test_entries_keep_central_directory_write_order_across_interleaved_duplicates
    blob = build_zip([
      { name: 'shared', data: 'first-shared-bytes' },
      { name: 'middle.txt', data: 'middle-bytes' },
      { name: 'shared/', dir: true },
      { name: 'after.txt', data: 'after-bytes' },
      { name: 'shared', data: 'last-shared-bytes' }
    ])

    Zip::File.open_buffer(StringIO.new(blob)) do |zf|
      assert_equal(
        ['shared', 'middle.txt', 'shared/', 'after.txt', 'shared'],
        zf.entries.map(&:name)
      )

      expected = [
        ['shared', :file, 'first-shared-bytes'],
        ['middle.txt', :file, 'middle-bytes'],
        ['shared/', :directory, ''],
        ['after.txt', :file, 'after-bytes'],
        ['shared', :file, 'last-shared-bytes']
      ]

      zf.entries.each_with_index do |entry, index|
        name, ftype, bytes = expected[index]
        assert_equal(name, entry.name, "position #{index} name")
        assert_equal(ftype, entry.ftype, "position #{index} type")
        assert_equal(bytes, read_bytes(zf, entry), "position #{index} bytes")
      end
    end
  end

  def test_damaged_directory_record_fails_at_its_physical_position
    blob = build_zip([
      { name: 'dup', data: 'healthy-one' },
      { name: 'dup/', dir: true, corrupt_local_magic: true },
      { name: 'dup', data: 'healthy-two' }
    ])

    Zip::File.open_buffer(StringIO.new(blob)) do |zf|
      assert_equal(['dup', 'dup/', 'dup'], zf.entries.map(&:name))

      damaged = zf.entries[1]
      assert_equal('dup/', damaged.name)
      assert(damaged.directory?)

      error = assert_raises(Zip::Error) { zf.read(damaged) }
      assert_includes(error.message, 'dup')

      assert_equal('healthy-one', read_bytes(zf, zf.entries[0]))
      assert_equal('healthy-two', read_bytes(zf, zf.entries[2]))
    end
  end

  def test_misaligned_directory_offset_is_not_impersonated_by_another_same_name_entry
    blob = build_zip([
      { name: 'dup', data: 'first-file-bytes' },
      { name: 'dup/', dir: true, cdir_offset: 0 },
      { name: 'dup', data: 'second-file-bytes' }
    ])

    Zip::File.open_buffer(StringIO.new(blob)) do |zf|
      damaged = zf.entries[1]
      assert_equal('dup/', damaged.name)
      assert(damaged.directory?)

      assert_raises(Zip::Error) { zf.read(damaged) }

      assert_equal('first-file-bytes', read_bytes(zf, zf.entries[0]))
      assert_equal('second-file-bytes', read_bytes(zf, zf.entries[2]))
    end
  end

  def test_legacy_duplicate_fixture_keeps_order_type_and_bytes
    Zip::File.open('test/data/DuplicateEntryNames.zip') do |zf|
      assert_equal(3, zf.size)
      assert_equal(['dup.txt', 'dup.txt', 'unique.txt'], zf.entries.map(&:name))

      dup_entries = zf.find_entry('dup.txt')
      assert_equal(2, dup_entries.size)
      assert_equal(["first content\n", "second content\n"],
                   dup_entries.map { |entry| read_bytes(zf, entry) })
      assert_equal("unique content\n", zf.read('unique.txt'))
    end
  end
end
