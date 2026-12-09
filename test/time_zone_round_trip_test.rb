# frozen_string_literal: true

require 'rbconfig'
require_relative 'test_helper'

# Reads the same archive from separate processes in different timezones and
# checks that the three kinds of timestamp outcome stay distinguishable, and
# that editing an unrelated member preserves the raw DOS fields and unknown
# extra data of the other entries.
class ZipTimeZoneRoundTripTest < Minitest::Test
  DOS_MIN_DATE = 0x0021 # 1980-01-01
  INVALID_DATE = 0x0000 # month 0, day 0: not a calendar date
  UT_EPOCH = 1_609_459_200 # 2021-01-01T00:00:00Z

  WORKER = <<~RUBY
    require 'zip'
    Zip.warn_invalid_date = false
    Zip::File.open(ARGV[0]) do |zf|
      zf.each do |entry|
        time = entry.time
        puts [entry.name, time && time.to_i, time && time.utc_offset,
              entry.absolute_time?, entry.extra.keys.join(',')].join('|')
      end
    end
  RUBY

  UNKNOWN_FIELD = "ZZ\x05\x00HELLO".b
  UT_FIELD = "UT\x05\x00\x01".b + [UT_EPOCH].pack('l<')

  def setup
    @tmp_dir = Dir.mktmpdir('zip-time')
  end

  def teardown
    Zip.warn_invalid_date = true
    FileUtils.rm_rf(@tmp_dir)
  end

  def test_two_timezones_distinguish_invalid_utc_and_local_times
    archive = File.join(@tmp_dir, 'legacy.zip')
    File.binwrite(archive, build_archive(
                                [
                                  ['invalid_dos.txt', INVALID_DATE, 0x0000, '', ''],
                                  ['utc_only.txt', INVALID_DATE, 0x0000, UT_FIELD, UT_FIELD],
                                  ['local_dos.txt', 0x5021, 0x0000, '', '']
                                ]
                              ))

    tokyo = read_in_zone(archive, 'Asia/Tokyo')
    new_york = read_in_zone(archive, 'America/New_York')

    assert_equal(%w[invalid_dos.txt utc_only.txt local_dos.txt], tokyo.keys)

    # The invalid DOS date has no representable local time; it must not be
    # replaced by the current wall clock or by a value borrowed from another
    # field. Both zones agree there is no time.
    assert_nil(tokyo['invalid_dos.txt'][:epoch])
    assert_nil(new_york['invalid_dos.txt'][:epoch])
    refute(tokyo['invalid_dos.txt'][:absolute])

    # The UT extra carries an absolute UTC instant, so both zones read the
    # same epoch and mark it as absolute.
    assert_equal(UT_EPOCH, tokyo['utc_only.txt'][:epoch])
    assert_equal(UT_EPOCH, new_york['utc_only.txt'][:epoch])
    assert_equal(0, tokyo['utc_only.txt'][:utc_offset])
    assert_equal(0, new_york['utc_only.txt'][:utc_offset])
    assert(tokyo['utc_only.txt'][:absolute])

    # The plain DOS date is local wall-clock data: the same digits, but a
    # different epoch in each zone, and never marked absolute.
    local = 'local_dos.txt'
    assert_equal([2020, 1, 1, 0, 0, 0], local_fields(new_york[local][:epoch], 'America/New_York'))
    assert_equal([2020, 1, 1, 0, 0, 0], local_fields(tokyo[local][:epoch], 'Asia/Tokyo'))
    refute(tokyo[local][:absolute])
    refute(new_york[local][:absolute])
    assert_equal(32_400, tokyo[local][:utc_offset])
    assert_equal(-18_000, new_york[local][:utc_offset])
  end

  def test_rewrite_preserves_time_validity_and_unknown_extras
    archive = File.join(@tmp_dir, 'edit.zip')
    specs = [
      ['invalid_dos.txt', INVALID_DATE, 0x0000, '', ''],
      ['utc_only.txt', INVALID_DATE, 0x0000, UT_FIELD, UT_FIELD],
      ['unknown_extra.txt', 0x5021, 0x0000, UNKNOWN_FIELD, UNKNOWN_FIELD],
      ['healthy.txt', 0x5021, 0x0000, '', '']
    ]
    File.binwrite(archive, build_archive(specs))

    before = read_header_fields(archive)
    Zip::File.open(archive) do |zf|
      zf.get_output_stream('healthy.txt') { |stream| stream.write('changed contents') }
    end
    after = read_header_fields(archive)
    readback = read_in_zone(archive, 'Asia/Tokyo')

    # Every entry except the edited one keeps its exact DOS fields and its
    # unknown extra bytes.
    %w[invalid_dos.txt utc_only.txt unknown_extra.txt].each do |name|
      assert_equal(before[name][:local_dos], after[name][:local_dos], name)
      assert_equal(before[name][:cdir_dos], after[name][:cdir_dos], name)
      assert_equal(before[name][:local_extra], after[name][:local_extra], name)
      assert_equal(before[name][:cdir_extra], after[name][:cdir_extra], name)
    end

    # The invalid entry is still invalid, and the UT entry still reports the
    # same absolute instant.
    assert_nil(readback['invalid_dos.txt'][:epoch])
    assert_equal(UT_EPOCH, readback['utc_only.txt'][:epoch])
    assert(readback['utc_only.txt'][:absolute])

    # Unknown extra data is still attached to the entry that carried it.
    assert_includes(readback['unknown_extra.txt'][:keys], 'unknown')
    assert_equal('changed contents', Zip::File.open(archive) { |zf| zf.read('healthy.txt') })
  end

  def test_body_only_edit_keeps_entry_time
    archive = File.join(@tmp_dir, 'body_edit.zip')
    File.binwrite(archive, build_archive([['utc_only.txt', INVALID_DATE, 0x0000, UT_FIELD, UT_FIELD]]))

    before = read_header_fields(archive)['utc_only.txt']
    Zip::File.open(archive) do |zf|
      zf.get_output_stream('utc_only.txt') { |stream| stream.write('new body') }
    end
    after = read_header_fields(archive)['utc_only.txt']

    assert_equal(before[:local_dos], after[:local_dos])
    assert_equal(before[:cdir_dos], after[:cdir_dos])
    assert_equal(UT_EPOCH,
                 Zip::File.open(archive) { |zf| zf.get_entry('utc_only.txt').time.to_i })
  end

  def test_rewrite_replaces_invalid_date_when_entry_time_is_set
    archive = File.join(@tmp_dir, 'retime.zip')
    File.binwrite(archive, build_archive([['invalid_dos.txt', INVALID_DATE, 0x0000, '', '']]))

    Zip::File.open(archive) do |zf|
      entry = zf.get_entry('invalid_dos.txt')
      entry.time = Time.utc(2020, 1, 1, 12, 0, 0)
      zf.get_output_stream('invalid_dos.txt') { |stream| stream.write('new') }
    end

    fields = read_header_fields(archive)['invalid_dos.txt']
    assert_equal(0x2000, fields[:local_dos][:time])
    assert_equal(0x5021, fields[:local_dos][:date])

    entry = Zip::File.open(archive) { |zf| zf.get_entry('invalid_dos.txt') }
    # `time=` stores the wall-clock fields of the value in the absolute extra
    # field, matching the DOS fields written above.
    # `time=` stores the value's wall-clock digits as UTC in the extra field.
    assert_equal(Time.new(2020, 1, 1, 12, 0, 0).getutc.to_i, entry.time.to_i)
    assert(entry.absolute_time?)
  end

  private

  # The wall-clock digits a reader in `zone` reports for `epoch`.
  def local_fields(epoch, zone)
    with_zone(zone) { Time.at(epoch).then { |t| [t.year, t.month, t.day, t.hour, t.min, t.sec] } }
  end

  def with_zone(zone)
    old = ENV['TZ']
    ENV['TZ'] = zone
    yield
  ensure
    ENV['TZ'] = old
  end

  def read_in_zone(archive, zone)
    worker = File.join(@tmp_dir, 'worker.rb')
    File.binwrite(worker, WORKER)
    output = IO.popen({ 'TZ' => zone }, [RbConfig.ruby, '-I', File.expand_path('../lib', __dir__),
                                         worker, archive], &:read)
    assert_equal(0, $CHILD_STATUS.exitstatus, output) if defined?($CHILD_STATUS)
    output.lines.to_h do |line|
      name, epoch, offset, absolute, keys = line.chomp.split('|')
      [name, { epoch: epoch.empty? ? nil : epoch.to_i, utc_offset: offset.to_i,
               absolute: absolute == 'true', keys: keys.to_s }]
    end
  end

  def build_archive(specs)
    locals = +''.b
    central = +''.b
    specs.each do |name, dos_date, dos_time, cdir_extra, local_extra|
      data = "payload of #{name}\n".b
      crc = ::Zlib.crc32(data)
      name_bytes = name.b
      local = [
        0x04034b50, 20, 0, 0, dos_time, dos_date,
        crc, data.bytesize, data.bytesize, name_bytes.bytesize, local_extra.bytesize
      ].pack('VvvvvvVVVvv') + name_bytes + local_extra.b + data
      central_entry = [
        0x02014b50, 20, 0, 20, 0, 0, dos_time, dos_date,
        crc, data.bytesize, data.bytesize, name_bytes.bytesize, cdir_extra.bytesize,
        0, 0, 0, 0, 0
      ].pack('VCCvvvvvVVVvvvvvVV') + name_bytes + cdir_extra.b
      central_entry[42, 4] = [locals.bytesize].pack('V')
      locals << local
      central << central_entry
    end
    locals + central +
      [0x06054b50, 0, 0, specs.size, specs.size, central.bytesize, locals.bytesize, 0]
      .pack('VvvvvVVv')
  end

  def read_header_fields(archive)
    data = File.binread(archive)
    eocd = data.rindex("PK\x05\x06".b)
    count = data[eocd + 10, 2].unpack1('v')
    offset = data[eocd + 16, 4].unpack1('V')
    result = {}
    count.times do
      fields = data[offset, 46].unpack('VCCvvvvvVVVvvvvvVV')
      name_length, extra_length, comment_length = fields[11], fields[12], fields[13]
      local_offset = fields[17]

      name = data[offset + 46, name_length]
      cdir_extra = data[offset + 46 + name_length, extra_length]
      local_header = data[local_offset, 30].unpack('VvvvvvVVVvv')
      local_extra = data[local_offset + 30 + local_header[9], local_header[10]]
      result[name] = {
        local_dos:  { time: local_header[4], date: local_header[5] },
        cdir_dos:   { time: fields[6], date: fields[7] },
        local_extra: local_extra, cdir_extra: cdir_extra
      }
      offset += 46 + name_length + extra_length + comment_length
    end
    result
  end
end
