# frozen_string_literal: true

require_relative 'test_helper'

class SplitIntakeTest < Minitest::Test
  ARCHIVE_NAME = 'backup.zip'
  SEGMENT_SIZE = 65_536
  SEGMENT_COUNT = 3
  WORK_DIR = 'test/data/generated/split_intake'
  SET_A_DIR = "#{WORK_DIR}/set_a"
  SET_B_DIR = "#{WORK_DIR}/set_b"
  INTAKE_DIR = "#{WORK_DIR}/intake"
  ENTRY_NAMES = %w[alpha.txt beta.txt gamma.txt].freeze

  def setup
    FileUtils.rm_rf(WORK_DIR)
    FileUtils.mkdir_p(WORK_DIR)
    @set_a = build_archive_set(SET_A_DIR, seed: 1234)
    @set_b = build_archive_set(SET_B_DIR, seed: 9876)
  end

  def teardown
    FileUtils.rm_rf(WORK_DIR)
  end

  def test_sets_share_file_names_and_a_member_spans_a_volume_boundary
    assert_equal SEGMENT_COUNT, @set_a[:segments].size
    assert_equal SEGMENT_COUNT, @set_b[:segments].size

    names_a = @set_a[:segments].values.map { |path| File.basename(path) }
    names_b = @set_b[:segments].values.map { |path| File.basename(path) }
    assert_equal names_a, names_b

    ::Zip::File.open(@set_a[:zip]) do |zip_file|
      entry = zip_file.get_entry('beta.txt')
      assert_operator entry.local_header_offset, :<, SEGMENT_SIZE
      assert_operator entry.local_header_offset + entry.compressed_size, :>, SEGMENT_SIZE
    end
  end

  def test_out_of_order_delivery_is_resumable
    intake = ::Zip::SplitIntake.open(INTAKE_DIR, ARCHIVE_NAME, segments: SEGMENT_COUNT)
    assert_equal :registered, intake.receive(@set_a[:segments][3])
    assert_equal :registered, intake.receive(@set_a[:segments][1])
    assert_equal :receiving, intake.status
    refute intake.confirmed?

    resumed = ::Zip::SplitIntake.resume(INTAKE_DIR)
    assert_equal :approved, resumed.volume_status(1)
    assert_equal :missing, resumed.volume_status(2)
    assert_equal :approved, resumed.volume_status(3)

    assert_equal :registered, resumed.receive(@set_a[:segments][2])
    assert resumed.confirmed?
    assert_equal :ready, resumed.status
  end

  def test_replayed_volume_is_confirmed_only_once
    intake = open_full_intake
    record_before = File.read(intake.record_path)

    assert_equal :duplicate, intake.receive(@set_a[:segments][1])
    assert_equal record_before, File.read(intake.record_path)
    assert_equal SEGMENT_COUNT, intake.approved_volumes.size
    assert_equal :ready, intake.status
  end

  def test_conflicting_candidate_waits_for_custodian_resolution
    intake = open_full_intake
    approved_digest = intake.approved_volumes[2]['sha256']

    assert_equal :conflict_pending, intake.receive(@set_b[:segments][2])
    assert_equal :conflict_pending, intake.status
    assert_equal :conflict_pending, intake.volume_status(2)
    refute intake.confirmed?

    conflict = intake.pending_conflicts[2]
    assert_equal Digest::SHA256.file(@set_b[:segments][2]).hexdigest, conflict['sha256']
    assert_raises(::Zip::Error) { intake.finalize }

    assert_equal :resolved, intake.resolve(2, keep: :approved)
    assert_empty intake.pending_conflicts
    assert_equal approved_digest, intake.approved_volumes[2]['sha256']
    assert intake.confirmed?
    refute File.exist?(File.join(INTAKE_DIR, 'pending', conflict['file']))
  end

  def test_finalize_verifies_contents_and_issues_credential
    intake = open_full_intake
    intake.receive(@set_b[:segments][2])
    intake.resolve(2, keep: :approved)

    credential = intake.finalize
    assert intake.finalized?
    assert_equal :finalized, intake.status
    assert File.exist?(intake.credential_path)

    (1..SEGMENT_COUNT).each do |number|
      refute File.writable?(intake.volume_path(number)), "volume #{number} should be read-only"
      expected = Digest::SHA256.file(@set_a[:segments][number]).hexdigest
      assert_equal expected, credential['volume_digests'][format('%03d', number)]
    end

    assert_equal Digest::SHA256.file(@set_a[:zip]).hexdigest, credential['archive_sha256']

    members = credential['members'].to_h { |member| [member['name'], member] }
    assert_equal ENTRY_NAMES.sort, members.keys.sort
    @set_a[:contents].each do |name, content|
      assert_equal Digest::SHA256.hexdigest(content), members[name]['sha256']
      assert_equal content.bytesize, members[name]['size']
      assert_equal Zlib.crc32(content), members[name]['crc'].to_i(16)
    end

    resumed = ::Zip::SplitIntake.resume(INTAKE_DIR)
    assert resumed.finalized?
    assert_raises(::Zip::Error) { resumed.receive(@set_a[:segments][1]) }
  end

  def test_file_names_alone_do_not_confirm_identity
    intake = ::Zip::SplitIntake.open(INTAKE_DIR, ARCHIVE_NAME, segments: SEGMENT_COUNT)
    @set_a[:segments].each_value { |path| FileUtils.cp(path, INTAKE_DIR) }

    assert_equal :receiving, intake.status
    refute intake.confirmed?
    error = assert_raises(::Zip::Error) { intake.finalize }
    assert_match(/missing volumes 1, 2, 3/, error.message)
  end

  def test_last_volume_directory_alone_does_not_confirm_identity
    intake = ::Zip::SplitIntake.open(INTAKE_DIR, ARCHIVE_NAME, segments: SEGMENT_COUNT)
    intake.receive(@set_a[:segments][SEGMENT_COUNT])

    assert_equal ENTRY_NAMES.sort, central_directory_names(@set_a[:segments][SEGMENT_COUNT]).sort
    refute intake.confirmed?
    assert_raises(::Zip::Error) { intake.finalize }
  end

  def test_receive_rejects_foreign_or_out_of_range_volumes
    intake = ::Zip::SplitIntake.open(INTAKE_DIR, ARCHIVE_NAME, segments: SEGMENT_COUNT)
    assert_raises(::Zip::Error) { intake.receive(@set_a[:zip]) }

    stray = File.join(WORK_DIR, format('%s.%03d', ARCHIVE_NAME, SEGMENT_COUNT + 1))
    FileUtils.cp(@set_a[:segments][1], stray)
    assert_raises(::Zip::Error) { intake.receive(stray) }
  end

  def test_open_refuses_to_clobber_an_existing_record
    ::Zip::SplitIntake.open(INTAKE_DIR, ARCHIVE_NAME, segments: SEGMENT_COUNT)
    assert_raises(::Zip::Error) do
      ::Zip::SplitIntake.open(INTAKE_DIR, ARCHIVE_NAME, segments: SEGMENT_COUNT)
    end
  end

  private

  def build_archive_set(dir, seed:)
    FileUtils.mkdir_p(dir)
    contents = {
      'alpha.txt' => "alpha-#{seed}\n" * 200,
      'beta.txt' => Random.new(seed).bytes(140_000),
      'gamma.txt' => "gamma-#{seed}\n" * 300
    }
    zip_path = File.join(dir, ARCHIVE_NAME)
    ::Zip::File.open(zip_path, create: true) do |zip_file|
      contents.each do |name, content|
        zip_file.get_output_stream(name) { |stream| stream.write(content) }
      end
    end
    segment_count = ::Zip::File.split(zip_path, segment_size: SEGMENT_SIZE, delete_original: false)
    segments = (1..segment_count).to_h do |number|
      [number, File.join(dir, format('%s.%03d', ARCHIVE_NAME, number))]
    end
    { zip: zip_path, segments: segments, contents: contents }
  end

  def open_full_intake
    intake = ::Zip::SplitIntake.open(INTAKE_DIR, ARCHIVE_NAME, segments: SEGMENT_COUNT)
    [3, 1, 2].each { |number| intake.receive(@set_a[:segments][number]) }
    intake
  end

  def central_directory_names(segment_path)
    data = File.binread(segment_path)
    eocd = data.rindex("PK\x05\x06")
    return [] unless eocd

    entry_count, cdir_size = data.byteslice(eocd + 10, 6).unpack('vV')
    position = eocd - cdir_size
    names = []
    entry_count.times do
      break names unless data.byteslice(position, 4) == "PK\x01\x02"

      name_length, extra_length, comment_length = data.byteslice(position + 28, 6).unpack('v3')
      names << data.byteslice(position + 46, name_length)
      position += 46 + name_length + extra_length + comment_length
    end
    names
  end
end
