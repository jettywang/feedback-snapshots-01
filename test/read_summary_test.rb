# frozen_string_literal: true

require_relative 'test_helper'

class ReadSummaryTest < Minitest::Test
  def setup
    @buffer = ::Zip::OutputStream.write_buffer do |zos|
      zos.put_next_entry('complete.txt')
      zos << 'complete entry contents'
      zos.put_next_entry('partial.txt')
      zos << 'partial entry contents that are never fully read'
      zos.put_next_entry('untouched.txt')
      zos << 'untouched entry contents'
    end
  end

  def teardown
    ::Zip.reset!
  end

  def test_reports_a_completed_and_a_partially_read_entry
    summary = ::Zip::ReadSummary.new

    ::Zip::InputStream.open(@buffer, summary: summary) do |zis|
      entry = zis.get_next_entry
      assert_equal('complete.txt', entry.name)
      assert_equal('complete entry contents', zis.read)

      entry = zis.get_next_entry
      assert_equal('partial.txt', entry.name)
      assert_equal('partial', zis.read(7))
      assert_equal(30, zis.pos)
    end

    assert_equal(
      [
        { name: 'complete.txt', status: :complete, bytes_consumed: 23 },
        { name: 'partial.txt', status: :stopped, bytes_consumed: 7 }
      ],
      summary.to_h[:entries]
    )
    assert_equal(1, summary.to_h[:completed])
    assert_equal(1, summary.to_h[:stopped])
    assert_equal(0, summary.to_h[:failed])
    assert_equal(30, summary.to_h[:bytes_consumed])
  end

  def test_marks_the_untouched_entry_only_when_it_is_opened
    summary = ::Zip::ReadSummary.new

    ::Zip::InputStream.open(@buffer, summary: summary) do |zis|
      zis.get_next_entry
      zis.read
    end

    assert_equal(['complete.txt'], summary.entries.map(&:name))
  end

  def test_advancing_to_the_next_entry_records_the_previous_entry_as_stopped
    summary = ::Zip::ReadSummary.new

    ::Zip::InputStream.open(@buffer, summary: summary) do |zis|
      zis.get_next_entry
      zis.read(3)
      zis.get_next_entry
      zis.read
    end

    assert_equal(
      [
        { name: 'complete.txt', status: :stopped, bytes_consumed: 3 },
        { name: 'partial.txt', status: :complete, bytes_consumed: 48 }
      ],
      summary.to_h[:entries]
    )
  end

  def test_a_shared_summary_collects_entries_from_multiple_streams
    summary = ::Zip::ReadSummary.new

    ::Zip::InputStream.open(@buffer, summary: summary) do |zis|
      zis.get_next_entry
      zis.read
    end

    second = ::Zip::OutputStream.write_buffer do |zos|
      zos.put_next_entry('second-a.txt')
      zos << 'second a'
      zos.put_next_entry('second-b.txt')
      zos << 'second b'
    end

    ::Zip::InputStream.open(second, summary: summary) do |zis|
      zis.get_next_entry
      zis.read
      zis.get_next_entry
      zis.read(2)
    end

    assert_equal(
      ['complete.txt', 'second-a.txt', 'second-b.txt'],
      summary.entries.map(&:name)
    )
    assert_equal(%i[complete complete stopped], summary.entries.map(&:status))
    assert_equal(33, summary.bytes_consumed)
  end

  def test_rewind_restarts_the_current_entry_record
    summary = ::Zip::ReadSummary.new

    ::Zip::InputStream.open(@buffer, summary: summary) do |zis|
      zis.get_next_entry
      zis.read(5)
      zis.rewind
      zis.read
    end

    assert_equal(
      [{ name: 'complete.txt', status: :complete, bytes_consumed: 23 }],
      summary.to_h[:entries]
    )
  end

  def test_marks_an_entry_opened_but_not_read_as_stopped_with_zero_bytes
    summary = ::Zip::ReadSummary.new

    ::Zip::InputStream.open(@buffer, summary: summary) do |zis|
      zis.get_next_entry
      zis.read
      zis.get_next_entry
    end

    assert_equal(
      { name: 'partial.txt', status: :stopped, bytes_consumed: 0 },
      summary.to_h[:entries].last
    )
    assert_equal(1, summary.to_h[:stopped])
  end

  def test_a_reading_entry_is_not_marked_complete_before_its_end
    summary = ::Zip::ReadSummary.new

    ::Zip::InputStream.open(@buffer, summary: summary) do |zis|
      zis.get_next_entry
      zis.read(5)

      assert_equal(:reading, summary.entries.first.status)
      refute(summary.entries.first.complete?)
    end

    assert_equal(:stopped, summary.entries.first.status)
  end

  def test_does_not_include_entry_contents_in_the_summary
    summary = ::Zip::ReadSummary.new

    ::Zip::InputStream.open(@buffer, summary: summary) do |zis|
      zis.get_next_entry
      zis.read
    end

    report = summary.to_h.inspect
    refute_includes(report, 'complete entry contents')
    refute_includes(report, 'partial entry contents')
  end

  def test_does_not_read_ahead_to_complete_the_summary
    summary = ::Zip::ReadSummary.new

    ::Zip::InputStream.open(@buffer, summary: summary) do |zis|
      zis.get_next_entry
      zis.read(5)

      assert_equal(5, zis.pos)
      assert_equal(5, summary.bytes_consumed)
      assert_equal(:reading, summary.entries.first.status)
    end

    assert_equal(5, summary.bytes_consumed)
  end

  def test_records_a_failure_category_without_an_error_message
    summary = ::Zip::ReadSummary.new

    ::Zip::InputStream.open('test/data/zipWithEncryption.zip', summary: summary) do |zis|
      assert_raises(::Zip::Error) { zis.get_next_entry }
    end

    entry = summary.entries.first
    assert_equal(:failed, entry.status)
    assert_equal('Zip::Error', entry.failure)
    refute_includes(summary.to_h.inspect, 'password is required')
  end

  def test_gets_and_sysread_counts_match_delivered_bytes
    summary = ::Zip::ReadSummary.new

    ::Zip::InputStream.open(@buffer, summary: summary) do |zis|
      zis.get_next_entry
      line = zis.gets
      assert_equal("complete entry contents", line)
      assert_equal(23, summary.bytes_consumed)
      assert_equal(:complete, summary.entries.first.status)
    end

    other = ::Zip::ReadSummary.new
    ::Zip::InputStream.open(@buffer, summary: other) do |zis|
      zis.get_next_entry
      assert_equal('comp', zis.sysread(4))
      assert_equal(4, other.bytes_consumed)
      assert_equal(:reading, other.entries.first.status)
    end
    assert_equal(:stopped, other.entries.first.status)
  end

  def test_records_a_decompression_failure_without_entry_data
    summary = ::Zip::ReadSummary.new

    ::Zip::InputStream.open(
      'test/data/zipWithEncryption.zip',
      decrypter: ::Zip::TraditionalDecrypter.new('wrong_password'),
      summary:   summary
    ) do |zis|
      zis.get_next_entry
      assert_raises(::Zip::DecompressionError) { zis.read }
    end

    assert_equal(
      { name: 'file1.txt', status: :failed, bytes_consumed: 0,
        failure: 'Zip::DecompressionError' },
      summary.to_h[:entries].first
    )
  end

  def test_summary_snapshot_is_frozen_and_independent
    summary = ::Zip::ReadSummary.new

    ::Zip::InputStream.open(@buffer, summary: summary) do |zis|
      zis.get_next_entry
      zis.read
    end

    snapshot = summary.to_h
    snapshot[:entries].first[:name] = 'changed'

    assert_equal('complete.txt', summary.entries.first.name)
    assert(summary.entries.first.frozen?)
  end
end
