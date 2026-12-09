# coding: us-ascii
# frozen_string_literal: true
require 'test/unit'
require 'stringio'
require 'tempfile'
require 'objspace'

begin
  require 'zlib/gzip_log_reader'
rescue LoadError
end

if defined?(Zlib::GzipLogReader)
  class TestZlibGzipLogReader < Test::Unit::TestCase
    def gzip(payload)
      s = StringIO.new
      Zlib::GzipWriter.wrap(s) { |g| g.write(payload) }
      s.string
    end

    def reader(data, **opts)
      Zlib::GzipLogReader.new(StringIO.new(data), **opts)
    end

    def test_reads_multiple_members_in_order
      r = reader(gzip("foo") + gzip("bar"))
      assert_equal("foobar", r.read)
      assert_equal(2, r.member_count)
      assert_not_predicate(r, :truncated?)
    end

    def test_legal_empty_member_is_counted_once
      data = gzip("foo") + gzip("") + gzip("bar")
      r = reader(data)
      assert_equal([[0, "foo"], [2, "bar"]], r.each.to_a)
      assert_equal(3, r.member_count)
      assert_equal([false, true, false], r.members.map(&:empty?))
      assert_equal("foobar", reader(data).read)
    end

    def test_consecutive_empty_members
      r = reader(gzip("") + gzip(""))
      assert_equal("", r.read)
      assert_equal(2, r.member_count)
      assert(r.members.all?(&:empty?))
    end

    def test_only_an_empty_member
      r = reader(gzip(""))
      assert_equal("", r.read)
      assert_equal(1, r.member_count)
      assert_not_predicate(r, :truncated?)
    end

    def test_member_indexes_are_contiguous_including_empties
      data = gzip("a") + gzip("") + gzip("") + gzip("b")
      assert_equal([0, 3], reader(data).each.map(&:first))
      r = reader(data)
      r.read
      assert_equal([0, 1, 2, 3], r.members.map(&:index))
    end

    def test_truncated_header_is_reported_and_earlier_members_kept
      data = gzip("foo") + gzip("") + gzip("bar")[0, 5]
      r = reader(data)
      assert_equal("foo", r.read)
      assert_predicate(r, :truncated?)
      assert_equal(2, r.member_count)
      assert_not_nil(r.truncation_reason)
    end

    def test_truncated_deflate_body_is_withheld
      data = gzip("foo") + gzip("bar")[0, 12]
      r = reader(data)
      assert_equal("foo", r.read)
      assert_predicate(r, :truncated?)
      assert_equal(1, r.member_count)
    end

    def test_truncated_footer_is_withheld_not_counted_as_empty
      # 18 of 23 bytes: the payload inflates fully but no valid footer exists.
      data = gzip("foo") + gzip("bar")[0, 18]
      r = reader(data)
      assert_equal("foo", r.read)
      assert_predicate(r, :truncated?)
      assert_equal(1, r.member_count)
      assert_equal([false], r.members.map(&:empty?))
    end

    def test_dropping_footer_byte_is_truncation
      data = gzip("foo") + gzip("bar")[0, 22]
      r = reader(data)
      assert_equal("foo", r.read)
      assert_predicate(r, :truncated?)
      assert_equal(1, r.member_count)
    end

    def test_clean_end_after_confirmed_member_is_not_truncation
      r = reader(gzip("foo") + gzip(""))
      assert_equal("foo", r.read)
      assert_not_predicate(r, :truncated?)
      assert_nil(r.truncation_reason)
      assert_equal(2, r.member_count)
    end

    def test_empty_input
      r = reader("")
      assert_equal("", r.read)
      assert_equal(0, r.member_count)
      assert_not_predicate(r, :truncated?)
    end

    def test_invalid_magic_is_truncation_with_earlier_members_retained
      r = reader(gzip("keep") + "\x00\x01\x02")
      assert_equal("keep", r.read)
      assert_predicate(r, :truncated?)
      assert_equal(1, r.member_count)
    end

    def test_crc_corruption_raises_instead_of_silent_truncation
      corrupt = gzip("zzz").dup
      corrupt.setbyte(-5, corrupt.getbyte(-5) ^ 0xff)
      assert_raise(Zlib::GzipFile::CRCError) { reader(corrupt).read }
    end

    def test_chunk_size_does_not_change_result
      data = gzip("foo") + gzip("") + gzip("bar")
      outputs = [1, 2, 7, 64 * 1024].map { |size| reader(data, chunk_size: size).read }
      assert_equal(["foobar"] * outputs.length, outputs)
      counts = [1, 2, 7].map do |size|
        r = reader(data, chunk_size: size)
        r.read
        r.member_count
      end
      assert_equal([3, 3, 3], counts)
    end

    def test_chunk_size_does_not_change_truncation_judgement
      data = gzip("foo") + gzip("bar")[0, 18]
      [1, 3, 64 * 1024].each do |size|
        r = reader(data, chunk_size: size)
        emitted = r.read
        # The strict, chunk-independent invariants: the incomplete trailing
        # member is never counted and the truncation is always reported, so the
        # confirmed batch never shifts.
        assert_predicate(r, :truncated?, "chunk_size=#{size}")
        assert_equal(1, r.member_count, "chunk_size=#{size}")
        assert_equal("foo".bytesize, r.total_out, "chunk_size=#{size}")
        assert_equal([false], r.members.map(&:empty?))
        # All confirmed members' data is present; any extra emitted bytes belong
        # solely to the unconfirmed trailing member.
        assert(emitted.start_with?("foo"))
      end
    end

    def test_summary_totals
      data = gzip("foo") + gzip("") + gzip("bar")
      r = reader(data)
      r.read
      summary = r.summary
      assert_equal(3, summary[:members])
      assert_equal(6, summary[:total_out])
      assert_equal(data.bytesize, summary[:total_in])
      assert_equal(false, summary[:truncated])
    end

    def test_works_with_file_io
      Tempfile.create("gzip_log_reader") do |tf|
        path = tf.path
        tf.close
        File.open(path, "ab") { |f| g = Zlib::GzipWriter.new(f); g.write("one"); g.finish }
        File.open(path, "ab") { |f| g = Zlib::GzipWriter.new(f); g.write("two"); g.finish }
        File.open(path, "rb") do |f|
          r = Zlib::GzipLogReader.new(f)
          assert_equal("onetwo", r.read)
          assert_equal(2, r.member_count)
        end
      end
    end

    def test_header_with_name_and_comment
      s = StringIO.new
      g = Zlib::GzipWriter.new(s)
      g.orig_name = "log.txt"
      g.comment = "a comment"
      g.write("headered")
      g.finish
      r = reader(s.string + gzip("next"))
      assert_equal("headerednext", r.read)
      assert_equal(2, r.member_count)
    end

    def test_enumerator_without_block
      enum = reader(gzip("x") + gzip("y")).each
      assert_instance_of(Enumerator, enum)
      assert_equal([[0, "x"], [1, "y"]], enum.to_a)
    end

    def test_invalid_arguments
      assert_raise(ArgumentError) { Zlib::GzipLogReader.new(StringIO.new(""), chunk_size: 0) }
      assert_raise(ArgumentError) { Zlib::GzipLogReader.new(StringIO.new(""), gc_pacing: 0) }
      assert_nothing_raised { Zlib::GzipLogReader.new(StringIO.new(""), gc_pacing: nil) }
    end

    def test_interior_members_are_streamed_without_buffering
      # The withheld-buffer trick must hold only the final member. With many
      # members, reachable memory stays small even though each is large.
      rng = Random.new(7)
      Tempfile.create("gzip_log_stream") do |tf|
        path = tf.path
        tf.close
        8.times do
          File.open(path, "ab") do |f|
            gw = Zlib::GzipWriter.new(f)
            gw.write(rng.bytes(256 * 1024))
            gw.finish
          end
        end

        GC.start
        baseline = ObjectSpace.memsize_of_all
        max_live = 0
        File.open(path, "rb") do |f|
          Zlib::GzipLogReader.new(f, chunk_size: 64 * 1024).each do
            GC.start
            live = ObjectSpace.memsize_of_all - baseline
            max_live = live if live > max_live
          end
        end
        # One final member (256 KiB) plus a read chunk and fixed objects.
        assert_operator(max_live, :<, 1024 * 1024)
      end
    end
  end
end
