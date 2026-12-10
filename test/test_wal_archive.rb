require "helper"
require "tmpdir"
require "objspace"
require "sqlite3/wal_archive"

module SQLite3
  class TestWalArchive < SQLite3::TestCase
    def setup
      @tmp = Dir.mktmpdir("wal-archive")
    end

    def teardown
      FileUtils.remove_entry(@tmp) if File.directory?(@tmp)
    end

    def test_missing_main_database_is_incomplete
      result = SQLite3::WalArchive.inspect(File.join(@tmp, "nope.db"))
      assert_predicate result, :incomplete?
      assert_match(/not found/, result.reason)
    end

    def test_no_wal_sidecar_is_complete
      path = make_database do |db|
        db.execute_batch("CREATE TABLE t(n INTEGER); INSERT INTO t VALUES (1)")
      end
      File.unlink("#{path}-wal") if File.exist?("#{path}-wal")
      result = SQLite3::WalArchive.inspect(path)
      assert_predicate result, :complete?
      assert_equal 0, result.valid_frames
    end

    def test_empty_wal_is_complete
      path = archive_with_wal { |db| db.execute("INSERT INTO t(n, pad) VALUES (2, 'x')") }
      File.binwrite("#{path}-wal", "")
      assert_predicate SQLite3::WalArchive.inspect(path), :complete?
    end

    def test_committed_wal_hidden_from_readers_is_stale
      path = archive_with_wal do |db, _live|
        db.execute("INSERT INTO t(n, pad) VALUES (2, 'x')")
        db.execute("INSERT INTO t(n, pad) VALUES (3, 'x')")
      end
      result = SQLite3::WalArchive.inspect(path)
      assert_predicate result, :stale?
      assert_equal 2, result.commits
      assert_equal 0, result.trailing_bytes
      # the immutable read-only view only sees the older main-file snapshot
      assert_equal({ "t" => 1 }, result.immutable_view[:row_counts])
      assert_equal "ok", result.immutable_view[:integrity]
    end

    def test_truncated_frame_is_incomplete
      path = archive_with_wal do |db, _live|
        db.execute("BEGIN")
        3000.times { |i| db.execute("INSERT INTO t(pad) VALUES (?)", "z" * 900) }
        db.execute("COMMIT")
      end
      original = File.binread("#{path}-wal")
      page_size = original.byteslice(8, 4).unpack1("N")
      frame_size = page_size + 24
      # drop the final (commit) frame entirely and cut the new last frame short
      File.binwrite("#{path}-wal", original.byteslice(0, original.bytesize - frame_size - 700))

      result = SQLite3::WalArchive.inspect(path)
      assert_predicate result, :incomplete?
      assert_operator result.trailing_bytes, :>, 0
      assert_match(/truncated/, result.reason)
    end

    def test_committed_frames_without_commit_record_are_incomplete
      path = archive_with_wal do |db, _live|
        db.execute("BEGIN")
        3000.times { |i| db.execute("INSERT INTO t(pad) VALUES (?)", "z" * 900) }
        db.execute("COMMIT")
      end
      original = File.binread("#{path}-wal")
      page_size = original.byteslice(8, 4).unpack1("N")
      # keep every complete frame except the final one carrying the commit mark
      File.binwrite("#{path}-wal", original.byteslice(0, original.bytesize - (page_size + 24)))

      result = SQLite3::WalArchive.inspect(path)
      assert_predicate result, :incomplete?
      assert_operator result.valid_frames, :>, 0
      assert_equal 0, result.commits
      assert_match(/no commit frame/, result.reason)
    end

    def test_corrupt_salt_is_incomplete
      path = archive_with_wal { |db| db.execute("INSERT INTO t(n, pad) VALUES (2, 'x')") }
      wal = File.binread("#{path}-wal").b
      wal.setbyte(16, wal.getbyte(16) ^ 0xff)
      File.binwrite("#{path}-wal", wal)
      assert_predicate SQLite3::WalArchive.inspect(path), :incomplete?
    end

    def test_corrupt_frame_checksum_is_incomplete
      path = archive_with_wal { |db| db.execute("INSERT INTO t(n, pad) VALUES (2, 'x')") }
      wal = File.binread("#{path}-wal").b
      page_size = wal.byteslice(8, 4).unpack1("N")
      # flip a byte inside the first frame's page data
      wal.setbyte(32 + 24 + page_size - 1, wal.getbyte(32 + 24 + page_size - 1) ^ 0x01)
      File.binwrite("#{path}-wal", wal)
      result = SQLite3::WalArchive.inspect(path)
      assert_predicate result, :incomplete?
      assert_match(/checksum mismatch/, result.reason)
    end

    def test_creates_no_files_in_archive_directory
      path = archive_with_wal { |db| db.execute("INSERT INTO t(n, pad) VALUES (2, 'x')") }
      before = Dir.glob(File.join(File.dirname(path), "*")).sort
      SQLite3::WalArchive.inspect(path)
      after = Dir.glob(File.join(File.dirname(path), "*")).sort
      assert_equal before, after
      refute File.exist?("#{path}-shm"), "no shared-memory file may be created"
    end

    def test_big_endian_checksum_wal_is_verified
      path = archive_with_wal { |db| db.execute("INSERT INTO t(n, pad) VALUES (2, 'x')") }
      rewrite_as_big_endian_wal("#{path}-wal")

      result = SQLite3::WalArchive.inspect(path)
      assert_predicate result, :stale?
      assert_equal 1, result.commits
      assert_equal 0, result.trailing_bytes
    end

    def test_independent_readers_agree
      path = archive_with_wal do |db, _live|
        db.execute("INSERT INTO t(n, pad) VALUES (2, 'x')")
        db.execute("INSERT INTO t(n, pad) VALUES (3, 'x')")
      end
      first = SQLite3::WalArchive.inspect(path).to_h
      second = SQLite3::WalArchive.inspect(path).to_h
      assert_equal first, second
    end

    def test_large_wal_keeps_retained_heap_small
      path = archive_with_wal do |db, live|
        db.execute("PRAGMA wal_autocheckpoint=0")
        loop do
          db.execute("BEGIN")
          4.times { db.execute("INSERT INTO t(pad) VALUES (?)", Random.new.bytes(3500)) }
          db.execute("COMMIT")
          break if File.size("#{live}-wal") > 8 * 1024 * 1024
        end
      end

      GC.start
      baseline = ObjectSpace.memsize_of_all
      result = SQLite3::WalArchive.inspect(path)
      GC.start
      growth = ObjectSpace.memsize_of_all - baseline

      assert_predicate result, :stale?
      assert_operator result.valid_frames, :>, 100
      assert_operator growth, :<, 12 * 1024 * 1024
    end

    private

    # Build a WAL-mode database with a checkpointed baseline row, run the
    # block, then snapshot db + wal into a separate read-only archive path so
    # closing the writer cannot checkpoint the frames under test.
    def archive_with_wal
      dir = Dir.mktmpdir("wal-src", @tmp)
      live = File.join(dir, "live.db")
      writer = SQLite3::Database.new(live)
      writer.execute_batch(
        "PRAGMA journal_mode=WAL; CREATE TABLE t(n INTEGER PRIMARY KEY, pad TEXT); " \
        "INSERT INTO t VALUES (1, 'base'); PRAGMA wal_checkpoint(TRUNCATE)"
      )
      yield writer, live

      # Snapshot while the writer is still open so closing it cannot checkpoint
      # the frames we are about to inspect.
      archive_dir = Dir.mktmpdir("wal-arch", @tmp)
      path = File.join(archive_dir, "arch.db")
      File.binwrite(path, File.binread(live))
      File.binwrite("#{path}-wal", File.binread("#{live}-wal"))
      writer.close
      path
    end

    def make_database
      path = File.join(@tmp, "plain.db")
      db = SQLite3::Database.new(path)
      yield db
      db.close
      path
    end

    # Re-encode a little-endian-checksum WAL as its big-endian sibling by
    # switching the WAL magic and recomputing every checksum over big-endian
    # 32-bit words, exercising the endianness branch without a big-endian host.
    def rewrite_as_big_endian_wal(path)
      mask = 0xffffffff
      checksum = lambda do |data, sum0, sum1, dir|
        data.unpack("#{dir}*").each_slice(2) do |word0, word1|
          sum0 = (sum0 + word0 + sum1) & mask
          sum1 = (sum1 + word1 + sum0) & mask
        end
        [sum0, sum1]
      end

      bytes = File.binread(path).b.dup
      bytes[0, 4] = [0x377f0683].pack("N")
      header_checksum = checksum.call(bytes.byteslice(0, 24), 0, 0, "N")
      bytes[24, 8] = header_checksum.pack("N2")

      page_size = bytes.byteslice(8, 4).unpack1("N")
      frame_size = page_size + 24
      offset = 32
      running = header_checksum
      while offset + frame_size <= bytes.bytesize
        after_header = checksum.call(bytes.byteslice(offset, 8),
          running[0], running[1], "N")
        running = checksum.call(bytes.byteslice(offset + 24, page_size),
          after_header[0], after_header[1], "N")
        bytes[offset + 16, 8] = running.pack("N2")
        offset += frame_size
      end
      File.binwrite(path, bytes)
    end
  end
end
