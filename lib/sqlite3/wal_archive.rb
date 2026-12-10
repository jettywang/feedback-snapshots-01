# frozen_string_literal: true

require "sqlite3"
require "uri"

module SQLite3
  # Inspects a read-only SQLite archive made of a main database file and its
  # sidecar Write-Ahead Log, without writing to or creating anything in the
  # archive directory.
  #
  # A plain reader generally only sees the older snapshot embedded in the main
  # database file. In a read-only directory SQLite cannot build the shared
  # memory wal-index (+.db-shm+), while opening with +immutable=1+ ignores the
  # WAL entirely. This class streams the WAL in Ruby, verifies every frame with
  # SQLite's WAL checksums, and classifies the archive as:
  #
  # - +:complete+  – no committed frame is waiting in the WAL; the main file is
  #   the whole snapshot (or no WAL sidecar exists).
  # - +:stale+     – the WAL holds at least one valid, committed transaction
  #   whose confirmation a read-only view cannot surface; readers observe only
  #   the older main-file snapshot, so reporting "all good" is wrong.
  # - +:incomplete+ – the WAL ends in a partial frame, a bad checksum, a salt
  #   mismatch, or frames with no committing record; the tail is unprovable and
  #   a full snapshot must not be reported.
  #
  # Only a handful of fixed-size buffers are retained while scanning, so a
  # multi-gigabyte WAL costs roughly one database page of Ruby heap.
  class WalArchive
    WAL_HEADER_SIZE = 32
    FRAME_HEADER_SIZE = 24
    # Big-endian magic values. The trailing nibble records the checksum word
    # order: 2/6 mark WALs produced on little-endian hosts, 3/7 big-endian.
    WAL_MAGICS = [0x377f0682, 0x377f0683, 0x377f0686, 0x377f0687].freeze
    LITTLE_ENDIAN_CHECKSUMS = [0x377f0682, 0x377f0686].freeze
    MASK32 = 0xffffffff

    # Outcome of a single archive inspection.
    class Result
      attr_reader :verdict, :valid_frames, :commits, :trailing_bytes,
        :reason, :immutable_view, :shm_path

      def initialize(verdict:, valid_frames:, commits:, trailing_bytes:,
        reason:, immutable_view:, shm_path:)
        @verdict = verdict
        @valid_frames = valid_frames
        @commits = commits
        @trailing_bytes = trailing_bytes
        @reason = reason
        @immutable_view = immutable_view
        @shm_path = shm_path
      end

      def complete?   = verdict == :complete
      def stale?      = verdict == :stale
      def incomplete? = verdict == :incomplete

      def to_h
        {
          verdict: verdict,
          valid_frames: valid_frames,
          commits: commits,
          trailing_bytes: trailing_bytes,
          reason: reason,
          immutable_view: immutable_view,
          shm_path: shm_path
        }
      end
    end

    # @param database_path [String, #to_path] main +.db+ file
    # @param wal_path [String, #to_path, nil] +.db-wal+ sidecar, defaults to
    #   +"#{database_path}-wal"+
    def initialize(database_path, wal_path = nil)
      @database_path = String(database_path)
      @wal_path = wal_path ? String(wal_path) : "#{@database_path}-wal"
      @shm_path = "#{@database_path}-shm"
    end

    attr_reader :database_path, :wal_path

    # Stream the WAL and classify the archive. Never writes to the archive
    # directory.
    #
    # @return [Result]
    def inspect
      unless File.file?(@database_path)
        return missing("main database file not found: #{@database_path}")
      end

      scan = File.file?(@wal_path) ? scan_wal_file(@wal_path) : empty_scan
      view = immutable_view

      verdict, reason = decide(scan, view)
      Result.new(
        verdict: verdict,
        valid_frames: scan[:valid_frames],
        commits: scan[:commits],
        trailing_bytes: scan[:trailing_bytes],
        reason: reason,
        immutable_view: view,
        shm_path: File.file?(@shm_path) ? @shm_path : nil
      )
    end

    class << self
      # Convenience entry point.
      def inspect(database_path, wal_path = nil)
        new(database_path, wal_path).inspect
      end
    end

    private

    def empty_scan
      { valid_frames: 0, commits: 0, trailing_bytes: 0, problems: [],
        header: nil }
    end

    # Streaming WAL scan. The file is read one frame at a time into two
    # reused buffers (frame header + page); nothing accumulates across frames,
    # so retained heap stays roughly one page regardless of WAL length.
    def scan_wal_file(path)
      scan = empty_scan
      File.open(path, "rb") do |file|
        return scan if file.size.zero?

        header_buffer = file.read(WAL_HEADER_SIZE)
        if header_buffer.nil? || header_buffer.bytesize < WAL_HEADER_SIZE
          size = header_buffer&.bytesize || 0
          scan[:problems] << "wal header truncated (#{size} of " \
            "#{WAL_HEADER_SIZE} bytes)"
          scan[:trailing_bytes] = size
          return scan
        end

        header = parse_header(header_buffer)
        unless header
          scan[:problems] << "wal magic or header checksum invalid"
          scan[:trailing_bytes] = file.size - WAL_HEADER_SIZE
          return scan
        end
        scan[:header] = header

        page_size = header[:page_size]
        frame_header = ("\x00".b * FRAME_HEADER_SIZE)
        page = ("\x00".b * page_size)
        running = header[:checksum]
        index = 0

        while file.pos < file.size
          frame_start = file.pos
          remaining = file.size - frame_start

          if remaining < FRAME_HEADER_SIZE
            scan[:problems] << "frame #{index} header truncated " \
              "(#{remaining} of #{FRAME_HEADER_SIZE} bytes)"
            scan[:trailing_bytes] = remaining
            break
          end

          if remaining < FRAME_HEADER_SIZE + page_size
            scan[:problems] << "frame #{index} truncated (#{remaining} of " \
              "#{FRAME_HEADER_SIZE + page_size} bytes)"
            scan[:trailing_bytes] = remaining
            break
          end

          read_full(file, frame_header)
          read_full(file, page)

          parsed = parse_frame(frame_header, page, header[:salt], running,
            header[:little_endian_checksums])
          unless parsed[:valid]
            scan[:problems] << "frame #{index}: #{parsed[:problem]}"
            scan[:trailing_bytes] = file.size - file.pos
            break
          end

          scan[:valid_frames] += 1
          if parsed[:commit]
            scan[:commits] += 1
            scan[:last_commit_frame] = index
          end
          running = parsed[:checksum]
          index += 1
        end
      end
      scan
    end

    # Fill +buffer+ completely in place, reusing the same string to avoid
    # per-frame allocations. Caller guarantees enough bytes remain.
    def read_full(file, buffer)
      file.read(buffer.bytesize, buffer)
    end

    def parse_header(bytes)
      magic = bytes.byteslice(0, 4).unpack1("N")
      return nil unless WAL_MAGICS.include?(magic)

      format_version, raw_page_size, _checkpoint_sequence, salt1, salt2 =
        bytes.byteslice(4, 20).unpack("N5")
      stored = bytes.byteslice(24, 8).unpack("N2")
      page_size = raw_page_size == 1 ? 65536 : raw_page_size
      return nil unless format_version.positive? && valid_page_size?(page_size)

      little_endian = LITTLE_ENDIAN_CHECKSUMS.include?(magic)
      actual = checksum(bytes.byteslice(0, 24), 0, 0, little_endian)
      return nil unless actual == stored

      { page_size: page_size, salt: [salt1, salt2], checksum: stored,
        little_endian_checksums: little_endian }
    end

    def parse_frame(header_bytes, page_bytes, salt, running, little_endian)
      page_number, database_size, salt1, salt2 =
        header_bytes.byteslice(0, 16).unpack("N4")
      stored = header_bytes.byteslice(16, 8).unpack("N2")

      return invalid("salt mismatch") unless [salt1, salt2] == salt
      return invalid("page number out of range") unless page_number.positive?

      after_header = checksum(header_bytes.byteslice(0, 8), running[0],
        running[1], little_endian)
      actual = checksum(page_bytes, after_header[0], after_header[1],
        little_endian)
      return invalid("checksum mismatch") unless actual == stored

      { valid: true, commit: database_size.positive?, checksum: stored }
    end

    def invalid(problem)
      { valid: false, problem: problem }
    end

    # SQLite WAL checksum over 32-bit words, two words per round, always in the
    # same add order regardless of word-pair parity.
    def checksum(data, sum0, sum1, little_endian)
      dir = little_endian ? "V" : "N"
      data.unpack("#{dir}*").each_slice(2) do |word0, word1|
        sum0 = (sum0 + word0 + sum1) & MASK32
        sum1 = (sum1 + word1 + sum0) & MASK32
      end
      [sum0, sum1]
    end

    def valid_page_size?(page_size)
      page_size >= 512 && page_size <= 65536 && (page_size & (page_size - 1)).zero?
    end

    # Open with immutable=1: no locks and no -shm/journal files are created,
    # and the WAL is treated as a fixed read-only snapshot. This is exactly the
    # "older view" a plain read-only consumer falls back to in a read-only
    # directory, so it is the right reference for what such readers can see.
    def immutable_view
      uri = "file:#{URI::DEFAULT_PARSER.escape(@database_path)}?immutable=1"
      db = SQLite3::Database.new(uri)
      tables = db.execute("SELECT name FROM sqlite_master WHERE type='table' " \
                          "AND name NOT LIKE 'sqlite_%' ORDER BY name")
      rows = tables.to_h do |(name)|
        safe = name =~ /\A[A-Za-z_][A-Za-z0-9_]*\z/ ? name : "\"#{name.gsub('"', '""')}\""
        [name, db.get_first_value("SELECT count(*) FROM #{safe}")]
      end
      { integrity: db.get_first_value("PRAGMA integrity_check"), row_counts: rows }
    rescue SQLite3::Exception => e
      { error: "#{e.class}: #{e.message}" }
    ensure
      db&.close
    end

    def decide(scan, view)
      if scan[:problems].any?
        return [:incomplete,
                "unprovable tail: #{scan[:problems].join('; ')}"]
      end

      if scan[:valid_frames].zero?
        return [:complete,
                "no frames wait in the WAL; the main database file is the " \
                "full snapshot"]
      end

      if scan[:commits].zero?
        return [:incomplete,
                "#{scan[:valid_frames]} valid frame(s) but no commit frame; " \
                "the writer's confirmation is missing"]
      end

      if view.is_a?(Hash) && view.key?(:error)
        return [:stale,
                "WAL has #{scan[:commits]} committed transaction(s) but the " \
                "read-only reference view failed (#{view[:error]}); cannot " \
                "certify the snapshot"]
      end

      # Any committed frame still living only in the WAL is invisible to a
      # read-only consumer without a usable wal-index, i.e. the stale view.
      [:stale,
       "WAL holds #{scan[:commits]} committed transaction(s) across " \
       "#{scan[:valid_frames]} frame(s) that read-only viewers cannot reach; " \
       "they only see the older main-file snapshot (#{view[:row_counts].inspect})"]
    end

    def missing(reason)
      Result.new(
        verdict: :incomplete, valid_frames: 0, commits: 0, trailing_bytes: 0,
        reason: reason, immutable_view: nil, shm_path: nil
      )
    end
  end
end
