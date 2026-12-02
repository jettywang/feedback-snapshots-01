# frozen_string_literal: true

require 'zip'
require_relative 'manifest_schema'

module ReleaseAudit
  # One observation of a member through a single reading entry point.
  #
  # @attr raw_name [String] the member name exactly as stored
  # @attr logical_name [String, nil] logical name from the manifest (nil if
  #   the manifest never declares this raw name)
  # @attr content [String, nil] decompressed bytes when readable, else nil
  # @attr crc [Integer, nil] declared CRC-32 of the entry
  # @attr local_header_offset [Integer, nil] byte offset of the local header
  # @attr readable [Boolean] whether the content could actually be read
  # @attr source [String] file and view the observation came from
  Observation = Struct.new(
    :raw_name, :logical_name, :content, :crc, :local_header_offset,
    :readable, :source, keyword_init: true
  ) do
    def content_sha256
      return if content.nil?

      require 'digest'
      Digest::SHA256.hexdigest(content)
    end
  end

  # The two independent reading entry points a ZIP consumer can use.
  module Views
    CDIR_SIG = [Zip::CENTRAL_DIRECTORY_ENTRY_SIGNATURE].pack('V').freeze
    LOCAL_STATIC_HEADER = Zip::LOCAL_ENTRY_STATIC_HEADER_LENGTH
    UNREADABLE_PREFIX = '##unreadable:'.freeze

    module_function

    # Central directory view: the authoritative name -> entry relationship.
    # Uses Zip::File, which reads only the central directory. Duplicate names
    # are enabled so every CD record (including legal duplicates) is observed.
    def central_directory_view(path, manifest)
      Zip.allow_duplicate_entry_names = true
      observations = []
      Zip::File.open(path) do |zf|
        zf.each do |entry|
          content = begin
            entry.get_input_stream(&:read)
          rescue StandardError => e
            "#{UNREADABLE_PREFIX} #{e.class}: #{e.message}"
          end
          observations << build_observation(entry.name, entry.crc,
                                            entry.local_header_offset, content,
                                            path, :central_directory, manifest)
        end
      end
      observations
    ensure
      Zip.allow_duplicate_entry_names = false
    end

    # Sequential view: reads members in physical order via Zip::InputStream,
    # exactly as a streaming client would. Because this walks local file
    # headers from the start of the file rather than following central
    # directory pointers, it also returns orphan local headers left behind by
    # a failed commit.
    #
    # A second, independent signature scan of the inter-entry gaps is run and
    # reconciled against the stream walk. It only accepts candidates that
    # parse as genuine local headers (rejecting PK\\x03\\x04 byte sequences
    # that happen to occur inside compressed data), so the view never invents
    # members. Any gap-only header the stream walk could not decode is still
    # reported, but flagged unreadable.
    def sequential_view(path, manifest)
      stream_observations = stream_walk(path, manifest)
      gap_headers = gap_scan(path)

      known_offsets = stream_observations.map(&:local_header_offset).compact
      gap_only = gap_headers.reject { |h| known_offsets.include?(h[:offset]) }

      gap_only.each do |header|
        stream_observations << build_observation(
          header[:name], header[:crc], header[:offset], nil,
          path, :sequential, manifest, readable: false
        )
      end

      stream_observations.sort_by { |o| o.local_header_offset || 0 }
    end

    # Canonical streaming traversal, including any orphan local headers.
    def stream_walk(path, manifest)
      observations = []
      Zip::InputStream.open(path) do |io|
        while (entry = io.get_next_entry)
          content = begin
            io.read
          rescue StandardError => e
            "#{UNREADABLE_PREFIX} #{e.class}: #{e.message}"
          end
          observations << build_observation(
            entry.name, entry.crc, entry.local_header_offset, content,
            path, :sequential, manifest
          )
        end
      end
      observations
    end

    # Independent scan of the bytes that lie *between* decoded entries (the
    # gaps where an orphaned header from a failed commit would sit). Every
    # candidate is validated by Zip::Entry.read_local_entry, which rejects
    # false signatures embedded in compressed payloads.
    def gap_scan(path)
      bytes = File.binread(path)
      cdir_at = bytes.index(CDIR_SIG) || bytes.bytesize
      stream_offsets = stream_local_offsets(path)

      gaps = [0] + stream_offsets.sort
      gaps.each_cons(2).flat_map do |start, finish|
        scan_gap(bytes, start, [finish, cdir_at].min)
      end
    end

    def stream_local_offsets(path)
      offsets = []
      Zip::InputStream.open(path) do |io|
        while (entry = io.get_next_entry)
          offsets << entry.local_header_offset
          io.read
        end
      end
      offsets
    rescue StandardError
      # A truncated tail stops the stream walk; offsets decoded so far still
      # bound the gap scan, so return them rather than failing the whole view.
      offsets
    end

    def scan_gap(bytes, start, finish)
      found = []
      pos = start
      while (sig_at = bytes.index([Zip::LOCAL_ENTRY_SIGNATURE].pack('V'), pos)) &&
            sig_at + LOCAL_STATIC_HEADER <= finish
        header = valid_local_header(bytes, sig_at)
        break unless header

        found << header
        pos = header[:next_offset]
      end
      found
    end

    def valid_local_header(bytes, offset)
      io = StringIO.new(bytes)
      io.seek(offset)
      entry = Zip::Entry.read_local_entry(io)
      return nil if entry.nil? || entry.name.empty?

      data_start = entry.local_header_offset + entry.local_header_size
      {
        name: entry.name,
        crc: entry.crc,
        offset: entry.local_header_offset,
        next_offset: data_start + entry.compressed_size
      }
    rescue StandardError
      nil
    end

    def build_observation(name, crc, offset, content, path, view, manifest,
                          readable: nil)
      unreadable = content.nil? ||
                   (content.is_a?(String) && content.start_with?(UNREADABLE_PREFIX))
      Observation.new(
        raw_name: name,
        logical_name: manifest.logical_name_for(name),
        content: content,
        crc: crc,
        local_header_offset: offset,
        readable: readable.nil? ? !unreadable : readable,
        source: "#{File.basename(path)}##{view}"
      )
    end
  end
end
