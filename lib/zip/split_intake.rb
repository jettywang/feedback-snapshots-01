# frozen_string_literal: true

require 'digest'
require 'json'

module Zip
  # Resumable intake record for the multi-volume (split) archives produced by
  # Zip::File.split.
  #
  # Volumes may arrive out of order. Each delivered volume is registered
  # together with its verified byte digest (SHA-256) in a record file that
  # sits next to the volumes, so an interrupted intake can be continued later
  # with ::resume. Delivering the same volume again is confirmed only once;
  # delivering a different candidate for an already approved volume number is
  # held in an explicit pending state until the custodian resolves it with
  # #resolve. Neither the presence of all volume file names nor a readable
  # directory on the last volume is enough to confirm the archive identity:
  # confirmation requires every volume to be present and digest-verified, and
  # #finalize additionally re-verifies the stored volumes, reassembles the
  # archive and independently opens it to verify every member before issuing
  # the final intake credential. Approved volumes are kept read-only.
  class SplitIntake
    # Suffix of the intake record file written next to the volumes.
    RECORD_SUFFIX = '.intake.json'

    # Suffix of the credential file written by #finalize.
    CREDENTIAL_SUFFIX = '.credential.json'

    # Sub-directory holding conflicting candidates awaiting resolution.
    PENDING_DIR = 'pending'

    CHUNK_SIZE = 65_536 # :nodoc:

    # The directory holding the volumes, the record and the credential.
    attr_reader :dir

    # The base name of the archive the volumes belong to (e.g. "backup.zip").
    attr_reader :archive_name

    # The total number of volumes expected for this archive.
    attr_reader :segments

    class << self
      # Starts a new intake record for +archive_name+ split into +segments+
      # volumes, stored in +dir+. Raises Zip::Error if a record already
      # exists there; use ::resume to continue an existing record.
      def open(dir, archive_name, segments:)
        record_path = ::File.join(dir, "#{archive_name}#{RECORD_SUFFIX}")
        if ::File.exist?(record_path)
          raise Error, "An intake record already exists at #{record_path}; " \
                       'use Zip::SplitIntake.resume to continue it.'
        end

        FileUtils.mkdir_p(dir)
        new(dir, archive_name, segments, volumes: {}, pending: {}, finalized: false)
          .tap(&:save_record)
      end

      # Continues an existing intake record. +path+ may be the record file
      # itself or the directory containing exactly one record.
      def resume(path)
        record_path = ::File.directory?(path) ? find_record_path(path) : path
        unless record_path && ::File.file?(record_path)
          raise Error, "No intake record found at #{path}."
        end

        record = JSON.parse(::File.read(record_path))
        new(
          ::File.dirname(record_path),
          record.fetch('archive_name'),
          record.fetch('segments'),
          volumes: record.fetch('volumes').transform_keys(&:to_i),
          pending: record.fetch('pending').transform_keys(&:to_i),
          finalized: record.fetch('finalized')
        )
      end

      private

      def find_record_path(dir)
        records = Dir.glob(::File.join(dir, "*#{RECORD_SUFFIX}"))
        raise Error, "No intake record found in #{dir}." if records.empty?
        raise Error, "Multiple intake records found in #{dir}." if records.size > 1

        records.first
      end
    end

    # Registers a delivered volume. Returns :registered when the volume is
    # newly approved, :duplicate when the same bytes were already approved
    # for that volume number, and :conflict_pending when the volume number
    # was already approved with different content (the candidate is kept
    # aside until #resolve is called).
    def receive(volume_path)
      if @finalized
        raise Error, 'This intake record is finalized; no further volumes are accepted.'
      end
      raise Error, "Volume file #{volume_path} not found." unless ::File.file?(volume_path)

      number = volume_number_for(volume_path)
      digest = Digest::SHA256.file(volume_path).hexdigest
      size   = ::File.size(volume_path)

      if (approved = @volumes[number])
        return :duplicate if approved['sha256'] == digest

        store_pending_candidate(number, volume_path, digest, size)
        return :conflict_pending
      end

      store_approved_volume(number, volume_path, digest, size)
      :registered
    end

    # The current intake status: :receiving, :conflict_pending, :ready
    # (all volumes approved, no pending candidates) or :finalized.
    def status
      return :finalized if @finalized
      return :conflict_pending unless @pending.empty?

      all_volumes_approved? ? :ready : :receiving
    end

    # True when every volume has been approved with a verified digest and no
    # candidate is pending resolution.
    def confirmed?
      @pending.empty? && all_volumes_approved?
    end

    # True once #finalize has issued the intake credential.
    def finalized?
      @finalized
    end

    # The status of a single volume number: :missing, :approved or
    # :conflict_pending.
    def volume_status(number)
      return :conflict_pending if @pending.key?(number)
      return :approved if @volumes.key?(number)

      :missing
    end

    # The approved mapping of volume number to its registered entry
    # ('file', 'sha256' and 'size').
    def approved_volumes
      @volumes.transform_values(&:dup)
    end

    # The pending candidates awaiting custodian resolution, keyed by volume
    # number.
    def pending_conflicts
      @pending.transform_values(&:dup)
    end

    # Resolves a pending candidate. With keep: :approved (the default) the
    # originally approved volume is kept and the candidate is discarded;
    # with keep: :candidate the candidate replaces the approved volume.
    def resolve(number, keep: :approved)
      candidate = @pending[number]
      raise Error, "Volume #{number} has no pending candidate to resolve." unless candidate

      case keep
      when :approved
        FileUtils.rm_f(::File.join(pending_dir, candidate['file']))
      when :candidate
        adopt_pending_candidate(number, candidate)
      else
        raise ArgumentError, "keep: must be :approved or :candidate, got #{keep.inspect}."
      end
      @pending.delete(number)
      save_record
      :resolved
    end

    # Re-verifies the byte digest of every approved volume, reassembles the
    # archive and independently opens it to verify every member against its
    # directory entry. Only when all contents are consistent and re-readable
    # is the final intake credential written next to the record and returned.
    # Raises Zip::Error otherwise.
    def finalize
      raise Error, 'This intake record is already finalized.' if @finalized
      unless confirmed?
        raise Error, "Cannot confirm the archive identity: #{confirmation_blockers}."
      end

      verify_approved_volumes!
      members, archive_sha256 = verify_members
      credential = build_credential(members, archive_sha256)
      ::File.write(credential_path, JSON.pretty_generate(credential))
      @finalized = true
      save_record
      credential
    end

    # Path of the resumable intake record file.
    def record_path
      ::File.join(@dir, "#{@archive_name}#{RECORD_SUFFIX}")
    end

    # Path of the credential file written by #finalize.
    def credential_path
      ::File.join(@dir, "#{@archive_name}#{CREDENTIAL_SUFFIX}")
    end

    # Path of the stored, read-only approved volume with the given number.
    def volume_path(number)
      ::File.join(@dir, segment_file_name(number))
    end

    # Persists the current record so the intake can be resumed. :nodoc:
    def save_record
      ::File.write(record_path, JSON.pretty_generate(record_hash))
    end

    private

    def initialize(dir, archive_name, segments, volumes:, pending:, finalized:)
      unless segments.is_a?(Integer) && segments >= 1
        raise ArgumentError, "segments: must be a positive Integer, got #{segments.inspect}."
      end

      @dir          = dir
      @archive_name = archive_name
      @segments     = segments
      @volumes      = volumes
      @pending      = pending
      @finalized    = finalized
    end

    def volume_number_for(volume_path)
      basename = ::File.basename(volume_path)
      match    = /\A#{Regexp.escape(@archive_name)}\.(\d+)\z/.match(basename)
      raise Error, "'#{basename}' is not a volume of '#{@archive_name}'." unless match

      number = match[1].to_i
      unless number.between?(1, @segments)
        raise Error, "Volume number #{number} is out of the expected range 1..#{@segments}."
      end

      number
    end

    def store_approved_volume(number, source_path, digest, size)
      FileUtils.cp(source_path, volume_path(number))
      FileUtils.chmod(0o444, volume_path(number))
      @volumes[number] = {
        'file' => segment_file_name(number), 'sha256' => digest, 'size' => size
      }
      save_record
    end

    def store_pending_candidate(number, source_path, digest, size)
      FileUtils.mkdir_p(pending_dir)
      if (previous = @pending[number])
        FileUtils.rm_f(::File.join(pending_dir, previous['file']))
      end
      file_name = "#{segment_file_name(number)}.#{digest[0, 8]}"
      FileUtils.cp(source_path, ::File.join(pending_dir, file_name))
      @pending[number] = { 'file' => file_name, 'sha256' => digest, 'size' => size }
      save_record
    end

    def adopt_pending_candidate(number, candidate)
      FileUtils.rm_f(volume_path(number))
      FileUtils.mv(::File.join(pending_dir, candidate['file']), volume_path(number))
      FileUtils.chmod(0o444, volume_path(number))
      @volumes[number] = {
        'file' => segment_file_name(number),
        'sha256' => candidate['sha256'],
        'size' => candidate['size']
      }
    end

    def verify_approved_volumes!
      (1..@segments).each do |number|
        record = @volumes[number]
        path   = volume_path(number)
        raise Error, "Approved volume #{number} is missing from #{path}." unless ::File.file?(path)

        digest = Digest::SHA256.file(path).hexdigest
        unless digest == record['sha256'] && ::File.size(path) == record['size']
          raise Error, "Approved volume #{number} no longer matches its registered digest."
        end
      end
    end

    def verify_members
      with_reassembled_archive do |archive_path|
        members = []
        ::Zip::File.open(archive_path) do |zip_file|
          zip_file.each { |entry| members << verify_member(entry) }
        end
        [members, Digest::SHA256.file(archive_path).hexdigest]
      end
    end

    def with_reassembled_archive
      Tempfile.create(%w[intake .zip]) do |tmpfile|
        tmpfile.binmode
        (1..@segments).each do |number|
          ::File.open(volume_path(number), 'rb') do |volume|
            check_split_signature(volume) if number == 1
            IO.copy_stream(volume, tmpfile)
          end
        end
        tmpfile.flush
        yield tmpfile.path
      end
    end

    def check_split_signature(volume)
      signature = volume.read(4)
      return if signature == [SPLIT_FILE_SIGNATURE].pack('V')

      raise Error, 'The first volume does not carry the split archive signature.'
    end

    def verify_member(entry)
      crc    = 0
      digest = Digest::SHA256.new
      size   = 0
      entry.get_input_stream do |stream|
        while (chunk = stream.read(CHUNK_SIZE))
          crc = Zlib.crc32(chunk, crc)
          digest.update(chunk)
          size += chunk.bytesize
        end
      end
      unless crc == entry.crc && size == entry.size
        raise Error, "Member '#{entry.name}' does not match its directory entry."
      end

      {
        'name' => entry.name, 'size' => size,
        'crc' => format('%08x', crc), 'sha256' => digest.hexdigest
      }
    end

    def build_credential(members, archive_sha256)
      {
        'archive_name' => @archive_name,
        'segments' => @segments,
        'volume_digests' => @volumes.sort.to_h do |number, record|
          [format('%03d', number), record['sha256']]
        end,
        'archive_sha256' => archive_sha256,
        'members' => members,
        'verified_at' => Time.now.utc.to_s
      }
    end

    def record_hash
      {
        'archive_name' => @archive_name,
        'segments' => @segments,
        'finalized' => @finalized,
        'volumes' => @volumes,
        'pending' => @pending
      }
    end

    def all_volumes_approved?
      (1..@segments).all? { |number| @volumes.key?(number) }
    end

    def confirmation_blockers
      blockers = []
      missing  = (1..@segments).reject { |number| @volumes.key?(number) }
      blockers << "missing volumes #{missing.join(', ')}" unless missing.empty?
      unless @pending.empty?
        blockers << "unresolved candidates for volumes #{@pending.keys.sort.join(', ')}"
      end
      blockers.join('; ')
    end

    def segment_file_name(number)
      format('%<name>s.%<number>03d', name: @archive_name, number: number)
    end

    def pending_dir
      ::File.join(@dir, PENDING_DIR)
    end
  end
end
