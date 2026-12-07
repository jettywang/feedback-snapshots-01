# frozen_string_literal: true

require 'json'
require 'digest'
require 'fileutils'
require 'stringio'

module SmarterCSV
  module Segmented
    # Result of handing one fragment to Issue#submit.
    #
    # status is one of:
    #   :accepted  - fragment was previously unknown and is now durably staged
    #   :duplicate - an identical fragment (same number, same checksum) was already confirmed
    #   :waiting   - durably staged, but an earlier segment is still missing, so no publication yet
    #   :conflict  - same segment number but a different checksum (also surfaced by raising ContentConflict)
    Outcome = Struct.new(:status, :segment, :checksum, :record_count, :reason, :published, :missing_segments, keyword_init: true) do
      def published?
        published == true
      end
    end

    # An Issue is one reporting period ("一期"). The supplier splits it into numbered
    # fragments that may arrive out of order, be replayed, or be filled in late.
    #
    # Durable state lives entirely under work_dir:
    #   journal.json            - the single source of truth for what was *confirmed as input*
    #   stage-seg-<n>.jsonl     - the confirmed payload of one accepted/pending fragment
    #   <basename>.tmp-*        - swept on reopen; never treated as evidence of consumption
    #
    # The external product (target_path) appears only once, atomically, after every
    # fragment 1..total_segments is confirmed. Replays never produce a second file.
    class Issue
      JOURNAL_NAME = 'journal.json'

      attr_reader :work_dir, :issue_id, :total_segments, :public_fields, :internal_fields, :target_path

      # Open a brand-new issue. Use Issue.reopen to continue a previously created one.
      def self.create(work_dir:, issue_id:, total_segments:, public_fields:, target_path:, internal_fields: [])
        raise ArgumentError, 'total_segments must be >= 1' unless total_segments.is_a?(Integer) && total_segments >= 1
        raise ArgumentError, 'public_fields must be a non-empty Array' unless public_fields.is_a?(Array) && !public_fields.empty?

        FileUtils.mkdir_p(work_dir)
        journal_path = File.join(work_dir, JOURNAL_NAME)
        raise Error, "issue already exists at #{journal_path}; use Issue.reopen" if File.exist?(journal_path)

        issue = new(work_dir: work_dir, issue_id: issue_id, total_segments: total_segments,
                    public_fields: public_fields, internal_fields: internal_fields, target_path: target_path)
        issue.send(:save_journal)
        issue
      end

      # Reopen an existing issue and reconcile durable state with the real files.
      def self.reopen(work_dir)
        journal_path = File.join(work_dir, JOURNAL_NAME)
        raise Error, "no journal found at #{journal_path}" unless File.exist?(journal_path)

        data = JSON.parse(File.read(journal_path))
        issue = new(
          work_dir: work_dir,
          issue_id: data['issue_id'],
          total_segments: data['total_segments'],
          public_fields: data['public_fields'],
          internal_fields: data['internal_fields'] || [],
          target_path: data['target_path'],
          persisted: data,
        )
        issue.send(:reconcile!)
        issue
      end

      def initialize(work_dir:, issue_id:, total_segments:, public_fields:, target_path:, internal_fields: [], persisted: nil)
        @work_dir = work_dir
        @issue_id = issue_id
        @total_segments = total_segments
        @public_fields = public_fields.map(&:to_s)
        @internal_fields = internal_fields.map(&:to_s)
        @target_path = target_path
        @journal_path = File.join(work_dir, JOURNAL_NAME)

        @segments = (persisted && persisted['segments']) || {}
        @conflicts = (persisted && persisted['conflicts']) || []
        @published = (persisted && persisted['published'])
      end

      # ---- Observation -------------------------------------------------------

      def published?
        !!@published && File.exist?(@target_path) && file_checksum(@target_path) == @published['checksum']
      end

      # Segment numbers (1-based) that have no confirmed, intact payload.
      # This is derived from confirmed *inputs* (journal + staged files), never from
      # the line count of any output file.
      def missing_segments
        (1..@total_segments).reject { |n| accepted?(n) }
      end

      def waiting_segments
        @segments.select { |_, meta| meta['status'] == 'pending' }.keys.map(&:to_i).sort
      end

      def accepted_segments
        @segments.select { |_, meta| meta['status'] == 'accepted' }.keys.map(&:to_i).sort
      end

      def status
        return :published if published?
        return :complete_unpublished if missing_segments.empty?

        waiting_segments.any? ? :waiting_on_gap : :incomplete
      end

      def receipts
        @segments.keys.map(&:to_i).sort.map { |n| receipt_for(n) }
      end

      def conflicts
        @conflicts.dup
      end

      # ---- Ingestion ---------------------------------------------------------

      # Submit one fragment envelope:
      #   {
      #     issue_id: '2026-Q4', segment: 2, total_segments: 3,   # total_segments optional
      #     checksum: '...' (optional, verified when given),
      #     records: [ { ... }, ... ]
      #   }
      #
      # Returns an Outcome. Raises MalformedFragment or ContentConflict.
      def submit(envelope)
        fragment = validate_envelope(envelope)
        segment = fragment[:segment]
        checksum = fragment[:checksum]
        records = fragment[:records]
        existing = @segments[segment.to_s]

        if existing && existing['checksum'] == checksum
          return duplicate_outcome(segment, checksum, records.size, existing)
        end

        if existing
          record_conflict(segment, existing['checksum'], checksum)
          raise ContentConflict.new(@issue_id, segment, existing['checksum'], checksum)
        end

        stage_fragment(segment, records, checksum)
        now_accepted = fill_gap!(segment)

        outcome_status = now_accepted ? :accepted : :waiting
        reason = now_accepted ? 'first confirmed copy' : "awaiting earlier segment(s) #{missing_segments.join(', ')}"
        maybe_publish!

        Outcome.new(
          status: outcome_status, segment: segment, checksum: checksum, record_count: records.size,
          reason: reason, published: published?, missing_segments: missing_segments,
        )
      end

      # Force a publication attempt; useful after reopen when all inputs are present.
      def publish!
        maybe_publish!
        published?
      end

      # Write one row per confirmed segment to a receipt CSV, using SmarterCSV.
      def write_receipts(path)
        rows = receipts.map do |r|
          {
            'issue_id' => @issue_id,
            'segment' => r[:segment],
            'status' => r[:status],
            'checksum' => r[:checksum],
            'record_count' => r[:record_count],
            'staged_at' => r[:staged_at],
          }
        end
        SmarterCSV::Writer.new(
          path,
          headers: %w[issue_id segment status checksum record_count staged_at],
          discover_headers: false,
        ).tap { |w| w << rows }.finalize
        path
      end

      # Stream the confirmed public records of one issue in segment order.
      # Internal fields are stripped; only configured public fields are emitted.
      def each_public_record
        return enum_for(:each_public_record) unless block_given?

        (1..@total_segments).each do |segment|
          next unless accepted?(segment)

          read_stage(segment).each do |record|
            yield @public_fields.each_with_object({}) { |field, out| out[field] = record[field].to_s }
          end
        end
      end

      private

      def accepted?(segment)
        meta = @segments[segment.to_s]
        meta && meta['status'] == 'accepted' && intact_stage?(segment, meta['checksum'])
      end

      def receipt_for(segment)
        meta = @segments[segment.to_s]
        {
          segment: segment,
          status: meta['status'],
          checksum: meta['checksum'],
          record_count: meta['record_count'],
          staged_at: meta['staged_at'],
        }
      end

      # ---- Validation / checksums -------------------------------------------

      def validate_envelope(envelope)
        raise MalformedFragment, "fragment must be a Hash, got #{envelope.class}" unless envelope.is_a?(Hash)

        fragment_id = envelope[:issue_id] || envelope['issue_id']
        raise MalformedFragment, 'missing issue_id' if fragment_id.nil?
        unless fragment_id.to_s == @issue_id.to_s
          raise MalformedFragment, "issue_id mismatch: fragment #{fragment_id.inspect} vs issue #{@issue_id.inspect}"
        end

        segment = envelope.key?(:segment) ? envelope[:segment] : envelope['segment']
        unless segment.is_a?(Integer) && segment >= 1 && segment <= @total_segments
          raise MalformedFragment, "segment must be an Integer in 1..#{@total_segments}, got #{segment.inspect}"
        end

        if envelope.key?(:total_segments) || envelope.key?('total_segments')
          given_total = envelope[:total_segments] || envelope['total_segments']
          unless given_total == @total_segments
            raise MalformedFragment, "total_segments mismatch: fragment #{given_total} vs issue #{@total_segments}"
          end
        end

        records = envelope.key?(:records) ? envelope[:records] : envelope['records']
        unless records.is_a?(Array) && records.all? { |r| r.is_a?(Hash) }
          raise MalformedFragment, 'records must be an Array of Hashes'
        end

        checksum = canonical_checksum(records)
        supplied = envelope[:checksum] || envelope['checksum']
        if !supplied.nil? && supplied != checksum
          raise MalformedFragment,
                "checksum mismatch for segment #{segment}: payload #{checksum[0, 12]} vs declared #{supplied.to_s[0, 12]}"
        end

        { segment: segment, checksum: checksum, records: records }
      end

      # Deterministic SHA-256 over the fragment payload, independent of key order
      # or symbol/string keys. Multiline values are preserved verbatim.
      def canonical_checksum(records)
        normalized = records.map do |record|
          stringified = record.map { |key, value| [key.to_s, value] }.sort_by(&:first)
          JSON.generate(stringified)
        end
        Digest::SHA256.hexdigest(JSON.generate(normalized))
      end

      # ---- Staging -----------------------------------------------------------

      def stage_path(segment)
        File.join(@work_dir, format('stage-seg-%04d.jsonl', segment))
      end

      def stage_fragment(segment, records, checksum)
        path = stage_path(segment)
        tmp = "#{path}.tmp-#{Process.pid}-#{object_id}"
        File.open(tmp, 'w') do |file|
          records.each { |record| file.puts(JSON.generate(stringify(record))) }
          file.flush
          file.fsync
        end
        File.rename(tmp, path)

        raise StagingFailure, "staged checksum mismatch for segment #{segment}" unless intact_stage?(segment, checksum)

        @segments[segment.to_s] = {
          'status' => 'pending',
          'checksum' => checksum,
          'record_count' => records.size,
          'staged_at' => Time.now.utc.iso8601,
          'stage_path' => File.basename(path),
        }
        save_journal
      rescue SystemCallError => e
        File.unlink(tmp) if tmp && File.exist?(tmp)
        raise StagingFailure, "could not stage segment #{segment}: #{e.message}"
      end

      # Promote this segment and any contiguous confirmed fragments to :accepted.
      # Returns true when the submitted segment itself became accepted.
      def fill_gap!(_submitted)
        promoted_any = false
        (1..@total_segments).each do |segment|
          meta = @segments[segment.to_s]
          break unless meta
          next if meta['status'] == 'accepted'

          meta['status'] = 'accepted'
          promoted_any = true
        end
        save_journal
        promoted_any
      end

      def intact_stage?(segment, expected_checksum)
        path = stage_path(segment)
        return false unless File.exist?(path)

        records = read_stage_file(path)
        canonical_checksum(records) == expected_checksum
      rescue JSON::ParserError
        false
      end

      def read_stage(segment)
        read_stage_file(stage_path(segment))
      end

      def read_stage_file(path)
        File.readlines(path, chomp: true).reject(&:empty?).map { |line| JSON.parse(line) }
      end

      # ---- Reconciliation after a crash / reopen -----------------------------

      def reconcile!
        sweep_temp_files

        @segments.each do |segment_str, meta|
          segment = segment_str.to_i
          if intact_stage?(segment, meta['checksum'])
            meta['status'] = 'accepted' if contiguous_up_to?(segment) && meta['status'] == 'pending'
          else
            # The confirmed input is gone/corrupt. A partial output file must never be
            # taken as proof that this fragment was consumed, so it is marked missing.
            File.unlink(stage_path(segment)) if File.exist?(stage_path(segment))
            @segments.delete(segment_str)
          end
        end

        if @published
          if File.exist?(@target_path) && file_checksum(@target_path) == @published['checksum']
            # publication genuinely survived
          else
            @published = nil
          end
        end

        save_journal
      end

      def contiguous_up_to?(segment)
        (1...segment).all? { |n| @segments[n.to_s] && intact_stage?(n, @segments[n.to_s]['checksum']) }
      end

      def sweep_temp_files
        glob_paths = [File.join(@work_dir, '*.tmp-*')]
        target_dir = File.dirname(File.expand_path(@target_path))
        glob_paths << File.join(target_dir, "#{File.basename(@target_path)}.tmp-*") unless target_dir == File.expand_path(@work_dir)
        glob_paths.each do |pattern|
          Dir.glob(pattern).each do |path|
            begin
              File.unlink(path)
            rescue SystemCallError
              nil
            end
          end
        end
      end

      # ---- Publication -------------------------------------------------------

      def maybe_publish!
        return if published?
        return unless missing_segments.empty?

        record_count = 0
        tmp_target = "#{@target_path}.tmp-#{Process.pid}-#{object_id}"
        FileUtils.mkdir_p(File.dirname(File.expand_path(tmp_target)))

        writer = SmarterCSV::Writer.new(
          tmp_target, headers: @public_fields, discover_headers: false,
        )
        each_public_record { |record| record_count += 1; writer << record }
        writer.finalize

        checksum = file_checksum(tmp_target)
        File.rename(tmp_target, @target_path)
        @published = {
          'path' => @target_path,
          'checksum' => checksum,
          'record_count' => record_count,
          'published_at' => Time.now.utc.iso8601,
        }
        save_journal
      rescue SystemCallError, IOError => e
        File.unlink(tmp_target) if tmp_target && File.exist?(tmp_target)
        raise PublishFailure, "could not publish issue #{@issue_id.inspect}: #{e.message}"
      end

      def duplicate_outcome(segment, checksum, count, meta)
        Outcome.new(
          status: :duplicate, segment: segment, checksum: checksum, record_count: count,
          reason: "identical fragment already #{meta['status']}; no rewrite, no new output",
          published: published?, missing_segments: missing_segments,
        )
      end

      def record_conflict(segment, accepted_checksum, incoming_checksum)
        @conflicts << {
          'segment' => segment,
          'accepted_checksum' => accepted_checksum,
          'incoming_checksum' => incoming_checksum,
          'at' => Time.now.utc.iso8601,
        }
        save_journal
      end

      # ---- Journal / helpers -------------------------------------------------

      def save_journal
        data = {
          'version' => 1,
          'issue_id' => @issue_id,
          'total_segments' => @total_segments,
          'public_fields' => @public_fields,
          'internal_fields' => @internal_fields,
          'target_path' => @target_path,
          'segments' => @segments,
          'conflicts' => @conflicts,
          'published' => @published,
        }
        tmp = "#{@journal_path}.tmp-#{Process.pid}-#{object_id}"
        File.open(tmp, 'w') do |file|
          file.write(JSON.pretty_generate(data))
          file.flush
          file.fsync
        end
        File.rename(tmp, @journal_path)
      rescue SystemCallError => e
        File.unlink(tmp) if tmp && File.exist?(tmp)
        raise StagingFailure, "could not persist journal: #{e.message}"
      end

      def stringify(record)
        record.each_with_object({}) { |(key, value), out| out[key.to_s] = value }
      end

      def file_checksum(path)
        Digest::SHA256.file(path).hexdigest
      end
    end
  end
end
