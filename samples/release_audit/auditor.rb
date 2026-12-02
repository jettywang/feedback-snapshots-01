# frozen_string_literal: true

require 'digest'
require_relative 'manifest_schema'
require_relative 'views'

module ReleaseAudit
  # A single verifier conclusion, tagged with the exact evidence it used.
  #
  # @attr logical_name [String, nil] declared logical name, nil for
  #   undeclared members
  # @attr raw_names [Array<String>] concrete member names behind the finding
  # @attr action [String, nil] requested disposition when declared
  # @attr status [Symbol] :implemented, :not_implemented, :needs_verification
  # @attr message [String] human-readable explanation
  # @attr evidence [Array<Hash>] per-view facts the conclusion rests on
  Finding = Struct.new(
    :logical_name, :raw_names, :action, :status, :message, :evidence,
    keyword_init: true
  ) do
    def implemented?
      status == :implemented
    end

    def needs_verification?
      status == :needs_verification
    end

    def not_implemented?
      status == :not_implemented
    end
  end

  # Cross-checks one finished release archive against the caller's manifest.
  # Optionally compares the candidate archive, so changes "only made in the
  # candidate" (never carried into the release) are reported separately.
  class Auditor
    STATUSES = %i[implemented not_implemented needs_verification].freeze

    def initialize(manifest, release_path:, candidate_path: nil)
      @manifest = manifest
      @release_path = release_path
      @candidate_path = candidate_path
    end

    def audit
      @release_cd = Views.central_directory_view(@release_path, @manifest)
      @release_seq = Views.sequential_view(@release_path, @manifest)
      @candidate_cd =
        if @candidate_path
          Views.central_directory_view(@candidate_path, @manifest)
        else
          []
        end

      findings = disposition_findings
      findings.concat(orphan_findings)
      findings.concat(undeclared_findings)
      findings.concat(candidate_only_findings)
      findings
    end

    private

    # One finding per declared logical name, evaluated from all three angles.
    def disposition_findings
      @manifest.logical_names.map do |logical, spec|
        disp = @manifest.disposition_for(logical)
        cd = @release_cd.select { |o| o.logical_name == logical }
        seq = @release_seq.select { |o| o.logical_name == logical }
        candidate = @candidate_cd.select { |o| o.logical_name == logical }

        evaluate(logical, spec.aliases, disp, cd, seq, candidate)
      end
    end

    def evaluate(logical, aliases, disp, cd, seq, candidate)
      case disp.action
      when 'retain' then evaluate_retain(logical, aliases, disp, cd, seq, candidate)
      when 'replace' then evaluate_replace(logical, aliases, disp, cd, seq, candidate)
      when 'remove' then evaluate_remove(logical, aliases, disp, cd, seq, candidate)
      end
    end

    def evaluate_retain(logical, aliases, disp, cd, seq, candidate)
      evidence = base_evidence(cd, seq, candidate)
      if cd.empty?
        return finding(logical, aliases, disp, :not_implemented,
                       'retain requested but no central-directory entry exists', evidence)
      end

      unless readable?(cd)
        return finding(logical, aliases, disp, :not_implemented,
                       'central-directory entry exists but its content is not readable', evidence)
      end

      dup_issue = duplicate_issue(disp, cd)
      return finding(logical, aliases, disp, :not_implemented, dup_issue, evidence) if dup_issue

      finding(logical, aliases, disp, :implemented,
              'retained with readable content' + shared_note(disp, cd), evidence)
    end

    def evaluate_replace(logical, aliases, disp, cd, seq, candidate)
      evidence = base_evidence(cd, seq, candidate)
      if cd.empty?
        return finding(logical, aliases, disp, :not_implemented,
                       'replace requested but no central-directory entry exists', evidence)
      end

      unless readable?(cd)
        return finding(logical, aliases, disp, :not_implemented,
                       'replacement entry exists but its content is not readable', evidence)
      end

      dup_issue = duplicate_issue(disp, cd)
      return finding(logical, aliases, disp, :not_implemented, dup_issue, evidence) if dup_issue

      content_verdict = expected_content_verdict(disp, cd)
      status = content_verdict[:status]
      finding(logical, aliases, disp, status,
              "replacement present and readable; #{content_verdict[:message]}", evidence)
    end

    def evaluate_remove(logical, aliases, disp, cd, seq, candidate)
      evidence = base_evidence(cd, seq, candidate)
      in_cd = cd.any?
      in_seq = seq.any?

      if in_cd && in_seq
        finding(logical, aliases, disp, :not_implemented,
                'remove not executed: entry still present in central directory and sequential view',
                evidence)
      elsif in_cd
        finding(logical, aliases, disp, :not_implemented,
                'central-directory entry still present', evidence)
      elsif in_seq
        finding(logical, aliases, disp, :not_implemented,
                'central directory dropped the entry but a stale local header is still readable ' \
                'by a sequential client', evidence)
      else
        finding(logical, aliases, disp, :implemented,
                'absent from both central directory and sequential view', evidence)
      end
    end

    # Local headers a sequential client can read but the central directory
    # does not account for. These are the signature of a failed/partial
    # commit.
    #
    # A sequential observation is only treated as orphaned when no central
    # directory record matches it by both logical name and content digest.
    # Matching on content (not just offset) keeps an ordinary in-place
    # update, whose local header moves, from being misreported.
    def orphan_findings
      cd_index = {}
      @release_cd.each do |o|
        key = [o.logical_name, o.content_sha256]
        (cd_index[key] ||= []) << o
      end

      orphans = @release_seq.reject do |o|
        cd_index.key?([o.logical_name, o.content_sha256])
      end
      orphans.map do |o|
        Finding.new(
          logical_name: o.logical_name,
          raw_names: [o.raw_name],
          action: nil,
          status: :not_implemented,
          message: 'orphan local header readable sequentially but absent from the central ' \
                   'directory (stale entry from a failed commit)',
          evidence: [
            { view: o.source, offset: o.local_header_offset,
              readable: o.readable, sha256: o.content_sha256 }
          ]
        )
      end
    end

    # Members present in the release that the manifest never declares. The
    # verifier cannot judge their disposition, so they are surfaced as
    # needing verification rather than guessed at.
    def undeclared_findings
      undeclared = (@release_cd + @release_seq)
                   .select { |o| o.logical_name.nil? }
                   .uniq { |o| [o.raw_name, o.local_header_offset] }
      undeclared.map do |o|
        Finding.new(
          logical_name: nil,
          raw_names: [o.raw_name],
          action: nil,
          status: :needs_verification,
          message: 'member is not declared by the manifest; no basis to confirm its disposition',
          evidence: [
            { view: o.source, offset: o.local_header_offset,
              readable: o.readable, sha256: o.content_sha256 }
          ]
        )
      end
    end

    # Logical names the manifest says were changed in the candidate archive
    # but that did not make it into the finished release.
    def candidate_only_findings
      return [] if @candidate_path.nil?

      @manifest.candidate_changes.filter_map do |logical|
        in_candidate = @candidate_cd.any? { |o| o.logical_name == logical }
        in_release = @release_cd.any? { |o| o.logical_name == logical }
        next unless in_candidate && !in_release

        Finding.new(
          logical_name: logical,
          raw_names: @manifest.logical_names[logical].aliases,
          action: nil,
          status: :not_implemented,
          message: "change exists in the candidate archive (#{File.basename(@candidate_path)}) " \
                   "but not in the release (#{File.basename(@release_path)})",
          evidence: [
            { view: "#{File.basename(@candidate_path)}#central_directory", present: true },
            { view: "#{File.basename(@release_path)}#central_directory", present: false }
          ]
        )
      end
    end

    def base_evidence(cd, seq, candidate)
      [
        { view: release_view(:central_directory),
          entries: cd.map { |o| evidence_entry(o) } },
        { view: release_view(:sequential),
          entries: seq.map { |o| evidence_entry(o) } },
        { view: candidate_view,
          entries: candidate.map { |o| evidence_entry(o) } }
      ]
    end

    def evidence_entry(observation)
      {
        raw_name: observation.raw_name,
        offset: observation.local_header_offset,
        readable: observation.readable,
        sha256: observation.content_sha256
      }
    end

    def duplicate_issue(disp, cd)
      return nil if cd.size == 1

      digests = cd.map(&:content_sha256).uniq
      if digests.size == 1
        return nil if disp.shared_content_allowed?

        return 'duplicate central-directory entries share content but allow_shared_content is ' \
               'not declared'
      end

      'duplicate central-directory entries have different content; cannot confirm a single ' \
      'disposition'
    end

    def expected_content_verdict(disp, cd)
      unless disp.content_declared?
        return { status: :implemented,
                 message: 'no expected_content declared, content left to caller' }
      end

      actual = cd.map(&:content).uniq
      if actual.size == 1 && actual.first == disp.expected_content
        { status: :implemented, message: 'content matches expected_content' }
      else
        { status: :not_implemented,
          message: 'content does not match expected_content' }
      end
    end

    def readable?(observations)
      observations.any?(&:readable)
    end

    def shared_note(disp, cd)
      return '' unless cd.size > 1

      disp.shared_content_allowed? ? '; legal shared-content duplicates retained' : ''
    end

    def finding(logical, aliases, disp, status, message, evidence)
      raise ArgumentError, "unknown status #{status}" unless STATUSES.include?(status)

      Finding.new(
        logical_name: logical,
        raw_names: aliases,
        action: disp.action,
        status: status,
        message: message,
        evidence: evidence
      )
    end

    def release_view(view)
      "#{File.basename(@release_path)}##{view}"
    end

    def candidate_view
      base = @candidate_path ? File.basename(@candidate_path) : 'no-candidate'
      "#{base}#central_directory"
    end
  end
end
