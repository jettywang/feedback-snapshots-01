# frozen_string_literal: true

require 'json'
require_relative 'auditor'

module ReleaseAudit
  # Renders audit findings as human-readable text or machine-readable JSON.
  module Report
    STATUS_LABEL = {
      implemented: 'IMPLEMENTED',
      not_implemented: 'NOT IMPLEMENTED',
      needs_verification: 'NEEDS VERIFICATION'
    }.freeze

    module_function

    def to_text(findings, release_path:, candidate_path: nil, manifest_path:)
      lines = []
      lines << 'Offline release audit'
      lines << "  manifest : #{File.basename(manifest_path)}"
      lines << "  release  : #{File.basename(release_path)}"
      lines << "  candidate: #{candidate_path ? File.basename(candidate_path) : '(none)'}"
      lines << ''
      lines << summary_line(findings)
      lines << ''

      grouped = findings.group_by(&:status)
      %i[not_implemented needs_verification implemented].each do |status|
        (grouped[status] || []).each { |f| lines.concat(render_finding(f)) }
      end

      lines.join("\n") + "\n"
    end

    def to_json(findings, release_path:, candidate_path: nil, manifest_path:)
      payload = {
        manifest: File.basename(manifest_path),
        release: File.basename(release_path),
        candidate: candidate_path ? File.basename(candidate_path) : nil,
        summary: summary_counts(findings),
        findings: findings.map do |f|
          {
            logical_name: f.logical_name,
            raw_names: f.raw_names,
            action: f.action,
            status: f.status.to_s,
            message: f.message,
            evidence: f.evidence
          }
        end
      }
      JSON.pretty_generate(payload)
    end

    def all_implemented?(findings)
      findings.none?(&:not_implemented?) && findings.none?(&:needs_verification?)
    end

    def summary_line(findings)
      counts = summary_counts(findings)
      'summary: ' \
        "#{counts[:implemented]} implemented, " \
        "#{counts[:not_implemented]} not implemented, " \
        "#{counts[:needs_verification]} needs verification " \
        "(#{findings.size} findings)"
    end

    def summary_counts(findings)
      tally = findings.each_with_object(Hash.new(0)) do |f, acc|
        acc[f.status] += 1
      end
      {
        implemented: tally[:implemented],
        not_implemented: tally[:not_implemented],
        needs_verification: tally[:needs_verification]
      }
    end

    def render_finding(finding)
      title = finding.logical_name || '(undeclared member)'
      action = finding.action ? " [#{finding.action}]" : ''
      out = []
      out << "#{STATUS_LABEL[finding.status]} - #{title}#{action}"
      out << "  members: #{finding.raw_names.join(', ')}"
      out << "  #{finding.message}"
      out << '  evidence:'
      finding.evidence.each do |ev|
        out << "    - #{render_evidence(ev)}"
      end
      out << ''
      out
    end

    def render_evidence(ev)
      if ev.key?(:entries)
        render_entries_evidence(ev)
      else
        render_scalar_evidence(ev)
      end
    end

    def render_entries_evidence(ev)
      return "#{ev[:view]}: <no entries>" if ev[:entries].empty?

      detail = ev[:entries].map do |e|
        digest = e[:sha256] ? e[:sha256][0, 12] : 'n/a'
        "#{e[:raw_name]}@#{e[:offset]} (readable=#{e[:readable]}, sha256=#{digest})"
      end
      "#{ev[:view]}: #{detail.join('; ')}"
    end

    def render_scalar_evidence(ev)
      parts = ev.map { |k, v| "#{k}=#{v.inspect}" unless v.nil? }.compact
      parts.join(', ')
    end
  end
end
