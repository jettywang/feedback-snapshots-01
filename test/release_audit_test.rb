# frozen_string_literal: true

require 'tmpdir'
require_relative 'test_helper'
require_relative '../samples/release_audit/manifest_schema'
require_relative '../samples/release_audit/views'
require_relative '../samples/release_audit/auditor'
require_relative '../samples/release_audit/report'
require_relative '../samples/release_audit/build_drill'

class ReleaseAuditTest < Minitest::Test
  MANIFEST_YAML = <<~YAML
    logical_names:
      routing_config:
        aliases: ["conf/routing.conf", "config/routing.conf"]
      app_payload:
        aliases: ["app/payload.bin"]
      shared_notice:
        aliases: ["notice.txt", "META-INF/notice.txt"]
      legacy_route:
        aliases: ["legacy/route.old"]
    dispositions:
      routing_config:
        action: replace
        expected_content: "routing-v2\\n"
      app_payload:
        action: replace
        expected_content: "payload-v2\\n"
      shared_notice:
        action: retain
        allow_shared_content: true
      legacy_route:
        action: remove
    candidate_changes:
      - routing_config
      - app_payload
  YAML

  def setup
    @tmp = Dir.mktmpdir('release-audit-test')
    @manifest_path = File.join(@tmp, 'manifest.yml')
    File.write(@manifest_path, MANIFEST_YAML)
    @manifest = ReleaseAudit::ManifestSchema.load(@manifest_path)
    ReleaseAudit::DrillBuilder.new(@tmp).build
  end

  def teardown
    FileUtils.remove_entry(@tmp)
    ::Zip.reset!
  end

  def test_well_formed_release_implements_every_disposition
    findings = audit('release-good.zip')
    assert_equal [], findings.select(&:not_implemented?)
    assert_equal [], findings.select(&:needs_verification?)
    assert_equal %w[routing_config app_payload shared_notice legacy_route].sort,
                 findings.map(&:logical_name).sort
    assert ReleaseAudit::Report.all_implemented?(findings)
  end

  def test_failed_commit_leaves_stale_local_header_for_removed_member
    findings = audit('release-faulty.zip')
    remove = findings.find { |f| f.logical_name == 'legacy_route' && f.action == 'remove' }

    assert remove.not_implemented?
    assert_match(/stale local header/, remove.message)
    assert_equal '<no entries>', evidence_view(remove, 'central_directory')
    assert_includes evidence_view(remove, 'sequential'), 'legacy/route.old'

    orphan = findings.find do |f|
      f.action.nil? && f.raw_names.include?('legacy/route.old')
    end
    assert orphan&.not_implemented?
    refute ReleaseAudit::Report.all_implemented?(findings)
  end

  def test_sequential_view_detects_orphan_that_central_directory_misses
    path = File.join(@tmp, 'release-faulty.zip')
    cd = ReleaseAudit::Views.central_directory_view(path, @manifest)
    sequential = ReleaseAudit::Views.sequential_view(path, @manifest)

    refute cd.map(&:raw_name).include?('legacy/route.old')
    assert sequential.map(&:raw_name).include?('legacy/route.old')
    assert(sequential.all?(&:readable))
  end

  def test_ordinary_update_and_legal_duplicates_remain_implemented
    findings = audit('release-faulty.zip')
    shared = findings.find { |f| f.logical_name == 'shared_notice' && f.action == 'retain' }
    payload = findings.find { |f| f.logical_name == 'app_payload' && f.action == 'replace' }

    assert shared.implemented?
    assert payload.implemented?
  end

  def test_undeclared_member_is_flagged_needs_verification
    findings = audit('release-undeclared.zip')
    undeclared = findings.find { |f| f.logical_name.nil? }

    assert undeclared.needs_verification?
    assert_equal ['untracked/extra.bin'], undeclared.raw_names
  end

  def test_candidate_only_change_is_reported
    findings = audit('release-candidate-only.zip')
    candidate_only = findings.find do |f|
      f.action.nil? && f.logical_name == 'app_payload' &&
        f.message.include?('candidate archive')
    end

    assert candidate_only&.not_implemented?
    sources = candidate_only.evidence.map { |e| e[:view] }
    assert(sources.any? { |s| s.start_with?('candidate.zip') })
    assert(sources.any? { |s| s.start_with?('release-candidate-only.zip') })
  end

  def test_manifest_rejects_raw_name_shared_by_two_logical_names
    bad = File.join(@tmp, 'bad.yml')
    File.write(bad, <<~YAML)
      logical_names:
        a:
          aliases: ["same.txt"]
        b:
          aliases: ["same.txt"]
      dispositions:
        a:
          action: retain
    YAML

    assert_raises(ReleaseAudit::ManifestSchema::ManifestError) do
      ReleaseAudit::ManifestSchema.load(bad)
    end
  end

  def test_json_report_is_machine_readable
    findings = audit('release-good.zip')
    json = ReleaseAudit::Report.to_json(
      findings,
      release_path: File.join(@tmp, 'release-good.zip'),
      candidate_path: File.join(@tmp, 'candidate.zip'),
      manifest_path: @manifest_path
    )
    parsed = JSON.parse(json)

    assert_equal 4, parsed['findings'].size
    assert_equal 4, parsed['summary']['implemented']
  end

  private

  def audit(release_name)
    ReleaseAudit::Auditor.new(
      @manifest,
      release_path: File.join(@tmp, release_name),
      candidate_path: File.join(@tmp, 'candidate.zip')
    ).audit
  end

  def evidence_view(finding, view_suffix)
    evidence = finding.evidence.find { |e| e[:view]&.end_with?("##{view_suffix}") }
    return '<no entries>' if evidence[:entries].empty?

    evidence[:entries].map { |e| e[:raw_name] }.join(', ')
  end
end
