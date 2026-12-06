require "test_helper"
require_relative "../../audit/media_type_evidence_audit"

describe MediaTypeEvidenceAudit::Scenario do
  def with_audit(&block)
    Dir.mktmpdir("media-type-evidence-test-") do |dir|
      scenario = MediaTypeEvidenceAudit::Scenario.new(vault_root: File.join(dir, "vault"))
      scenario.run
      block.call(scenario)
    end
  end

  it "passes every evidence check for the restore and reconciliation scenario" do
    with_audit do |scenario|
      ledger = scenario.ledger

      assert ledger.ok?,
        ledger.failed_checks.map { |check| "#{check[:name]}: #{check[:detail]}" }.join("\n")
      assert_equal 21, ledger.checks.size
    end
  end

  it "prepares two distinct local cached attachments that both display image/png after restore" do
    with_audit do |scenario|
      act_two = scenario.report_hash[:bindings].select { |binding| binding[:act] == 2 }

      assert_equal 2, act_two.size
      assert_equal %w[image/png image/png], act_two.map { |binding| binding[:restored_mime_type] }
      assert_equal 2, act_two.map { |binding| binding[:sha256] }.uniq.size
      assert_equal 2, act_two.map { |binding| binding[:id] }.uniq.size

      act_two.each do |binding|
        restore_calls = scenario.ledger.detector_calls.select do |call|
          binding[:restore_detector_seqs].include?(call[:seq])
        end
        assert_equal 1, restore_calls.size
        call = restore_calls.last
        assert call[:completed]
        assert_nil call[:error]
        assert_equal "image/png", call[:returned]
        assert_equal binding[:sha256], call[:sha256]

        opened = scenario.ledger.storage_opens.any? do |event|
          binding[:restore_open_ids].include?(event[:id])
        end
        assert opened, "restore should open the current cached file #{binding[:id]}"

        last_read = binding[:reads].last
        assert_equal "image/png", last_read[:value]
        assert_includes last_read[:source], "restore"
      end
    end
  end

  it "keeps the self-declared type separate from the no-result stub and the real detection" do
    with_audit do |scenario|
      bindings = scenario.report_hash[:bindings]
      original = bindings.find { |binding| binding[:tag] == "C1-original" }
      replacement = bindings.find { |binding| binding[:tag] == "C2-replacement" }

      assert_equal "report.png", original[:display_name]
      assert_equal "report.png", replacement[:display_name]
      refute_equal original[:id], replacement[:id]
      refute_equal original[:sha256], replacement[:sha256]

      nil_calls = scenario.ledger.detector_calls.select do |call|
        call[:target] == "c-repl-restore" && call[:scripted] && call[:returned].nil?
      end
      assert_equal 1, nil_calls.size, "the replacement detector double must return no result exactly once"
      assert_equal "text/plain", nil_calls.last[:magic_type],
        "the bytes read on the no-result call are still observable"

      assert_nil replacement[:restored_mime_type],
        "a no-result refresh merges nil into the restored metadata"
      assert_equal "image/png", replacement[:declared_type]
      assert_equal "text/plain", replacement[:intake_detected_type]
      assert_equal "text/plain", replacement[:report_recheck_type]
      assert_equal replacement[:sha256], replacement[:report_recheck_sha256]

      assert_equal "image/png", original[:report_recheck_type]
      assert_equal original[:sha256], original[:report_recheck_sha256]
      assert File.file?(original[:disk_path])

      nil_seq = nil_calls.last[:seq]
      assert_operator original[:report_recheck_call_seq], :>, nil_seq
      assert_equal "verified", original[:evidence_status]
      assert_equal "declared_type_contradicts_detection", replacement[:evidence_status]
    end
  end

  it "renders the audit report with the reconciliation evidence" do
    with_audit do |scenario|
      report = MediaTypeEvidenceAudit::TextReport.render(scenario)

      assert_includes report, "AUDIT OK"
      assert_includes report, "act3.original_evidence_recheck_after_nil"
      assert_includes report, "act3.report_does_not_borrow_original_evidence"
      assert_includes report, "c-repl-restore"
    end
  end

  it "can serialize the evidence report to JSON for later review" do
    Dir.mktmpdir("media-type-evidence-json-") do |dir|
      json_path = File.join(dir, "evidence.json")
      scenario = MediaTypeEvidenceAudit::Scenario.new(vault_root: File.join(dir, "vault")).run
      File.write(json_path, JSON.pretty_generate(scenario.report_hash))

      report = JSON.parse(File.read(json_path))
      assert report["ledger"]["ok"]
      assert_equal 21, report["ledger"]["checks"].size
      assert report["ledger"]["checks"].all? { |check| check["passed"] }
      assert_equal 4, report["bindings"].size
    end
  end
end
