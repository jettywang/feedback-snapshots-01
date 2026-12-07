# frozen_string_literal: true

require "rbconfig"
require "json"
require "fileutils"

RSpec.describe "policy-bound CSV export scenario (FB-20261208-WORK-58614)" do
  scenario_dir = File.expand_path("../../examples/policy_export_scenario", __dir__)
  script = File.join(scenario_dir, "run_scenario.rb")
  output_dir = File.join(scenario_dir, "output")

  it "runs the switch/interleave/rollback/failure choreography with all checks passing" do
    FileUtils.rm_rf(output_dir)
    log_path = File.join(ENV["TMPDIR"] || Dir.tmpdir, "policy-export-scenario-run.log")

    succeeded = system(RbConfig.ruby, script, out: log_path, err: [:child, :out])
    if !succeeded && File.exist?(log_path)
      puts File.read(log_path)
    end
    expect(succeeded).to eq(true), "scenario script failed; see #{log_path}"

    manifest = JSON.parse(File.read(File.join(output_dir, "manifest.json")))
    expect(manifest["scenario_id"]).to eq("FB-20261208-WORK-58614")
    expect(manifest["checks"]).not_to be_empty
    expect(manifest["checks"].all? { |check| check["passed"] }).to be(true)

    # Three delivered public files with sidecar receipts...
    %w[contacts_old_policy_v1 contacts_new_policy_v2 contacts_rollback_v1].each do |base|
      expect(File.file?(File.join(output_dir, "csv", "#{base}.csv"))).to be(true)
      expect(File.file?(File.join(output_dir, "receipts", "#{base}.receipt.json"))).to be(true)
    end

    # ...and one failed write: no public CSV, only a failed receipt + quarantine.
    expect(File.exist?(File.join(output_dir, "csv", "contacts_failed_delivery.csv"))).to be(false)
    expect(File.exist?(File.join(output_dir, "receipts", "contacts_failed_delivery.receipt.json"))).to be(false)
    failed_receipt = JSON.parse(File.read(File.join(output_dir, "receipts", "contacts_failed_delivery.failed-receipt.json")))
    expect(failed_receipt["status"]).to eq("failed")
    expect(failed_receipt["approval"]).to be_nil
    expect(failed_receipt["approval_attestation"]["valid"]).to be(false)
    expect(File.file?(File.join(output_dir, failed_receipt["partial_artifact"]["path"]))).to be(true)

    readback = JSON.parse(File.read(File.join(output_dir, "evidence", "readback_evidence.json")))
    expect(readback["cross_file_same_text"]["same_text_rows"]).to eq(
      [{ "id" => "SAME-01", "phone" => "10086" }]
    )
    expect(readback["files"]["old_v1_A"]["all_rows_match_bound_policy"]).to be(true)
    expect(readback["files"]["new_v2_B"]["all_rows_match_bound_policy"]).to be(true)
    expect(readback["files"]["rollback_v1_C"]["all_rows_match_bound_policy"]).to be(true)
  end
end
