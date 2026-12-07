# frozen_string_literal: true

require "tmpdir"
require "fileutils"
require "json"
require "digest"

RSpec.describe SmarterCSV::PolicyExport do
  PE = SmarterCSV::PolicyExport

  let(:tmp_root) { Dir.mktmpdir("policy-export-spec-") }

  after do
    FileUtils.remove_entry(tmp_root) if File.exist?(tmp_root)
  end

  let(:old_approval) do
    PE::Approval.new(
      approval_id: "APR-PRIV-2026-0115-OLD",
      approver: "林岚",
      approved_at: "2026-01-15T10:00:00+08:00",
      role: "policy_publication"
    )
  end

  let(:new_approval) do
    PE::Approval.new(
      approval_id: "APR-PRIV-2026-1120-NEW",
      approver: "陈思远",
      approved_at: "2026-11-20T16:40:00+08:00",
      role: "policy_publication"
    )
  end

  let(:rollback_approval) do
    PE::Approval.new(
      approval_id: "APR-PRIV-2026-1208-RB01",
      approver: "隐私合规委员会",
      approved_at: "2026-12-08T09:30:00+08:00",
      role: "rollback_authorization",
      reactivates: "APR-PRIV-2026-0115-OLD"
    )
  end

  let(:v1_transform) do
    lambda do |value|
      text = value.to_s
      text.match?(/\A1[3-9]\d{9}\z/) ? "#{text[0, 3]}****#{text[-4, 4]}" : text
    end
  end

  let(:v2_transform) do
    lambda do |value|
      text = value.to_s
      text.match?(/\A1[3-9]\d{9}\z/) ? "#{text[0, 3]}******#{text[-2, 2]}" : text
    end
  end

  let(:policy_v1) do
    PE::PolicyVersion.new(
      version: "privacy-phone/v1",
      field: "phone",
      rule_id: "phone-mask-head3-tail4",
      transform: v1_transform,
      spec: { keep_head: 3, keep_tail: 4, mask_count: 4, non_matching_values: "passthrough" },
      approval: old_approval
    )
  end

  let(:policy_v2) do
    PE::PolicyVersion.new(
      version: "privacy-phone/v2",
      field: "phone",
      rule_id: "phone-mask-head3-tail2",
      transform: v2_transform,
      spec: { keep_head: 3, keep_tail: 2, mask_count: 6, non_matching_values: "passthrough" },
      approval: new_approval
    )
  end

  # Same source dataset for both policies; SAME-01 (a short service number)
  # is transformed to identical text by both rules.
  let(:rows) do
    [
      { "id" => "M-001", "phone" => "13800138000" },
      { "id" => "M-002", "phone" => "13912345678" },
      { "id" => "SAME-01", "phone" => "10086" },
      { "id" => "M-003", "phone" => "18600001234" }
    ]
  end

  let(:sources_by_id) { rows.each_with_object({}) { |row, hash| hash[row["id"]] = row } }

  def read_csv(path)
    SmarterCSV.process(path, strings_as_keys: true, convert_values_to_numeric: false)
  end

  def receipt_json(exporter, file_name, failed: false)
    path = exporter.receipt_path_for(file_name, failed: failed)
    JSON.parse(File.read(path))
  end

  describe "write binding across a policy switch" do
    let(:registry) { PE::Registry.new([policy_v1, policy_v2]) }
    let(:exporter) { PE::Exporter.new(tmp_root, registry: registry) }

    before do
      registry.activate!("privacy-phone/v1", authorization: old_approval, reason: "baseline")
    end

    it "pins the policy captured at writer start and never mixes rules mid-write" do
      # Write A starts under the old rule and receives its first batch...
      job_a = exporter.start("contacts_old.csv", writer_id: "writer-a")
      job_a << [rows[0], rows[2]]

      # ...then the policy switches while A is still unfinished.
      registry.switch!("privacy-phone/v2", authorization: new_approval, reason: "upgrade")
      expect(registry.current_version).to eq("privacy-phone/v2")
      expect(job_a.policy.version).to eq("privacy-phone/v1")
      expect(job_a.binding.authorization["approval_id"]).to eq("APR-PRIV-2026-0115-OLD")

      # Write B starts after the switch and is pinned to the new rule.
      job_b = exporter.start("contacts_new.csv", writer_id: "writer-b")
      job_b << [rows[0], rows[2]]
      expect(job_b.policy.version).to eq("privacy-phone/v2")
      expect(job_b.binding.authorization["approval_id"]).to eq("APR-PRIV-2026-1120-NEW")

      # Interleave the second batches: A is fed AFTER the switch and must keep v1.
      job_a << [rows[1], rows[3]]
      job_b << [rows[1], rows[3]]

      # Complete out of start order: B first, then A.
      receipt_b = job_b.finish!
      receipt_a = job_a.finish!

      expect(receipt_a).to be_delivered
      expect(receipt_b).to be_delivered
      expect(job_a).to be_finished
      expect(job_b).to be_finished

      a_rows = read_csv(File.join(tmp_root, "csv", "contacts_old.csv"))
      b_rows = read_csv(File.join(tmp_root, "csv", "contacts_new.csv"))

      expect(a_rows.map { |row| row["phone"] }).to eq([
        "138****8000", "10086", "139****5678", "186****1234"
      ])
      expect(b_rows.map { |row| row["phone"] }).to eq([
        "138******00", "10086", "139******78", "186******34"
      ])

      # The paused-before-finalize writer never published its public file early.
      expect(File.exist?(File.join(tmp_root, "csv", "contacts_old.csv"))).to be(true)
    end

    it "binds each delivered file's SHA-256 identity to policy digest and approval in its receipt" do
      job_a = exporter.start("contacts_old.csv", writer_id: "writer-a")
      job_a << rows
      receipt_a = job_a.finish!

      receipt_doc = receipt_json(exporter, "contacts_old.csv")
      csv_path = File.join(tmp_root, "csv", "contacts_old.csv")
      expected_sha = Digest::SHA256.hexdigest(File.binread(csv_path))

      expect(receipt_doc["schema"]).to eq(PE::RECEIPT_SCHEMA)
      expect(receipt_doc["status"]).to eq("delivered")
      expect(receipt_doc["file"]["sha256"]).to eq(expected_sha)
      expect(receipt_doc["file"]["row_count"]).to eq(4)
      expect(receipt_doc["file"]["header"]).to eq(%w[id phone])
      expect(receipt_doc["policy"]["version"]).to eq("privacy-phone/v1")
      expect(receipt_doc["policy"]["policy_digest"]).to eq(policy_v1.policy_digest)
      expect(receipt_doc["approval"]["approval_id"]).to eq("APR-PRIV-2026-0115-OLD")
      expect(receipt_doc["approval_attestation"]).to include(
        "valid" => true,
        "status" => "attested",
        "attested_for_sha256" => expected_sha
      )
      expect(receipt_a.sha256).to eq(expected_sha)
      expect(receipt_a.approval_valid?).to be(true)
    end

    it "distinguishes the coincidentally identical sample via file identity and bound rule" do
      job_a = exporter.start("contacts_old.csv", writer_id: "writer-a")
      job_a << [rows[0], rows[2]]
      registry.switch!("privacy-phone/v2", authorization: new_approval)
      job_b = exporter.start("contacts_new.csv", writer_id: "writer-b")
      job_b << [rows[0], rows[2]]
      job_a << [rows[1], rows[3]]
      job_b << [rows[1], rows[3]]
      receipt_b = job_b.finish!
      receipt_a = job_a.finish!

      verifier = PE::ReadbackVerifier.new(tmp_root, registry: registry)
      evidence_a = verifier.verify(receipt_a, sources_by_id: sources_by_id)
      evidence_b = verifier.verify(receipt_b, sources_by_id: sources_by_id)

      expect(evidence_a["identity_match"]).to be(true)
      expect(evidence_b["identity_match"]).to be(true)
      expect(evidence_a["all_rows_match_bound_policy"]).to be(true)
      expect(evidence_b["all_rows_match_bound_policy"]).to be(true)

      a_by_id = evidence_a["readback_rows"].each_with_object({}) { |row, hash| hash[row["id"]] = row["phone"] }
      b_by_id = evidence_b["readback_rows"].each_with_object({}) { |row, hash| hash[row["id"]] = row["phone"] }
      same_text = (a_by_id.keys & b_by_id.keys)
                  .select { |id| a_by_id[id] == b_by_id[id] }
                  .map { |id| { "id" => id, "phone" => a_by_id[id] } }
      expect(same_text).to eq([{ "id" => "SAME-01", "phone" => "10086" }])

      # The two finished products are distinct file identities with distinct bindings.
      expect(receipt_a.sha256).not_to eq(receipt_b.sha256)
      expect(evidence_a["bound_policy_digest"]).not_to eq(evidence_b["bound_policy_digest"])
      expect(evidence_a["approval_id"]).to eq("APR-PRIV-2026-0115-OLD")
      expect(evidence_b["approval_id"]).to eq("APR-PRIV-2026-1120-NEW")

      old_m001 = evidence_a["row_checks"].find { |check| check["id"] == "M-001" }
      new_m001 = evidence_b["row_checks"].find { |check| check["id"] == "M-001" }
      expect(old_m001["observed"]).to eq("138****8000")
      expect(new_m001["observed"]).to eq("138******00")
      expect(old_m001["policy_comparisons"].find { |c| c["version"] == "privacy-phone/v2" }["matches"]).to be(false)
      expect(new_m001["policy_comparisons"].find { |c| c["version"] == "privacy-phone/v1" }["matches"]).to be(false)
      expect(old_m001["invariant_across_all_policies"]).to be(false)

      same_sample = evidence_a["row_checks"].find { |check| check["id"] == "SAME-01" }
      expect(same_sample["invariant_across_all_policies"]).to be(true)
    end

    it "still interprets a historical file under its generating policy after the pointer moves" do
      job_a = exporter.start("archive_old.csv", writer_id: "writer-a")
      job_a << rows
      receipt_a = job_a.finish!

      registry.switch!("privacy-phone/v2", authorization: new_approval)
      registry.switch!("privacy-phone/v1", authorization: old_approval)
      registry.switch!("privacy-phone/v2", authorization: new_approval)

      verifier = PE::ReadbackVerifier.new(tmp_root, registry: registry)
      evidence = verifier.verify(receipt_a, sources_by_id: sources_by_id)

      expect(registry.current_version).to eq("privacy-phone/v2")
      expect(evidence["bound_policy_version"]).to eq("privacy-phone/v1")
      expect(evidence["bound_policy_digest"]).to eq(policy_v1.policy_digest)
      expect(evidence["identity_match"]).to be(true)
      expect(evidence["all_rows_match_bound_policy"]).to be(true)
    end

    it "supports symbol-keyed source hashes through the pinned converter" do
      job = exporter.start("symbol_keys.csv", writer_id: "symbol")
      job << { id: "X-1", phone: "13800138000" }
      receipt = job.finish!

      expect(receipt).to be_delivered
      rows = read_csv(File.join(tmp_root, "csv", "symbol_keys.csv"))
      expect(rows.first["phone"]).to eq("138****8000")
    end
  end

  describe "rollback" do
    let(:registry) { PE::Registry.new([policy_v1, policy_v2]) }
    let(:exporter) { PE::Exporter.new(tmp_root, registry: registry) }

    it "reproduces the old rule byte-for-byte but binds the new rollback approval" do
      registry.activate!("privacy-phone/v1", authorization: old_approval)

      job_a = exporter.start("contacts_old.csv", writer_id: "a")
      job_a << [rows[0], rows[2]]
      job_a << [rows[1], rows[3]]
      receipt_a = job_a.finish!

      registry.switch!("privacy-phone/v2", authorization: new_approval)
      registry.rollback!("privacy-phone/v1", authorization: rollback_approval, reason: "incident")
      expect(registry.current_version).to eq("privacy-phone/v1")

      job_c = exporter.start("contacts_rollback.csv", writer_id: "c")
      job_c << [rows[0], rows[2]]
      job_c << [rows[1], rows[3]]
      receipt_c = job_c.finish!

      expect(receipt_c).to be_delivered
      expect(receipt_c.policy_version).to eq("privacy-phone/v1")
      expect(receipt_c.approval["approval_id"]).to eq("APR-PRIV-2026-1208-RB01")
      expect(receipt_c.approval["reactivates"]).to eq("APR-PRIV-2026-0115-OLD")
      expect(receipt_c.data.dig("policy", "approval", "approval_id")).to eq("APR-PRIV-2026-0115-OLD")
      expect(receipt_c.data.dig("policy", "policy_digest")).to eq(receipt_a.data.dig("policy", "policy_digest"))

      # Same rule + same ordered data => byte-identical public artifact.
      expect(File.binread(File.join(tmp_root, "csv", "contacts_rollback.csv")))
        .to eq(File.binread(File.join(tmp_root, "csv", "contacts_old.csv")))

      verifier = PE::ReadbackVerifier.new(tmp_root, registry: registry)
      evidence_c = verifier.verify(receipt_c, sources_by_id: sources_by_id)
      expect(evidence_c["all_rows_match_bound_policy"]).to be(true)

      events = registry.activation_history.map { |event| event["action"] }
      expect(events).to eq(%w[activate switch rollback])
    end
  end

  describe "write failure" do
    let(:registry) { PE::Registry.new([policy_v1, policy_v2]) }
    let(:exporter) { PE::Exporter.new(tmp_root, registry: registry) }

    before { registry.activate!("privacy-phone/v1", authorization: old_approval) }

    it "issues a failed receipt with no valid approval and never publishes the file" do
      job_d = exporter.start(
        "contacts_failed.csv",
        writer_id: "failed-d",
        fault: { fail_after_bytes: 24 }
      )
      job_d << rows
      receipt_d = job_d.finish!

      expect(receipt_d).to be_failed
      expect(receipt_d.approval).to be_nil
      expect(receipt_d.approval_valid?).to be(false)

      failed_doc = receipt_json(exporter, "contacts_failed.csv", failed: true)
      expect(failed_doc["status"]).to eq("failed")
      expect(failed_doc["approval"]).to be_nil
      expect(failed_doc["approval_attestation"]).to include(
        "valid" => false,
        "status" => "not_attested",
        "reason" => "delivery_failed_before_publication"
      )
      expect(failed_doc["error"]["class"]).to eq("Errno::EIO")
      expect(failed_doc["policy"]["version"]).to eq("privacy-phone/v1")
      expect(failed_doc["attempted_approval"]["approval_id"]).to eq("APR-PRIV-2026-0115-OLD")

      # No public CSV and no delivered receipt for the incomplete write.
      expect(File.exist?(File.join(tmp_root, "csv", "contacts_failed.csv"))).to be(false)
      expect(File.exist?(exporter.receipt_path_for("contacts_failed.csv"))).to be(false)
      expect(File.exist?(exporter.receipt_path_for("contacts_failed.csv", failed: true))).to be(true)

      # Partial bytes are quarantined as evidence.
      partial_rel = failed_doc.dig("partial_artifact", "path")
      expect(partial_rel).not_to be_nil
      partial_path = File.join(tmp_root, partial_rel)
      expect(File.file?(partial_path)).to be(true)
      expect(File.size(partial_path)).to eq(24)
      expect(File.read(partial_path)).to start_with("id,phone\n")

      # Audit trail records the failure as not approved.
      failed_event = exporter.audit.events.find { |event| event["event"] == "write_failed" }
      expect(failed_event).not_to be_nil
      expect(failed_event["approval_valid"]).to be(false)
      expect(failed_event["attempted_approval_id"]).to eq("APR-PRIV-2026-0115-OLD")
      expect(exporter.audit.events.count { |event| event["event"] == "write_delivered" }).to eq(0)
    end

    it "captures arbitrary delivery errors as failed receipts" do
      job = exporter.start(
        "broken.csv",
        writer_id: "broken",
        fault: { fail_after_bytes: 5, error_class: RuntimeError, message: "disk on fire" }
      )
      job << [{ "id" => "X", "phone" => "13800138000" }]
      receipt = job.finish!

      expect(receipt).to be_failed
      expect(receipt.approval).to be_nil
      doc = receipt_json(exporter, "broken.csv", failed: true)
      expect(doc["error"]["class"]).to eq("RuntimeError")
      expect(doc["error"]["message"]).to include("disk on fire")
      expect(File.exist?(File.join(tmp_root, "csv", "broken.csv"))).to be(false)
    end
  end

  describe "registry and binding guards" do
    it "raises PolicyNotFound for an unregistered version" do
      registry = PE::Registry.new([policy_v1])
      expect { registry.fetch("privacy-phone/v9") }.to raise_error(PE::PolicyNotFound)
    end

    it "raises NoActivePolicy when starting a writer before activation" do
      registry = PE::Registry.new([])
      exporter = PE::Exporter.new(tmp_root, registry: registry)
      expect { exporter.start("late.csv") }.to raise_error(PE::NoActivePolicy)
    end

    it "rejects a file name without .csv and a non-callable transform" do
      registry = PE::Registry.new([policy_v1])
      registry.activate!("privacy-phone/v1", authorization: old_approval)
      exporter = PE::Exporter.new(tmp_root, registry: registry)
      expect { exporter.start("not-a-csv") }.to raise_error(ArgumentError)
      expect do
        PE::PolicyVersion.new(
          version: "x", field: "phone", rule_id: "r", transform: nil
        )
      end.to raise_error(ArgumentError)
    end
  end
end
