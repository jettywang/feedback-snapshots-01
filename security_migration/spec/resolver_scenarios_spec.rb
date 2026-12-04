# frozen_string_literal: true

require_relative "spec_helper"

RSpec.describe SecurityMigration::Resolver do
  describe "三份小配置的真实读取结果" do
    context "01_legacy_only（只有旧键）" do
      let(:resolution) { resolve_fixture("01_legacy_only") }

      it "classifies every item as legacy_only and selects the legacy source" do
        expect(resolution.decisions.map(&:state)).to eq(
          %i[legacy_only legacy_only legacy_only legacy_only]
        )
        expect(resolution.each.map { |d| d.selected_source.origin }).to all(
          eq(SecurityMigration::Origin::LEGACY_KEY)
        )
      end

      it "reads the real values written in the old keys" do
        expect(resolution["security.tls.min_version"].effective_value).to eq("TLSv1.2")
        expect(resolution["security.hsts.enabled"].effective_value).to be(true)
        expect(resolution["security.session.timeout_seconds"].effective_value).to eq(1200)
        expect(resolution["security.tls.ciphers"].effective_value).to eq([
          "ECDHE-ECDSA-AES256-GCM-SHA384",
          "ECDHE-RSA-AES256-GCM-SHA384",
          "ECDHE-RSA-AES128-GCM-SHA256"
        ])
      end

      it "does not confirm the new key merely because its default equals the old value" do
        tls = resolution["security.tls.min_version"]
        expect(tls.new_key_present?).to be(false)
        expect(tls.dual_write?).to be(false)
        expect(tls.new_key_source).to be_nil
        expect(tls.default_source.explicit?).to be(false)
        expect(tls.default_source.value).to eq("TLSv1.2")
      end

      it "attaches the exact legacy approvals and reports approved state" do
        expect(resolution["security.tls.min_version"].approval.approval_id).to eq("APR-OLD-TLS-001")
        expect(resolution["security.tls.ciphers"].approval.approval_id).to eq("APR-OLD-CIPHER-001")
        expect(resolution["security.hsts.enabled"].approval.approval_id).to eq("APR-OLD-HSTS-001")
        expect(resolution["security.session.timeout_seconds"].approval.approval_id).to eq("APR-OLD-SESS-001")
        expect(resolution.decisions.map(&:approval_state)).to all(eq(:approved))
      end

      it "keeps the release gate open (no conflict)" do
        expect(resolution.new_release_ready?).to be(true)
        expect(resolution.release_blockers).to be_empty
      end

      it "exposes legacy and canonical hashes for both reader generations" do
        expect(resolution.legacy_hash).to eq(
          "tls_min_version" => "TLSv1.2",
          "tls_ciphers" => [
            "ECDHE-ECDSA-AES256-GCM-SHA384",
            "ECDHE-RSA-AES256-GCM-SHA384",
            "ECDHE-RSA-AES128-GCM-SHA256"
          ],
          "hsts_enabled" => true,
          "session_timeout_seconds" => 1200
        )
        expect(resolution.nested_hash["security"]["tls"]["min_version"]).to eq("TLSv1.2")
      end
    end

    context "02_dual_write（同值双写）" do
      let(:resolution) { resolve_fixture("02_dual_write") }

      it "classifies every item as dual_write_consistent" do
        expect(resolution.decisions.map(&:state)).to all(eq(:dual_write_consistent))
        expect(resolution.conflicts).to be_empty
      end

      it "confirms the explicitly written new keys and selects them" do
        resolution.each do |decision|
          expect(decision.new_key_present?).to be(true)
          expect(decision.selected_source.origin).to eq(SecurityMigration::Origin::NEW_KEY)
          expect(decision.explicit_sources.size).to eq(2)
        end
      end

      it "reads the identical hardened values from both registrations" do
        expect(resolution["security.tls.min_version"].effective_value).to eq("TLSv1.3")
        expect(resolution["security.hsts.enabled"].effective_value).to be(true)
        expect(resolution["security.session.timeout_seconds"].effective_value).to eq(900)
        expect(resolution["security.tls.ciphers"].effective_value).to eq([
          "TLS_AES_256_GCM_SHA384",
          "TLS_CHACHA20_POLY1305_SHA256"
        ])
      end

      it "matches the new-subsection approvals directly (not carried)" do
        tls = resolution["security.tls.min_version"]
        expect(tls.approval.approval_id).to eq("APR-NEW-TLS-002")
        expect(tls.approval.carried?).to be(false)
        expect(tls.approval_for("tls_min_version").approval_id).to eq("APR-NEW-TLS-002")
        expect(tls.approval_for("tls_min_version").carried?).to be(true)
      end
    end

    context "03_conflict（冲突）" do
      let(:resolution) { resolve_fixture("03_conflict") }

      it "detects four conflicts and applies the legacy fallback by default" do
        expect(resolution.conflicts.size).to eq(4)
        resolution.each do |decision|
          expect(decision.conflict?).to be(true)
          expect(decision.state).to eq(:conflict_fallback_legacy)
          expect(decision.conflict.action).to eq(:fallback_to_legacy)
          expect(decision.selected_source.origin).to eq(SecurityMigration::Origin::LEGACY_KEY)
        end
      end

      it "serves the old approved values at runtime so old services stay correct" do
        expect(resolution["security.tls.min_version"].effective_value).to eq("TLSv1.2")
        expect(resolution["security.tls.ciphers"].effective_value).to include("ECDHE-RSA-AES128-GCM-SHA256")
        expect(resolution["security.hsts.enabled"].effective_value).to be(true)
        expect(resolution["security.session.timeout_seconds"].effective_value).to eq(1200)
      end

      it "records both separately approved sources for the TLS conflict" do
        tls = resolution["security.tls.min_version"]
        expect(tls.conflict.new_source.value).to eq("TLSv1.3")
        expect(tls.conflict.conflicting_legacy_source.value).to eq("TLSv1.2")
        expect(tls.approval_for("security.tls.min_version").approval_id).to eq("APR-NEW-TLS-002")
        expect(tls.approval_for("tls_min_version").approval_id).to eq("APR-OLD-TLS-001")
      end

      it "records the HSTS conflict between an old approval and a dedicated exception approval" do
        hsts = resolution["security.hsts.enabled"]
        expect(hsts.conflict.new_source.value).to be(false)
        expect(hsts.approval_for("security.hsts.enabled").approval_id).to eq("APR-NEW-HSTS-003")
        expect(hsts.approval_for("hsts_enabled").approval_id).to eq("APR-OLD-HSTS-001")
      end

      it "closes the new-release gate and lists blockers with approval ids" do
        expect(resolution.new_release_ready?).to be(false)
        blockers = resolution.release_blockers
        expect(blockers.size).to eq(4)
        tls_blocker = blockers.find { |b| b[:canonical_key] == "security.tls.min_version" }
        expect(tls_blocker[:new_approval_id]).to eq("APR-NEW-TLS-002")
        expect(tls_blocker[:legacy_approval_id]).to eq("APR-OLD-TLS-001")
        expect(tls_blocker[:fallback_action]).to eq(:fallback_to_legacy)
      end
    end

    context "04_rollback（回退时批准保持）" do
      let(:r02) { resolve_fixture("02_dual_write") }
      let(:r04) { resolve_fixture("04_rollback") }

      it "reads the approved hardened values through legacy-only keys after rollback" do
        expect(r04.decisions.map(&:state)).to all(eq(:legacy_only))
        expect(r04["security.tls.min_version"].effective_value).to eq("TLSv1.3")
        expect(r04["security.session.timeout_seconds"].effective_value).to eq(900)
      end

      it "keeps the same new-key approval id on the legacy read via key-family lineage" do
        %w[
          security.tls.min_version:APR-NEW-TLS-002
          security.tls.ciphers:APR-NEW-CIPHER-002
          security.session.timeout_seconds:APR-NEW-SESS-002
        ].each do |entry|
          key, approval_id = entry.split(":")
          from_new = r02[key].approval
          after_rollback = r04[key].approval
          expect(from_new.approval_id).to eq(approval_id)
          expect(after_rollback.approval_id).to eq(approval_id)
          expect(after_rollback.carried?).to be(true)
          expect(after_rollback.carried_from).to eq(key)
        end
      end

      it "prefers an exact legacy registration when one exists" do
        hsts = r04["security.hsts.enabled"]
        expect(hsts.approval.approval_id).to eq("APR-OLD-HSTS-001")
        expect(hsts.approval.carried?).to be(false)
      end

      it "keeps the gate open after a clean rollback" do
        expect(r04.new_release_ready?).to be(true)
      end
    end
  end

  describe "the value-coincidence counterexample" do
    it "never treats a default-valued absent new key as an explicit dual write" do
      yaml = <<~YAML
        tls_min_version: "TLSv1.2"
      YAML
      resolution = described_class.new(ledger: load_ledger)
                                   .resolve(SecurityMigration::Document.parse_yaml(yaml))
      tls = resolution["security.tls.min_version"]

      naive_merged_value = SecurityMigration::Registry["security.tls.min_version"].default
      expect(tls.selected_source.value).to eq(naive_merged_value)
      expect(tls.new_key_present?).to be(false)
      expect(tls.dual_write?).to be(false)
      expect(tls.state).to eq(:legacy_only)
    end

    it "gives defaults their own approval state on an empty document" do
      resolution = described_class.new.resolve(SecurityMigration::Document.parse_yaml("{}\n"))
      resolution.each do |decision|
        expect(decision.state).to eq(:default_only)
        expect(decision.approval).to be_nil
        expect(decision.approval_state).to eq(SecurityMigration::ApprovalState::DEFAULT_UNAPPROVED)
      end
      expect(resolution["security.hsts.enabled"].effective_value).to be(false)
      expect(resolution["security.session.timeout_seconds"].effective_value).to eq(1800)
    end
  end
end
