# frozen_string_literal: true

require_relative "spec_helper"

RSpec.describe SecurityMigration::ApprovalLedger do
  let(:mapping) { SecurityMigration::Registry["security.tls.min_version"] }

  describe "shipped ledger" do
    subject(:ledger) { load_ledger }

    it "loads granted and revoked records" do
      expect(ledger.records.size).to eq(10)
      expect(ledger.records).to all(be_a(SecurityMigration::ApprovalRecord))
      expect(ledger.records.select(&:revoked?).map(&:approval_id)).to eq(["APR-REVOKED-TLS-000"])
    end

    it "matches an exact legacy registration for the old-key value" do
      source = SecurityMigration::Source.new(
        origin: SecurityMigration::Origin::LEGACY_KEY,
        key: "tls_min_version",
        value: "TLSv1.2",
        explicit: true
      )
      link = ledger.approval_for(mapping, source)
      expect(link.approval_id).to eq("APR-OLD-TLS-001")
      expect(link.carried?).to be(false)
    end

    it "matches an exact new-subsection registration" do
      source = SecurityMigration::Source.new(
        origin: SecurityMigration::Origin::NEW_KEY,
        key: "security.tls.min_version",
        value: "TLSv1.3",
        explicit: true
      )
      link = ledger.approval_for(mapping, source)
      expect(link.approval_id).to eq("APR-NEW-TLS-002")
      expect(link.carried?).to be(false)
    end

    it "carries a new-key grant to a later legacy-key read of the same approved value" do
      rollback_source = SecurityMigration::Source.new(
        origin: SecurityMigration::Origin::LEGACY_KEY,
        key: "tls_min_version",
        value: "TLSv1.3",
        explicit: true
      )
      link = ledger.approval_for(mapping, rollback_source)
      expect(link.approval_id).to eq("APR-NEW-TLS-002")
      expect(link.carried?).to be(true)
      expect(link.carried_from).to eq("security.tls.min_version")
    end

    it "does not match a revoked grant" do
      source = SecurityMigration::Source.new(
        origin: SecurityMigration::Origin::LEGACY_KEY,
        key: "tls_min_version",
        value: "TLSv1.0",
        explicit: true
      )
      expect(ledger.approval_for(mapping, source)).to be_nil
    end
  end

  describe "boolean values are bound correctly" do
    it "keeps a `false` approved value instead of treating it as missing" do
      ledger = described_class.from_hash(
        "approvals" => [
          {
            "approval_id" => "APR-BOOL-1",
            "canonical_key" => "security.hsts.enabled",
            "registered_key" => "security.hsts.enabled",
            "value" => false,
            "status" => "granted"
          }
        ]
      )
      hsts = SecurityMigration::Registry["security.hsts.enabled"]
      source = SecurityMigration::Source.new(
        origin: SecurityMigration::Origin::NEW_KEY,
        key: "security.hsts.enabled",
        value: false
      )
      expect(ledger.approval_for(hsts, source).approval_id).to eq("APR-BOOL-1")
    end
  end

  describe "#grant!" do
    it "records a new grant that is immediately matchable, including rollback lineage" do
      ledger = described_class.new
      record = ledger.grant!(
        canonical_key: "security.session.timeout_seconds",
        registered_key: "security.session.timeout_seconds",
        value: 900,
        approver: "ops@example",
        approved_at: "2026-12-05T00:00:00+08:00"
      )
      expect(record.approval_id).to start_with("APR-")

      exact_source = SecurityMigration::Source.new(
        origin: SecurityMigration::Origin::NEW_KEY,
        key: "security.session.timeout_seconds",
        value: 900
      )
      mapping = SecurityMigration::Registry["security.session.timeout_seconds"]
      exact_link = ledger.approval_for(mapping, exact_source)
      expect(exact_link.approval_id).to eq(record.approval_id)
      expect(exact_link.carried?).to be(false)

      rollback_source = SecurityMigration::Source.new(
        origin: SecurityMigration::Origin::LEGACY_KEY,
        key: "session_timeout_seconds",
        value: 900
      )
      carried_link = ledger.approval_for(mapping, rollback_source)
      expect(carried_link.approval_id).to eq(record.approval_id)
      expect(carried_link.carried?).to be(true)
      expect(carried_link.carried_from).to eq("security.session.timeout_seconds")
    end
  end

  describe "value-only approval is insufficient" do
    it "requires the record's registered key to belong to the mapping key family" do
      ledger = described_class.from_hash(
        "approvals" => [
          {
            "approval_id" => "APR-OTHER",
            "canonical_key" => "security.other.thing",
            "registered_key" => "security.other.thing",
            "value" => "TLSv1.2",
            "status" => "granted"
          }
        ]
      )
      source = SecurityMigration::Source.new(
        origin: SecurityMigration::Origin::LEGACY_KEY,
        key: "tls_min_version",
        value: "TLSv1.2"
      )
      expect(ledger.approval_for(mapping, source)).to be_nil
    end
  end
end
