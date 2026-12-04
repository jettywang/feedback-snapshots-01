# frozen_string_literal: true

require_relative "spec_helper"

RSpec.describe SecurityMigration::Resolver, "conflict policies" do
  let(:conflict_path) { File.join(CONFIGS_DIR, "03_conflict.yml") }
  let(:ledger) { load_ledger }

  it "supports :new to prefer the explicit new key while still flagging conflict" do
    resolution = SecurityMigration::Resolver.new(ledger: ledger, conflict_policy: :new)
                                             .resolve_file(conflict_path)
    tls = resolution["security.tls.min_version"]
    expect(tls.state).to eq(:conflict_fallback_new)
    expect(tls.effective_value).to eq("TLSv1.3")
    expect(tls.selected_source.key).to eq("security.tls.min_version")
    expect(resolution.new_release_ready?).to be(false)
  end

  it "supports :raise and carries the Conflict on the error" do
    expect do
      SecurityMigration::Resolver.new(ledger: ledger, conflict_policy: :raise)
                                 .resolve_file(conflict_path)
    end.to raise_error(SecurityMigration::ConflictError) do |error|
      expect(error.conflict.canonical_key).to eq("security.tls.min_version")
      expect(error.conflict.new_source.value).to eq("TLSv1.3")
    end
  end

  it "supports a callable policy" do
    policy = ->(new_source, _legacy_source) { new_source }
    resolution = SecurityMigration::Resolver.new(ledger: ledger, conflict_policy: policy)
                                             .resolve_file(conflict_path)
    expect(resolution["security.tls.min_version"].state).to eq(:conflict_policy_custom)
    expect(resolution["security.tls.min_version"].effective_value).to eq("TLSv1.3")
  end

  it "rejects unknown policies" do
    expect do
      SecurityMigration::Resolver.new(conflict_policy: :nonexistent)
        .resolve(SecurityMigration::Document.parse_yaml("tls_min_version: \"TLSv1.2\"\nsecurity:\n  tls:\n    min_version: \"TLSv1.3\"\n"))
    end.to raise_error(ArgumentError, /conflict_policy/)
  end
end
