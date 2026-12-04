# frozen_string_literal: true

require_relative "spec_helper"

RSpec.describe SecurityMigration::DryConfigurableBridge, "with dry-configurable",
               skip: DRY_CONFIGURABLE_AVAILABLE ? false : "dry/configurable not on load path" do
  it "builds a host with the nested security subsection and previous-mode defaults" do
    host = described_class.build_host
    expect(host.config.security.tls.min_version).to eq("TLSv1.2")
    expect(host.config.security.hsts.enabled).to be(false)
    expect(host.config.security.session.timeout_seconds).to eq(1800)
    expect(host.config.security.tls.configured?(:min_version)).to be(false)
  end

  it "applies legacy-only resolution into the new subsection" do
    resolution = resolve_fixture("01_legacy_only")
    host = described_class.build_and_apply(resolution)
    expect(host.config.security.tls.min_version).to eq("TLSv1.2")
    expect(host.config.security.hsts.enabled).to be(true)
    expect(host.config.security.session.timeout_seconds).to eq(1200)
    expect(host.config.security.tls.configured?(:min_version)).to be(true)
  end

  it "applies dual-write hardened values" do
    resolution = resolve_fixture("02_dual_write")
    host = described_class.build_and_apply(resolution)
    expect(host.config.security.tls.min_version).to eq("TLSv1.3")
    expect(host.config.security.session.timeout_seconds).to eq(900)
  end

  it "writes the conflict fallback value into the new subsection, not the conflicting new value" do
    resolution = resolve_fixture("03_conflict")
    host = described_class.build_and_apply(resolution)
    expect(host.config.security.tls.min_version).to eq("TLSv1.2")
    expect(host.config.security.hsts.enabled).to be(true)
    expect(host.config.security.session.timeout_seconds).to eq(1200)
    expect(host.config.to_h[:security][:tls][:min_version]).to eq("TLSv1.2")
  end

  it "applies the rollback resolution (legacy keys carrying approved new values)" do
    resolution = resolve_fixture("04_rollback")
    host = described_class.build_and_apply(resolution)
    expect(host.config.security.tls.min_version).to eq("TLSv1.3")
    expect(host.config.security.session.timeout_seconds).to eq(900)
  end
end
