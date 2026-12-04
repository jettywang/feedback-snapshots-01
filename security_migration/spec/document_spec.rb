# frozen_string_literal: true

require_relative "spec_helper"

RSpec.describe SecurityMigration::Document do
  describe "presence tracking" do
    let(:yaml) do
      <<~YAML
        tls_min_version: "TLSv1.2"
        security:
          tls:
            min_version: "TLSv1.3"
          hsts:
            enabled: true
      YAML
    end

    let(:document) { described_class.parse_yaml(yaml, source: "fixture") }

    it "records every explicitly written dotted path" do
      expect(document.present_paths).to include(
        "tls_min_version",
        "security",
        "security.tls",
        "security.tls.min_version",
        "security.hsts",
        "security.hsts.enabled"
      )
    end

    it "reads nested and flat values" do
      expect(document.dig(%w[security tls min_version])).to eq("TLSv1.3")
      expect(document.dig(["tls_min_version"])).to eq("TLSv1.2")
      expect(document.dig(%w[security hsts enabled])).to be(true)
    end

    it "reports absent keys as not present and returns the UNDEFINED sentinel" do
      expect(document.present?(%w[security session timeout_seconds])).to be(false)
      expect(document.key_present?("session_timeout_seconds")).to be(false)
      expect(document.dig(%w[security session timeout_seconds])).to equal(described_class::UNDEFINED)
    end

    it "accepts symbol segments" do
      expect(document.dig([:security, :tls, :min_version])).to eq("TLSv1.3")
    end

    it "tracks an explicit false value as present" do
      doc = described_class.parse_yaml("security:\n  hsts:\n    enabled: false\n")
      expect(doc.present?(%w[security hsts enabled])).to be(true)
      expect(doc.dig(%w[security hsts enabled])).to be(false)
    end
  end

  describe ".load" do
    it "loads the YAML fixtures shipped with the package" do
      document = described_class.load(File.join(CONFIGS_DIR, "01_legacy_only.yml"))
      expect(document.key_present?("tls_min_version")).to be(true)
      expect(document.present?(%w[security tls min_version])).to be(false)
    end
  end
end
