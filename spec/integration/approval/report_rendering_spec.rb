# frozen_string_literal: true

require "dry/validation"

RSpec.describe Dry::Validation::Approval::Report do
  let(:contract_class) do
    Class.new(Dry::Validation::Contract) do
      def self.name
        "Test::RenderedContract"
      end

      register_macro(:check) do
        key.failure("nope")
      end

      params do
        required(:value).filled(:string)
      end

      rule(:value).validate(:check)
    end
  end

  it "renders published and pending usage points" do
    approved = contract_class.new.approval_manifest
    contract_class.replace_macro(:check) { }

    report = described_class.new(approved, contract_class)

    expect(report.to_s).to include("Approval report for Test::RenderedContract")
    expect(report.to_s).to include("REAPPROVAL REQUIRED")
    expect(report.to_s).to include("macro:check")
    expect(report.to_s).to include("definition changed")
  end

  it "serializes to JSON" do
    approved = contract_class.new.approval_manifest
    payload = JSON.parse(described_class.new(approved, contract_class).to_json)

    expect(payload["requires_reapproval"]).to be(false)
    expect(payload["entries"].size).to eql(1)
    expect(payload["counts"]).to eql("published" => 1, "pending" => 0, "withdrawn" => 0)
  end

  it "detects schema-level changes" do
    approved = contract_class.new.approval_manifest

    changed = Class.new(contract_class) do
      def self.name
        "Test::RenderedContract"
      end

      params do
        required(:value).filled(:string)
        required(:extra).filled(:string)
      end
    end

    report = described_class.new(approved, changed)

    expect(report).to be_schema_changed
    expect(report.to_s).to include("Schema changed: yes")
  end
end
