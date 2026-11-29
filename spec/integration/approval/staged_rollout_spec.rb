# frozen_string_literal: true

require "dry/validation"

RSpec.describe "Approval-aware staged macro rollout" do
  let(:base_class) do
    Class.new(Dry::Validation::Contract) do
      def self.name
        "Test::SecurityContract"
      end

      register_macro(:https_only) do
        key.failure("must use https") unless value.to_s.start_with?("https://")
      end
    end
  end

  let(:contract_class) do
    Class.new(base_class) do
      def self.name
        "Test::PaymentsContract"
      end

      params do
        required(:endpoint).filled(:string)
      end

      rule(:endpoint).validate(:https_only)
    end
  end

  let(:approved) { contract_class.new.approval_manifest }

  it "keeps existing instances on the approved macro" do
    existing = contract_class.new
    approved

    base_class.replace_macro(:https_only) do
      key.failure("must use https") unless value.to_s.start_with?("https://")
      key.failure("must not use localhost") if value.to_s.include?("localhost")
    end

    expect(existing.(endpoint: "https://localhost").errors.to_h).to eql({})
    expect(contract_class.new.(endpoint: "https://localhost").errors.to_h).to eql(
      endpoint: ["must not use localhost"]
    )
  end

  it "pins the manifest of an existing instance" do
    existing = contract_class.new
    existing_manifest = existing.approval_manifest

    base_class.replace_macro(:https_only) do
      key.failure("must use https") unless value.to_s.start_with?("https://")
      key.failure("must not use localhost") if value.to_s.include?("localhost")
    end

    expect(existing.approval_manifest.to_h).to eql(existing_manifest.to_h)
    expect(existing.approval_report(manifest: existing_manifest)).not_to be_requires_reapproval
  end

  it "reports new instances against the approved manifest" do
    contract_class.approve!(manifest: approved)

    base_class.replace_macro(:https_only) do
      key.failure("must use https") unless value.to_s.start_with?("https://")
      key.failure("must not use localhost") if value.to_s.include?("localhost")
    end

    report = contract_class.new.approval_report

    expect(report).to be_requires_reapproval
    expect(report.reapproval_points.map { |entry| entry["id"] }).to eql(
      ["Test::PaymentsContract#rule(:endpoint)[1]/macro:https_only"]
    )
  end

  it "supports a staged macro set for a subset of instances" do
    staged = contract_class.macros.with(:https_only) do
      key.failure("must use https") unless value.to_s.start_with?("https://")
      key.failure("must not use localhost") if value.to_s.include?("localhost")
    end

    canary = contract_class.new(macros: staged)
    regular = contract_class.new

    expect(canary.(endpoint: "https://localhost").errors.to_h).to eql(
      endpoint: ["must not use localhost"]
    )
    expect(regular.(endpoint: "https://localhost").errors.to_h).to eql({})
  end
end
