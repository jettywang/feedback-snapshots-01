# frozen_string_literal: true

require "dry/validation"

RSpec.describe Dry::Validation::Approval::Report do
  let(:base_class) do
    Class.new(Dry::Validation::Contract) do
      def self.name
        "Test::SecurityContract"
      end

      register_macro(:https_only) do
        key.failure("must use https") unless value.to_s.start_with?("https://")
      end

      register_macro(:max_length) do |macro:|
        limit = macro.args[0]
        key.failure("too long") if value.to_s.length > limit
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

      rule(:endpoint).validate(:https_only, max_length: 120)
    end
  end

  let(:approved) { contract_class.new.approval_manifest }

  context "when nothing changed" do
    it "marks every usage point as published" do
      report = described_class.new(approved, contract_class)

      expect(report).not_to be_requires_reapproval
      expect(report.counts).to eql("published" => 2, "pending" => 0, "withdrawn" => 0)
    end
  end

  context "when an inherited macro changes" do
    it "reports only the affected usage point" do
      report = described_class.new(approved, contract_class)

      base_class.replace_macro(:https_only) do
        key.failure("must use https") unless value.to_s.start_with?("https://")
        key.failure("must not use localhost") if value.to_s.include?("localhost")
      end

      report = described_class.new(approved, contract_class)

      expect(report).to be_requires_reapproval
      expect(report.reapproval_points.map { |entry| entry["id"] }).to eql(
        ["Test::PaymentsContract#rule(:endpoint)[1]/macro:https_only"]
      )
      expect(report.reapproval_points.first["reason"]).to include("definition changed")
    end
  end

  context "when a macro argument changes" do
    let(:changed) do
      Class.new(base_class) do
        def self.name
          "Test::PaymentsContract"
        end

        params do
          required(:endpoint).filled(:string)
        end

        rule(:endpoint).validate(:https_only, max_length: 240)
      end
    end

    it "reports the changed arguments" do
      report = described_class.new(approved, changed)

      expect(report.reapproval_points.map { |entry| entry["reason"] }).to include(
        include("arguments changed")
      )
    end
  end

  context "when a locally overridden macro is introduced" do
    let(:overridden) do
      Class.new(contract_class) do
        def self.name
          "Test::PaymentsContract"
        end

        params do
          required(:endpoint).filled(:string)
        end

        replace_macro(:https_only) do
          key.failure("must use https") unless value.to_s.start_with?("https://")
          key.failure("must not use localhost") if value.to_s.include?("localhost")
        end
      end
    end

    it "records the override and its source" do
      check = overridden.new.approval_manifest
        .checks
        .find { |entry| entry["macro"] == "https_only" }

      expect(check["origin"]).to eql("local")
      expect(check["overridden"]).to be(true)
      expect(check["overridden_owner"]).to eql("Test::SecurityContract")
    end

    it "requires re-approval at the overridden usage point" do
      report = described_class.new(approved, overridden)

      expect(report.reapproval_points.map { |entry| entry["id"] }).to eql(
        ["Test::PaymentsContract#rule(:endpoint)[1]/macro:https_only"]
      )
    end
  end

  context "when a usage point is removed" do
    let(:reduced) do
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

    it "marks the removed usage point as withdrawn" do
      report = described_class.new(approved, reduced)

      expect(report.counts).to eql("published" => 1, "pending" => 0, "withdrawn" => 1)
      expect(report.reapproval_points.first["approval"]).to eql("withdrawn")
    end
  end

  context "when the schema changes" do
    let(:changed_schema) do
      Class.new(contract_class) do
        def self.name
          "Test::PaymentsContract"
        end

        params do
          required(:endpoint).filled(:string)
          required(:timeout).filled(:integer)
        end
      end
    end

    it "flags the schema change" do
      report = described_class.new(approved, changed_schema)

      expect(report).to be_schema_changed
      expect(report).to be_requires_reapproval
    end
  end

  it "reports added usage points as pending" do
    extended = Class.new(base_class) do
      def self.name
        "Test::PaymentsContract"
      end

      params do
        required(:endpoint).filled(:string)
        required(:backup).filled(:string)
      end

      rule(:endpoint).validate(:https_only, max_length: 120)
      rule(:backup).validate(:https_only)
    end

    report = described_class.new(approved, extended)

    added = report.reapproval_points.find { |entry| entry["id"].include?("backup") }

    expect(added["approval"]).to eql("pending")
    expect(added["reason"]).to include("not covered")
  end
end
