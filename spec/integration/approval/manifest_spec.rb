# frozen_string_literal: true

require "dry/validation"
require "json"
require "tmpdir"

RSpec.describe Dry::Validation::Approval::Manifest do
  subject(:manifest) { contract_class.new.approval_manifest }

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

  it "records one entry per rule usage point" do
    expect(manifest.checks.map { |check| check["id"] }).to eql(
      [
        "Test::PaymentsContract#rule(:endpoint)[1]/macro:https_only",
        "Test::PaymentsContract#rule(:endpoint)[1]/macro:max_length"
      ]
    )
  end

  it "records inherited macros with their defining contract" do
    https_only = manifest["Test::PaymentsContract#rule(:endpoint)[1]/macro:https_only"]

    expect(https_only["origin"]).to eql("inherited")
    expect(https_only["macro_owner"]).to eql("Test::SecurityContract")
    expect(https_only["overridden"]).to be(false)
  end

  it "records macro arguments" do
    max_length = manifest["Test::PaymentsContract#rule(:endpoint)[1]/macro:max_length"]

    expect(max_length["args"]).to eql([["Integer", "120"]])
  end

  it "records inline rule blocks as usage points" do
    inline = Class.new(Dry::Validation::Contract) do
      def self.name
        "Test::InlineContract"
      end

      params do
        required(:num).filled(:integer)
      end

      rule(:num) do
        key.failure("too big") if value > 10
      end
    end

    check = inline.new.approval_manifest.checks.first

    expect(check["component"]).to eql("rule")
    expect(check["macro"]).to be_nil
  end

  it "is deterministic" do
    expect(contract_class.new.approval_manifest.to_h).to eql(manifest.to_h)
  end

  it "round-trips through JSON" do
    loaded = described_class.load(manifest.to_json)

    expect(loaded.to_h).to eql(manifest.to_h)
  end

  it "writes and reads a manifest file" do
    Dir.mktmpdir do |dir|
      path = File.join(dir, "approval.json")
      manifest.write(path)

      expect(described_class.read(path).to_h).to eql(manifest.to_h)
      expect(described_class.load(path).to_h).to eql(manifest.to_h)
    end
  end

  it "changes the fingerprint when a captured value changes" do
    build = lambda do |limit|
      Class.new(Dry::Validation::Contract) do
        params do
          required(:num).filled(:integer)
        end

        rule(:num) do
          key.failure("too big") if value > limit
        end
      end
    end

    first = build.(10)
    second = build.(20)

    expect(first.new.approval_manifest.checks.first["fingerprint"]).not_to eql(
      second.new.approval_manifest.checks.first["fingerprint"]
    )
  end

  it "changes the fingerprint when the macro body changes" do
    changed = Class.new(base_class) do
      def self.name
        "Test::ChangedContract"
      end

      params do
        required(:endpoint).filled(:string)
      end

      rule(:endpoint).validate(:https_only, max_length: 120)
    end

    changed.replace_macro(:https_only) do
      key.failure("must use https") unless value.to_s.start_with?("https://")
      key.failure("must not use localhost") if value.to_s.include?("localhost")
    end

    before = manifest["Test::PaymentsContract#rule(:endpoint)[1]/macro:https_only"]
    after = changed.new.approval_manifest[
      "Test::ChangedContract#rule(:endpoint)[1]/macro:https_only"
    ]

    expect(after["fingerprint"]).not_to eql(before["fingerprint"])
  end
end
