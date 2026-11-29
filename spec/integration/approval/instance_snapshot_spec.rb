# frozen_string_literal: true

require "dry/validation"

RSpec.describe "Per-instance macro snapshots" do
  after do
    Dry::Validation::Macros.container._container.delete("global_check")
  end

  it "pins globally registered macros for existing instances" do
    Dry::Validation.register_macro(:global_check) do
      key.failure("old")
    end

    contract_class = Class.new(Dry::Validation::Contract) do
      def self.name
        "Test::GlobalMacroContract"
      end

      params do
        required(:value).filled(:string)
      end

      rule(:value).validate(:global_check)
    end

    existing = contract_class.new

    Dry::Validation.replace_macro(:global_check) do
      key.failure("new")
    end

    expect(existing.(value: "x").errors.to_h).to eql(value: ["old"])
    expect(contract_class.new.(value: "x").errors.to_h).to eql(value: ["new"])
  end

  it "reports global macros as global" do
    Dry::Validation.register_macro(:global_check) do
      key.failure("nope")
    end

    contract_class = Class.new(Dry::Validation::Contract) do
      def self.name
        "Test::GlobalMacroContract"
      end

      params do
        required(:value).filled(:string)
      end

      rule(:value).validate(:global_check)
    end

    check = contract_class.new.approval_manifest.checks.first

    expect(check["origin"]).to eql("global")
    expect(check["macro_owner"]).to be_nil
  end

  it "reports staged instance macro containers as instance origin" do
    contract_class = Class.new(Dry::Validation::Contract) do
      def self.name
        "Test::StagedContract"
      end

      register_macro(:check) do
        key.failure("class")
      end

      params do
        required(:value).filled(:string)
      end

      rule(:value).validate(:check)
    end

    staged = contract_class.macros.with(:check) do
      key.failure("instance")
    end

    instance = contract_class.new(macros: staged)

    check = instance.approval_manifest.checks.first

    expect(check["origin"]).to eql("instance")
    expect(instance.(value: "x").errors.to_h).to eql(value: ["instance"])
  end
end
