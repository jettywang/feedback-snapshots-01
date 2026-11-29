# frozen_string_literal: true

require "dry/validation"

RSpec.describe Dry::Validation::Macros::Container, "#replace" do
  subject(:container) { described_class.new }

  it "replaces a locally registered macro" do
    container.register(:check) { }
    container.replace(:check) { }

    expect(container.keys).to eql(["check"])
  end

  it "does not change the container used by contract instances created earlier" do
    contract_class = Class.new(Dry::Validation::Contract) do
      def self.name
        "Test::ReplaceContract"
      end

      register_macro(:check) do
        key.failure("old")
      end

      params do
        required(:value).filled(:string)
      end

      rule(:value).validate(:check)
    end

    existing = contract_class.new

    contract_class.replace_macro(:check) do
      key.failure("new")
    end

    expect(existing.(value: "x").errors.to_h).to eql(value: ["old"])
    expect(contract_class.new.(value: "x").errors.to_h).to eql(value: ["new"])
  end

  it "records inherited replacements as local overrides" do
    base = Class.new(Dry::Validation::Contract) do
      def self.name
        "Test::Base"
      end

      register_macro(:check) { }
    end

    child = Class.new(base) do
      def self.name
        "Test::Child"
      end

      replace_macro(:check) { }
    end

    macro = child.macros[:check]

    expect(macro.owner).to be(child)
    expect(macro.overridden_owner).to be(base)
  end

  it "allows register_macro to override an inherited macro" do
    base = Class.new(Dry::Validation::Contract) do
      def self.name
        "Test::Base"
      end

      register_macro(:check) { }
    end

    child = Class.new(base) do
      def self.name
        "Test::Child"
      end

      register_macro(:check) { }
    end

    macro = child.macros[:check]

    expect(macro.owner).to be(child)
    expect(macro.overridden_owner).to be(base)
  end

  it "keeps registration strict for duplicate names" do
    container.register(:check) { }

    expect { container.register(:check) { } }.to raise_error(
      Dry::Core::Container::KeyError,
      /already an item registered/
    )
  end

  it "builds a snapshot that ignores later class changes" do
    container.register(:check) { }
    snapshot = container.snapshot

    container.replace(:check) { }

    expect(snapshot).to be_frozen
    expect(snapshot[:check]).not_to eql(container[:check])
  end
end
