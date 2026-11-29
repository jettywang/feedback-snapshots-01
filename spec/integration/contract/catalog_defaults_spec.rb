# frozen_string_literal: true

require "dry/validation/contract"

module CatalogDefaults
  # In-memory approval directory that records every lookup
  class MemoryCatalog
    attr_reader :queries

    def initialize(approved, observer: nil)
      @approved = approved.to_h { |value| [value, true] }
      @observer = observer
      @queries = []
    end

    def verdict(value)
      queries << value
      approved = @approved.key?(value)
      @observer&.call({value: value, approved: approved})
      approved ? :approved : :rejected
    end
  end

  # Decides which origin a rule value has and asks the catalog about it.
  #
  # A defaulted key shows up in `key?` exactly like a submitted one, so the
  # contract passes the submitted keys separately to tell them apart without
  # asking the catalog twice.
  class CatalogPolicy
    attr_reader :catalog, :recorder

    def initialize(catalog:, recorder:)
      @catalog = catalog
      @recorder = recorder
    end

    def verdict(evaluator, name, context)
      submitted = context.fetch(:submitted_keys).include?(name)

      if evaluator.key?(name)
        value = evaluator.values[name]
        catalog_verdict = catalog.verdict(value)
        state = submitted ? catalog_verdict : :defaulted
      else
        value = nil
        catalog_verdict = :not_checked
        state = :not_submitted
      end

      recorder.record(
        rule: name,
        key: name,
        value: value,
        state: state,
        catalog: catalog_verdict
      )

      {value: value, state: state, catalog: catalog_verdict}
    end
  end

  # Stand-in that deliberately treats every present value as approved
  # without consulting the catalog
  class SkippingPolicy
    attr_reader :recorder

    def initialize(recorder:)
      @recorder = recorder
    end

    def verdict(evaluator, name, _context)
      value = evaluator.key?(name) ? evaluator.values[name] : nil
      state = value.nil? ? :not_submitted : :approved

      recorder.record(
        rule: name,
        key: name,
        value: value,
        state: state,
        catalog: :not_checked
      )

      {value: value, state: state, catalog: :not_checked}
    end
  end

  class Recorder
    attr_reader :entries

    def initialize
      @entries = []
    end

    def record(**entry)
      entries << entry
    end
  end
end

RSpec.describe Dry::Validation::Contract, "defaults checked against an in-memory catalog" do
  let(:catalog) { CatalogDefaults::MemoryCatalog.new(%w[legacy web]) }
  let(:recorder) { CatalogDefaults::Recorder.new }

  let(:policy) do
    CatalogDefaults::CatalogPolicy.new(catalog: catalog, recorder: recorder)
  end

  def build_contract_class(application_key: :optional)
    Class.new(Dry::Validation::Contract) do
      option :policy

      params do
        public_send(application_key, :application)
          .value(Dry::Types["string"].default("legacy"))
        optional(:channel).maybe(:string)
      end

      rule(:application) do |context:|
        audit(self, :application, context)
      end

      rule(:channel) do |context:|
        audit(self, :channel, context)
      end

      def call(input, context = {})
        super(input, context.merge(submitted_keys: input.keys.map(&:to_sym)))
      end

      private

      def audit(evaluator, name, context)
        outcome = policy.verdict(evaluator, name, context)

        return unless outcome[:catalog] == :rejected

        evaluator.key(name).failure("#{name} #{outcome[:value].inspect} is not approved")
      end
    end
  end

  let(:contract_class) { build_contract_class }

  let(:contract) { contract_class.new(policy: policy) }

  def entry(key:, value:, state:, catalog:)
    hash_including(key: key, value: value, state: state, catalog: catalog)
  end

  describe "catalog state matrix" do
    it "records a field with neither submission nor default as not_submitted" do
      result = contract.call({})

      expect(result).to be_success
      expect(result.key?(:channel)).to be(false)
      expect(catalog.queries).to eq(["legacy"])
      expect(recorder.entries).to include(
        entry(key: :channel, value: nil, state: :not_submitted, catalog: :not_checked)
      )
    end

    it "records a value formed by a default as defaulted and checks it once" do
      result = contract.call({})

      expect(result).to be_success
      expect(result.to_h).to eq(application: "legacy")
      expect(result.key?(:application)).to be(true)
      expect(catalog.queries.tally).to eq("legacy" => 1)
      expect(recorder.entries).to include(
        entry(key: :application, value: "legacy", state: :defaulted, catalog: :approved)
      )
    end

    it "treats a required key filled by its default as defaulted, not approved" do
      required_class = build_contract_class(application_key: :required)

      result = required_class.new(policy: policy).call({})

      expect(result).to be_success
      expect(result.key?(:application)).to be(true)
      expect(recorder.entries).to include(
        entry(key: :application, value: "legacy", state: :defaulted, catalog: :approved)
      )
    end

    it "does not treat a default as approved when the catalog rejects it" do
      empty_catalog = CatalogDefaults::MemoryCatalog.new([])
      empty_policy = CatalogDefaults::CatalogPolicy.new(catalog: empty_catalog, recorder: recorder)
      result = contract_class.new(policy: empty_policy).call({})

      expect(result).to be_failure
      expect(empty_catalog.queries).to eq(["legacy"])
      expect(result.errors.to_h).to eq(application: [%(application "legacy" is not approved)])
      expect(recorder.entries).to include(
        entry(key: :application, value: "legacy", state: :defaulted, catalog: :rejected)
      )
    end

    it "records a submitted value that passes the catalog as approved" do
      result = contract.call("application" => "legacy", "channel" => "web")

      expect(result).to be_success
      expect(catalog.queries.tally).to eq("legacy" => 1, "web" => 1)
      expect(recorder.entries).to include(
        entry(key: :application, value: "legacy", state: :approved, catalog: :approved),
        entry(key: :channel, value: "web", state: :approved, catalog: :approved)
      )
    end

    it "records a submitted value rejected by the catalog and names that value" do
      result = contract.call(application: "retired")

      expect(result).to be_failure
      expect(catalog.queries).to eq(["retired"])
      expect(result.errors.to_h).to eq(application: [%(application "retired" is not approved)])
      expect(recorder.entries).to include(
        entry(key: :application, value: "retired", state: :rejected, catalog: :rejected)
      )
    end
  end

  it "records every rule invocation exactly once" do
    contract.call(application: "legacy", channel: "web")

    expect(recorder.entries.map { |call| call[:rule] }).to eq(%i[application channel])
  end

  it "does not repeat catalog queries when an observation hook is attached" do
    events = []
    observed_catalog = CatalogDefaults::MemoryCatalog.new(
      %w[legacy web],
      observer: ->(event) { events << event }
    )
    observed_policy = CatalogDefaults::CatalogPolicy.new(
      catalog: observed_catalog,
      recorder: recorder
    )

    result = contract_class.new(policy: observed_policy).call(channel: "web")

    expect(result).to be_success
    expect(observed_catalog.queries.tally).to eq("legacy" => 1, "web" => 1)
    expect(events.map { |event| event[:value] }).to contain_exactly("legacy", "web")
    expect(recorder.entries).to include(
      entry(key: :application, value: "legacy", state: :defaulted, catalog: :approved)
    )
  end

  context "with a stand-in that deliberately skips the catalog check" do
    let(:policy) do
      CatalogDefaults::SkippingPolicy.new(recorder: recorder)
    end

    it "exposes the misleading success while the audit assertion names the defaulted value" do
      result = contract.call({})

      expect(result).to be_success
      expect(catalog.queries).to be_empty
      expect(recorder.entries).to include(
        entry(key: :application, value: "legacy", state: :approved, catalog: :not_checked)
      )

      expected_entry = entry(
        key: :application, value: "legacy", state: :defaulted, catalog: :approved
      )
      matcher = include(expected_entry)

      expect(matcher.matches?(recorder.entries)).to be(false)
      expect(matcher.failure_message).to include('"legacy"')
      expect(matcher.failure_message).to include("state")
    end
  end
end
