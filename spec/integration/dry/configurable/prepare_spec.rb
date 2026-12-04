# frozen_string_literal: true

RSpec.describe Dry::Configurable::Config, "#prepare / proposal commit" do
  subject(:config) do
    klass.config
  end

  let(:klass) do
    Class.new do
      extend Dry::Configurable
    end
  end

  before do
    klass.setting :rules do
      setting :enabled, default: false, constructor: ->(value) { !!value }
      setting :mode, default: "safe", constructor: ->(value) { value.to_s }
    end

    klass.setting :limits do
      setting :max, default: 1, constructor: ->(value) { Integer(value) }
      setting :retries, default: 0, constructor: ->(value) {
        number = Integer(value)
        raise ArgumentError, "retries must be >= 0" if number.negative?

        number
      }
    end
  end

  describe "#prepare" do
    it "returns a proposal whose candidate holds the fully constructed values" do
      proposal = config.prepare(
        rules: {enabled: "yes", mode: :strict},
        limits: {max: "10", retries: "3"}
      )

      expect(proposal).to be_a(Dry::Configurable::Proposal)
      expect(proposal.candidate.to_h).to eq(
        rules: {enabled: true, mode: "strict"},
        limits: {max: 10, retries: 3}
      )
    end

    it "keeps the previously approved live values untouched while staging" do
      config.update(rules: {mode: "current"})

      before = config.to_h

      config.prepare(rules: {enabled: true}, limits: {max: 42})

      expect(config.to_h).to eq(before)
      expect(config.rules.enabled).to be(false)
      expect(config.limits.max).to be(1)
    end

    it "marks the candidate settings as configured while the live ones stay unconfigured" do
      proposal = config.prepare(limits: {max: 7})

      expect(proposal.candidate.limits.configured?(:max)).to be(true)
      expect(config.limits.configured?(:max)).to be(false)
    end

    it "works on a flat config and runs the constructor" do
      klass.setting :pool, default: 1, constructor: ->(value) { Integer(value) }

      proposal = config.prepare(pool: "9")

      expect(proposal.candidate.pool).to be(9)
      expect(config.pool).to be(1)
    end

    it "preserves the original unconstructed values on the proposal" do
      values = {limits: {max: "10", retries: "3"}}

      proposal = config.prepare(values)

      expect(proposal.values).to eq(values)
    end

    it "raises an UpdateError with field and stage when a constructor fails halfway" do
      expect {
        config.prepare(limits: {max: "99", retries: -5})
      }.to raise_error(Dry::Configurable::UpdateError) do |error|
        expect(error.field).to be(:"limits.retries")
        expect(error.stage).to be(:prepare)
        expect(error.cause).to be_a(ArgumentError)
        expect(error.message).to eq("retries must be >= 0")
      end
    end

    it "leaves the live values readable and unchanged after the failed preparation" do
      config.update(limits: {max: 8, retries: 2})
      approved = config.to_h

      expect { config.prepare(limits: {max: 99, retries: -5}) }
        .to raise_error(Dry::Configurable::UpdateError)

      expect(config.to_h).to eq(approved)
      expect(config.limits.max).to be(8)
      expect(config.limits.retries).to be(2)
    end

    it "reports an unknown setting with its field path and the prepare stage" do
      expect { config.prepare(rules: {unknown: true}) }
        .to raise_error(Dry::Configurable::UpdateError) do |error|
          expect(error.field).to be(:"rules.unknown")
          expect(error.stage).to be(:prepare)
        end
    end

    it "wraps the nested non-hash value error" do
      expect { config.prepare(rules: "not-a-hash") }
        .to raise_error(Dry::Configurable::UpdateError) do |error|
          expect(error.field).to be(:rules)
          expect(error.stage).to be(:prepare)
          expect(error.message).to include("is not a valid setting value")
        end
    end

    it "raises FrozenConfigError when the config is finalized" do
      config.finalize!

      expect { config.prepare(rules: {enabled: true}) }
        .to raise_error(Dry::Configurable::FrozenConfigError)
    end
  end

  describe "Proposal#commit" do
    it "applies the constructed candidate to the live config in one step" do
      proposal = config.prepare(
        rules: {enabled: "yes", mode: :strict},
        limits: {max: "10", retries: "3"}
      )

      returned = proposal.commit(config)

      expect(returned).to be(config)
      expect(config.to_h).to eq(
        rules: {enabled: true, mode: "strict"},
        limits: {max: 10, retries: 3}
      )
    end

    it "marks the committed settings configured on the live config" do
      config.prepare(limits: {max: 7}).commit(config)

      expect(config.limits.configured?(:max)).to be(true)
      expect(config.limits.configured?(:retries)).to be(false)
    end

    it "only touches the settings included in the proposal" do
      config.update(rules: {mode: "locked"}, limits: {max: 5, retries: 4})

      config.prepare(limits: {max: 9}).commit(config)

      expect(config.rules.mode).to eq("locked")
      expect(config.limits.max).to be(9)
      expect(config.limits.retries).to be(4)
    end

    it "re-runs the construction and applies nothing when verification fails" do
      proposal = config.prepare(limits: {max: 9, retries: 1})
      approved = config.to_h

      # Simulate a leaf constructor that started failing after the proposal was approved
      failing = ->(_value) { raise RuntimeError, "constructor broke" }
      config._settings[:limits].children[:max].instance_variable_set(:@constructor, failing)

      expect { proposal.commit(config) }
        .to raise_error(Dry::Configurable::UpdateError) do |error|
          expect(error.stage).to be(:commit)
          expect(error.field).to be(:"limits.max")
        end

      expect(config.to_h).to eq(approved)
    end

    it "does not share mutable state between the candidate and the live config" do
      klass.setting :tags, default: []

      proposal = config.prepare(tags: %w[a b])
      proposal.commit(config)

      proposal.candidate.tags << "c"

      expect(config.tags).to eq(%w[a b])
    end

    it "raises FrozenConfigError without changing a finalized config" do
      proposal = config.prepare(limits: {max: 9})
      config.finalize!

      expect { proposal.commit(config) }
        .to raise_error(Dry::Configurable::FrozenConfigError)
    end
  end
end
