# frozen_string_literal: true

RSpec.describe Dry::Configurable::Config, "#temporary_update" do
  # Two config objects in the same process descend from one configurable base class. Defaults
  # are lazy: a value is constructed and memoized only on first read. These examples pin the
  # behavior of a temporary, rolled-back write against that laziness and per-instance isolation.
  before do
    module Test
      class DefaultRegistry
        class << self
          def counts
            @counts ||= Hash.new(0)
          end

          def built(name)
            counts[name] += 1
          end

          def count(name)
            counts[name]
          end
        end
      end

      class Boom < StandardError; end

      class BaseService
        include Dry::Configurable

        setting :hot, default: "base-hot"

        setting :nested do
          setting :endpoint do
            setting :url, default: "https://base.example"
            setting :token,
              default: "base-token",
              constructor: ->(value) { DefaultRegistry.built(:token); value }
          end
        end

        setting :lazy_default,
          default: "base-lazy",
          constructor: ->(value) { DefaultRegistry.built(:lazy_default); value }

        # A mutable (cloneable) default so cross-instance sharing would be observable.
        setting :tags, default: []

        @instance_count = 0
        class << self
          attr_accessor :instance_count
        end

        def self.inherited(subclass)
          super
          subclass.instance_count = 0
        end

        def initialize
          super
          # Per-subclass count, plus a cumulative total held on the base class.
          self.class.instance_count += 1
          Test::BaseService.instance_count += 1
        end
      end

      class PrimaryService < BaseService
        setting :role, default: "primary"
      end

      class SecondaryService < BaseService
        setting :role, default: "secondary"
      end
    end

    @primary = Test::PrimaryService.new
    @secondary = Test::SecondaryService.new
  end

  attr_reader :primary, :secondary

  def registry
    Test::DefaultRegistry
  end

  def count(name)
    registry.count(name)
  end

  # Probes that never trigger lazy evaluation: `_values.key?` only inspects the memo store.
  def materialized?(config, key)
    config._values.key?(key)
  end

  def nested_leaf_materialized?(config, container, leaf)
    return false unless materialized?(config, container)

    config._values[container]._values.key?(leaf)
  end

  describe "hierarchy visibility and construction counts" do
    it "records visible values and counts for the base, both subclasses, and both instances" do
      # Nothing is evaluated merely by constructing the two instances.
      expect(primary.config._values).to be_empty
      expect(secondary.config._values).to be_empty
      expect(count(:token)).to eq(0)
      expect(count(:lazy_default)).to eq(0)

      expect(Test::BaseService.instance_count).to eq(2)
      expect(Test::PrimaryService.instance_count).to eq(1)
      expect(Test::SecondaryService.instance_count).to eq(1)
      expect(primary).to be_a(Test::PrimaryService)
      expect(secondary).to be_a(Test::SecondaryService)

      # Subclass-specific settings sit alongside the inherited base settings.
      expect(primary.config.role).to eq("primary")
      expect(secondary.config.role).to eq("secondary")

      # Shared schema, distinct config objects: each instance resolves its own defaults.
      expect(primary.config).not_to equal(secondary.config)
      expect { primary.config.lazy_default }.to change { count(:lazy_default) }.by(1)
      expect { secondary.config.lazy_default }.to change { count(:lazy_default) }.by(1)
    end
  end

  shared_examples "temporary rollback isolation" do
    it "undoes only the failed temporary write while retaining an already-configured hot value" do
      active.config.hot = "preset-hot"

      expect {
        begin
          active.config.temporary_update(nested: {endpoint: {url: "https://temp.example"}}) do
            # Expand a nested default object inside the temporary scope, then fail.
            active.config.nested.endpoint.token
            raise Test::Boom, "inner failure after a nested default was expanded"
          end
        rescue Test::Boom
        end
      }.not_to change { count(:lazy_default) }

      # The temporary write is undone and the nested default returns to unevaluated state.
      expect(materialized?(active.config, :nested)).to be(false)
      expect(materialized?(active.config, :hot)).to be(true)

      # The default built inside the failed scope was discarded, so the first read after
      # rollback constructs a fresh object rather than retaining the failed one. The next read
      # is then served from the memo.
      expect { active.config.nested.endpoint.token }.to change { count(:token) }.by(1)
      expect { active.config.nested.endpoint.token }.not_to change { count(:token) }
      expect(active.config.nested.endpoint.url).to eq("https://base.example")
      expect(active.config.nested.endpoint.token).to eq("base-token")
      expect(active.config.hot).to eq("preset-hot")

      # The other instance was never read, so none of its defaults were initialized early.
      expect(idle.config._values).to be_empty
    end

    it "lets an outer caller continue with a normal batch update after rescuing the failure" do
      outer_result =
        begin
          active.config.temporary_update(nested: {endpoint: {url: "https://temp.example"}}) do
            raise Test::Boom, "inner failure"
          end
        rescue Test::Boom
          active.config.update(hot: "from-outer", lazy_default: "outer-lazy")
        end

      expect(outer_result).to be(active.config)
      expect(active.config.hot).to eq("from-outer")
      expect(active.config.lazy_default).to eq("outer-lazy")
      # The failed temporary write left no trace even though the outer update committed.
      expect(materialized?(active.config, :nested)).to be(false)
      # The untouched sibling still holds only its own lazy defaults.
      expect(idle.config._values).to be_empty
    end

    it "does not eagerly construct a default when the block raises before any read" do
      expect {
        begin
          active.config.temporary_update(nested: {endpoint: {url: "https://temp.example"}}) do
            raise Test::Boom, "fails before nested defaults are read"
          end
        rescue Test::Boom
        end
      }.not_to change { [count(:lazy_default), count(:token)] }

      expect(active.config._values).to be_empty
      expect(materialized?(active.config, :nested)).to be(false)

      # Defaults are still constructed lazily, each exactly once, when read afterward.
      lazy_before = count(:lazy_default)
      expect(active.config.lazy_default).to eq("base-lazy")
      expect(count(:lazy_default) - lazy_before).to eq(1)

      token_before = count(:token)
      expect(active.config.nested.endpoint.token).to eq("base-token")
      expect(count(:token) - token_before).to eq(1)
    end

    it "re-raises the original exception instead of replacing it with a restore error" do
      original = Test::Boom.new("original failure")

      expect { active.config.temporary_update(hot: "temp") { raise original } }
        .to raise_error(original)

      expect(active.config.hot).to eq("base-hot")
      expect(materialized?(active.config, :nested)).to be(false)
    end

    it "reverts the configured bookkeeping as well as the values on rollback" do
      active.config.hot # a plain read materializes the default without marking it configured
      expect(active.config.configured?(:hot)).to be(false)

      expect {
        begin
          active.config.temporary_update(hot: "temp") { raise Test::Boom }
        rescue Test::Boom
        end
      }.not_to change { active.config.configured?(:hot) }

      expect(active.config.configured?(:hot)).to be(false)
      expect(active.config.hot).to eq("base-hot")
    end

    it "requires a block" do
      expect { active.config.temporary_update(hot: "temp") }
        .to raise_error(ArgumentError, /block is required/)
      expect(active.config.hot).to eq("base-hot")
    end

    it "commits the values and returns the block result when no error is raised" do
      result = active.config.temporary_update(hot: "committed") { :done }

      expect(result).to eq(:done)
      expect(active.config.hot).to eq("committed")
      expect(idle.config._values).to be_empty
    end

    it "keeps mutable defaults independent between the two instances" do
      active.config.tags << "active-only"

      expect(active.config.tags).to eq(["active-only"])
      expect(idle.config.tags).to eq([])
      expect(active.config.tags).not_to equal(idle.config.tags)
    end
  end

  context "when the primary instance is updated first and the secondary stays untouched" do
    let(:active) { primary }
    let(:idle) { secondary }

    include_examples "temporary rollback isolation"
  end

  context "when the secondary instance is updated first (reverse order)" do
    let(:active) { secondary }
    let(:idle) { primary }

    include_examples "temporary rollback isolation"
  end

  describe "plain read without an override (control)" do
    it "lazily constructs a default once and never touches the other instance" do
      expect(primary.config._values).to be_empty
      expect(secondary.config._values).to be_empty

      expect { primary.config.nested.endpoint.token }
        .to change { count(:token) }.by(1)
      expect(nested_leaf_materialized?(primary.config, :nested, :endpoint)).to be(true)

      # A second read is served from the memo, so the constructor does not run again.
      expect { primary.config.nested.endpoint.token }
        .not_to change { count(:token) }
      expect(primary.config.nested.endpoint.token).to eq("base-token")

      # Reading one instance never initializes the sibling's defaults.
      expect(secondary.config._values).to be_empty
      expect { count(:token) }.not_to change { count(:token) }
    end
  end
end
