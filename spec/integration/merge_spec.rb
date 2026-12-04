# frozen_string_literal: true

RSpec.describe Dry::Container::Merge do
  let(:container) { Dry::Container.new }
  let(:other) { Dry::Container.new }

  describe "candidate preview" do
    it "calculates conflicts from the registrations actually present" do
      current = Object.new
      candidate = Object.new

      container.register(:client, current)
      container.register(:kept, "kept")
      other.register(:client, candidate)
      other.register(:fresh, "fresh")

      plan = container.merge_plan(other)

      expect(plan.conflict_keys).to eq(["client"])
      expect(plan.conflicts.first.current).to be(container._container["client"])
      expect(plan.conflicts.first.candidate).to be(other._container["client"])
      expect(plan.added).to eq(["fresh"])
    end

    it "does not change the receiver or the other container" do
      container.register(:client, "current")
      other.register(:client, "candidate")
      other.register(:fresh, "fresh")

      plan = container.merge_plan(other)
      plan.preview

      expect(container.resolve(:client)).to eq("current")
      expect(container.key?(:fresh)).to be false
      expect(other.resolve(:client)).to eq("candidate")
    end

    it "returns a frozen container with the merged view" do
      container.register(:client, "current")
      other.register(:client, "candidate")

      preview = container.merge_plan(other).preview

      expect(preview).to be_frozen
      expect(preview.resolve(:client)).to eq("candidate")
    end

    it "keeps the receiver configuration in the preview" do
      Dry::Container.configure { |config| config.namespace_separator = "-" }
      other.register(:thing, "thing")

      preview = container.merge_plan(other).preview

      expect(preview.config.namespace_separator).to eq("-")
    ensure
      Dry::Container.configure { |config| config.namespace_separator = "." }
    end

    it "answers whether a key is registered in both containers" do
      container.register(:client, "current")
      container.register(:kept, "kept")
      other.register(:client, "candidate")

      plan = container.merge_plan(other)

      expect(plan).to be_conflicting(:client)
      expect(plan).not_to be_conflicting(:kept)
    end

    it "recomputes conflicts against the current registrations" do
      other.register(:later, "incoming")
      plan = container.merge_plan(other)
      container.register(:later, "registered later")

      plan.recalculate

      expect(plan.conflict_keys).to eq(["later"])
    end

    it "counts a namespaced key against a receiver key with the same name" do
      container.register("items.client", "current")
      other.register(:client, "candidate")

      plan = container.merge_plan(other, namespace: "items")

      expect(plan.conflict_keys).to eq(["items.client"])
    end
  end

  describe "approval" do
    it "leaves the current mapping in place until the plan is approved" do
      current = Object.new
      container.register(:client, current)
      other.register(:client, "candidate")

      plan = container.merge_plan(other)

      expect(container.resolve(:client)).to be(current)

      plan.approve

      expect(container.resolve(:client)).to eq("candidate")
    end

    it "replaces and adds keys, keeping untouched objects" do
      kept = Object.new
      container.register(:kept, kept)
      container.register(:client, "current")
      other.register(:client, "candidate")
      other.register(:fresh, "fresh")

      result = container.merge_plan(other).approve

      expect(container.resolve(:kept)).to be(kept)
      expect(container.resolve(:client)).to eq("candidate")
      expect(container.resolve(:fresh)).to eq("fresh")
      expect(result.added).to eq(["fresh"])
      expect(result.replaced).to eq(["client"])
      expect(result).to be_changed
    end

    it "refuses to approve a plan twice" do
      other.register(:fresh, "fresh")
      plan = container.merge_plan(other)
      plan.approve

      expect { plan.approve }.to raise_error(
        Dry::Container::Error, /merge was already approved/
      )
    end

    it "exposes the state before approval through the result snapshot" do
      current = Object.new
      container.register(:client, current)
      other.register(:client, "candidate")

      result = container.merge_plan(other).approve

      expect(result.snapshot.resolve(:client)).to be(current)
      expect(result.snapshot.key?("client")).to be true
    end
  end

  describe "apply" do
    it "applies automatically when only new keys are merged" do
      kept = Object.new
      container.register(:kept, kept)
      other.register(:fresh, "fresh")

      plan = container.merge_plan(other)

      expect(plan.automatic?).to be true
      plan.apply

      expect(container.resolve(:kept)).to be(kept)
      expect(container.resolve(:fresh)).to eq("fresh")
    end

    it "raises when conflicts are not settled by a rule" do
      container.register(:client, "current")
      other.register(:client, "candidate")

      expect { container.merge_plan(other).apply }.to raise_error(
        Dry::Container::Error, /merge conflicts with \["client"\]/
      )
    end
  end

  describe "explicit overrule rules" do
    def current_rule
      ->(_key, current, _candidate) { current }
    end

    it "settles conflicts with a block, matching Hash#merge arity" do
      container.register(:client, "current")
      other.register(:client, "candidate")

      container.merge(other) { |_key, current, _candidate| current }

      expect(container.resolve(:client)).to eq("current")
    end

    it "settles conflicts with a two-argument rule" do
      container.register(:client, "current")
      other.register(:client, "candidate")

      container.merge(other, override: ->(current, _candidate) { current })

      expect(container.resolve(:client)).to eq("current")
    end

    it "uses the overrule rule for namespaced conflicts" do
      container.register("items.client", "current")
      other.register(:client, "candidate")

      container.merge(other, namespace: "items") { |_key, current, _candidate| current }

      expect(container.resolve("items.client")).to eq("current")
    end

    it "applies without a separate approval when a rule settles every conflict" do
      kept = Object.new
      container.register(:kept, kept)
      container.register(:client, "current")
      other.register(:client, "candidate")
      other.register(:fresh, "fresh")

      plan = container.merge_plan(other, override: ->(_key, current, _candidate) { current })

      expect(plan.automatic?).to be true
      result = plan.apply

      expect(container.resolve(:kept)).to be(kept)
      expect(container.resolve(:client)).to eq("current")
      expect(container.resolve(:fresh)).to eq("fresh")
      expect(result.replaced).to eq(["client"])
    end
  end

  describe "ordinary merge" do
    it "merges keys without conflicts and keeps existing objects" do
      kept = Object.new
      container.register(:kept, kept)
      other.register(:fresh, "fresh")

      container.merge(other)

      expect(container.resolve(:kept)).to be(kept)
      expect(container.resolve(:fresh)).to eq("fresh")
    end

    it "still raises on conflicts without an overrule rule" do
      container.register(:client, "current")
      other.register(:client, "candidate")

      expect { container.merge(other) }.to raise_error(
        Dry::Container::Error, /merge conflicts/
      )
      expect(container.resolve(:client)).to eq("current")
    end
  end

  describe "rollback" do
    it "restores replaced keys to the very same registered objects" do
      current = Object.new
      kept = Object.new
      container.register(:client, current)
      container.register(:kept, kept)
      other.register(:client, "candidate")
      other.register(:fresh, "fresh")

      result = container.merge_plan(other).approve

      expect(container.resolve(:client)).to eq("candidate")

      result.rollback

      expect(container.resolve(:client)).to be(current)
      expect(container.resolve(:kept)).to be(kept)
      expect(container.key?(:fresh)).to be false
      expect(result).to be_rolled_back
    end

    it "restores a memoized object without rebuilding it" do
      constructed = 0
      container.register(:client, memoize: true) { constructed += 1 }
      memoized = container.resolve(:client)
      other.register(:client) { "candidate" }

      result = container.merge_plan(other).approve
      expect(container.resolve(:client)).to eq("candidate")

      result.rollback

      expect(container.resolve(:client)).to be(memoized)
      expect(constructed).to eq(1)
    end

    it "re-checks the old value through the result snapshot" do
      current = Object.new
      container.register(:client, current)
      other.register(:client, "candidate")

      plan = container.merge_plan(other)
      result = plan.approve

      expect(result.snapshot.resolve(:client)).to be(current)
      expect(result.snapshot.keys).to eq(["client"])
      expect(plan.snapshot.resolve(:client)).to be(current)
    end

    it "is a no-op when rolled back twice" do
      container.register(:client, "current")
      other.register(:client, "candidate")
      other.register(:fresh, "fresh")

      result = container.merge_plan(other).approve
      result.rollback

      expect { result.rollback }.not_to raise_error
      expect(container.resolve(:client)).to eq("current")
      expect(container.key?(:fresh)).to be false
    end

    it "raises when rolling back a plan that was not approved" do
      other.register(:fresh, "fresh")

      expect { container.merge_plan(other).rollback }.to raise_error(
        Dry::Container::Error, /merge was not approved/
      )
    end

    it "can be rolled back through the plan itself" do
      current = Object.new
      container.register(:client, current)
      other.register(:client, "candidate")

      plan = container.merge_plan(other)
      plan.approve
      plan.rollback

      expect(container.resolve(:client)).to be(current)
      expect(plan.result).to be_rolled_back
    end

    it "allows the plan to be approved again after a rollback" do
      container.register(:client, "current")
      other.register(:client, "candidate")

      plan = container.merge_plan(other)
      result = plan.approve
      result.rollback

      expect { plan.approve }.not_to raise_error
      expect(container.resolve(:client)).to eq("candidate")
    end

    it "leaves keys registered after approval alone" do
      container.register(:client, "current")
      other.register(:client, "candidate")

      result = container.merge_plan(other).approve
      container.register(:later, "later")
      result.rollback

      expect(container.resolve(:client)).to eq("current")
      expect(container.resolve(:later)).to eq("later")
    end
  end
end
