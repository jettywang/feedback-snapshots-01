# frozen_string_literal: true

RSpec.describe "Explicit cross-namespace sharing" do
  let(:container) { Dry::Container.new }

  let(:construction_log) { [] }

  let(:billing_client) do
    Class.new do
      def initialize(log)
        @log = log
        log << :billing
      end

      def name
        "billing"
      end
    end
  end

  let(:ops_client) do
    Class.new do
      def initialize(log)
        @log = log
        log << :ops
      end

      def name
        "ops"
      end
    end
  end

  let(:reports_client) do
    Class.new do
      def initialize(log)
        @log = log
        log << :reports
      end

      def name
        "reports"
      end
    end
  end

  before do
    log = construction_log
    billing = billing_client
    ops = ops_client
    reports = reports_client

    container.namespace("billing") do
      register("client", -> { billing.new(log) }, memoize: true)
    end

    container.namespace("ops") do
      register("client", -> { ops.new(log) }, memoize: true)
    end

    container.namespace("reports") do
      register("client", -> { reports.new(log) }, memoize: true)
    end
  end

  describe "normal local resolution" do
    it "keeps each namespace on its own same-named registration" do
      billing = container.resolve("billing.client")
      ops = container.resolve("ops.client")
      reports = container.resolve("reports.client")

      expect(billing.name).to eq("billing")
      expect(ops.name).to eq("ops")
      expect(reports.name).to eq("reports")
      expect(billing).not_to be(ops)
      expect(reports).not_to be(billing)
      expect(construction_log).to eq(%i[billing ops reports])
    end

    it "does not see sharing aliases through normal resolution" do
      container.share_alias("reports.shared_client", "billing.client")

      expect(container.keys).not_to include("reports.shared_client")
      expect { container.resolve("reports.shared_client") }.to raise_error(KeyError)
      expect(construction_log).to be_empty
    end
  end

  describe "two same-named sources plus one approved alias" do
    before do
      container.share_alias("reports.shared_client", "billing.client")
      container.approve_share(
        consumer: "reports",
        key: "shared_client",
        source: "reports.shared_client"
      )
    end

    it "gives reports the approved billing object rather than its own or the other source" do
      billing = container.resolve("billing.client")
      ops = container.resolve("ops.client")
      local_reports = container.resolve("reports.client")

      decision = container.resolve_shared("reports", "shared_client")

      expect(decision.approved?).to be(true)
      expect(decision.source).to eq("billing.client")
      expect(decision.alias_path).to eq(["reports.shared_client", "billing.client"])
      expect(decision.object.name).to eq("billing")
      expect(decision.object).to be(billing)
      expect(decision.object).not_to be(ops)
      expect(decision.object).not_to be(local_reports)
      expect(construction_log).to eq(%i[billing ops reports])
    end

    it "records the decision without constructing anything at approval time" do
      container.approve_share(
        consumer: "reports",
        key: "client",
        source: "billing.client"
      )

      expect(construction_log).to be_empty
      expect(container.sharing.decisions).to be_empty
      expect(container.sharing.grant("reports", "client").expected).to eq("billing.client")
    end

    it "keeps normal local lookups pointing at their own registrations afterwards" do
      container.resolve_shared("reports", "shared_client")

      expect(container.resolve("billing.client").name).to eq("billing")
      expect(container.resolve("ops.client").name).to eq("ops")
      expect(container.resolve("reports.client").name).to eq("reports")
    end

    it "deduplicates the approved memoized object across repeated shared reads" do
      first = container.resolve_shared("reports", "shared_client")
      second = container.resolve_shared("reports", "shared_client")

      expect(first.object).to be(second.object)
      expect(construction_log).to eq(%i[billing])
    end
  end

  describe "a source lacking approval" do
    it "does not let the old business default resolution satisfy a share" do
      log = []
      legacy_default = Class.new do
        define_method(:initialize) { log << :legacy_default }
        define_method(:name) { "legacy-default" }
      end

      container.register("client", -> { legacy_default.new }, memoize: true)

      legacy = container.resolve("client")
      local_reports = container.resolve("reports.client")

      container.share_alias("reports.shared_client", "billing.client")
      container.approve_share(
        consumer: "reports",
        key: "shared_client",
        source: "reports.shared_client"
      )

      approved = container.resolve_shared("reports", "shared_client")

      expect(approved.object.name).to eq("billing")
      expect(approved.object).to be(container.resolve("billing.client"))
      expect(approved.object).not_to be(legacy)
      expect(approved.object).not_to be(local_reports)

      expect {
        container.resolve_shared("reports", "client")
      }.to raise_error(Dry::Container::Sharing::NotApproved)

      expect(container.resolve("client").name).to eq("legacy-default")
      expect(container.resolve("reports.client").name).to eq("reports")
      expect(log).to eq(%i[legacy_default])
    end

    it "refuses instead of falling back to the same-named local registration" do
      expect {
        container.resolve_shared("reports", "client")
      }.to raise_error(Dry::Container::Sharing::NotApproved)

      expect(construction_log).to be_empty
      expect(container.resolve("reports.client").name).to eq("reports")
    end

    it "refuses when approval names an alias but not this source" do
      container.share_alias("reports.shared_client", "billing.client")

      expect {
        container.resolve_shared("reports", "shared_client")
      }.to raise_error(Dry::Container::Sharing::NotApproved)

      expect(construction_log).to be_empty
    end

    it "rejects an approved source that is not registered without constructing a fallback" do
      expect {
        container.approve_share(consumer: "audit", key: "client", source: "legacy.client")
      }.to raise_error(Dry::Container::Sharing::UnknownSource, /legacy\.client/)

      expect(construction_log).to be_empty
      expect(container.resolve("reports.client").name).to eq("reports")
    end

    it "raises if the approved source disappears after approval" do
      container.approve_share(
        consumer: "reports",
        key: "shared_client",
        source: "billing.client"
      )
      container._container.delete("billing.client")

      expect {
        container.resolve_shared("reports", "shared_client")
      }.to raise_error(Dry::Container::Sharing::UnknownSource)

      expect(construction_log).to be_empty
      expect(container.resolve("reports.client").name).to eq("reports")
    end
  end

  describe "alias integrity" do
    it "detects an approved alias redirected to another registration" do
      container.share_alias("reports.shared_client", "billing.client")
      container.approve_share(
        consumer: "reports",
        key: "shared_client",
        source: "reports.shared_client"
      )
      container.share_alias("reports.shared_client", "ops.client")

      expect {
        container.resolve_shared("reports", "shared_client")
      }.to raise_error(Dry::Container::Sharing::SourceChanged, /ops\.client/)

      expect(construction_log).to be_empty
    end

    it "rejects alias cycles" do
      container.share_alias("a", "b")
      container.share_alias("b", "a")

      expect {
        container.approve_share(consumer: "reports", key: "client", source: "a")
      }.to raise_error(Dry::Container::Sharing::AliasCycle)
    end

    it "requires re-approval to change the source" do
      container.approve_share(
        consumer: "reports",
        key: "shared_client",
        source: "billing.client"
      )

      expect {
        container.approve_share(
          consumer: "reports",
          key: "shared_client",
          source: "ops.client"
        )
      }.to raise_error(Dry::Container::Sharing::Error, /already recorded/)
    end
  end

  describe "namespace DSL" do
    it "lets the owning business approve a direct share to another consumer" do
      container.namespace("billing") do
        share("client", to: "reports")
      end

      decision = container.resolve_shared("reports", "client")

      expect(decision.source).to eq("billing.client")
      expect(decision.alias_path).to eq(["billing.client"])
      expect(decision.object.name).to eq("billing")
      expect(container.resolve("billing.client")).to be(decision.object)
      expect(container.resolve("reports.client").name).to eq("reports")
    end

    it "lets the owning business approve a namespaced alias for the consumer" do
      container.namespace("billing") do
        share("client", to: "reports", as: "shared_client")
      end

      decision = container.resolve_shared("reports", "shared_client")

      expect(decision.source).to eq("billing.client")
      expect(decision.alias_path).to eq(["reports.shared_client", "billing.client"])
      expect(decision.object.name).to eq("billing")
      expect(container.resolve("reports.client").name).to eq("reports")
      expect(container.keys).not_to include("reports.shared_client")
    end
  end

  describe "copying containers" do
    it "copies the sharing registry without sharing mutations" do
      container.approve_share(
        consumer: "reports",
        key: "shared_client",
        source: "billing.client"
      )
      copy = container.dup
      copy.share_alias("reports.other", "ops.client")

      expect(container.sharing.aliases).not_to include("reports.other")
      expect(copy.sharing.aliases).to include("reports.other")
      expect(copy.sharing.grant("reports", "shared_client").source).to eq("billing.client")
    end

    it "rejects new sharing grants once the container is frozen" do
      frozen = Dry::Container.new
      frozen.register("billing.client", -> { "billing" }, memoize: true)
      frozen.share_alias("reports.shared_client", "billing.client")
      frozen.approve_share(
        consumer: "reports",
        key: "shared_client",
        source: "reports.shared_client"
      )
      frozen.freeze

      expect {
        frozen.share_alias("reports.other", "billing.client")
      }.to raise_error(FrozenError, /share alias/)

      expect {
        frozen.approve_share(
          consumer: "audit",
          key: "client",
          source: "billing.client"
        )
      }.to raise_error(FrozenError, /approve share/)

      expect(frozen.resolve_shared("reports", "shared_client").object).to eq("billing")
    end

    it "works across class-level containers and inheritance" do
      parent = Class.new { extend Dry::Container::Mixin }
      parent.register("billing.client", -> { "billing" }, memoize: true)
      parent.register("ops.client", -> { "ops" }, memoize: true)
      parent.share_alias("billing.shared", "ops.client")
      parent.approve_share(consumer: "reports", key: "client", source: "billing.shared")

      child = Class.new(parent)

      expect(parent.resolve_shared("reports", "client").object).to eq("ops")
      expect(child.resolve_shared("reports", "client").object).to eq("ops")
      expect(parent.resolve("billing.client")).to eq("billing")
    end
  end
end
