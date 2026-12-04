# frozen_string_literal: true

require "rspec"
require_relative "audit_retirement_rehearsal"

RSpec.describe "audit service retirement rehearsal" do
  let(:container) { AuditRetirement.build_container }

  def constructions_during
    before = AuditRetirement::ConstructionLog.snapshot
    yield
    AuditRetirement::ConstructionLog.snapshot.size - before.size
  end

  describe "the three required registrations" do
    it "registers a factory that depends on the legacy key" do
      consumer = container.resolve("audit.consumer")
      expect(consumer).to be_a(AuditRetirement::AuditConsumer)
      expect(consumer.audit_service).to be_a(AuditRetirement::SharedAuditService)
    end

    it "keeps an approved alias that forwards to a namespaced value" do
      expect(container.resolve("audit.legacy_bridge")).to be_a(AuditRetirement::BillingAuditService)
      expect(container.resolve("audit.legacy_bridge"))
        .to equal(container.resolve("billing.audit.service"))
    end

    it "registers a fully independent same-name entry under another namespace" do
      billing = container.resolve("billing.audit.service")
      shipping = container.resolve("shipping.audit.service")
      expect(billing).to be_a(AuditRetirement::BillingAuditService)
      expect(shipping).to be_a(AuditRetirement::ShippingAuditService)
      expect(shipping).not_to equal(billing)
      expect(container.keys).to include("billing.audit.service", "shipping.audit.service")
    end
  end

  describe "preview" do
    it "classifies every route without resolving or constructing" do
      built = constructions_during { @rows = AuditRetirement.preview(container) }
      expect(built).to be_zero
      keys = @rows.map { |row| row[:key] }
      expect(keys).to match_array(AuditRetirement::POLICY.keys)
      expect(@rows).to all(include(currently_cached: false, callable: true))
    end

    it "still builds nothing after the upper layer cached its dependency" do
      container.resolve("audit.service")
      container.resolve("audit.consumer")
      built = constructions_during { @rows = AuditRetirement.preview(container) }
      expect(built).to be_zero
      consumer_row = @rows.find { |row| row[:key] == "audit.consumer" }
      expect(consumer_row[:currently_cached]).to be(true)
    end
  end

  describe "memoized delivery" do
    it "caches the legacy dependency inside the upper-layer object" do
      consumer = container.resolve("audit.consumer")
      expect(container.resolve("audit.consumer")).to equal(consumer)
      expect(consumer.audit_service).to equal(container.resolve("audit.service"))
    end
  end

  describe "selective removal inside an isolated candidate" do
    let(:candidate) { AuditRetirement.build_container }

    before do
      container.resolve("audit.consumer")
      candidate.resolve("audit.consumer")
      AuditRetirement.revoke_route(candidate, "audit.service")
    end

    it "leaves the live container fully intact" do
      expect(container.key?("audit.service")).to be(true)
      expect(container.resolve("audit.service")).to be_a(AuditRetirement::SharedAuditService)
    end

    it "removes only the unpromised route from the candidate" do
      expect(candidate.key?("audit.service")).to be(false)
      expect(candidate.keys).not_to include("audit.service")
      expect(candidate.keys).to include(
        "audit.legacy_bridge", "billing.audit.service", "shipping.audit.service",
        "audit.consumer", "audit.reporter"
      )
    end

    it "keeps the approved alias and both namespaced values resolving" do
      expect(candidate.resolve("audit.legacy_bridge")).to be_a(AuditRetirement::BillingAuditService)
      expect(candidate.resolve("billing.audit.service")).to be_a(AuditRetirement::BillingAuditService)
      expect(candidate.resolve("shipping.audit.service")).to be_a(AuditRetirement::ShippingAuditService)
    end

    it "keeps an already-delivered consumer in service even though the route is gone" do
      consumer = candidate.resolve("audit.consumer")
      expect(consumer.audit_service).to be_a(AuditRetirement::SharedAuditService)
      status, = AuditRetirement.probe(candidate, "audit.service")
      expect(status).to eq(:missing)
    end

    it "breaks a cold call site that still resolves the legacy key" do
      fresh = AuditRetirement.build_container
      AuditRetirement.revoke_route(fresh, "audit.service")
      status, message = AuditRetirement.probe(fresh, "audit.reporter")
      expect(status).to eq(:missing)
      expect(message).to include("audit.service")
    end
  end

  describe "recovery" do
    it "restores a removed route by re-registering the original block" do
      scratch = AuditRetirement.build_container
      warmed = scratch.resolve("audit.consumer")
      cached = warmed.audit_service

      AuditRetirement.revoke_route(scratch, "audit.service")
      expect(AuditRetirement.probe(scratch, "audit.service").first).to eq(:missing)

      scratch.register("audit.service", -> { AuditRetirement::SharedAuditService.new }, memoize: true)
      expect(AuditRetirement.probe(scratch, "audit.service").first).to eq(:ok)
      expect(scratch.resolve("audit.consumer").audit_service).to equal(cached)
    end
  end
end
