require "spec_helper"

describe Bunny::DualWriter do
  class FakeDualEndpoint
    attr_reader :name, :published
    attr_accessor :healthy, :depth, :max_length

    def initialize(name, healthy: true, depth: 0, max_length: nil)
      @name = name
      @healthy = healthy
      @depth = depth
      @max_length = max_length
      @published = []
    end

    def start(_writer)
      self
    end

    def healthy?
      @healthy
    end

    def publish(record)
      raise "endpoint is down" unless @healthy

      @published << record.business_id
    end

    def publish_batch(records)
      records.each { |record| publish(record) }
    end

    def pending_count
      0
    end

    def poll_confirms
      0
    end

    def close; end
  end

  let(:primary) { FakeDualEndpoint.new(:primary) }
  let(:secondary) { FakeDualEndpoint.new(:secondary) }
  let(:writer) do
    described_class.new(primary: primary, secondary: secondary, queue: "events",
                        background: false, reconcile_interval: 60)
  end

  before { writer.start }
  after { writer.close }

  def confirm_all(w, endpoint_name)
    endpoint = endpoint_name == :primary ? primary : secondary
    endpoint.published.each { |id| w.record_confirmed(endpoint_name, id) }
  end

  def with_writer
    w = described_class.new(primary: primary, secondary: secondary, queue: "events",
                            background: false, reconcile_interval: 60)
    w.start
    yield w
  ensure
    w.close
  end

  describe "#publish" do
    it "publishes synchronously to the preferred endpoint and flushes to the peer" do
      writer.publish("payload", business_id: "evt-1")

      expect(primary.published).to eq(["evt-1"])
      expect(secondary.published).to be_empty

      writer.flush_once
      expect(secondary.published).to eq(["evt-1"])
    end

    it "publishes to the healthy peer and queues the copy for the down endpoint" do
      primary.healthy = false

      writer.publish("payload", business_id: "evt-1")
      expect(primary.published).to be_empty
      expect(secondary.published).to eq(["evt-1"])

      writer.flush_once
      expect(primary.published).to be_empty

      primary.healthy = true
      writer.flush_once
      expect(primary.published).to eq(["evt-1"])
    end

    it "publishes synchronously to the secondary when it is preferred" do
      w = described_class.new(primary: primary, secondary: secondary, queue: "events",
                              preferred_endpoint: :secondary, background: false)
      w.start
      begin
        w.publish("payload", business_id: "evt-1")
        expect(secondary.published).to eq(["evt-1"])
        expect(primary.published).to be_empty

        w.flush_once
        expect(primary.published).to eq(["evt-1"])
      ensure
        w.close
      end
    end

    it "rejects duplicate business IDs" do
      writer.publish("payload", business_id: "evt-1")
      expect { writer.publish("other", business_id: "evt-1") }.to raise_error(ArgumentError)
    end

    it "raises when not started" do
      unstarted = described_class.new(primary: primary, secondary: secondary, queue: "events")
      expect { unstarted.publish("payload", business_id: "evt-1") }.to raise_error(/not running/)
    end
  end

  describe "#fetch" do
    it "returns the message exactly once" do
      writer.publish("payload", business_id: "evt-1", properties: { content_type: "text/plain" })

      message = writer.fetch("evt-1")
      expect(message.payload).to eq("payload")
      expect(message.business_id).to eq("evt-1")
      expect(message.properties[:content_type]).to eq("text/plain")

      expect(writer.fetch("evt-1")).to be_nil
    end

    it "returns nil for unknown business IDs" do
      expect(writer.fetch("nope")).to be_nil
    end
  end

  describe "confirmation tracking" do
    it "tracks per-endpoint confirmations" do
      writer.publish("payload", business_id: "evt-1")
      expect(writer.confirmed?("evt-1")).to be false

      confirm_all(writer, :primary)
      expect(writer.confirmed?("evt-1")).to be true
      expect(writer.fully_confirmed?("evt-1")).to be false

      writer.flush_once
      confirm_all(writer, :secondary)
      expect(writer.fully_confirmed?("evt-1")).to be true
      expect(writer.stats[:confirmed]).to eq(primary: 1, secondary: 1)
    end

    it "re-enqueues nacked messages" do
      writer.publish("payload", business_id: "evt-1")
      writer.record_nacked(:primary, "evt-1")

      expect(writer.stats[:nacked]).to eq(1)
      writer.flush_once
      expect(primary.published).to eq(["evt-1", "evt-1"])
    end
  end

  describe "eviction reconciliation" do
    it "detects retention evictions from the queue model and keeps presence on the other endpoint" do
      evictions = []
      secondary.max_length = 3
      w = described_class.new(primary: primary, secondary: secondary, queue: "events",
                              background: false, on_eviction: ->(ep, id) { evictions << [ep, id] })
      w.start
      begin
        5.times { |i| w.publish("payload-#{i}", business_id: "evt-#{i}") }
        w.flush_once
        primary.published.each { |id| w.record_confirmed(:primary, id) }
        secondary.published.each { |id| w.record_confirmed(:secondary, id) }

        expect(evictions).to eq([[:secondary, "evt-0"], [:secondary, "evt-1"]])
        expect(w.present_on("evt-0")).to eq([:primary])
        expect(w.present_on("evt-4")).to contain_exactly(:primary, :secondary)
        expect(w.stats[:evictions_detected]).to eq(2)
      ensure
        w.close
      end
    end

    it "treats externally removed messages as evictions" do
      primary.max_length = 10
      with_writer do |w|
        10.times { |i| w.publish("payload-#{i}", business_id: "evt-#{i}") }
        confirm_all(w, :primary)

        primary.depth = 7
        w.reconcile_once

        expect(w.present_on("evt-0")).to eq([])
        expect(w.present_on("evt-9")).to eq([:primary])
        expect(w.stats[:evictions_detected]).to eq(3)
      end
    end

    it "republishes confirmed messages that have no consumable copy left" do
      primary.max_length = 2
      secondary.max_length = 2
      with_writer do |w|
        3.times { |i| w.publish("payload-#{i}", business_id: "evt-#{i}") }
        w.flush_once
        confirm_all(w, :primary)
        confirm_all(w, :secondary)

        expect(w.present_on("evt-0")).to eq([])

        # both endpoints are at their retention limit, so repairs wait
        primary.depth = 2
        secondary.depth = 2
        w.reconcile_once
        expect(w.stats[:republished]).to eq(0)

        # an external removal frees capacity on the primary
        primary.depth = 1
        w.reconcile_once
        expect(w.stats[:republished]).to eq(1)

        w.flush_once
        expect(primary.published.count("evt-0")).to eq(2)
        w.record_confirmed(:primary, "evt-0")
        expect(w.present_on("evt-0")).to eq([:primary])
      end
    end

    it "does not repair messages that were never confirmed" do
      writer.publish("payload", business_id: "evt-1")
      writer.reconcile_once
      expect(writer.stats[:republished]).to eq(0)
    end
  end

  describe "#drain" do
    it "returns true once the outbox is empty" do
      primary.healthy = false
      writer.publish("payload", business_id: "evt-1")
      expect(writer.drain(0.05)).to be false
      primary.healthy = true
      writer.flush_once
      expect(writer.drain(0.5)).to be true
    end
  end

  describe "registry sweep" do
    it "evicts fetched and expired records" do
      writer.publish("payload", business_id: "evt-1")
      writer.fetch("evt-1")
      writer.reconcile_once
      expect(writer.stats[:registry_size]).to eq(0)
    end
  end
end
