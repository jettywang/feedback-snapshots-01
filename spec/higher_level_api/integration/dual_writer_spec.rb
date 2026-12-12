require "spec_helper"
require "securerandom"

if ENV["BUNNY_PRIMARY_URL"] && ENV["BUNNY_SECONDARY_URL"]
  describe Bunny::DualWriter do
    let(:primary_url) { ENV["BUNNY_PRIMARY_URL"] }
    let(:secondary_url) { ENV["BUNNY_SECONDARY_URL"] }
    let(:queue_name) { "bunny.dualwriter.#{SecureRandom.hex(8)}" }

    def eventually(timeout = 30)
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
      until yield
        raise "condition not met within #{timeout}s" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline

        sleep 0.1
      end
    end

    after do
      [primary_url, secondary_url].each do |url|
        conn = Bunny.new(url)
        conn.start
        ch = conn.create_channel
        begin
          ch.queue_delete(queue_name)
        rescue StandardError
          nil
        end
        conn.close
      end
    end

    it "keeps a consumable copy of every confirmed message when retention evicts on one endpoint" do
      evictions = []
      writer = Bunny::DualWriter.new(
        primary: primary_url,
        secondary: secondary_url,
        queue: queue_name,
        secondary_arguments: { "x-max-length" => 20 },
        secondary_max_length: 20,
        reconcile_interval: 0.2,
        on_eviction: ->(endpoint, id) { evictions << [endpoint, id] }
      )
      writer.start

      60.times { |i| writer.publish("payload-#{i}", business_id: "evt-#{i}") }
      expect(writer.drain(15)).to be true

      eventually { writer.stats[:confirmed] == { primary: 60, secondary: 60 } }
      eventually { writer.stats[:evictions_detected] >= 40 }

      expect(evictions.map(&:first).uniq).to eq([:secondary])
      60.times do |i|
        expect(writer.present_on("evt-#{i}")).to include(:primary)
      end

      60.times do |i|
        message = writer.fetch("evt-#{i}")
        expect(message.payload).to eq("payload-#{i}")
        expect(writer.fetch("evt-#{i}")).to be_nil
      end

      writer.close
    end

    it "republishes confirmed messages that lost every copy once capacity frees up" do
      writer = Bunny::DualWriter.new(
        primary: primary_url,
        secondary: secondary_url,
        queue: queue_name,
        primary_arguments: { "x-max-length" => 40 },
        primary_max_length: 40,
        secondary_arguments: { "x-max-length" => 20 },
        secondary_max_length: 20,
        reconcile_interval: 0.2
      )
      writer.start

      50.times { |i| writer.publish("payload-#{i}", business_id: "evt-#{i}") }
      expect(writer.drain(15)).to be true
      eventually { writer.stats[:confirmed] == { primary: 50, secondary: 50 } }
      eventually { writer.stats[:evictions_detected] >= 40 }

      # both endpoints are at their retention limit, so repairs must wait
      expect(writer.stats[:republished]).to eq(0)

      consumer = Bunny.new(primary_url)
      consumer.start
      consumer.create_channel.queue(queue_name, durable: true, arguments: { "x-max-length" => 40 }).purge

      eventually do
        (0...50).all? { |i| writer.present_on("evt-#{i}") && !writer.present_on("evt-#{i}").empty? }
      end
      expect(writer.stats[:republished]).to be >= 30

      writer.close
      consumer.close
    end

    it "keeps publishing when the preferred endpoint roles are switched" do
      writer = Bunny::DualWriter.new(
        primary: primary_url,
        secondary: secondary_url,
        queue: queue_name,
        preferred_endpoint: :secondary,
        reconcile_interval: 0.2
      )
      writer.start

      10.times { |i| writer.publish("payload-#{i}", business_id: "evt-#{i}") }
      expect(writer.drain(15)).to be true
      eventually { writer.stats[:confirmed] == { primary: 10, secondary: 10 } }

      writer.preferred_endpoint = :primary
      10.times { |i| writer.publish("payload-#{i + 10}", business_id: "evt-#{i + 10}") }
      expect(writer.drain(15)).to be true
      eventually { writer.stats[:confirmed] == { primary: 20, secondary: 20 } }

      writer.close
    end
  end
end
