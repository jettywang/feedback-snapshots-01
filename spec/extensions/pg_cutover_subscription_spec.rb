# frozen_string_literal: true

require_relative "spec_helper"

describe "pg_cutover_subscription extension" do
  before do
    Sequel.extension :pg_cutover_subscription
    @db = Sequel.connect("mock://postgres")
    @db.extend_datasets { def quote_identifiers?; false end }
    @db.extension(:pg_cutover_subscription)
  end

  it "registers the Database helper methods" do
    @db.respond_to?(:create_cutover_tables).must_equal true
    @db.respond_to?(:insert_cutover_event).must_equal true
    @db.respond_to?(:notify_cutover_event).must_equal true
    @db.respond_to?(:publish_notification_event).must_equal true
    @db.respond_to?(:cutover_subscription).must_equal true
  end

  it "creates the event log and receipt tables with the cutover schema" do
    @db.create_cutover_tables
    sql = @db.sqls.map { |s| s.gsub(/\s+/, " ") }
    log_ddl = sql.find { |s| s.start_with?("CREATE TABLE IF NOT EXISTS state_events") }
    receipt_ddl = sql.find { |s| s.start_with?("CREATE TABLE IF NOT EXISTS notification_receipts") }

    log_ddl.must_include "seq bigint"
    log_ddl.must_include "PRIMARY KEY"
    log_ddl.must_include "event_key text NOT NULL UNIQUE"
    log_ddl.must_include "channel text NOT NULL"
    log_ddl.must_include "clock_timestamp()"

    receipt_ddl.must_include "subscriber_id text NOT NULL"
    receipt_ddl.must_include "source text NOT NULL"
    receipt_ddl.must_include "event_key text NOT NULL"
    receipt_ddl.must_include "PRIMARY KEY (subscriber_id, source, event_key)"
  end

  it "supports custom table names" do
    @db.create_cutover_tables(:log_table => :my_events, :receipt_table => :my_receipts)
    sql = @db.sqls.map { |s| s.gsub(/\s+/, " ") }
    sql.any? { |s| s.include?("CREATE TABLE IF NOT EXISTS my_events") }.must_equal true
    sql.any? { |s| s.include?("CREATE TABLE IF NOT EXISTS my_receipts") }.must_equal true
  end

  describe Sequel::Postgres::CutoverProtocol do
    it "encodes and decodes the versioned payload" do
      json = Sequel::Postgres::CutoverProtocol.encode(
        :source => "old", :seq => 42, :key => "evt-1", :channel => "state_events", :t0 => 12.5
      )
      data = Sequel::Postgres::CutoverProtocol.decode(json)
      data["v"].must_equal 1
      data["s"].must_equal "old"
      data["q"].must_equal 42
      data["k"].must_equal "evt-1"
      data["c"].must_equal "state_events"
      data["t0"].must_equal 12.5
    end

    it "merges extra fields without overriding protocol fields" do
      json = Sequel::Postgres::CutoverProtocol.encode(
        :source => :new, :seq => 1, :key => "k", :channel => "c",
        :extra => { "note" => "x", "k" => "must-not-override" }
      )
      data = Sequel::Postgres::CutoverProtocol.decode(json)
      data["note"].must_equal "x"
      data["k"].must_equal "k"
    end

    it "rejects malformed and unsupported payloads" do
      proc { Sequel::Postgres::CutoverProtocol.decode("not-json") }.must_raise ArgumentError
      proc { Sequel::Postgres::CutoverProtocol.decode('{"v":99}') }.must_raise ArgumentError
    end
  end

  describe Sequel::Postgres::CutoverEvent do
    it "exposes normalized attributes and parses payload data" do
      event = Sequel::Postgres::CutoverEvent.new(
        :source => "old", :seq => 3, :key => "k3", :channel => "state_events",
        :payload => Sequel::Postgres::CutoverProtocol.encode(
          :source => "old", :seq => 3, :key => "k3", :channel => "state_events", :t0 => 100.0
        ),
        :row => { :seq => 3, :event_key => "k3" }, :origin => :notify,
        :received_at => 100.05, :latency_ms => 50.0, :listener_pid => 1234
      )
      event.source.must_equal :old
      event.seq.must_equal 3
      event.origin.must_equal :notify
      event.latency_ms.must_equal 50.0
      event.listener_pid.must_equal 1234
      event.payload_data["t0"].must_equal 100.0
      event.to_h[:key].must_equal "k3"
    end
  end

  describe Sequel::Postgres::CutoverSubscription do
    it "requires at least one source" do
      proc { Sequel::Postgres::CutoverSubscription.new(:sources => {}) }.must_raise Sequel::Error
    end

    it "rejects unknown source specs" do
      proc {
        Sequel::Postgres::CutoverSubscription.new(:sources => { :old => 123 })
      }.must_raise Sequel::Error
    end

    it "tracks delivery order and dedupes via SourceState directly" do
      state = Sequel::Postgres::CutoverSubscription::SourceState.new(:old, @db, false)
      clock = lambda { 1000.0 }
      # Simulate the serialized delivery bookkeeping that #emit performs.
      deliver = lambda do |seq, key|
        state.synchronize do
          return :duplicate if state.delivered_seqs.include?(seq)
          state.delivered_seqs.add(seq)
          state.delivered_keys.add(key)
          event = Sequel::Postgres::CutoverEvent.new(
            :source => :old, :seq => seq, :key => key, :channel => "c",
            :payload => nil, :row => { :seq => seq, :event_key => key },
            :origin => :notify, :received_at => clock.call
          )
          state.order << key
          state.events << event
        end
        state.broadcast
        :new
      end
      deliver.call(1, "a").must_equal :new
      deliver.call(2, "b").must_equal :new
      deliver.call(1, "a").must_equal :duplicate
      state.order.must_equal ["a", "b"]
      state.events.size.must_equal 2
      event = state.wait_for_key("b", 1, clock)
      event.key.must_equal "b"
      state.wait_for_key("missing", 0.01, clock).must_be_nil
    end
  end
end
