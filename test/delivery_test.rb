# frozen_string_literal: true

begin
  require "helper"
rescue LoadError
  require "minitest/autorun"
  require "faktory"
  require "faktory/testing"
end

class DeliveryTest < Minitest::Test
  FakeClient = Struct.new(:calls, :gate) do
    def push(job)
      calls << job
      if gate
        gate.pop
      else
        sleep 0.005
      end
      job["jid"]
    end
  end

  FakePool = Struct.new(:client) do
    def with
      yield client
    end
  end

  def setup
    Faktory::Queues.clear_all if defined?(Faktory::Queues)
    @ledger = Faktory::DeliveryLedger.new(capacity: 8)
    @client = FakeClient.new([], nil)
    @pool = FakePool.new(@client)
    @delivery = Faktory::IdempotentDelivery.new(pool: @pool, ledger: @ledger)
  end

  def job(args = ["x"])
    {"jobtype" => "ReportPieceJob", "args" => args, "queue" => "report-pieces"}
  end

  def test_new_business_key_creates_one_delivery
    receipt = @delivery.submit("REPORT-1#piece-1", job)

    assert_equal "REPORT-1#piece-1", receipt.key
    assert_equal 24, receipt.jid.size
    assert_equal 1, @client.calls.size
    assert_equal receipt.jid, @client.calls.first["jid"]
    assert receipt.confirmed?
    assert_equal 0, @ledger.pending_count
    assert_equal 1, @ledger.metrics[:confirmed]
  end

  def test_confirmation_is_recorded_by_coordinator
    receipt = @delivery.submit("K1", job)
    assert receipt.confirmed?
    assert_equal 0, @ledger.pending_count
    assert_equal({ admitted: 1, coalesced: 0, retried: 0, confirmed: 1, failed: 0, evicted: 0, limit_waits: 0 },
                 @ledger.metrics.slice(:admitted, :coalesced, :retried, :confirmed, :failed, :evicted, :limit_waits))
  end

  def test_same_business_submission_coalesces_to_one_delivery
    first = @delivery.submit("EXT-7#3", job([1, 2]))
    second = @delivery.submit("EXT-7#3", job([1, 2]))
    third = @delivery.submit("EXT-7#3", job([1, 2]))

    assert_equal first.jid, second.jid
    assert_equal first.jid, third.jid
    assert_equal 1, @client.calls.size, "same key must push exactly once"
    assert_equal 2, @ledger.metrics[:coalesced]
    assert_equal 1, @ledger.size
  end

  def test_identical_content_under_distinct_keys_is_independent
    receipts = 10.times.map { |i| @delivery.submit("REPORT-#{i}#1", job(%w[same content])) }

    assert_equal 10, @client.calls.size
    assert_equal 10, receipts.map(&:jid).uniq.size
    receipts.each { |r| assert r.confirmed? }
  end

  def test_concurrent_reports_with_same_key_push_once
    require "thread"
    gate = Queue.new
    client = FakeClient.new([], gate)
    delivery = Faktory::IdempotentDelivery.new(pool: FakePool.new(client),
                                                ledger: Faktory::DeliveryLedger.new(capacity: 64),
                                                wait_timeout: 10)
    results = Queue.new
    threads = 20.times.map do
      Thread.new { results << delivery.submit("CONCURRENT-KEY", job) }
    end

    wait_until(timeout: 2) { client.calls.size == 1 }
    gate << :release
    threads.each(&:join)

    all = 20.times.map { results.pop }
    assert_equal 1, client.calls.size
    assert_equal 20, all.size
    assert_equal 1, all.map(&:jid).uniq.size
    assert_equal 19, delivery.metrics[:coalesced]
    assert all.all?(&:confirmed?)
  end

  def test_failed_push_allows_retry_with_same_queue_number
    failing = Class.new do
      def initialize; @calls = 0; end
      attr_reader :calls
      def push(_job)
        @calls += 1
        raise Errno::ECONNRESET, "late answer / broker switch" if @calls == 1
        "jid-ok"
      end
    end.new
    delivery = Faktory::IdempotentDelivery.new(pool: FakePool.new(failing),
                                               ledger: Faktory::DeliveryLedger.new(capacity: 8))

    assert_raises(Errno::ECONNRESET) { delivery.submit("FLAKY", job) }
    receipt = delivery.ledger.fetch("FLAKY")
    assert receipt.failed?

    retried = delivery.submit("FLAKY", job)
    assert_equal receipt.jid, retried.jid
    assert retried.confirmed?
    assert_equal 2, failing.calls
    assert_equal 1, delivery.metrics[:retried]
  end

  def test_broker_switch_tags_receipts_with_generation_and_endpoint
    delivery = Faktory::IdempotentDelivery.new(pool: @pool, ledger: @ledger,
                                               broker_url: "tcp://old-broker:7419")
    old_receipt = delivery.submit("BEFORE-SWITCH", job)
    assert_equal "old-broker:7419", old_receipt.endpoint
    assert_equal 0, old_receipt.generation

    delivery.switch_broker("tcp://new-broker:7419")
    assert_equal 1, delivery.generation
    assert_equal "new-broker:7419", delivery.endpoint
    assert_equal ["tcp://new-broker:7419"], delivery.switch_history.map { |h| h[:url] }

    new_receipt = delivery.submit("AFTER-SWITCH", job,
                                  pool: @pool, endpoint: "new-broker:7419")
    assert_equal "new-broker:7419", new_receipt.endpoint
    assert_equal 1, new_receipt.generation
    assert_equal old_receipt.jid, @ledger.fetch("BEFORE-SWITCH").jid
  end

  def test_pending_cap_is_bounded_and_waiters_admit_after_confirmation
    require "thread"
    ledger = Faktory::DeliveryLedger.new(capacity: 4)
    receipts = Queue.new
    threads = 8.times.map do |i|
      Thread.new do
        receipt, = ledger.admit("K#{i}", jid: "j#{i}", endpoint: "e", generation: 0, wait_timeout: 5)
        receipts << receipt
      end
    end

    wait_until { ledger.pending_count == 4 }
    assert_equal 4, ledger.high_water_pending
    assert_operator ledger.pending_count, :<=, 4

    pending_keys = ledger.snapshot[:receipts].select { |r| r[:state] == "pending" }.map { |r| r[:key] }
    pending_keys.each { |key| ledger.confirm(key) }
    threads.each(&:join)

    all = 8.times.map { receipts.pop }
    assert_equal 8, all.map(&:key).uniq.size
    assert_equal 8, all.map(&:jid).uniq.size
    all.each { |receipt| ledger.confirm(receipt.key) }
    assert_equal 0, ledger.pending_count
    assert_operator ledger.high_water_pending, :<=, 4
  end

  def test_admit_beyond_cap_without_wait_raises_limit
    ledger = Faktory::DeliveryLedger.new(capacity: 2)
    ledger.admit("A", jid: "a", endpoint: "e", generation: 0)
    ledger.admit("B", jid: "b", endpoint: "e", generation: 0)
    assert_raises(Faktory::PendingLimitError) do
      ledger.admit("C", jid: "c", endpoint: "e", generation: 0, wait_timeout: 0)
    end
    ledger.confirm("A")
    receipt, action = ledger.admit("C", jid: "c", endpoint: "e", generation: 0, wait_timeout: 1)
    assert_equal :created, action
    assert_equal "C", receipt.key
  end

  def test_lru_evicts_oldest_terminal_identity
    ledger = Faktory::DeliveryLedger.new(capacity: 3)
    ledger.admit("A", jid: "a", endpoint: "e", generation: 0)
    ledger.confirm("A")
    ledger.admit("B", jid: "b", endpoint: "e", generation: 0)
    ledger.confirm("B")
    ledger.admit("C", jid: "c", endpoint: "e", generation: 0)
    ledger.confirm("C")
    # Map is full of terminal entries; inserting D evicts LRU A.
    ledger.admit("D", jid: "d", endpoint: "e", generation: 0)
    assert_nil ledger.fetch("A")
    assert ledger.fetch("D")
    assert_equal 1, ledger.metrics[:evicted]
  end

  def test_job_idempotency_key_option_coalesces_through_testing_fake
    job_class = Class.new do
      include Faktory::Job
      def perform(*_args); end
    end
    Object.const_set(:DeliveryIdemJob, job_class) unless defined?(DeliveryIdemJob)

    Faktory::Testing.fake! do
      Faktory::Delivery.reset!(Faktory::IdempotentDelivery.new)
      Faktory::Queues.clear_all

      jid1 = DeliveryIdemJob.set(idempotency_key: "EXT-REPORT-100#piece-2").perform_async("payload")
      jid2 = DeliveryIdemJob.set(idempotency_key: "EXT-REPORT-100#piece-2").perform_async("payload")
      jid3 = DeliveryIdemJob.set(idempotency_key: "EXT-REPORT-101#piece-2").perform_async("payload")

      assert_equal jid1, jid2, "same external submission must report one queue number"
      refute_equal jid1, jid3, "a separate same-content report gets its own number"
      assert_equal 2, Faktory::Queues["default"].size
      keys = Faktory::Queues["default"].map { |j| j["jid"] }
      assert_equal [jid1, jid3], keys
    ensure
      Faktory::Delivery.reset!
    end
  end

  private

  def wait_until(timeout: 2)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    while Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
      return if yield
      sleep 0.01
    end
    flunk "condition not reached"
  end
end
