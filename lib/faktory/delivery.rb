# frozen_string_literal: true

require "monitor"
require "securerandom"
require "uri"

module Faktory
  # Raised when the bounded pending-confirmation ledger cannot admit a new
  # business submission before the caller's wait elapses.
  class PendingLimitError < BaseError; end

  # A single business submission's delivery identity and confirmation state.
  #
  # The +key+ is the stable business identity supplied by the report layer
  # (for example the external report number plus the piece number).  Every
  # retry or late re-report of the same business submission resolves to the
  # same receipt and therefore to the same Faktory queue number (+jid+).
  # A genuinely independent submission (a different key, even with identical
  # arguments) gets its own receipt and its own delivery.
  class DeliveryReceipt
    PENDING = "pending"
    CONFIRMED = "confirmed"
    FAILED = "failed"

    attr_reader :key, :jid, :endpoint, :generation, :state
    attr_reader :created_at, :updated_at, :attempts, :error
    attr_writer :endpoint, :generation

    def initialize(key:, jid:, endpoint:, generation:)
      @key = key.to_s
      @jid = jid
      @endpoint = endpoint
      @generation = generation
      @state = PENDING
      @error = nil
      @attempts = 0
      now = monotonic_now
      @created_at = now
      @updated_at = now
    end

    def pending?
      @state == PENDING
    end

    def confirmed?
      @state == CONFIRMED
    end

    def failed?
      @state == FAILED
    end

    def mark_attempt!
      @attempts += 1
      touch
    end

    def confirm!
      @state = CONFIRMED
      @error = nil
      touch
    end

    def fail!(error)
      @state = FAILED
      @error = error.to_s[0, 500]
      touch
    end

    # A failed identity may be retried with the same stable queue number.
    def reopen!
      @state = PENDING
      @error = nil
      touch
    end

    def to_h
      {
        key: @key,
        jid: @jid,
        endpoint: @endpoint,
        generation: @generation,
        state: @state,
        attempts: @attempts,
        error: @error,
        created_at: @created_at,
        updated_at: @updated_at
      }
    end

    private

    def touch
      @updated_at = monotonic_now
    end

    def monotonic_now
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end
  end

  # Thread-safe, bounded ledger of business delivery identities.
  #
  # The ledger is the atomic boundary between the business submission and the
  # individual socket send: the client's PUSH granularity, the broker's actual
  # holding and the connection's uncertain result are not the same boundary.
  # Keeping the business key -> queue number mapping here means a delayed
  # acknowledgement or a broker cutover cannot turn one submission into two
  # queue numbers.
  #
  # At most +capacity+ (default 256) confirmations may be outstanding and the
  # retained identity map is LRU-bounded by the same value so a long-running
  # process cannot grow without limit.
  class DeliveryLedger
    DEFAULT_CAPACITY = 256

    attr_reader :capacity

    def initialize(capacity: DEFAULT_CAPACITY)
      unless capacity.is_a?(Integer) && capacity.positive?
        raise ArgumentError, "capacity must be a positive integer"
      end

      @capacity = capacity
      @monitor = Monitor.new
      @condition = @monitor.new_cond
      @entries = {}
      @pending = 0
      @high_water_pending = 0
      @metrics = {
        admitted: 0,
        coalesced: 0,
        retried: 0,
        confirmed: 0,
        failed: 0,
        evicted: 0,
        limit_waits: 0
      }
    end

    # Returns +[receipt, action]+ where action is one of:
    #   :created    - a new identity was registered (caller must push)
    #   :coalesced - an existing identity is already known (caller must not push)
    #   :retried   - a previously failed identity is reopened (caller pushes again)
    def admit(key, jid:, endpoint:, generation:, wait_timeout: 0)
      key = key.to_s
      @monitor.synchronize do
        existing = @entries[key]
        if existing
          touch_lru(key)
          if existing.failed?
            existing.reopen!
            existing.mark_attempt!
            @pending += 1
            @metrics[:retried] += 1
            update_high_water
            return [existing, :retried]
          end
          @metrics[:coalesced] += 1
          return [existing, :coalesced]
        end

        deadline = wait_timeout && wait_timeout > 0 ? monotonic_now + wait_timeout : nil
        loop do
          evict_terminal_lru_locked if @entries.size >= @capacity
          if @pending < @capacity
            receipt = DeliveryReceipt.new(key: key, jid: jid, endpoint: endpoint, generation: generation)
            receipt.mark_attempt!
            @entries[key] = receipt
            @pending += 1
            @metrics[:admitted] += 1
            update_high_water
            return [receipt, :created]
          end

          @metrics[:limit_waits] += 1
          remaining = deadline ? deadline - monotonic_now : 0
          if deadline.nil? || remaining <= 0
            raise PendingLimitError, "pending confirmation limit (#{@capacity}) reached for delivery ledger"
          end
          @condition.wait(remaining)
        end
      end
    end

    def confirm(key)
      @monitor.synchronize do
        receipt = @entries[key.to_s]
        return nil unless receipt
        if receipt.pending?
          receipt.confirm!
          @pending -= 1
          @metrics[:confirmed] += 1
          @condition.broadcast
        end
        receipt
      end
    end

    def fail(key, error)
      @monitor.synchronize do
        receipt = @entries[key.to_s]
        return nil unless receipt
        if receipt.pending?
          receipt.fail!(error)
          @pending -= 1
          @metrics[:failed] += 1
          @condition.broadcast
        end
        receipt
      end
    end

    def fetch(key)
      @monitor.synchronize do
        receipt = @entries[key.to_s]
        touch_lru(key.to_s) if receipt
        receipt
      end
    end

    # Block until the receipt reaches a terminal state or +timeout+ seconds elapse.
    def wait_settled(receipt, timeout = nil)
      @monitor.synchronize do
        deadline = timeout ? monotonic_now + timeout : nil
        while receipt.pending?
          remaining = deadline ? deadline - monotonic_now : nil
          if deadline && remaining <= 0
            break
          end
          @condition.wait(remaining)
        end
        receipt
      end
    end

    def pending_count
      @monitor.synchronize { @pending }
    end

    def size
      @monitor.synchronize { @entries.size }
    end

    def high_water_pending
      @monitor.synchronize { @high_water_pending }
    end

    def metrics
      @monitor.synchronize { @metrics.dup }
    end

    # Immutable snapshot for records and the acceptance UI.
    def snapshot
      @monitor.synchronize do
        {
          capacity: @capacity,
          pending: @pending,
          size: @entries.size,
          high_water_pending: @high_water_pending,
          metrics: @metrics.dup,
          receipts: @entries.values.map(&:to_h)
        }
      end
    end

    def reset!
      @monitor.synchronize do
        @entries.clear
        @pending = 0
        @high_water_pending = 0
        @metrics.each_key { |name| @metrics[name] = 0 }
      end
    end

    private

    def monotonic_now
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end

    def update_high_water
      @high_water_pending = @pending if @pending > @high_water_pending
    end

    # Ruby hashes preserve insertion order; move the touched key to the end so
    # the front of the map is the least-recently-used identity.
    def touch_lru(key)
      receipt = @entries.delete(key)
      @entries[key] = receipt if receipt
    end

    # Evict the oldest terminal (confirmed/failed) identity.  Pending
    # identities are never evicted because a late retry for them must still
    # be coalesced.
    def evict_terminal_lru_locked
      key, receipt = @entries.first
      if receipt && !receipt.pending?
        @entries.delete(key)
        @metrics[:evicted] += 1
      else
        # The oldest entry is still pending; scan for the oldest terminal one.
        terminal = @entries.find { |_k, r| !r.pending? }
        if terminal
          @entries.delete(terminal.first)
          @metrics[:evicted] += 1
        end
      end
    end
  end

  # Coordinates business-idempotent enqueue through a Faktory connection pool.
  #
  #   delivery = Faktory::IdempotentDelivery.new
  #   receipt = delivery.submit("REPORT-42#piece-3",
  #                             {"jobtype" => "ReportPieceJob", "args" => [..]})
  #   receipt.jid          # stable queue number for this business submission
  #   receipt.confirmed?   # true once the broker acknowledged PUSH
  #
  # The same +key+ submitted again while pending or after confirmation returns
  # the original receipt without sending another PUSH.  A different +key+ (for
  # example a second, genuinely generated report with identical content) always
  # performs its own delivery and receipt.
  class IdempotentDelivery
    attr_reader :ledger, :name, :generation

    def initialize(pool: nil, ledger: nil, capacity: DeliveryLedger::DEFAULT_CAPACITY,
                   broker_url: nil, wait_timeout: 5.0, name: "default")
      @name = name
      @ledger = ledger || DeliveryLedger.new(capacity: capacity)
      @pool = pool
      @broker_url = broker_url
      @wait_timeout = wait_timeout
      @pool_mutex = Mutex.new
      @generation = 0
      @switch_history = []
      if @pool.nil? && broker_url
        @pool = Faktory::Connection.create(url: broker_url)
      end
    end

    def endpoint
      if @broker_url
        uri = URI.parse(@broker_url)
        "#{uri.host}:#{uri.port || 7419}"
      else
        "faktory-pool"
      end
    rescue URI::InvalidURIError
      @broker_url.to_s
    end

    # Atomically point this coordinator at another broker (the cutover target).
    # Existing receipts keep the endpoint/generation of the broker they were
    # sent to, so a late acknowledgement can only settle its own submission.
    def switch_broker(url, **client_options)
      new_pool = Faktory::Connection.create(url: url, **client_options)
      old_pool, old_url = swap_pool(new_pool, url)
      @generation += 1
      @switch_history << { at: Time.now.utc.iso8601(3), url: url, generation: @generation }
      old_pool
    end
    alias switch_to switch_broker

    # Roll the active broker back to a previous URL.
    def rollback_broker(url, **client_options)
      switch_broker(url, **client_options)
    end

    def switch_history
      @pool_mutex.synchronize { @switch_history.dup }
    end

    def pool
      @pool_mutex.synchronize { @pool } || Faktory.server_pool
    end

    # Submit one business submission.  See class documentation for the
    # identity/coalescing contract.
    #
    # +pool+ and +endpoint+ may be overridden per call (used by the Job
    # integration which resolves the pool from the job options).
    def submit(key, job = nil, wait: @wait_timeout, pool: nil, endpoint: nil)
      job = normalize_job(job)
      jid = SecureRandom.hex(12)
      active_pool = pool || self.pool
      active_endpoint = endpoint || endpoint_tag(active_pool)
      receipt, action = @ledger.admit(key, jid: jid, endpoint: active_endpoint,
                                      generation: @generation, wait_timeout: wait)

      if action == :coalesced
        @ledger.wait_settled(receipt, wait) if receipt.pending?
        return receipt
      end

      # :created or :retried: make the payload carry the stable queue number
      # bound to this business key.
      job["jid"] = receipt.jid
      job["queue"] ||= "default"

      push_job(receipt, job, active_pool)
      receipt
    end

    # Convenience for callers that already have a job hash and a key embedded
    # in the payload's +custom+ hash.
    def submit_job(job, key: nil, **options)
      key ||= job.dig("custom", "idempotency_key") || job["idempotency_key"]
      raise ArgumentError, "an idempotency key is required" unless key
      job = job.dup
      job.delete("idempotency_key")
      submit(key, job, **options)
    end

    def pending_count
      @ledger.pending_count
    end

    def high_water_pending
      @ledger.high_water_pending
    end

    def metrics
      @ledger.metrics
    end

    def snapshot
      @ledger.snapshot
    end

    # Close any pool owned exclusively by this coordinator.
    def close
      owned = @pool_mutex.synchronize { @pool }
      if owned && owned.respond_to?(:shutdown)
        owned.shutdown
      end
    rescue StandardError
      nil
    end

    private

    def swap_pool(new_pool, url)
      @pool_mutex.synchronize do
        old_pool = @pool
        old_url = @broker_url
        @pool = new_pool
        @broker_url = url
        [old_pool, old_url]
      end
    end

    def endpoint_tag(active_pool)
      @broker_url ? endpoint : (active_pool == @pool ? "faktory-pool" : "caller-pool")
    end

    def normalize_job(job)
      if job.nil?
        raise ArgumentError, "a Faktory job hash is required"
      end
      job.transform_keys { |k| k.to_s }.dup
    end

    def push_job(receipt, job, active_pool)
      result = nil
      begin
        result = active_pool.with { |client| client.push(job) }
      rescue StandardError => ex
        @ledger.fail(receipt.key, ex)
        raise
      end

      if result.is_a?(Symbol)
        # Server-side rejection such as :NOTUNIQUE.  The broker gave no
        # delivery receipt for this identity.
        @ledger.fail(receipt.key, "broker rejected push: #{result.inspect}")
      else
        @ledger.confirm(receipt.key)
      end
      result
    end
  end

  # Process-wide default coordinator used by the +idempotency_key+ Job option.
  module Delivery
    class << self
      def coordinator
        @coordinator ||= IdempotentDelivery.new(name: :global)
      end

      def ledger
        coordinator.ledger
      end

      def reset!(coordinator = nil)
        old = @coordinator
        @coordinator = coordinator
        old&.close if old && old != coordinator
        @coordinator
      end

      def configure(capacity: DeliveryLedger::DEFAULT_CAPACITY, pool: nil, broker_url: nil)
        @coordinator = IdempotentDelivery.new(pool: pool, capacity: capacity, broker_url: broker_url)
      end
    end
  end
end
