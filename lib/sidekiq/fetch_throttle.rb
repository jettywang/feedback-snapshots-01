# frozen_string_literal: true

module Sidekiq
  # A per-capsule token bucket which converges fetch retries while Redis
  # is unhealthy. Without it, every processor thread in the capsule retries
  # independently (one Redis connection attempt per thread per second), so
  # a capsule with high concurrency can storm a flapping Redis and burn CPU
  # process-wide, starving the other, healthy capsules in the process.
  #
  # The bucket allows +rate+ fetch retries per second, shared by all
  # processor threads of one capsule. Each capsule has its own bucket so a
  # throttled capsule never slows down a healthy one. Because the bucket
  # refills continuously, the capsule re-fetches within ~1/rate seconds of
  # Redis recovering, no matter how long the outage lasted.
  #
  # The rate defaults to 4 retries/second. With the default
  # `reconnect_attempts: 1` each retry can open at most two TCP
  # connections, so a throttled capsule initiates at most 8 new Redis
  # connections per second and resumes within ~250ms of recovery.
  # The rate can be tuned per process:
  #
  #   Sidekiq.configure_server do |config|
  #     config[:fetch_retry_rate] = 8
  #   end
  class FetchThrottle
    DEFAULT_RATE = 4.0

    # Upper bound for one sleep slice so a throttled thread still notices
    # process shutdown quickly.
    SLICE = 0.1

    def initialize(rate = DEFAULT_RATE)
      @rate = rate.to_f
      raise ArgumentError, "fetch retry rate must be positive" unless @rate > 0
      # No burst: a full bucket holds a single token so one transient
      # blip retries immediately, but a real outage is paced from the
      # first second. Recovery latency is bounded by the refill rate,
      # not the capacity, so a burst allowance would only add to the
      # connection storm at fault onset.
      @capacity = 1.0
      @tokens = 1.0
      @refilled_at = now
      @lock = Mutex.new
    end

    # Blocks until this capsule may attempt another fetch. Returns early if
    # +stopping+ is given and returns true. Costs nothing when the capsule
    # is healthy and the bucket is full.
    def throttle(stopping = nil)
      loop do
        return if stopping&.call
        delay = @lock.synchronize do
          refill
          if @tokens >= 1.0
            @tokens -= 1.0
            return
          end
          (1.0 - @tokens) / @rate
        end
        sleep([delay, SLICE].min)
      end
    end

    private

    def refill
      t = now
      @tokens = [@tokens + (t - @refilled_at) * @rate, @capacity].min
      @refilled_at = t
    end

    def now
      ::Process.clock_gettime(::Process::CLOCK_MONOTONIC)
    end
  end
end
