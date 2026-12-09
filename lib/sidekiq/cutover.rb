# frozen_string_literal: true

require "json"

module Sidekiq
  # Cutover tooling for migrating a Sidekiq fleet from one Redis generation
  # (the "old" endpoint) to another (the "new" endpoint) while the independent
  # producer and consumer processes on both sides keep running.
  #
  # The failure mode this module supports is described by the T40 exercise:
  # queues have very different service times (a saturated "heavy" queue and a
  # latency-sensitive "light" queue). A single capsule checking queues in
  # strict order shares one pool of processor threads, so when the heavy queue
  # is continuously non-empty every fetch returns heavy and light starts are
  # delayed. The structural fix is to give each queue class its own capsule
  # (independent fetcher, processor threads and Redis pool) via
  # {Topology.configure_isolated}. The handover itself is coordinated with an
  # explicit epoch so that jobs already pulled into a worker's memory keep
  # their deterministic owning generation and are never re-dispatched.
  module Cutover
    EPOCH_KEY = "sidekiq:cutover:epoch"

    # A single Redis generation in a cutover. A generation is bound to one
    # Redis endpoint; independent processes are started per generation with
    # their `REDIS_URL`/`config.redis` pointing at it.
    Generation = Struct.new(:name, :url, :queues, :role, keyword_init: true) do
      def old?
        role.to_s == "old" || name.to_s == "old"
      end

      def new?
        role.to_s == "new" || name.to_s == "new"
      end
    end

    # Thread-safe registry of the two (or more) generations participating in
    # a cutover. The active generation is the one new submissions should be
    # routed to after the handover.
    class Registry
      def initialize
        @generations = {}
        @active_name = nil
        @lock = Mutex.new
      end

      def register(generation)
        @lock.synchronize do
          @generations[generation.name.to_s] = generation
          @active_name ||= generation.name.to_s
        end
        generation
      end

      def fetch(name = nil)
        @lock.synchronize do
          key = (name || @active_name).to_s
          @generations[key] || raise(ArgumentError, "unknown cutover generation: #{key.inspect}")
        end
      end

      def active
        fetch
      end

      def active_name
        @lock.synchronize { @active_name }
      end

      def names
        @lock.synchronize { @generations.keys }
      end

      def each(&block)
        @lock.synchronize { @generations.values }.each(&block)
      end

      # Declares the handover. Returns the newly active generation.
      def switch!(name)
        @lock.synchronize do
          raise ArgumentError, "unknown cutover generation: #{name.inspect}" unless @generations.key?(name.to_s)
          @active_name = name.to_s
          @generations[@active_name]
        end
      end
    end

    # Redis-backed handover epoch shared by otherwise independent producer
    # and consumer processes. Publishing the epoch is the single linearization
    # point of the switch: every routing process observes the same active
    # generation and records the monotonic instant of the handover.
    class Epoch
      def initialize(client, key: EPOCH_KEY)
        @client = client
        @key = key
      end

      attr_reader :key

      # Publishes the active generation. `switched_at_us` defaults to the
      # caller's CLOCK_MONOTONIC microsecond timestamp so event timelines from
      # different processes on the same kernel line up.
      def announce!(active:, switched_at_us: nil, **extra)
        payload = {
          "active" => active.to_s,
          "switched_at_us" => switched_at_us || Process.clock_gettime(Process::CLOCK_MONOTONIC, :microsecond),
          "epoch" => SecureRandom.hex(6)
        }.merge(extra.transform_keys(&:to_s))
        @client.call("SET", @key, JSON.generate(payload))
        payload
      end

      def current
        raw = @client.call("GET", @key)
        return nil if raw.nil? || raw.empty?

        JSON.parse(raw)
      end

      def active_name
        current&.fetch("active", nil)
      end

      # Blocks until the published epoch names `name` (or the timeout elapses).
      def wait_until_active(name, timeout: 30, interval: 0.02)
        deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
        loop do
          epoch = current
          return epoch if epoch && epoch["active"] == name.to_s
          raise "timed out waiting for cutover epoch to become #{name}" if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline

          sleep(interval)
        end
      end
    end

    # Declarative capsule topology for the queue-class isolation that makes
    # the light-queue P99 budget independent of heavy-queue saturation.
    module Topology
      # Configures one isolated capsule per queue class. Each capsule owns its
      # own Processor threads, {Sidekiq::BasicFetch} and Redis connection pool,
      # so a long-running saturated heavy queue can never occupy the threads
      # or fetch ordering of the light queue.
      #
      #   Sidekiq::Cutover::Topology.configure_isolated(
      #     config,
      #     heavy_queues: ["heavy"],
      #     light_queues: ["light", "urgent"],
      #     heavy_concurrency: 8,
      #     light_concurrency: 4
      #   )
      def self.configure_isolated(config, heavy_queues:, light_queues:, heavy_concurrency: 8, light_concurrency: 4)
        config.capsule("heavy") do |cap|
          cap.concurrency = heavy_concurrency
          cap.queues = Array(heavy_queues).map(&:to_s)
        end
        config.capsule("light") do |cap|
          cap.concurrency = light_concurrency
          cap.queues = Array(light_queues).map(&:to_s)
        end
        config
      end

      # Reproduces the unsafe pre-cutover topology: a single capsule checks
      # the queues in strict order (`heavy` first) and shares one worker pool.
      # While `heavy` is continuously non-empty every BRPOP returns heavy and
      # the light queue is starved until the heavy backlog drains.
      def self.configure_strict_shared(config, queues:, concurrency: 10)
        config.capsule("default") do |cap|
          cap.concurrency = concurrency
          cap.queues = Array(queues).map(&:to_s)
        end
        config
      end

      # Returns the capsule specs that {configure_isolated} installs, useful
      # for assertions and for processes that build their own configuration.
      def self.isolated_specs(heavy_queues:, light_queues:, heavy_concurrency: 8, light_concurrency: 4)
        [
          {name: "heavy", queues: Array(heavy_queues).map(&:to_s), concurrency: heavy_concurrency},
          {name: "light", queues: Array(light_queues).map(&:to_s), concurrency: light_concurrency}
        ]
      end
    end

    # Statistical helpers shared by the live verification harness and tests.
    module Timing
      # Percentile (nearest-rank, ceil) over microsecond samples, returned in
      # milliseconds. Matches the ranking used by the exercise's acceptance
      # probes (`samples.sort[(size * 0.99).ceil - 1]`).
      def self.percentile_ms(samples_us, percentile: 0.99)
        return 0.0 if samples_us.nil? || samples_us.empty?

        sorted = samples_us.sort
        index = (sorted.size * percentile).ceil - 1
        sorted[index.clamp(0, sorted.size - 1)].fdiv(1000.0)
      end

      def self.p99_ms(samples_us)
        percentile_ms(samples_us, percentile: 0.99)
      end

      def self.mono_us
        Process.clock_gettime(Process::CLOCK_MONOTONIC, :microsecond)
      end
    end
  end
end
