# frozen_string_literal: true

# Self-contained tests for the T40 queue-generation cutover support.
# Unlike test/helper.rb this does not load the full Rails/bundler test bundle;
# it only needs the locked runtime gems (sidekiq + redis-client + minitest).
#
# Run:
#   bash .feedback/ruby-env.sh test/queue_generation_test.rb

ENV["QG_NO_AUTORUN"] = "1"

require "minitest/autorun"
require "json"
require_relative "../lib/sidekiq/cutover"
require_relative "../lib/sidekiq/fair_fetch"
require "sidekiq/capsule"
require_relative "../examples/cutover/queue_generation_verify"

class QueueGenerationFairFetchTest < Minitest::Test
  def weighted_capsule
    config = Sidekiq::Config.new
    config.capsule("mixed") do |cap|
      cap.queues = %w[heavy,4 light,1]
    end
    config.capsule("mixed").tap { |cap| cap.concurrency = 2 }
  end

  def test_weighted_round_robin_gives_light_a_bounded_front_turn
    fetch = Sidekiq::FairFetch.new(weighted_capsule)

    fronts = 10.times.map { fetch.queues_cmd.first }

    # Capsule#queues= expands weights into slots [heavy x4, light x1]; the
    # shared cursor rotates the front through those slots in order.
    assert_equal(
      %w[queue:heavy queue:heavy queue:heavy queue:heavy queue:light] * 2,
      fronts
    )
    assert_equal 10, fetch.rotation_cursor
  end

  def test_light_front_placed_first_when_its_slot_comes_up
    fetch = Sidekiq::FairFetch.new(weighted_capsule)
    4.times { fetch.queues_cmd } # advance past the four heavy slots

    cmd = fetch.queues_cmd
    assert_equal ["queue:light", "queue:heavy"], cmd
  end

  def test_strict_capsule_keeps_exact_order_and_does_not_rotate
    config = Sidekiq::Config.new
    cap = config.capsule("strict") { |c| c.queues = %w[heavy light] }
    fetch = Sidekiq::FairFetch.new(cap)

    assert_equal ["queue:heavy", "queue:light"], fetch.queues_cmd
    assert_equal ["queue:heavy", "queue:light"], fetch.queues_cmd
    assert_equal 0, fetch.rotation_cursor
  end

  def test_reset_rotation
    fetch = Sidekiq::FairFetch.new(weighted_capsule)
    3.times { fetch.queues_cmd }
    assert_equal 3, fetch.rotation_cursor
    fetch.reset_rotation!
    assert_equal 0, fetch.rotation_cursor
    assert_equal "queue:heavy", fetch.queues_cmd.first
  end

  def test_default_basic_fetch_unchanged_contract
    config = Sidekiq::Config.new
    cap = config.default_capsule { |c| c.queues = %w[basic bar] }
    fetch = Sidekiq::BasicFetch.new(cap)
    assert_equal ["queue:basic", "queue:bar"], fetch.queues_cmd
  end
end

class QueueGenerationTopologyTest < Minitest::Test
  def test_isolated_topology_creates_independent_capsules
    config = Sidekiq::Config.new
    Sidekiq::Cutover::Topology.configure_isolated(
      config,
      heavy_queues: %w[heavy], light_queues: %w[light],
      heavy_concurrency: 7, light_concurrency: 3
    )

    assert_equal %w[heavy light], config.capsules.keys
    heavy = config.capsules["heavy"]
    light = config.capsules["light"]

    assert_equal 7, heavy.concurrency
    assert_equal ["heavy"], heavy.queues
    assert_equal :strict, heavy.mode
    assert_equal 3, light.concurrency
    assert_equal ["light"], light.queues
    assert_equal :strict, light.mode

    assert_instance_of Sidekiq::BasicFetch, heavy.fetcher
    assert_instance_of Sidekiq::BasicFetch, light.fetcher
    assert_equal ["queue:heavy"], heavy.fetcher.queues_cmd
    assert_equal ["queue:light"], light.fetcher.queues_cmd

    # Each capsule owns its connection pool (no socket is opened lazily).
    refute_equal heavy.redis_pool.object_id, light.redis_pool.object_id
    assert_equal 7, heavy.redis_pool.size
    assert_equal 3, light.redis_pool.size
  end

  def test_strict_shared_topology_reproduces_naive_ordering
    config = Sidekiq::Config.new
    Sidekiq::Cutover::Topology.configure_strict_shared(
      config, queues: %w[heavy light], concurrency: 10
    )

    cap = config.capsules["default"]
    assert_equal 10, cap.concurrency
    assert_equal %w[heavy light], cap.queues
    assert_equal :strict, cap.mode
    assert_equal ["queue:heavy", "queue:light"], cap.fetcher.queues_cmd
  end

  def test_isolated_specs_are_plain_data
    specs = Sidekiq::Cutover::Topology.isolated_specs(
      heavy_queues: ["heavy"], light_queues: ["light"],
      heavy_concurrency: 8, light_concurrency: 6
    )
    assert_equal [
      {name: "heavy", queues: ["heavy"], concurrency: 8},
      {name: "light", queues: ["light"], concurrency: 6}
    ], specs
  end
end

class QueueGenerationRegistryTest < Minitest::Test
  def generation(name, role)
    Sidekiq::Cutover::Generation.new(
      name: name, url: "redis://127.0.0.1:0/0", queues: %w[heavy light], role: role
    )
  end

  def test_registry_starts_on_first_generation_and_switches
    registry = Sidekiq::Cutover::Registry.new
    old = registry.register(generation("old", "old"))
    registry.register(generation("new", "new"))

    assert_equal "old", registry.active_name
    assert_same old, registry.active
    assert_equal %w[old new], registry.names

    switched = registry.switch!("new")
    assert_equal "new", registry.active_name
    assert_equal "new", switched.name
    assert registry.active.new?
    assert registry.fetch("old").old?

    assert_raises(ArgumentError) { registry.fetch("missing") }
    assert_raises(ArgumentError) { registry.switch!("missing") }
  end
end

class StubRedis
  def initialize(get_responses = [])
    @store = {}
    @get_responses = get_responses.dup
    @calls = []
  end

  attr_reader :calls

  def call(command, *args)
    @calls << [command, *args]
    case command
    when "SET"
      @store[args[0]] = args[1]
      "OK"
    when "GET"
      return @get_responses.shift unless @get_responses.empty?

      @store[args[0]]
    end
  end
end

class QueueEpochTest < Minitest::Test
  def test_announce_and_read
    redis = StubRedis.new
    epoch = Sidekiq::Cutover::Epoch.new(redis)

    payload = epoch.announce!(active: "new", switched_at_us: 42)
    assert_equal "new", payload["active"]
    assert_equal 42, payload["switched_at_us"]
    assert_includes payload.keys, "epoch"

    set_call = redis.calls.find { |call| call.first == "SET" }
    assert_equal Sidekiq::Cutover::EPOCH_KEY, set_call[1]
    assert_equal "new", JSON.parse(set_call[2])["active"]
    assert_equal "new", epoch.active_name
  end

  def test_wait_until_active_polls_until_published
    redis = StubRedis.new([
      nil,
      nil,
      JSON.generate("active" => "new", "switched_at_us" => 1)
    ])
    epoch = Sidekiq::Cutover::Epoch.new(redis)

    result = epoch.wait_until_active("new", timeout: 2, interval: 0.001)
    assert_equal "new", result["active"]
    assert_equal 3, redis.calls.count { |call| call.first == "GET" }
  end

  def test_wait_until_active_times_out
    redis = StubRedis.new([nil])
    epoch = Sidekiq::Cutover::Epoch.new(redis)
    assert_raises(RuntimeError) do
      epoch.wait_until_active("new", timeout: 0.05, interval: 0.001)
    end
  end
end

class QueueTimingTest < Minitest::Test
  def test_p99_nearest_rank_matches_acceptance_ranking
    assert_equal 0.0, Sidekiq::Cutover::Timing.p99_ms([])
    samples_us = (1..100).map { |index| index * 1000 } # 1ms .. 100ms
    assert_in_delta 99.0, Sidekiq::Cutover::Timing.p99_ms(samples_us), 0.001
  end

  def test_harness_statistics_helper_matches_module
    samples = [1_000, 2_000, 3_000]
    assert_equal Sidekiq::Cutover::Timing.p99_ms(samples), QG.percentile_ms(samples, 0.99)
  end

  def test_harness_loads_without_autorun_and_exposes_checks
    verify = QueueGenerationVerify
    verify.instance_variable_set(:@failures, [])
    verify.check("a passing check", true)
    verify.check("a failing check", false, "detail")
    assert_equal ["a failing check (detail)"], verify.instance_variable_get(:@failures)
  end
end
