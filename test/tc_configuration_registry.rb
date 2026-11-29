require_relative 'spec_helper'

# A clock the test advances by hand, so every admission, switch and completion
# timestamp is deterministic and independent of wall-clock scheduling.
class StepClock
  def initialize(start = 100)
    @now = start
  end

  attr_reader :now

  def advance(seconds)
    @now += seconds
  end
end

# Deterministic stand-in for the backend query pipeline. Each query is bound to
# the registry snapshot approved when it entered the queue, and it keeps the
# options captured at admission until explicitly drained - no background
# threads, no timing dependence.
class FakeQueryQueue
  Result = Struct.new(:request_id, :identity, :revision, :options, :admitted_at,
    :completed_at, :result, keyword_init: true)

  def initialize(registry)
    @registry = registry
    @entries = []
  end

  def submit(request_id, payload)
    binding = @registry.admit_request(request_id)
    @entries << {
      request_id: request_id,
      payload: payload,
      identity: binding.identity,
      revision: binding.revision,
      options: binding.options.dup,
      admitted_at: binding.admitted_at
    }
    binding
  end

  def pending_identities
    @entries.map { |entry| entry[:identity] }
  end

  def empty?
    @entries.empty?
  end

  # Complete the oldest query against the identity it started with, regardless
  # of switches that happened while it was waiting.
  def drain_next(result = :answered)
    entry = @entries.shift or raise 'no waiting query'
    binding = @registry.complete_request(entry[:request_id], result)
    raise 'late completion lost its identity' unless binding.identity == entry[:identity]

    Result.new(
      request_id: entry[:request_id],
      identity: binding.identity,
      revision: binding.revision,
      options: binding.options,
      admitted_at: entry[:admitted_at],
      completed_at: binding.completed_at,
      result: result
    )
  end
end

class ConfigurationRegistryDrillTest < Minitest::Test
  PARSER_OPTIONS = %i[parser pool timeout].freeze

  def build_registry(clock)
    options = { parser: 'resolver-v1', pool: %w[192.0.2.1], timeout: 5 }
    validator = lambda do |candidate|
      raise ArgumentError, 'unknown parser' unless %w[resolver-v1 resolver-v2].include?(candidate[:parser])
      raise ArgumentError, 'timeout must be positive' unless candidate[:timeout].is_a?(Integer) && candidate[:timeout] > 0
      raise ArgumentError, 'pool must be non-empty' unless candidate[:pool].is_a?(Array) && !candidate[:pool].empty?

      candidate
    end
    Dnsruby::ConfigurationRegistry.new(options, clock: clock, default_preparer: validator)
  end

  def test_drill_failed_then_successful_switch_with_waiting_and_late_queries
    clock = StepClock.new
    registry = build_registry(clock)
    queue = FakeQueryQueue.new(registry)

    # Two queries admitted under the initial approved configuration.
    queue.submit(:early_a, 'example-a.')
    queue.submit(:early_b, 'example-b.')
    clock.advance(10)

    # A failed switch must be fully prepared before it can take effect, and a
    # rejected candidate leaves the previous configuration in force.
    failure = assert_raises(Dnsruby::ConfigurationRegistry::RejectedConfiguration) do
      registry.replace({ parser: 'resolver-broken', pool: %w[192.0.2.9], timeout: 4 })
    end
    assert_match(/unknown parser/, failure.message)
    assert_equal('cfg-1', registry.current_identity)
    assert_equal(%w[cfg-1 cfg-1], queue.pending_identities)

    # Queries admitted after the failed switch still bind the old identity.
    queue.submit(:middle, 'example-c.')
    clock.advance(10)

    # A complete, valid candidate publishes atomically and becomes the identity
    # new requests bind to.
    switched = registry.replace({ parser: 'resolver-v2', pool: %w[192.0.2.2 192.0.2.3], timeout: 9 })
    assert_equal('cfg-2', switched.identity)
    assert_equal('cfg-2', registry.current_identity)

    queue.submit(:late_a, 'example-d.')
    queue.submit(:late_b, 'example-e.')
    clock.advance(10)

    assert_equal(%w[cfg-1 cfg-1 cfg-1 cfg-2 cfg-2], queue.pending_identities)
    assert_equal(%i[early_a early_b middle late_a late_b], registry.pending_requests.map(&:request_id))

    # Every return must match the options actually selected at admission.
    early_result = queue.drain_next(:ok)
    assert_equal(:early_a, early_result.request_id)
    assert_equal('cfg-1', early_result.identity)
    assert_equal('resolver-v1', early_result.options[:parser])
    assert_equal(5, early_result.options[:timeout])
    assert_equal(%w[192.0.2.1], early_result.options[:pool])
    assert_equal(registry.option_for(early_result.identity, :parser), early_result.options[:parser])

    late_result = queue.drain_next(:ok)
    assert_equal(:early_b, late_result.request_id)
    assert_equal('cfg-1', late_result.identity)
    assert_operator(late_result.completed_at, :>, late_result.admitted_at)

    middle_result = queue.drain_next(:timeout)
    assert_equal(:middle, middle_result.request_id)
    assert_equal('cfg-1', middle_result.identity)
    assert_equal(:timeout, registry.request_binding(:middle).result)

    new_result = queue.drain_next(:ok)
    assert_equal(:late_a, new_result.request_id)
    assert_equal('cfg-2', new_result.identity)
    assert_equal('resolver-v2', new_result.options[:parser])
    assert_equal(9, new_result.options[:timeout])
    assert_equal(%w[192.0.2.2 192.0.2.3], new_result.options[:pool])

    # The late-finishing request is recorded under its own identity even though
    # cfg-2 has been current the whole time it waited.
    final_result = queue.drain_next(:ok)
    assert_equal(:late_b, final_result.request_id)
    assert_equal('cfg-2', final_result.identity)
    assert(queue.empty?)

    # The ledger retains completed requests and the snapshots they selected.
    identities = registry.request_bindings.map(&:identity)
    assert_equal(%w[cfg-1 cfg-1 cfg-1 cfg-2 cfg-2], identities)
    assert_empty(registry.pending_requests)
    assert_equal(%w[cfg-1 cfg-2], registry.snapshots.map(&:identity))
    assert(registry.request_bindings.all?(&:completed?))
  end

  def test_snapshots_and_request_options_are_frozen_and_isolated
    registry = build_registry(StepClock.new)
    caller_options = { parser: 'resolver-v2', pool: %w[192.0.2.7], timeout: 7 }
    registry.replace(caller_options)

    caller_options[:parser] = 'resolver-broken'
    caller_options[:pool] << '198.51.100.1'

    snapshot = registry.snapshot_for('cfg-2')
    assert(snapshot.frozen?)
    assert(snapshot.options.frozen?)
    assert(snapshot.options[:pool].frozen?)
    assert_equal('resolver-v2', snapshot.options[:parser])
    assert_equal(%w[192.0.2.7], snapshot.options[:pool])
    assert_raises(FrozenError) { snapshot.options[:timeout] = 1 }

    binding = registry.admit_request(:frozen)
    assert(binding.options.frozen?)
    assert_raises(FrozenError) { binding.options[:parser] = 'resolver-v1' }
  end

  def test_prepare_does_not_publish_and_commit_is_atomic
    clock = StepClock.new
    registry = build_registry(clock)

    prepared = registry.prepare({ parser: 'resolver-v2', pool: %w[192.0.2.4], timeout: 8 })
    assert_equal('cfg-1', registry.current_identity, 'prepare must not change the live configuration')
    assert_equal(2, prepared.revision)
    refute_nil(registry.snapshot_for('cfg-1'))

    published = registry.commit(prepared)
    assert_equal('cfg-2', published.identity)
    assert_equal('cfg-2', registry.current_identity)

    stale = registry.prepare({ parser: 'resolver-v1', pool: %w[192.0.2.5], timeout: 3 })
    registry.replace({ parser: 'resolver-v2', pool: %w[192.0.2.6], timeout: 4 })
    assert_equal('cfg-3', registry.current_identity)
    assert_raises(Dnsruby::ConfigurationRegistry::RejectedConfiguration) do
      registry.commit(stale)
    end
    assert_equal('cfg-3', registry.current_identity, 'rejected commit keeps current configuration')

    assert_raises(Dnsruby::ConfigurationRegistry::RejectedConfiguration) do
      registry.commit(Object.new)
    end
    assert_equal(%w[cfg-1 cfg-2 cfg-3], registry.snapshots.map(&:identity))
  end

  def test_prepare_failures_and_duplicate_or_unknown_requests_are_rejected
    registry = build_registry(StepClock.new)

    assert_raises(Dnsruby::ConfigurationRegistry::RejectedConfiguration) do
      registry.prepare({ parser: 'resolver-v2', pool: [], timeout: 8 })
    end
    assert_raises(Dnsruby::ConfigurationRegistry::RejectedConfiguration) do
      registry.prepare({ parser: 'resolver-v2', pool: %w[x], timeout: -1 })
    end
    assert_equal('cfg-1', registry.current_identity)
    assert_equal(['cfg-1'], registry.snapshots.map(&:identity))

    registry.admit_request(:once)
    assert_raises(Dnsruby::ConfigurationRegistry::RejectedConfiguration) do
      registry.admit_request(:once)
    end
    assert_raises(Dnsruby::ConfigurationRegistry::RejectedConfiguration) do
      registry.complete_request(:never)
    end
    assert_nil(registry.request_binding(:never))
  end

  def test_concurrent_requests_keep_one_identity_each_through_switches
    clock = StepClock.new
    registry = build_registry(clock)
    queue = FakeQueryQueue.new(registry)
    threads = 8
    per_thread = 25

    workers = Array.new(threads) do |worker|
      Thread.new do
        per_thread.times do |index|
          request_id = :"w#{worker}-q#{index}"
          queue.submit(request_id, 'example.')
          registry.complete_request(request_id, :ok)
        end
      end
    end

    switcher = Thread.new do
      5.times do |index|
        registry.replace({ parser: index.even? ? 'resolver-v2' : 'resolver-v1',
                           pool: ["192.0.2.#{10 + index}"], timeout: 6 + index })
      end
    end

    workers.each(&:join)
    switcher.join

    bindings = registry.request_bindings
    assert_equal(threads * per_thread, bindings.length)
    assert_equal(threads * per_thread, bindings.map(&:request_id).uniq.length)
    assert(bindings.all?(&:completed?))
    assert(bindings.all? { |binding| registry.snapshot_for(binding.identity) })
    assert(bindings.all? { |binding| binding.options[:parser].start_with?('resolver-') })
  end
end
