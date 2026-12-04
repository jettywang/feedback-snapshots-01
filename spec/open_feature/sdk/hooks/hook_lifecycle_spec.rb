# frozen_string_literal: true

require "spec_helper"

RSpec.describe "Hook lifecycle across parallel evaluations" do
  # A provider whose init, flag fetch and shutdown each block until the test releases the matching gate.
  # Fetch gates are keyed by flag key so two evaluations parked in parallel can be released independently.
  # +fail_flags+ resolutions raise instead of returning, exercising the in-result failure branch.
  def gate_controlled_provider(init_gate:, fetch_gates:, shutdown_gate:, fail_flags: [])
    Class.new do
      def initialize(init_gate:, fetch_gates:, shutdown_gate:, fail_flags:)
        @init_gate = init_gate
        @fetch_gates = fetch_gates
        @shutdown_gate = shutdown_gate
        @fail_flags = fail_flags
      end

      define_method(:init) { |_evaluation_context = nil| @init_gate.pop }

      define_method(:shutdown) { @shutdown_gate.pop }

      def metadata
        OpenFeature::SDK::Provider::ProviderMetadata.new(name: "Gate-controlled Provider")
      end

      def fetch_boolean_value(flag_key:, default_value:, evaluation_context: nil)
        @fetch_gates.fetch(flag_key).pop
        raise "resolution blew up" if @fail_flags.include?(flag_key)

        OpenFeature::SDK::Provider::ResolutionDetails.new(value: true, reason: OpenFeature::SDK::Provider::Reason::STATIC)
      end
    end.new(init_gate:, fetch_gates:, shutdown_gate:, fail_flags:)
  end

  # Registers a temporary diagnostic resource in before and only returns it in finally.
  # Registration and release are recorded on a shared registry so parallel evaluations can be compared.
  def diagnostic_hook(name, registry, fail_finally: false)
    Class.new do
      include OpenFeature::SDK::Hooks::Hook

      def initialize(hook_name, reg, fail_cleanup)
        @name = hook_name
        @registry = reg
        @fail_cleanup = fail_cleanup
      end

      define_method(:before) do |hook_context:, hints:|
        resource_id = "#{@name}:#{hook_context.flag_key}:#{object_id}"
        hook_context.hook_data_for(self)[:resource_id] = resource_id
        @registry.register(resource_id)
        nil
      end

      define_method(:error) do |hook_context:, exception:, hints:|
        code = exception.respond_to?(:error_code) ? exception.error_code : OpenFeature::SDK::Provider::ErrorCode::GENERAL
        @registry.record_error(@name, code, exception.message)
      end

      define_method(:finally) do |hook_context:, evaluation_details:, hints:|
        raise "finally failed for #{@name}" if @fail_cleanup

        resource_id = hook_context.hook_data_for(self).fetch(:resource_id)
        @registry.release(resource_id, evaluation_details)
      end
    end.new(name, registry, fail_finally)
  end

  # Thread-safe bookkeeping of registered vs. released diagnostic resources and observed outcomes.
  def build_registry
    mutex = Mutex.new
    state = {registered: [], released: [], errors: [], results: []}

    registry = Object.new
    registry.define_singleton_method(:register) { |id| mutex.synchronize { state[:registered] << id } }
    registry.define_singleton_method(:release) do |id, details|
      mutex.synchronize do
        state[:released] << id
        state[:results] << {id: id, value: details.value, reason: details.reason, error_code: details.error_code}
      end
    end
    registry.define_singleton_method(:record_error) { |name, code, message| mutex.synchronize { state[:errors] << [name, code, message] } }
    registry.define_singleton_method(:snapshot) { mutex.synchronize { state.transform_values(&:dup) } }
    registry
  end

  def wait_until(timeout: 5)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    loop do
      return if yield
      raise "timed out waiting for condition" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline

      Thread.pass
    end
  end

  # Release every thread parked on a gate, waiting for each one to wake, without stranding tokens.
  def drain_gate(gate, token)
    100.times do
      break if gate.num_waiting.zero?

      gate << token
      Thread.pass
    end
  end

  # Hand one token to a gate whose parked thread is known to still be waiting on it. Draining alone is
  # unsafe here: an earlier release can have left a token queued, so num_waiting reads zero while the
  # provider has not yet reached its gate.
  def release_gate(gate, token)
    wait_until { gate.num_waiting.positive? }
    gate << token
    wait_until { gate.num_waiting.zero? }
  end

  before { OpenFeature::SDK.configuration.send(:reset) }
  after { OpenFeature::SDK.configuration.send(:reset) }

  it "isolates one evaluation's in-result failure from another evaluation's resources" do
    init_gate = Queue.new
    fetch_gates = {"flag-ok" => Queue.new, "flag-bad" => Queue.new}
    shutdown_gate = Queue.new
    init_threads = []
    allow(Thread).to receive(:new).and_wrap_original do |original, *args, &block|
      original.call(*args, &block).tap { |thread| init_threads << thread }
    end

    provider = gate_controlled_provider(init_gate:, fetch_gates:, shutdown_gate:, fail_flags: ["flag-bad"])
    OpenFeature::SDK.set_provider(provider)
    init_gate << :ready
    init_threads.each { |thread| thread.join(5) }

    client = OpenFeature::SDK.build_client
    registry = build_registry
    healthy_hook = diagnostic_hook("healthy", registry)
    failing_hook = diagnostic_hook("failing", registry)

    # Two evaluations are in flight at once, both parked inside their provider resolution.
    healthy_result = nil
    healthy_thread = Thread.new do
      healthy_result = client.fetch_boolean_details(flag_key: "flag-ok", default_value: false, hooks: [healthy_hook])
    end
    wait_until { registry.snapshot[:registered].size == 1 }
    healthy_id = registry.snapshot[:registered].first
    wait_until { fetch_gates.fetch("flag-ok").num_waiting == 1 }

    failing_result = nil
    failing_thread = Thread.new do
      failing_result = client.fetch_boolean_details(flag_key: "flag-bad", default_value: false, hooks: [failing_hook])
    end
    wait_until { registry.snapshot[:registered].size == 2 }
    failing_id = registry.snapshot[:registered].last
    wait_until { fetch_gates.fetch("flag-bad").num_waiting == 1 }

    # Both resources are open; nothing has been released yet.
    expect(registry.snapshot[:released]).to eq([])

    # Unblock the failing resolution first: it falls back to the default with reason ERROR.
    fetch_gates.fetch("flag-bad") << :go
    failing_thread.join(5)
    expect(failing_result.value).to be(false)
    expect(failing_result.reason).to eq(OpenFeature::SDK::Provider::Reason::ERROR)
    expect(failing_result.error_message).to eq("resolution blew up")

    # Only the failing request's own resource came back; the healthy request's is untouched.
    expect(registry.snapshot[:released]).to eq([failing_id])
    expect(registry.snapshot[:registered]).to eq([healthy_id, failing_id])

    # The error stage observed the fallback cause on the failing hook only.
    expect(registry.snapshot[:errors]).to eq([["failing", OpenFeature::SDK::Provider::ErrorCode::GENERAL, "resolution blew up"]])

    fetch_gates.fetch("flag-ok") << :go
    healthy_thread.join(5)

    snapshot = registry.snapshot
    expect(snapshot[:released]).to eq([failing_id, healthy_id])
    expect(snapshot[:released].tally.values).to all(eq(1))
    expect(healthy_result.value).to be(true)
    expect(healthy_result.reason).to eq(OpenFeature::SDK::Provider::Reason::STATIC)

    observed = snapshot[:results].each_with_object({}) { |entry, memo| memo[entry[:id]] = entry }
    expect(observed[failing_id][:reason]).to eq(OpenFeature::SDK::Provider::Reason::ERROR)
    expect(observed[failing_id][:error_code]).to eq(OpenFeature::SDK::Provider::ErrorCode::GENERAL)
    expect(observed[healthy_id][:reason]).to eq(OpenFeature::SDK::Provider::Reason::STATIC)
    expect(observed[healthy_id][:error_code]).to be_nil
  ensure
    drain_gate(init_gate, :ready)
    fetch_gates.each_value { |gate| drain_gate(gate, :go) }
    drain_gate(shutdown_gate, :shutdown)
    [healthy_thread, failing_thread, *init_threads].compact.each { |thread| thread.join(5) }
  end

  it "registers nothing during a NOT_READY short-circuit but keeps the fallback reason observable" do
    init_gate = Queue.new
    fetch_gates = {"flag-a" => Queue.new}
    shutdown_gate = Queue.new
    init_threads = []
    allow(Thread).to receive(:new).and_wrap_original do |original, *args, &block|
      original.call(*args, &block).tap { |thread| init_threads << thread }
    end

    provider = gate_controlled_provider(init_gate:, fetch_gates:, shutdown_gate:)
    OpenFeature::SDK.set_provider(provider) # parked in init, so the provider is NOT_READY
    client = OpenFeature::SDK.build_client

    registry = build_registry
    hook = diagnostic_hook("short-circuit", registry)
    observed_finally = nil
    hook.singleton_class.define_method(:finally) do |hook_context:, evaluation_details:, hints:|
      observed_finally = {value: evaluation_details.value, reason: evaluation_details.reason, error_code: evaluation_details.error_code}
    end

    result = client.fetch_boolean_details(flag_key: "flag-a", default_value: false, hooks: [hook])

    # No before stage ran on a short-circuit, so the hook neither registered nor released anything.
    expect(registry.snapshot[:registered]).to eq([])
    expect(registry.snapshot[:released]).to eq([])
    expect(result.value).to be(false)
    expect(result.reason).to eq(OpenFeature::SDK::Provider::Reason::ERROR)
    expect(result.error_code).to eq(OpenFeature::SDK::Provider::ErrorCode::PROVIDER_NOT_READY)
    expect(observed_finally).to eq(
      value: false,
      reason: OpenFeature::SDK::Provider::Reason::ERROR,
      error_code: OpenFeature::SDK::Provider::ErrorCode::PROVIDER_NOT_READY
    )

    # Let the parked initialization finish so the after-hook reset never joins a running attempt.
    release_gate(init_gate, :ready)
    init_threads.each { |thread| thread.join(5) }
  ensure
    drain_gate(init_gate, :ready)
    fetch_gates.each_value { |gate| drain_gate(gate, :go) }
    drain_gate(shutdown_gate, :shutdown)
    init_threads.each { |thread| thread.join(5) }
  end
end
