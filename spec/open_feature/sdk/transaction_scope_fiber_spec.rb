# frozen_string_literal: true

require "spec_helper"

# Acceptance scenario for FB-20261205-WORK-58459:
# transaction identity scopes with nested impersonation across interleaved
# Fibers on one worker.
#
# Fixed event schedule (see TransactionScopeAcceptance::Barrier):
#   1. Request one (fiber A) authenticates as +alice+ (outer scope) and makes
#      one flag call at the outer identity.
#   2. Request two (fiber B) authenticates as +bob+ and parks on its proceed
#      barrier.
#   3. A enters the nested impersonation scope as +carol+ and the delegate
#      operation fails. The inner scope restores +alice+ on unwind.
#   4. Only after that failure is signalled, B runs a flag evaluation and a
#      track call; both entry sites must adopt +bob+.
#   5. A reads the propagator once after its outer scope continues (must be
#      +alice+); the driver reads once after both fibers end (ambient slot
#      clean); a later request on the same worker carries only its own
#      identity.
module TransactionScopeAcceptance
  ImpersonationFailure = Class.new(StandardError)

  # Deterministic, fiber-cooperative event barrier. +wait+ suspends the
  # current Fiber until the event is set; +drive+ resumes fibers in a fixed
  # round-robin order, so the schedule is reproducible.
  class Barrier
    def initialize
      @set = false
    end

    def set
      @set = true
    end

    def wait
      Fiber.yield until @set
    end
  end

  # Records the evaluation context actually adopted at the two SDK entry
  # sites: flag evaluation (provider fetch) and tracking (provider track).
  class IdentityRecorder
    attr_reader :flag_entries, :track_entries

    def initialize(timeline)
      @timeline = timeline
      @flag_entries = []
      @track_entries = []
    end

    def fetch_boolean_value(flag_key:, default_value:, evaluation_context:)
      @flag_entries << { flag_key: flag_key, context: evaluation_context }
      @timeline << [:flag_entry, flag_key, evaluation_context.targeting_key]
      OpenFeature::SDK::Provider::ResolutionDetails.new(
        value: true,
        reason: OpenFeature::SDK::Provider::Reason::STATIC
      )
    end

    def track(event_name, evaluation_context:, tracking_event_details: nil)
      @track_entries << { event_name: event_name, context: evaluation_context }
      @timeline << [:track_entry, event_name, evaluation_context.targeting_key]
    end
  end

  def self.identity_context(principal, level, **extra)
    OpenFeature::SDK::EvaluationContext.new(
      "targeting_key" => "user-#{principal}",
      "principal" => principal,
      "auth_level" => level,
      **extra
    )
  end

  def self.drive(*fibers)
    until fibers.all? { |fiber| !fiber.alive? }
      fibers.each do |fiber|
        fiber.resume if fiber.alive?
      end
    end
  end
end

RSpec.describe "transaction identity scope across interleaved Fibers" do
  before { OpenFeature::SDK.shutdown }

  after do
    OpenFeature::SDK.shutdown
    Thread.current[OpenFeature::SDK::ThreadLocalTransactionContextPropagator::THREAD_KEY] = nil
  end

  it "restores the outer identity after a failed impersonation and isolates the interleaved request at flag and track entries" do
    timeline = []
    barriers = Hash.new { |hash, key| hash[key] = TransactionScopeAcceptance::Barrier.new }
    provider = TransactionScopeAcceptance::IdentityRecorder.new(timeline)
    propagator = OpenFeature::SDK::ThreadLocalTransactionContextPropagator.new

    OpenFeature::SDK.configure do |config|
      config.evaluation_context = OpenFeature::SDK::EvaluationContext.new("environment" => "acceptance")
      config.transaction_context_propagator = propagator
    end
    OpenFeature::SDK.set_provider(provider)
    client = OpenFeature::SDK.build_client(
      evaluation_context: OpenFeature::SDK::EvaluationContext.new("service" => "worker")
    )

    alice = TransactionScopeAcceptance.identity_context("alice", "authenticated")
    carol = TransactionScopeAcceptance.identity_context("carol", "impersonation", "act_as" => "alice")
    bob = TransactionScopeAcceptance.identity_context("bob", "authenticated", "tenant" => "tenant-b")
    dave = TransactionScopeAcceptance.identity_context("dave", "authenticated")

    checkpoints = {}

    request_one = Fiber.new do
      # Request middleware hands the authenticated identity to the SDK.
      propagator.set_transaction_context(alice)
      timeline << [:a_outer_set, alice.targeting_key]
      barriers[:a_outer_ready].set

      # Outer entry site for request one: the flag call adopts alice.
      client.fetch_boolean_value(flag_key: "security.outer", default_value: false)
      timeline << :a_outer_flag_done

      barriers[:b_entered].wait

      # Temporary impersonation nested inside the request.
      propagator.with_transaction_context(carol) do
        timeline << [:a_delegate_enter, propagator.get_transaction_context.targeting_key]
        barriers[:a_delegate_entered].set
        raise TransactionScopeAcceptance::ImpersonationFailure, "delegate authorization rejected"
      end
    rescue TransactionScopeAcceptance::ImpersonationFailure => error
      timeline << [:a_delegate_failed, error.message]
      barriers[:a_failure_signalled].set

      # The first impersonation has failed; release request two's calls.
      barriers[:b_proceed].set
      barriers[:b_finished].wait

      # Observation read 1: request one continues in its outer scope.
      checkpoints[:outer_continue_read] = propagator.get_transaction_context
      timeline << [:a_outer_restore_read, checkpoints[:outer_continue_read]&.targeting_key]
      barriers[:a_outer_read].set
    ensure
      propagator.set_transaction_context(nil) if propagator.get_transaction_context
    end

    request_two = Fiber.new do
      propagator.set_transaction_context(bob)
      timeline << [:b_outer_set, bob.targeting_key]
      barriers[:b_entered].set

      # Waits until request one's impersonation failed.
      barriers[:b_proceed].wait

      # Request two now calls the flag entry and the tracking entry.
      client.fetch_boolean_value(
        flag_key: "security.decision",
        default_value: false,
        evaluation_context: OpenFeature::SDK::EvaluationContext.new("request_tag" => "b-flag")
      )
      client.track(
        "security_decision_recorded",
        evaluation_context: OpenFeature::SDK::EvaluationContext.new("request_tag" => "b-track")
      )
      timeline << :b_calls_done
      barriers[:b_finished].set
    ensure
      propagator.set_transaction_context(nil)
    end

    TransactionScopeAcceptance.drive(request_one, request_two)

    # Observation read 2: both requests have ended; the worker fiber itself
    # carries no leftover transaction identity.
    checkpoints[:after_both_ended_read] = propagator.get_transaction_context

    # A later request on the same worker must carry only its own identity.
    request_three = Fiber.new do
      propagator.with_transaction_context(dave) do
        client.fetch_boolean_value(flag_key: "security.next", default_value: false)
        client.track("next_request_event")
        checkpoints[:subsequent_inside_read] = propagator.get_transaction_context
      end
    end
    TransactionScopeAcceptance.drive(request_three)
    checkpoints[:after_subsequent_read] = propagator.get_transaction_context

    # --- Fixed ordering of the scheduled events ---------------------------
    event_order = timeline.map { |entry| entry.is_a?(Array) ? entry.first : entry }
    expect(event_order).to include(
      :a_outer_set, :a_outer_flag_done, :b_outer_set, :a_delegate_enter,
      :a_delegate_failed, :b_calls_done, :a_outer_restore_read
    )
    b_flag_index = timeline.index do |entry|
      entry.is_a?(Array) && entry[0] == :flag_entry && entry[1] == "security.decision"
    end
    b_track_index = timeline.index do |entry|
      entry.is_a?(Array) && entry[0] == :track_entry && entry[1] == "security_decision_recorded"
    end
    a_restore_index = timeline.index { |entry| entry.is_a?(Array) && entry[0] == :a_outer_restore_read }
    a_failed_index = timeline.index { |entry| entry.is_a?(Array) && entry[0] == :a_delegate_failed }
    expect(a_failed_index).to be < b_flag_index
    expect(b_flag_index).to be < b_track_index
    expect(b_track_index).to be < a_restore_index

    # --- Identity adopted at the two entry sites of request two ----------
    b_flag = provider.flag_entries.find { |entry| entry[:flag_key] == "security.decision" }
    b_track = provider.track_entries.find { |entry| entry[:event_name] == "security_decision_recorded" }

    expect(b_flag).not_to be_nil
    expect(b_track).not_to be_nil
    expect(b_flag[:context].targeting_key).to eq("user-bob")
    expect(b_flag[:context].fields["principal"]).to eq("bob")
    expect(b_flag[:context].fields["auth_level"]).to eq("authenticated")
    expect(b_flag[:context].fields["tenant"]).to eq("tenant-b")
    # Normal merge order is unchanged: API -> transaction -> client -> invocation.
    expect(b_flag[:context].fields["environment"]).to eq("acceptance")
    expect(b_flag[:context].fields["service"]).to eq("worker")
    expect(b_flag[:context].fields["request_tag"]).to eq("b-flag")

    expect(b_track[:context].targeting_key).to eq("user-bob")
    expect(b_track[:context].fields["principal"]).to eq("bob")
    expect(b_track[:context].fields["tenant"]).to eq("tenant-b")
    expect(b_track[:context].fields["environment"]).to eq("acceptance")
    # Track receives its own invocation context and the same merged layers.
    expect(b_track[:context].fields["request_tag"]).to eq("b-track")

    # Request one's outer flag entry adopted alice, never the delegate carol.
    a_outer_flag = provider.flag_entries.find { |entry| entry[:flag_key] == "security.outer" }
    expect(a_outer_flag[:context].targeting_key).to eq("user-alice")
    expect(a_outer_flag[:context].fields["principal"]).to eq("alice")

    # The failed delegate identity never reached any provider entry.
    adopted_principals = provider.flag_entries.map { |entry| entry[:context].fields["principal"] }
    adopted_track_principals = provider.track_entries.map { |entry| entry[:context].fields["principal"] }
    expect(adopted_principals).not_to include("carol")
    expect(adopted_track_principals).not_to include("carol")

    # --- The two propagator reads ----------------------------------------
    expect(checkpoints[:outer_continue_read]).to eq(alice)
    expect(checkpoints[:outer_continue_read].fields["principal"]).to eq("alice")
    expect(checkpoints[:outer_continue_read].fields["auth_level"]).to eq("authenticated")
    expect(checkpoints[:after_both_ended_read]).to be_nil

    # --- Subsequent request isolation ------------------------------------
    next_flag = provider.flag_entries.find { |entry| entry[:flag_key] == "security.next" }
    next_track = provider.track_entries.find { |entry| entry[:event_name] == "next_request_event" }
    expect(next_flag[:context].targeting_key).to eq("user-dave")
    expect(next_track[:context].targeting_key).to eq("user-dave")
    expect(checkpoints[:subsequent_inside_read]).to eq(dave)
    expect(checkpoints[:after_subsequent_read]).to be_nil
  end

  describe "scope contract" do
    let(:propagator) { OpenFeature::SDK::ThreadLocalTransactionContextPropagator.new }

    after do
      Thread.current[OpenFeature::SDK::ThreadLocalTransactionContextPropagator::THREAD_KEY] = nil
    end

    it "restores the previous context when a nested scope exits normally" do
      outer = OpenFeature::SDK::EvaluationContext.new("targeting_key" => "outer")
      inner = OpenFeature::SDK::EvaluationContext.new("targeting_key" => "inner")

      propagator.set_transaction_context(outer)
      seen_inside = nil
      propagator.with_transaction_context(inner) do
        seen_inside = propagator.get_transaction_context
      end

      expect(seen_inside).to eq(inner)
      expect(propagator.get_transaction_context).to eq(outer)
    end

    it "restores the outer context when the inner scope raises" do
      outer = OpenFeature::SDK::EvaluationContext.new("targeting_key" => "outer")
      inner = OpenFeature::SDK::EvaluationContext.new("targeting_key" => "inner")

      propagator.set_transaction_context(outer)
      expect do
        propagator.with_transaction_context(inner) { raise "boom" }
      end.to raise_error(RuntimeError, "boom")

      expect(propagator.get_transaction_context).to eq(outer)
    end

    it "restores layer by layer across three nested scopes after an exception" do
      first = OpenFeature::SDK::EvaluationContext.new("targeting_key" => "first")
      second = OpenFeature::SDK::EvaluationContext.new("targeting_key" => "second")
      third = OpenFeature::SDK::EvaluationContext.new("targeting_key" => "third")

      propagator.with_transaction_context(first) do
        propagator.with_transaction_context(second) do
          expect(propagator.get_transaction_context.targeting_key).to eq("second")
          propagator.with_transaction_context(third) { raise "deep boom" }
        rescue RuntimeError
          expect(propagator.get_transaction_context.targeting_key).to eq("second")
        end
        expect(propagator.get_transaction_context.targeting_key).to eq("first")
      end

      expect(propagator.get_transaction_context).to be_nil
    end

    it "keeps two interleaved fibers on one thread isolated through nested failure" do
      release_b = TransactionScopeAcceptance::Barrier.new
      reads = {}

      fiber_a = Fiber.new do
        propagator.with_transaction_context(OpenFeature::SDK::EvaluationContext.new("targeting_key" => "a-outer")) do
          propagator.with_transaction_context(
            OpenFeature::SDK::EvaluationContext.new("targeting_key" => "a-delegate")
          ) do
            Fiber.yield
            raise "a delegate failed"
          end
        rescue RuntimeError
          reads[:a_after_restore] = propagator.get_transaction_context&.targeting_key
          release_b.set
        end
      end

      fiber_b = Fiber.new do
        propagator.with_transaction_context(OpenFeature::SDK::EvaluationContext.new("targeting_key" => "b-own")) do
          release_b.wait
          reads[:b_during_a_failure] = propagator.get_transaction_context.targeting_key
        end
      end

      TransactionScopeAcceptance.drive(fiber_a, fiber_b)

      expect(reads[:b_during_a_failure]).to eq("b-own")
      expect(reads[:a_after_restore]).to eq("a-outer")
      expect(propagator.get_transaction_context).to be_nil
    end

    it "gives a custom set/get propagator the same nested restore contract" do
      custom = Class.new do
        include OpenFeature::SDK::TransactionContextPropagator

        def initialize
          @current = nil
        end

        def set_transaction_context(context)
          @current = context
        end

        def get_transaction_context
          @current
        end
      end.new

      outer = OpenFeature::SDK::EvaluationContext.new("targeting_key" => "custom-outer")
      inner = OpenFeature::SDK::EvaluationContext.new("targeting_key" => "custom-inner")

      custom.set_transaction_context(outer)
      expect do
        custom.with_transaction_context(inner) { raise "custom boom" }
      end.to raise_error(RuntimeError, "custom boom")

      expect(custom.get_transaction_context).to eq(outer)
    end

    it "exposes the scope through the global SDK API and still yields without a propagator" do
      scoped = OpenFeature::SDK::EvaluationContext.new("targeting_key" => "api-scoped")
      seen_inside = nil

      OpenFeature::SDK.set_transaction_context_propagator(propagator)
      OpenFeature::SDK.with_transaction_context(scoped) do
        seen_inside = propagator.get_transaction_context
      end

      expect(seen_inside).to eq(scoped)
      expect(propagator.get_transaction_context).to be_nil

      OpenFeature::SDK.configuration.transaction_context_propagator = nil
      yielded = false
      OpenFeature::SDK.with_transaction_context(scoped) { yielded = true }
      expect(yielded).to be(true)
    end
  end
end
