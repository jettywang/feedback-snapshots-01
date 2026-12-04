#!/usr/bin/env ruby
# frozen_string_literal: true

# Acceptance scenario for task FB-20261205-WORK-58459
# 「事务级身份上下文在请求作用域结束后恢复」
#
# A Ruby service hands the authenticated identity to OpenFeature through a
# transaction context propagator; inside one request it temporarily enters an
# impersonation (delegate) identity. On a single worker, two request Fibers
# are interleaved and request one nests the impersonation.
#
# The fixed event schedule below proves, with strong assertions:
#   * the nested impersonation scope restores the outer authenticated identity
#     when the delegate operation fails (exception-safe scope exit);
#   * the second interleaved Fiber keeps its own identity while the first
#     fails, and its flag evaluation AND track calls both adopt that identity
#     at the provider entry sites (merge order API -> transaction -> client
#     -> invocation is unchanged);
#   * the propagator read after the outer request continues returns the outer
#     identity, the read after both requests end is clean, and a later request
#     on the same worker carries only its own identity.
#
# Run directly against the working tree (no gems beyond the SDK stdlib):
#   ruby scripts/acceptance_transaction_scope.rb
# or with the task's offline bundle:
#   .feedback/bundle-env exec ruby scripts/acceptance_transaction_scope.rb
#
# Exit 0 when every check passes, 1 otherwise. A JSON receipt is written to
# $ACCEPTANCE_OUT_DIR/verification.json (default: tmp/acceptance-58459).

require "fileutils"
require "json"

require_relative "../lib/open_feature/sdk"

module TransactionScopeAcceptanceScript
  TASK_ID = "FB-20261205-WORK-58459"
  THREAD_KEY = OpenFeature::SDK::ThreadLocalTransactionContextPropagator::THREAD_KEY

  ImpersonationFailure = Class.new(StandardError)

  # Fiber-cooperative fixed event barrier.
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

  # Captures the merged evaluation context at both SDK entry sites.
  class IdentityRecorder
    attr_reader :flag_entries, :track_entries

    def initialize(timeline)
      @timeline = timeline
      @flag_entries = []
      @track_entries = []
    end

    def fetch_boolean_value(flag_key:, default_value:, evaluation_context:)
      @flag_entries << { flag_key: flag_key, targeting_key: evaluation_context.targeting_key,
                         principal: evaluation_context.fields["principal"],
                         context_fields: evaluation_context.fields.dup }
      @timeline << [:flag_entry, flag_key, evaluation_context.targeting_key]
      OpenFeature::SDK::Provider::ResolutionDetails.new(
        value: true,
        reason: OpenFeature::SDK::Provider::Reason::STATIC
      )
    end

    def track(event_name, evaluation_context:, tracking_event_details: nil)
      @track_entries << { event_name: event_name, targeting_key: evaluation_context.targeting_key,
                          principal: evaluation_context.fields["principal"],
                          context_fields: evaluation_context.fields.dup }
      @timeline << [:track_entry, event_name, evaluation_context.targeting_key]
    end
  end

  class CheckCollector
    attr_reader :checks, :failures

    def initialize
      @checks = []
      @failures = []
    end

    def check(name, condition, detail = nil)
      passed = condition ? true : false
      @checks << { name:, passed:, detail: detail&.to_s }
      @failures << { name:, detail: detail&.to_s } unless passed
      puts "#{passed ? "PASS" : "FAIL"}  #{name}#{detail ? " (#{detail})" : ""}"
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
      fibers.each { |fiber| fiber.resume if fiber.alive? }
    end
  end

  def self.run(out_dir)
    FileUtils.mkdir_p(out_dir)
    checks = CheckCollector.new
    timeline = []
    barriers = Hash.new { |hash, key| hash[key] = Barrier.new }

    propagator = OpenFeature::SDK::ThreadLocalTransactionContextPropagator.new
    recorder = IdentityRecorder.new(timeline)

    OpenFeature::SDK.configure do |config|
      config.evaluation_context = OpenFeature::SDK::EvaluationContext.new("environment" => "acceptance")
      config.transaction_context_propagator = propagator
    end
    OpenFeature::SDK.set_provider(recorder)
    client = OpenFeature::SDK.build_client(
      evaluation_context: OpenFeature::SDK::EvaluationContext.new("service" => "worker")
    )

    alice = identity_context("alice", "authenticated")
    carol = identity_context("carol", "impersonation", "act_as" => "alice")
    bob = identity_context("bob", "authenticated", "tenant" => "tenant-b")
    dave = identity_context("dave", "authenticated")

    reads = {}

    request_one = Fiber.new do
      propagator.set_transaction_context(alice)
      timeline << [:a_outer_set, alice.targeting_key]
      barriers[:a_outer_ready].set

      client.fetch_boolean_value(flag_key: "security.outer", default_value: false)
      timeline << :a_outer_flag_done

      barriers[:b_entered].wait

      propagator.with_transaction_context(carol) do
        timeline << [:a_delegate_enter, propagator.get_transaction_context.targeting_key]
        barriers[:a_delegate_entered].set
        raise ImpersonationFailure, "delegate authorization rejected"
      end
    rescue ImpersonationFailure => error
      timeline << [:a_delegate_failed, error.message]
      barriers[:a_failure_signalled].set

      barriers[:b_proceed].set
      barriers[:b_finished].wait

      reads[:outer_continue] = propagator.get_transaction_context
      timeline << [:a_outer_restore_read, reads[:outer_continue]&.targeting_key]
      barriers[:a_outer_read].set
    ensure
      propagator.set_transaction_context(nil) if propagator.get_transaction_context
    end

    request_two = Fiber.new do
      propagator.set_transaction_context(bob)
      timeline << [:b_outer_set, bob.targeting_key]
      barriers[:b_entered].set

      barriers[:b_proceed].wait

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

    drive(request_one, request_two)

    reads[:after_both_ended] = propagator.get_transaction_context

    request_three = Fiber.new do
      propagator.with_transaction_context(dave) do
        client.fetch_boolean_value(flag_key: "security.next", default_value: false)
        client.track("next_request_event")
        reads[:subsequent_inside] = propagator.get_transaction_context
      end
    end
    drive(request_three)
    reads[:after_subsequent] = propagator.get_transaction_context

    OpenFeature::SDK.shutdown
    Thread.current[THREAD_KEY] = nil

    # --- Fixed ordering -----------------------------------------------------
    a_failed = timeline.index { |e| e.is_a?(Array) && e[0] == :a_delegate_failed }
    b_flag = timeline.index { |e| e.is_a?(Array) && e[0] == :flag_entry && e[1] == "security.decision" }
    b_track = timeline.index { |e| e.is_a?(Array) && e[0] == :track_entry && e[1] == "security_decision_recorded" }
    a_restore = timeline.index { |e| e.is_a?(Array) && e[0] == :a_outer_restore_read }

    checks.check("schedule: first impersonation fails before request two's flag",
                 !a_failed.nil? && !b_flag.nil? && a_failed < b_flag,
                 "a_delegate_failed=#{a_failed} b_flag=#{b_flag}")
    checks.check("schedule: request two flag precedes its track",
                 !b_flag.nil? && !b_track.nil? && b_flag < b_track,
                 "b_flag=#{b_flag} b_track=#{b_track}")
    checks.check("schedule: outer restore read happens after request two's entries",
                 !b_track.nil? && !a_restore.nil? && b_track < a_restore,
                 "b_track=#{b_track} a_restore=#{a_restore}")

    # --- Entry-site identities --------------------------------------------
    b_flag_record = recorder.flag_entries.find { |e| e[:flag_key] == "security.decision" }
    b_track_record = recorder.track_entries.find { |e| e[:event_name] == "security_decision_recorded" }
    a_outer_record = recorder.flag_entries.find { |e| e[:flag_key] == "security.outer" }
    next_flag_record = recorder.flag_entries.find { |e| e[:flag_key] == "security.next" }
    next_track_record = recorder.track_entries.find { |e| e[:event_name] == "next_request_event" }

    checks.check("flag entry of interleaved request adopts bob",
                 b_flag_record&.dig(:targeting_key) == "user-bob" && b_flag_record[:principal] == "bob",
                 b_flag_record&.dig(:targeting_key))
    checks.check("track entry of interleaved request adopts bob",
                 b_track_record&.dig(:targeting_key) == "user-bob" && b_track_record[:principal] == "bob",
                 b_track_record&.dig(:targeting_key))
    merged_layer_fields = b_flag_record[:context_fields].slice("environment", "service", "tenant", "request_tag")
    checks.check("flag merged context keeps normal layer order (api/txn/client/invocation)",
                 merged_layer_fields == {
                   "environment" => "acceptance", "service" => "worker",
                   "tenant" => "tenant-b", "request_tag" => "b-flag"
                 },
                 merged_layer_fields.inspect)
    checks.check("track merged context carries bob and its own invocation layer",
                 b_track_record[:context_fields]["principal"] == "bob" &&
                   b_track_record[:context_fields]["environment"] == "acceptance" &&
                   b_track_record[:context_fields]["request_tag"] == "b-track",
                 b_track_record[:context_fields].inspect)
    checks.check("request one outer flag entry adopts alice",
                 a_outer_record&.dig(:targeting_key) == "user-alice" && a_outer_record[:principal] == "alice",
                 a_outer_record&.dig(:targeting_key))
    adopted_principals = recorder.flag_entries.map { |e| e[:principal] } +
                         recorder.track_entries.map { |e| e[:principal] }
    checks.check("failed delegate carol never reaches a provider entry",
                 adopted_principals.none? { |principal| principal == "carol" },
                 adopted_principals.inspect)

    # --- The two propagator reads -----------------------------------------
    checks.check("read after outer continues restores alice",
                 reads[:outer_continue]&.targeting_key == "user-alice" &&
                   reads[:outer_continue].fields["auth_level"] == "authenticated",
                 reads[:outer_continue]&.targeting_key)
    checks.check("read after both requests ended is clean",
                 reads[:after_both_ended].nil?,
                 reads[:after_both_ended]&.targeting_key)

    # --- Subsequent request isolation -------------------------------------
    checks.check("later request flag entry adopts dave only",
                 next_flag_record&.dig(:targeting_key) == "user-dave",
                 next_flag_record&.dig(:targeting_key))
    checks.check("later request track entry adopts dave only",
                 next_track_record&.dig(:targeting_key) == "user-dave",
                 next_track_record&.dig(:targeting_key))
    checks.check("inside later scope the propagator reads dave",
                 reads[:subsequent_inside]&.targeting_key == "user-dave",
                 reads[:subsequent_inside]&.targeting_key)
    checks.check("after later scope exits the slot is clean",
                 reads[:after_subsequent].nil?,
                 reads[:after_subsequent]&.targeting_key)

    receipt = {
      task_id: TASK_ID,
      generated_at: Time.now.utc.iso8601,
      ruby_version: RUBY_VERSION,
      exit_code: checks.failures.empty? ? 0 : 1,
      total_checks: checks.checks.size,
      passed_checks: checks.checks.count { |c| c[:passed] },
      timeline: timeline.map { |entry| entry.is_a?(Array) ? entry.map(&:to_s) : entry.to_s },
      reads: reads.transform_values { |context| context&.fields },
      provider_entries: {
        flag: recorder.flag_entries.map do |entry|
          { flag_key: entry[:flag_key], targeting_key: entry[:targeting_key], principal: entry[:principal] }
        end,
        track: recorder.track_entries.map do |entry|
          { event_name: entry[:event_name], targeting_key: entry[:targeting_key], principal: entry[:principal] }
        end
      },
      checks: checks.checks
    }
    File.write(File.join(out_dir, "verification.json"), JSON.pretty_generate(receipt))

    puts
    puts "Timeline:"
    timeline.each_with_index { |entry, index| puts "  #{index.to_s.rjust(2)} #{entry.inspect}" }
    puts
    puts "Receipt written to #{File.join(out_dir, "verification.json")}"
    puts "#{checks.checks.count { |c| c[:passed] }}/#{checks.checks.size} checks passed"
    checks.failures.empty?
  ensure
    OpenFeature::SDK.shutdown rescue nil
    Thread.current[THREAD_KEY] = nil
  end
end

if __FILE__ == $PROGRAM_NAME
  out_dir = ENV["ACCEPTANCE_OUT_DIR"] || File.expand_path("../tmp/acceptance-58459", __dir__)
  success = TransactionScopeAcceptanceScript.run(out_dir)
  exit(success ? 0 : 1)
end
