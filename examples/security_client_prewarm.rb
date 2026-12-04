# frozen_string_literal: true

# Standalone acceptance demonstration for the safe security-client replacement
# built on Dry::Container::Prewarm.
#
# Run from the repository root with the feedback bundle:
#
#   .feedback/bundle-env exec ruby -Ilib examples/security_client_prewarm.rb
#
# The script replays the release acceptance sequence exactly:
#   1. the live container serves the previously approved security client;
#   2. the first prewarm fails at the second in-memory dependency constructor;
#   3. the failed attempt records what took effect and the real call order,
#      while every later request keeps receiving the approved object;
#   4. the broken constructor is recovered and the retry warms the full graph;
#   5. the successful run atomically cuts over and later requests get the new
#      approved client, identical to the saved resolution result.

require "dry/container"

class SecurityReleaseDemo
  class CallLog
    attr_reader :calls

    def initialize
      @calls = []
    end

    def entered(name)
      @calls << name
    end
  end

  class InMemoryDependency
    attr_reader :name

    def initialize(name, log, broken: false)
      log.entered(name)
      raise "constructor failed for second in-memory dependency #{name}" if broken

      @name = name
    end
  end

  class SecurityClient
    attr_reader :generation, :crypto, :policy

    def initialize(generation:, crypto:, policy:, log:)
      log.entered("security_client:#{generation}")
      @generation = generation
      @crypto = crypto
      @policy = policy
    end

    def describe
      "security-client-#{generation} (#{crypto.name} + #{policy.name})"
    end
  end

  class Release
    attr_reader :log, :approved_client, :policy_broken

    def initialize
      @log = CallLog.new
      @policy_broken = true
      @approved_client = Object.new
      def @approved_client.describe
        "approved-security-client-v1"
      end
    end

    def recover
      @policy_broken = false
    end

    def register(stage)
      release = self
      stage.register(:crypto, memoize: true) do
        InMemoryDependency.new("crypto", release.log)
      end
      stage.register(:policy, memoize: true) do
        InMemoryDependency.new("policy", release.log, broken: release.policy_broken)
      end
      stage.register(:security_client, memoize: true) do
        SecurityClient.new(
          generation: "v2",
          crypto: stage.resolve(:crypto),
          policy: stage.resolve(:policy),
          log: release.log
        )
      end
      stage.register(:telemetry_sink, memoize: true) do
        InMemoryDependency.new("telemetry", release.log)
      end
    end
  end

  def check(condition, message)
    raise "ACCEPTANCE CHECK FAILED: #{message}" unless condition

    puts "  ok - #{message}"
  end

  def timeline(result)
    result.trace.events.map { |event| "#{event.seq}:#{event.type}#{event.key ? "(#{event.key})" : ""}" }.join(" ")
  end

  def run
    release = Release.new
    live = Dry::Container.new
    live.register(:security_client, memoize: true) { release.approved_client }
    live.register(:approved_audit, "audit-feed-approved")

    prewarm = Dry::Container::Prewarm.new(live, required: %i[crypto policy security_client])

    puts "== initial state =="
    approved = live.resolve(:security_client)
    puts "  live security_client: #{approved.describe} (object_id=#{approved.object_id})"

    puts "== first prewarm: second in-memory dependency fails =="
    first = prewarm.run { |stage| release.register(stage) }
    puts "  status=#{first.status} phase=#{first.failed_phase} key=#{first.failed_key}"
    puts "  error=#{first.error.class}: #{first.error.message}"
    puts "  effective dependencies=#{first.effective_keys.inspect}"
    puts "  constructed order (trace)=#{first.trace.construct_done_keys.inspect}"
    puts "  failed constructors=#{first.trace.construct_failed_keys.inspect}"
    puts "  real constructor entry order=#{release.log.calls.inspect}"
    puts "  trace: #{timeline(first)}"

    check(first.failure?, "first attempt is aborted")
    check(first.failed_key == "policy", "failure is attributed to the second dependency 'policy'")
    check(first.effective_keys == %w[crypto], "only the first dependency took effect")
    check(first.trace.construct_done_keys == %w[crypto], "trace records crypto as the completed construction")
    check(release.log.calls == %w[crypto policy], "real call order is crypto then policy")

    puts "== later requests during the failed release =="
    3.times do |index|
      current = live.resolve(:security_client)
      check(current.equal?(approved) && current.equal?(release.approved_client),
            "request #{index + 1} still receives the approved object")
    end
    check(live.keys.sort == %w[approved_audit security_client], "live registry still holds only the approved keys")
    check(!live.key?("crypto"), "staged crypto is not registered live")
    check(live.resolve(:approved_audit) == "audit-feed-approved", "unrelated approved service keeps working")

    puts "== recover the policy constructor and retry =="
    release.recover
    second = prewarm.run { |stage| release.register(stage) }
    puts "  status=#{second.status}"
    puts "  saved registration keys=#{second.registrations.keys.inspect}"
    puts "  saved resolution keys=#{second.resolutions.keys.inspect}"
    puts "  constructed order (trace)=#{second.trace.construct_done_keys.inspect}"
    puts "  real constructor entry order across both attempts=#{release.log.calls.inspect}"
    puts "  trace: #{timeline(second)}"

    check(second.success? && second.committed?, "retry succeeds and is committed atomically")
    check(second.resolutions.keys == %w[crypto policy security_client], "all required objects have resolution results")
    check(second.trace.construct_done_keys == %w[crypto policy security_client],
          "retry constructs dependencies and client in the real order")
    check(release.log.calls == %w[crypto policy crypto policy security_client:v2],
          "each attempt's real call order is preserved")
    check(!second.trace.keys_for(:construct_start).include?("telemetry_sink"),
          "unrequired telemetry candidate was never warmed")

    puts "== cutover: later requests receive the new approved object =="
    new_client = second.resolutions["security_client"]
    check(live.resolve(:security_client).equal?(new_client), "live resolves the exact saved new client")
    check(live.resolve(:crypto).equal?(second.resolutions["crypto"]), "live serves the warmed crypto instance")
    check(live.resolve(:policy).equal?(second.resolutions["policy"]), "live serves the warmed policy instance")
    check(live.resolve(:security_client).describe == "security-client-v2 (crypto + policy)",
          "new client reports the replacement generation")
    check(!live.resolve(:security_client).equal?(release.approved_client), "old approved client is no longer served")
    check(live.resolve(:approved_audit) == "audit-feed-approved", "unrelated approved service survives cutover")

    puts
    puts "ACCEPTANCE VERIFIED: failed prewarm kept the approved service; recovery + retry switched the whole graph."
  rescue StandardError => error
    warn "DEMO FAILED: #{error.class}: #{error.message}"
    warn error.backtrace.first(8).join("\n")
    exit 1
  end
end

SecurityReleaseDemo.new.run
