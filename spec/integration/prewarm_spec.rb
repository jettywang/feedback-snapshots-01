# frozen_string_literal: true

require "timeout"
require "dry/container/prewarm"

RSpec.describe Dry::Container::Prewarm do
  # Application fixtures modeling the security-client replacement described by
  # the release scenario. The call log records the REAL constructor entry
  # order from inside the dependency objects themselves.
  module SecurityReleaseFixture
    class CallLog
      attr_reader :entries

      def initialize
        @entries = []
      end

      def record(event, name)
        @entries << { seq: @entries.size + 1, event: event, name: name }
      end

      def constructed_names
        @entries.select { |entry| entry[:event] == :construct }.map { |entry| entry[:name] }
      end
    end

    class InMemoryDependency
      attr_reader :name, :instance_tag

      def initialize(name, log:, broken: false)
        log.record(:construct, name)
        raise RuntimeError, "constructor failed for in-memory dependency #{name.inspect}" if broken

        @name = name
        @instance_tag = "#{name}-#{object_id}"
      end
    end

    class SecurityClient
      attr_reader :generation, :crypto, :policy

      def initialize(generation:, crypto:, policy:, log:)
        log.record(:construct, "security_client:#{generation}")
        @generation = generation
        @crypto = crypto
        @policy = policy
      end

      def handshake
        "security-client-#{generation}/#{crypto.name}+#{policy.name}"
      end
    end

    class Kit
      attr_reader :log, :approved_client

      def initialize
        @log = CallLog.new
        @policy_broken = true
        @approved_client = Struct.new(:generation) do
          def handshake
            "approved-security-client-v1"
          end
        end.new("v1-approved")
      end

      def policy_broken?
        @policy_broken
      end

      def recover!
        @policy_broken = false
      end

      def build_crypto
        InMemoryDependency.new("crypto", log: log)
      end

      def build_policy
        InMemoryDependency.new("policy", log: log, broken: policy_broken?)
      end

      def build_telemetry
        InMemoryDependency.new("telemetry", log: log)
      end

      def build_client(stage, generation: "v2")
        SecurityClient.new(
          generation: generation,
          crypto: stage.resolve(:crypto),
          policy: stage.resolve(:policy),
          log: log
        )
      end

      # Candidate registrations for the formal release. `telemetry_sink` is
      # registered but NOT part of the required release manifest, so it must
      # never be constructed during prewarming.
      def register_candidates(stage, client_generation: "v2")
        stage.register(:crypto, memoize: true) { build_crypto }
        stage.register(:policy, memoize: true) { build_policy }
        stage.register(:security_client, memoize: true) do
          build_client(stage, generation: client_generation)
        end
        stage.register(:telemetry_sink, memoize: true) { build_telemetry }
      end
    end
  end

  let(:kit) { SecurityReleaseFixture::Kit.new }
  let(:container) do
      container = Dry::Container.new
      container.register(:security_client, memoize: true) { kit.approved_client }
      container.register(:approved_audit, "audit-feed-approved")
      container
  end
  let(:required_keys) { %i[crypto policy security_client] }
  let(:prewarm) { described_class.new(container, required: required_keys) }
  let(:register_release) { ->(stage) { kit.register_candidates(stage) } }

  describe "the release acceptance sequence" do
    it "keeps serving the approved client when the second dependency fails, records the order, and cuts over after recovery" do
      approved_client = container.resolve(:security_client)
      expect(approved_client).to be(kit.approved_client)

      # First prewarm: warming reaches the second in-memory dependency
      # (`policy`), whose constructor raises. The first dependency (`crypto`)
      # has already been constructed and is the only effective new object.
      first = prewarm.run(&register_release)

      expect(first).to be_failure
      expect(first).to be_aborted
      expect(first.status).to eq(:aborted)
      expect(first.failed_phase).to eq(:warm)
      expect(first.failed_key).to eq("policy")
      expect(first.error).to be_a(RuntimeError)
      expect(first.error.message).to include("policy")
      expect(first).not_to be_committed

      # Both outcomes are saved: the registration record covers every candidate
      # and the resolution record keeps the dependencies that actually warmed.
      expect(first.registrations.keys).to eq(%w[crypto policy security_client telemetry_sink])
      expect(first.registrations.fetch("policy").item).to be_a(Dry::Container::Item::Memoizable)
      expect(first.registrations.fetch("policy").options[:memoize]).to be(true)
      expect(first.resolutions.keys).to eq(%w[crypto])
      expect(first.effective_keys).to eq(%w[crypto])
      expect(first["crypto"]).to be(first.resolutions["crypto"])

      # The coordinator-observed real call order for the failed attempt.
      expect(first.trace.construct_done_keys).to eq(%w[crypto])
      expect(first.trace.construct_failed_keys).to eq(%w[policy])
      expect(first.trace.events.map(&:seq)).to eq((1..first.trace.events.size).to_a)

      # The application's own constructor log confirms the ground-truth order:
      # crypto entered and returned, then policy entered and raised.
      expect(kit.log.constructed_names).to eq(%w[crypto policy])

      # Later requests keep receiving the previously approved object, with the
      # same memoized identity, and no staged object is reachable live.
      3.times do
        expect(container.resolve(:security_client)).to be(approved_client)
        expect(container[:security_client]).to be(kit.approved_client)
      end
      expect(container.resolve(:security_client).handshake).to eq("approved-security-client-v1")
      expect(container.keys).to eq(%w[security_client approved_audit])
      expect(container.key?("crypto")).to be(false)
      expect(container.key?("policy")).to be(false)
      expect { container.resolve(:crypto) }.to raise_error(KeyError)
      expect(container.resolve(:approved_audit)).to eq("audit-feed-approved")

      # Recover the broken constructor and retry the whole release.
      kit.recover!
      second = prewarm.run(&register_release)

      expect(second).to be_success
      expect(second).to be_committed
      expect(second.error).to be_nil
      expect(second.failed_key).to be_nil
      expect(second.resolutions.keys).to eq(%w[crypto policy security_client])
      expect(second.effective_keys).to eq(%w[crypto policy security_client])
      expect(second.trace.construct_done_keys).to eq(%w[crypto policy security_client])
      expect(second.trace.construct_failed_keys).to eq([])

      # Ground-truth constructor order across both attempts: the failed first
      # attempt is preserved in the first result, the retry builds the full
      # graph exactly once per dependency in manifest order.
      expect(kit.log.constructed_names).to eq(
        %w[crypto policy crypto policy security_client:v2]
      )

      # After the successful retry the whole warmed graph is published at once;
      # every later request gets the new release objects, identical to the
      # saved resolution results.
      new_client = second.resolutions["security_client"]
      expect(new_client).to be_a(SecurityReleaseFixture::SecurityClient)
      expect(new_client.generation).to eq("v2")
      expect(container.resolve(:security_client)).to be(new_client)
      expect(container.resolve(:security_client)).to equal(second["security_client"])
      expect(container.resolve(:crypto)).to be(second.resolutions["crypto"])
      expect(container.resolve(:policy)).to be(second.resolutions["policy"])
      expect(container.resolve(:security_client).handshake)
        .to eq("security-client-v2/crypto+policy")

      # The old approved client is no longer served and the unrelated approved
      # service survives the whole-graph cutover.
      expect(container.resolve(:security_client)).not_to be(kit.approved_client)
      expect(container.resolve(:approved_audit)).to eq("audit-feed-approved")
      expect(container.keys).to contain_exactly(
        "security_client", "approved_audit", "crypto", "policy", "telemetry_sink"
      )

      # Only the formal manifest keys were explicitly warmed: the registered
      # but unrequired telemetry factory was never constructed in either run.
      expect(second.trace.keys_for(:construct_start)).not_to include("telemetry_sink")
      expect(kit.log.constructed_names).not_to include("telemetry")

      # Each attempt keeps its own saved record of what took effect.
      expect(first.summary[:status]).to eq(:aborted)
      expect(first.summary[:effective_keys]).to eq(%w[crypto])
      expect(second.summary[:status]).to eq(:committed)
      expect(second.summary[:construct_order]).to eq(%w[crypto policy security_client])
    end
  end

  describe "the required-key manifest" do
    it "warms only the formally required objects even when more candidates are registered" do
      kit.recover!
      extra_calls = 0
      result = described_class.new(container, required: %i[security_client]).run do |stage|
        kit.register_candidates(stage)
        stage.register(:extra_dependency, memoize: true) do
          extra_calls += 1
          SecurityReleaseFixture::InMemoryDependency.new("extra", log: kit.log)
        end
      end

      expect(result).to be_success
      expect(result.resolutions.keys).to eq(%w[security_client])
      expect(extra_calls).to eq(0)
      expect(result.trace.keys_for(:construct_done)).to eq(%w[crypto policy security_client])
      expect(result.trace.keys_for(:construct_start)).not_to include("telemetry_sink", "extra_dependency")
    end

    it "requires at least one key" do
      expect { described_class.new(container, required: []) }.to raise_error(ArgumentError)
    end
  end

  describe "two-phase prepare and commit" do
    it "keeps the live container on the approved graph until Result#commit! runs" do
      kit.recover!
      result = prewarm.prepare(&register_release)

      expect(result).to be_success
      expect(result).to be_prepared
      expect(result).not_to be_committed
      expect(result.resolutions.keys).to eq(%w[crypto policy security_client])

      # Prepared but not published: the live container is unchanged.
      expect(container.resolve(:security_client)).to be(kit.approved_client)
      expect(container.key?("crypto")).to be(false)

      result.commit!

      expect(result).to be_committed
      expect(container.resolve(:security_client)).to be(result.resolutions["security_client"])
      expect(container.resolve(:crypto)).to be(result.resolutions["crypto"])

      # Committing again is a no-op and the cutover stays consistent.
      expect(result.commit!).to be(result)
      expect(container.resolve(:policy)).to be(result.resolutions["policy"])
    end

    it "refuses to commit an aborted result" do
      result = prewarm.prepare(&register_release)

      expect(result).to be_aborted
      expect { result.commit! }.to raise_error(Dry::Container::PrewarmError, /cannot commit/)
    end

    it "supports the bang entry point that raises a wrapped failure" do
      expect { prewarm.run!(&register_release) }
        .to raise_error(Dry::Container::Prewarm::Failed) do |error|
          expect(error.result).to be_a(Dry::Container::Prewarm::Result)
          expect(error.result.failed_key).to eq("policy")
          expect(error.message).to include("policy")
        end

      kit.recover!
      result = prewarm.run!(&register_release)
      expect(result).to be_committed
    end

    it "exposes the one-call class helper" do
      kit.recover!
      result = described_class.call(container, required: required_keys, &register_release)

      expect(result).to be_committed
      expect(container.resolve(:security_client)).to be(result.resolutions["security_client"])
    end
  end

  describe "failure isolation" do
    it "captures a failure raised while running the registration block" do
      result = prewarm.run do |stage|
        stage.register(:crypto) { kit.build_crypto }
        raise RuntimeError, "release plan rejected"
      end

      expect(result).to be_aborted
      expect(result.failed_phase).to eq(:registration)
      expect(result.error.message).to eq("release plan rejected")
      expect(container.keys).to eq(%w[security_client approved_audit])
      expect(container.resolve(:security_client)).to be(kit.approved_client)
    end

    it "captures a missing required key as an aborted result instead of raising" do
      result = described_class.new(container, required: %i[crypto missing_dependency]).run do |stage|
        stage.register(:crypto, memoize: true) { kit.build_crypto }
      end

      expect(result).to be_aborted
      expect(result.failed_phase).to eq(:warm)
      expect(result.failed_key).to eq("missing_dependency")
      expect(result.error).to be_a(KeyError)
      expect(result.resolutions.keys).to eq(%w[crypto])
      expect(container.key?("missing_dependency")).to be(false)
      expect(container.resolve(:security_client)).to be(kit.approved_client)
    end

    it "never mutates the live container when a transitive dependency graph fails" do
      old_client = container.resolve(:security_client)
      broken = true

      result = described_class.new(container, required: %i[security_client]).run do |stage|
        stage.register(:dep_one, memoize: true) do
          SecurityReleaseFixture::InMemoryDependency.new("dep_one", log: kit.log)
        end
        stage.register(:dep_two, memoize: true) do
          SecurityReleaseFixture::InMemoryDependency.new("dep_two", log: kit.log, broken: broken)
        end
        stage.register(:security_client, memoize: true) do
          SecurityReleaseFixture::SecurityClient.new(
            generation: "graph-v2",
            crypto: stage.resolve(:dep_one),
            policy: stage.resolve(:dep_two),
            log: kit.log
          )
        end
      end

      expect(result).to be_aborted
      expect(result.failed_key).to eq("security_client")
      expect(result.error.message).to include("dep_two")
      expect(result.trace.construct_done_keys).to eq(%w[dep_one])
      expect(result.trace.construct_failed_keys).to eq(%w[dep_two security_client])

      # Every subsequent request still gets the approved root object.
      expect(container.resolve(:security_client)).to be(old_client)
      expect(container.keys).to eq(%w[security_client approved_audit])

      # Recovery and retry switch the transitive graph as a whole.
      broken = false
      retry_result = described_class.new(container, required: %i[security_client]).run do |stage|
        stage.register(:dep_one, memoize: true) do
          SecurityReleaseFixture::InMemoryDependency.new("dep_one", log: kit.log)
        end
        stage.register(:dep_two, memoize: true) do
          SecurityReleaseFixture::InMemoryDependency.new("dep_two", log: kit.log, broken: broken)
        end
        stage.register(:security_client, memoize: true) do
          SecurityReleaseFixture::SecurityClient.new(
            generation: "graph-v2",
            crypto: stage.resolve(:dep_one),
            policy: stage.resolve(:dep_two),
            log: kit.log
          )
        end
      end

      expect(retry_result).to be_committed
      expect(retry_result.trace.construct_done_keys).to eq(%w[dep_one dep_two security_client])
      expect(container.resolve(:security_client)).to be(retry_result.resolutions["security_client"])
      expect(container.resolve(:security_client).generation).to eq("graph-v2")
    end

    it "keeps concurrent readers on the approved object while a staged warm is blocked" do
      approved = container.resolve(:security_client)

      policy_entered = Queue.new
      release_policy = Queue.new
      attempt = nil
      worker = Thread.new do
        attempt = prewarm.run do |stage|
          stage.register(:crypto, memoize: true) do
            SecurityReleaseFixture::InMemoryDependency.new("crypto", log: kit.log)
          end
          stage.register(:policy, memoize: true) do
            policy_entered << true
            release_policy.pop
            raise RuntimeError, "policy construction failed while readers were active"
          end
          stage.register(:security_client, memoize: true) do
            SecurityReleaseFixture::SecurityClient.new(
              generation: "concurrent-v2",
              crypto: stage.resolve(:crypto),
              policy: stage.resolve(:policy),
              log: kit.log
            )
          end
        end
      end

      Timeout.timeout(15) { policy_entered.pop }

      readers = Array.new(16) do
        Thread.new { container.resolve(:security_client) }
      end
      reader_values = readers.map { |thread| Timeout.timeout(15) { thread.value } }
      expect(reader_values).to all(be(approved))

      release_policy << true
      Timeout.timeout(15) { worker.join }

      expect(attempt).to be_aborted
      expect(attempt.failed_key).to eq("policy")
      expect(container.resolve(:security_client)).to be(approved)
      expect(container.key?("crypto")).to be(false)
    end
  end

  describe "legacy lazy call compatibility" do
    it "preserves lazy construction, memoization and plain value registration" do
      lazy_calls = 0
      legacy = Dry::Container.new
      legacy.register(:lazy_service, memoize: true) do
        lazy_calls += 1
        Object.new
      end
      legacy.register(:plain_value, "already-built")

      expect(lazy_calls).to eq(0)
      first = legacy.resolve(:lazy_service)
      second = legacy.resolve(:lazy_service)
      expect(lazy_calls).to eq(1)
      expect(first).to be(second)
      expect(legacy[:lazy_service]).to be(first)
      expect(legacy.resolve(:plain_value)).to eq("already-built")

      fresh_calls = 0
      legacy.register(:fresh_service) { fresh_calls += 1 }
      legacy.resolve(:fresh_service)
      legacy.resolve(:fresh_service)
      expect(fresh_calls).to eq(2)

      expect { legacy.resolve(:missing) }.to raise_error(KeyError, /key not found/)
      expect(legacy.resolve(:missing) { "fallback" }).to eq("fallback")
    end

    it "adds prewarm and prepare_prewarm entry points to the container mixin" do
      kit.recover!

      result = container.prewarm(required: required_keys, &register_release)
      expect(result).to be_committed
      expect(container.resolve(:security_client)).to be(result.resolutions["security_client"])

      other = Dry::Container.new
      other.register(:root, memoize: true) { kit.approved_client }
      prepared = other.prepare_prewarm(required: %i[root]) do |stage|
        stage.register(:root, memoize: true) { "new-root" }
      end
      expect(prepared).to be_prepared
      expect(other.resolve(:root)).to be(kit.approved_client)
      prepared.commit!
      expect(other.resolve(:root)).to eq("new-root")
    end

    it "supports containers built by extending Dry::Container::Mixin on a class" do
      klass = Class.new { extend Dry::Container::Mixin }
      klass.register(:security_client, memoize: true) { kit.approved_client }
      approved = klass.resolve(:security_client)

      result = klass.prewarm(required: required_keys, &register_release)
      expect(result).to be_aborted
      expect(klass.resolve(:security_client)).to be(approved)

      kit.recover!
      retry_result = klass.prewarm(required: required_keys, &register_release)
      expect(retry_result).to be_committed
      expect(klass.resolve(:security_client)).to be(retry_result.resolutions["security_client"])
      expect(klass.resolve(:policy)).to be(retry_result.resolutions["policy"])
    end
  end
end
