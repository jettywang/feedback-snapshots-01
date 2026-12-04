# frozen_string_literal: true

require "spec_helper"
require "open_feature/sdk/isolated"

RSpec.describe OpenFeature::SDK::DomainEmergencyPolicy do
  describe "#initialize" do
    it "records the explicit fallback decision and defaults the safe value to fail-closed true" do
      policy = described_class.new(domain: "checkout", allow_global_fallback: false, decided_by: "owner")

      expect(policy.domain).to eq("checkout")
      expect(policy.allow_global_fallback?).to be(false)
      expect(policy.allow_fallback?).to be(false)
      expect(policy.denies_global_fallback?).to be(true)
      expect(policy.safe_default).to be(true)
      expect(policy.decided_by).to eq("owner")
      expect(policy).to be_frozen
    end

    it "accepts an explicit approved decision with a decision timestamp and revision" do
      decided_at = Time.utc(2026, 12, 1)
      policy = described_class.new(
        domain: "core", allow_global_fallback: true, safe_default: false,
        decided_by: "team", decided_at: decided_at, revision: 2
      )

      expect(policy.allow_global_fallback?).to be(true)
      expect(policy.fallback_allowed?).to be(true)
      expect(policy.denies_global_fallback?).to be(false)
      expect(policy.safe_default).to be(false)
      expect(policy.decided_at).to eq(decided_at)
      expect(policy.revision).to eq(2)
    end

    it "normalizes the domain to a stripped string" do
      policy = described_class.new(domain: "  payments ", allow_global_fallback: false)
      expect(policy.domain).to eq("payments")
    end

    it "rejects a missing or blank domain" do
      expect { described_class.new(domain: nil, allow_global_fallback: true) }.to raise_error(ArgumentError)
      expect { described_class.new(domain: "   ", allow_global_fallback: true) }.to raise_error(ArgumentError)
    end

    it "rejects a non-boolean safe default" do
      expect { described_class.new(domain: "d", allow_global_fallback: false, safe_default: "true") }
        .to raise_error(ArgumentError, /boolean/)
    end

    it "exposes an immutable hash representation with the decision fields" do
      decided_at = Time.utc(2026, 12, 4, 8)
      policy = described_class.new(
        domain: "payments", allow_global_fallback: false, safe_default: true,
        decided_by: "payments-owner", decided_at: decided_at, revision: 6
      )

      expect(policy.to_h).to eq(
        domain: "payments",
        allow_global_fallback: false,
        allow_fallback: false,
        safe_default: true,
        decided_by: "payments-owner",
        decided_at: decided_at,
        revision: 6
      )
    end
  end
end

RSpec.describe OpenFeature::SDK::Configuration, "domain emergency policy registry" do
  subject(:configuration) { described_class.new }

  let(:decided_at) { Time.utc(2026, 12, 3, 10, 30) }

  describe "#register_domain_emergency_policy" do
    it "stores the policy under the exact normalized domain" do
      policy = configuration.register_domain_emergency_policy(
        domain: "checkout", allow_global_fallback: false, decided_at: decided_at
      )

      expect(configuration.domain_emergency_policy(domain: "checkout")).to eq(policy)
      expect(configuration.domain_emergency_policy(domain: "checkout ").domain).to eq("checkout")
    end

    it "does not fall back to another domain's or a global policy" do
      configuration.register_domain_emergency_policy(domain: "checkout", allow_global_fallback: false)

      expect(configuration.domain_emergency_policy(domain: "payments")).to be_nil
      expect(configuration.domain_emergency_policy(domain: nil)).to be_nil
    end

    it "requires a domain" do
      expect { configuration.register_domain_emergency_policy(domain: nil, allow_global_fallback: true) }
        .to raise_error(ArgumentError, /domain/)
    end

    it "records a new version and an append-only change entry for every decision" do
      expect(configuration.configuration_version).to eq(0)

      first = configuration.register_domain_emergency_policy(
        domain: "core", allow_global_fallback: true, decided_at: decided_at
      )
      second = configuration.register_domain_emergency_policy(
        domain: "checkout", allow_global_fallback: false, decided_at: decided_at
      )

      expect(first.revision).to eq(1)
      expect(second.revision).to eq(2)
      expect(configuration.configuration_version).to eq(2)

      changes = configuration.configuration_changes
      expect(changes.map(&:version)).to eq([1, 2])
      expect(changes.map(&:kind)).to eq(%i[emergency_policy_registered emergency_policy_registered])
      expect(changes.first.domain).to eq("core")
      expect(changes.first.at).to be_a(Time)
      expect(changes.first.detail[:allow_global_fallback]).to be(true)
      expect(changes.last.detail[:allow_global_fallback]).to be(false)
      expect(changes.last.detail[:decided_at]).to eq(decided_at)
      expect(changes.first).to be_frozen
    end

    it "re-registering a domain replaces the decision and logs the switch" do
      configuration.register_domain_emergency_policy(domain: "checkout", allow_global_fallback: true)
      updated = configuration.register_domain_emergency_policy(
        domain: "checkout", allow_global_fallback: false, decided_by: "new-owner"
      )

      expect(configuration.domain_emergency_policy(domain: "checkout")).to eq(updated)
      expect(configuration.domain_emergency_policy(domain: "checkout").allow_global_fallback?).to be(false)
      expect(configuration.configuration_changes.size).to eq(2)
      expect(configuration.configuration_changes.last.detail[:decided_by]).to eq("new-owner")
    end
  end

  describe "#remove_domain_emergency_policy" do
    it "deletes the decision and logs the removal" do
      configuration.register_domain_emergency_policy(domain: "checkout", allow_global_fallback: false)
      removed = configuration.remove_domain_emergency_policy(domain: "checkout")

      expect(removed.domain).to eq("checkout")
      expect(configuration.domain_emergency_policy(domain: "checkout")).to be_nil
      expect(configuration.configuration_changes.last.kind).to eq(:emergency_policy_removed)
    end
  end
end

RSpec.describe OpenFeature::SDK::Configuration, "#resolve_evaluation_trace" do
  subject(:configuration) { described_class.new }

  let(:global_provider) { OpenFeature::SDK::Provider::InMemoryProvider.new("emergency_kill_switch" => false) }
  let(:domain_provider) { OpenFeature::SDK::Provider::InMemoryProvider.new("emergency_kill_switch" => true) }
  let(:explicit_provider) { OpenFeature::SDK::Provider::InMemoryProvider.new("emergency_kill_switch" => true) }
  let(:evaluated_at) { Time.utc(2026, 12, 5, 9, 0) }

  before do
    configuration.set_provider(global_provider)
    configuration.set_provider(domain_provider, domain: "checkout")
  end

  it "orders explicit client provider above domain binding above default binding" do
    explicit_trace = configuration.resolve_evaluation_trace(
      domain: "checkout", explicit_provider: explicit_provider, evaluated_at: evaluated_at
    )
    domain_trace = configuration.resolve_evaluation_trace(domain: "checkout", evaluated_at: evaluated_at)
    default_trace = configuration.resolve_evaluation_trace(domain: "unknown", evaluated_at: evaluated_at)
    global_trace = configuration.resolve_evaluation_trace(evaluated_at: evaluated_at)
    empty_configuration = described_class.new
    none_trace = empty_configuration.resolve_evaluation_trace(domain: "nowhere", evaluated_at: evaluated_at)

    expect(explicit_trace.binding_source).to eq(OpenFeature::SDK::EvaluationTrace::SOURCE_EXPLICIT_CLIENT)
    expect(explicit_trace.provider).to be(explicit_provider)
    expect(domain_trace.binding_source).to eq(OpenFeature::SDK::EvaluationTrace::SOURCE_DOMAIN_BINDING)
    expect(domain_trace.provider).to be(domain_provider)
    expect(default_trace.binding_source).to eq(OpenFeature::SDK::EvaluationTrace::SOURCE_DEFAULT_BINDING)
    expect(default_trace.provider).to be(global_provider)
    expect(global_trace.binding_source).to eq(OpenFeature::SDK::EvaluationTrace::SOURCE_DEFAULT_BINDING)
    expect(none_trace.binding_source).to eq(OpenFeature::SDK::EvaluationTrace::SOURCE_NO_PROVIDER)
    expect(none_trace.provider).to be_nil
  end

  it "records binding switch timestamps and the current configuration version" do
    trace = configuration.resolve_evaluation_trace(domain: "checkout", evaluated_at: evaluated_at)

    expect(trace.config_version).to eq(configuration.configuration_version)
    expect(trace.bound_at).to be_a(Time)
    expect(trace.binding_updated_at).to eq(trace.bound_at)
    expect(trace.evaluated_at).to eq(evaluated_at)
    expect(trace.provider_name).to eq("In-memory Provider")
    expect(trace).to be_frozen
  end

  it "uses LEGACY approval for an unbound domain without an explicit policy" do
    trace = configuration.resolve_evaluation_trace(domain: "legacy-app", evaluated_at: evaluated_at)

    expect(trace.fallback_approval).to eq(OpenFeature::SDK::EvaluationTrace::APPROVAL_LEGACY)
    expect(trace.source).to eq(OpenFeature::SDK::EvaluationTrace::SOURCE_DEFAULT_BINDING)
    expect(trace.fallback_used?).to be(true)
    expect(trace.policy).to be_nil
  end

  it "uses APPROVED when the domain owner explicitly allows global fallback" do
    configuration.register_domain_emergency_policy(
      domain: "catalog", allow_global_fallback: true, decided_at: Time.utc(2026, 12, 3)
    )
    trace = configuration.resolve_evaluation_trace(domain: "catalog", evaluated_at: evaluated_at)

    expect(trace.fallback_approval).to eq(OpenFeature::SDK::EvaluationTrace::APPROVED)
    expect(trace.source).to eq(OpenFeature::SDK::EvaluationTrace::SOURCE_DEFAULT_BINDING)
    expect(trace.fallback_used?).to be(true)
    expect(trace.policy_decided_at).to eq(Time.utc(2026, 12, 3))
  end

  it "uses DENIED and the safe-default source when the owner forbids fallback and the domain is unbound" do
    configuration.register_domain_emergency_policy(
      domain: "inventory", allow_global_fallback: false, safe_default: true
    )
    trace = configuration.resolve_evaluation_trace(domain: "inventory", evaluated_at: evaluated_at)

    expect(trace.fallback_approval).to eq(OpenFeature::SDK::EvaluationTrace::DENIED)
    expect(trace.source).to eq(OpenFeature::SDK::EvaluationTrace::SOURCE_SAFE_DEFAULT)
    expect(trace.safe_default_applied?).to be(true)
    expect(trace.safe_default).to be(true)
    # The precedence winner is still recorded for audit, but the value source is the safe default.
    expect(trace.binding_source).to eq(OpenFeature::SDK::EvaluationTrace::SOURCE_DEFAULT_BINDING)
    expect(trace.provider).to be(global_provider)
  end

  it "does not invoke the fallback convention when a domain binding or explicit client wins" do
    configuration.register_domain_emergency_policy(domain: "checkout", allow_global_fallback: false)

    domain_trace = configuration.resolve_evaluation_trace(domain: "checkout")
    explicit_trace = configuration.resolve_evaluation_trace(domain: "checkout", explicit_provider: explicit_provider)

    expect(domain_trace.fallback_approval).to eq(OpenFeature::SDK::EvaluationTrace::APPROVAL_NOT_REQUIRED)
    expect(domain_trace.source).to eq(OpenFeature::SDK::EvaluationTrace::SOURCE_DOMAIN_BINDING)
    expect(explicit_trace.fallback_approval).to eq(OpenFeature::SDK::EvaluationTrace::APPROVAL_NOT_REQUIRED)
    expect(explicit_trace.source).to eq(OpenFeature::SDK::EvaluationTrace::SOURCE_EXPLICIT_CLIENT)
  end

  it "applies the safe default for a denied domain even when no provider is bound at all" do
    empty = described_class.new
    empty.register_domain_emergency_policy(domain: "solo", allow_global_fallback: false, safe_default: true)

    trace = empty.resolve_evaluation_trace(domain: "solo")

    expect(trace.binding_source).to eq(OpenFeature::SDK::EvaluationTrace::SOURCE_NO_PROVIDER)
    expect(trace.fallback_approval).to eq(OpenFeature::SDK::EvaluationTrace::DENIED)
    expect(trace.source).to eq(OpenFeature::SDK::EvaluationTrace::SOURCE_SAFE_DEFAULT)
  end

  it "keeps an earlier trace stable after a rebind advances the configuration version" do
    first = configuration.resolve_evaluation_trace(domain: "checkout")
    replacement = OpenFeature::SDK::Provider::InMemoryProvider.new("emergency_kill_switch" => false)

    configuration.set_provider(replacement, domain: "checkout")
    second = configuration.resolve_evaluation_trace(domain: "checkout")

    expect(first.config_version).to be < second.config_version
    expect(first.provider).to be(domain_provider)
    expect(second.provider).to be(replacement)
    expect(first.binding_updated_at).to be <= second.binding_updated_at
    rebind = configuration.configuration_changes.find { |change| change.kind == :provider_rebound && change.domain == "checkout" }
    expect(rebind.version).to eq(second.config_version)
  end
end

# A minimal provider duck-type that records boolean fetches, used to prove the
# denied fallback path never consults the global provider.
class CountingBooleanProvider
  attr_reader :boolean_calls, :metadata

  def initialize(flags = {})
    @flags = flags
    @boolean_calls = 0
    @metadata = OpenFeature::SDK::Provider::ProviderMetadata.new(name: "Counting Provider").freeze
  end

  def fetch_boolean_value(flag_key:, default_value:, evaluation_context: nil)
    @boolean_calls += 1
    if @flags.key?(flag_key)
      OpenFeature::SDK::Provider::ResolutionDetails.new(
        value: @flags[flag_key], reason: OpenFeature::SDK::Provider::Reason::STATIC
      )
    else
      OpenFeature::SDK::Provider::ResolutionDetails.new(
        value: default_value, reason: OpenFeature::SDK::Provider::Reason::DEFAULT
      )
    end
  end
end

RSpec.describe OpenFeature::SDK::Client, "#fetch_emergency_switch_details" do
  let(:configuration) { OpenFeature::SDK::Configuration.new }
  let(:global_provider) do
    CountingBooleanProvider.new("emergency_kill_switch" => false, "ordinary_experiment" => true)
  end

  before { configuration.set_provider(global_provider) }

  def client_for(domain:, provider: nil)
    described_class.new(provider: provider, domain: domain, configuration: configuration)
  end

  it "preserves legacy behavior for a domain with no policy: the global provider decides" do
    client = client_for(domain: "legacy-app")

    decision = client.fetch_emergency_switch_details(evaluated_at: Time.utc(2026, 12, 5))

    expect(decision.value).to be(false)
    expect(decision.engaged?).to be(false)
    expect(decision.reason).to eq(OpenFeature::SDK::Provider::Reason::STATIC)
    expect(decision.approval).to eq(OpenFeature::SDK::EvaluationTrace::APPROVAL_LEGACY)
    expect(decision.source).to eq(OpenFeature::SDK::EvaluationTrace::SOURCE_DEFAULT_BINDING)
    expect(global_provider.boolean_calls).to eq(1)
  end

  it "uses the global value when the domain owner explicitly approves fallback" do
    configuration.register_domain_emergency_policy(domain: "catalog", allow_global_fallback: true)
    decision = client_for(domain: "catalog").fetch_emergency_switch_details

    expect(decision.approval).to eq(OpenFeature::SDK::EvaluationTrace::APPROVED)
    expect(decision.value).to be(false)
    expect(global_provider.boolean_calls).to eq(1)
  end

  it "returns the policy safe default for a denied unbound domain without calling the global provider" do
    configuration.register_domain_emergency_policy(
      domain: "inventory", allow_global_fallback: false, safe_default: true,
      decided_by: "inventory-owner"
    )
    client = client_for(domain: "inventory")

    decision = client.fetch_emergency_switch_details

    expect(decision.value).to be(true)
    expect(decision.engaged?).to be(true)
    expect(decision.reason).to eq(OpenFeature::SDK::Provider::Reason::DEFAULT)
    expect(decision.approval).to eq(OpenFeature::SDK::EvaluationTrace::DENIED)
    expect(decision.source).to eq(OpenFeature::SDK::EvaluationTrace::SOURCE_SAFE_DEFAULT)
    expect(decision.safe_default_applied?).to be(true)
    expect(decision.trace.policy.decided_by).to eq("inventory-owner")
    expect(global_provider.boolean_calls).to eq(0)
  end

  it "honors an explicit false safe default instead of treating it as missing" do
    configuration.register_domain_emergency_policy(
      domain: "observe", allow_global_fallback: false, safe_default: false
    )
    decision = client_for(domain: "observe").fetch_emergency_switch_details

    expect(decision.value).to be(false)
    expect(decision.engaged?).to be(false)
    expect(decision.source).to eq(OpenFeature::SDK::EvaluationTrace::SOURCE_SAFE_DEFAULT)
    expect(global_provider.boolean_calls).to eq(0)
  end

  it "uses the caller default_value when the resolved provider lacks the emergency flag" do
    sparse = CountingBooleanProvider.new({})
    configuration.set_provider(sparse, domain: "sparse-domain")
    decision = client_for(domain: "sparse-domain").fetch_emergency_switch_details(default_value: false)

    expect(decision.value).to be(false)
    expect(decision.reason).to eq(OpenFeature::SDK::Provider::Reason::DEFAULT)
    expect(sparse.boolean_calls).to eq(1)
  end

  it "rejects a non-boolean emergency default value" do
    expect { client_for(domain: "legacy-app").fetch_emergency_switch_details(default_value: "yes") }
      .to raise_error(ArgumentError, /boolean/)
  end

  it "lets a bound domain provider decide even when its policy denies global fallback" do
    domain_provider = CountingBooleanProvider.new("emergency_kill_switch" => true)
    configuration.set_provider(domain_provider, domain: "payments")
    configuration.register_domain_emergency_policy(domain: "payments", allow_global_fallback: false)

    decision = client_for(domain: "payments").fetch_emergency_switch_details

    expect(decision.value).to be(true)
    expect(decision.engaged?).to be(true)
    expect(decision.binding_source).to eq(OpenFeature::SDK::EvaluationTrace::SOURCE_DOMAIN_BINDING)
    expect(decision.approval).to eq(OpenFeature::SDK::EvaluationTrace::APPROVAL_NOT_REQUIRED)
    expect(domain_provider.boolean_calls).to eq(1)
    expect(global_provider.boolean_calls).to eq(0)
  end

  it "gives an explicitly bound client provider the highest precedence over policy and domain binding" do
    configuration.register_domain_emergency_policy(domain: "experiment-clients", allow_global_fallback: false)
    configuration.set_provider(CountingBooleanProvider.new("emergency_kill_switch" => false), domain: "experiment-clients")
    explicit = CountingBooleanProvider.new("emergency_kill_switch" => true)
    client = client_for(domain: "experiment-clients", provider: explicit)

    decision = client.fetch_emergency_switch_details

    expect(decision.binding_source).to eq(OpenFeature::SDK::EvaluationTrace::SOURCE_EXPLICIT_CLIENT)
    expect(decision.trace.provider).to be(explicit)
    expect(decision.value).to be(true)
    expect(decision.approval).to eq(OpenFeature::SDK::EvaluationTrace::APPROVAL_NOT_REQUIRED)
  end

  it "exposes the full auditable decision hash" do
    configuration.register_domain_emergency_policy(domain: "inventory", allow_global_fallback: false, safe_default: true)
    decision = client_for(domain: "inventory").fetch_emergency_switch_details(evaluated_at: Time.utc(2026, 12, 5))

    hash = decision.to_h
    expect(hash[:flag_key]).to eq("emergency_kill_switch")
    expect(hash[:engaged]).to be(true)
    expect(hash[:approval]).to eq("DENIED")
    expect(hash[:source]).to eq("SAFE_DEFAULT")
    expect(hash[:trace][:evaluated_at]).to eq("2026-12-05T00:00:00Z")
    expect(decision.trace_hash[:fallback_approval]).to eq("DENIED")
  end

  it "keeps ordinary product experiment calls on the original path despite a deny policy" do
    configuration.register_domain_emergency_policy(domain: "inventory", allow_global_fallback: false, safe_default: true)
    client = client_for(domain: "inventory")

    # The emergency path fails closed and does not touch the global provider...
    expect(client.fetch_emergency_switch_details.value).to be(true)
    expect(global_provider.boolean_calls).to eq(0)

    # ...while the unchanged ordinary call still resolves through the default binding.
    value = client.fetch_boolean_value(flag_key: "ordinary_experiment", default_value: false)
    expect(value).to be(true)
    expect(global_provider.boolean_calls).to eq(1)
  end

  it "still returns caller defaults through the original call for unknown flags" do
    client = client_for(domain: "legacy-app")
    expect(client.fetch_boolean_value(flag_key: "missing_experiment", default_value: false)).to be(false)
  end
end

RSpec.describe OpenFeature::SDK::EmergencySwitch do
  let(:configuration) { OpenFeature::SDK::Configuration.new }

  it "wraps a client and reports engagement plus runtime status" do
    global = OpenFeature::SDK::Provider::InMemoryProvider.new("emergency_kill_switch" => false)
    configuration.set_provider(global)
    configuration.register_domain_emergency_policy(domain: "checkout", allow_global_fallback: false, safe_default: true)
    client = OpenFeature::SDK::Client.new(domain: "checkout", configuration: configuration)

    switch = described_class.new(client)

    expect(switch.flag_key).to eq("emergency_kill_switch")
    expect(switch.engaged?).to be(true)
    status = switch.runtime_status
    expect(status[:fallback_approval]).to eq("DENIED")
    expect(status[:source]).to eq("SAFE_DEFAULT")
    expect(status[:domain]).to eq("checkout")
  end

  it "uses a domain-bound provider through the facade" do
    domain_provider = OpenFeature::SDK::Provider::InMemoryProvider.new("emergency_kill_switch" => true)
    configuration.set_provider(domain_provider, domain: "payments")
    client = OpenFeature::SDK::Client.new(domain: "payments", configuration: configuration)

    switch = described_class.new(client, flag_key: "emergency_kill_switch")
    decision = switch.evaluate

    expect(switch.engaged?).to be(true)
    expect(decision.source).to eq("DOMAIN_BINDING")
  end
end

RSpec.describe OpenFeature::SDK::API, "domain emergency delegation" do
  it "exposes the policy and trace operations through the API delegators" do
    api = OpenFeature::SDK::API.instance

    expect(api).to respond_to(:register_domain_emergency_policy)
    expect(api).to respond_to(:domain_emergency_policy)
    expect(api).to respond_to(:resolve_evaluation_trace)
    expect(api).to respond_to(:emergency_runtime_status)
    expect(api).to respond_to(:configuration_changes)
    expect(OpenFeature::SDK).to respond_to(:register_domain_emergency_policy)
  end
end
