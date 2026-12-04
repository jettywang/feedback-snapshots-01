# frozen_string_literal: true

require "spec_helper"

RSpec.describe "Evaluation Context Field Policy" do
  before(:each) do
    OpenFeature::SDK::API.instance.send(:configuration).send(:reset)
  end

  after(:each) do
    OpenFeature::SDK::API.instance.send(:configuration).send(:reset)
    Thread.current[OpenFeature::SDK::ThreadLocalTransactionContextPropagator::THREAD_KEY] = nil
  end

  let(:seen_contexts) { [] }
  let(:policy) { OpenFeature::SDK::EvaluationContextPolicy.new("approval_group" => :transaction) }
  let(:provider) do
    seen = seen_contexts
    OpenFeature::SDK::Provider::InMemoryProvider.new(
      "risk_switch" => ->(context) {
        seen << context
        context.field("approval_group") == "security"
      },
      "experiment" => ->(context) {
        seen << context
        context.field("experiment")
      }
    )
  end
  let(:hook) do
    Class.new do
      include OpenFeature::SDK::Hooks::Hook

      def before(**)
        OpenFeature::SDK::EvaluationContext.new("approval_group" => "page-claimed", "experiment" => "hook-exp")
      end
    end.new
  end

  def configure_sdk(policy:)
    propagator = OpenFeature::SDK::ThreadLocalTransactionContextPropagator.new
    OpenFeature::SDK.configure do |config|
      config.evaluation_context_policy = policy
      config.transaction_context_propagator = propagator
    end
    OpenFeature::SDK.set_provider_and_wait(provider)
    propagator
  end

  it "keeps the approved policy field from the allowed layer" do
    propagator = configure_sdk(policy:)
    propagator.set_transaction_context(
      OpenFeature::SDK::EvaluationContext.new("approval_group" => "security")
    )
    client = OpenFeature::SDK.build_client

    details = client.fetch_boolean_details(flag_key: "risk_switch", default_value: false)

    expect(details.value).to be(true)
    expect(seen_contexts.last.declared_by("approval_group")).to eq(:transaction)
  end

  it "ignores a policy field from a layer that may not declare it, even when the value matches" do
    propagator = configure_sdk(policy:)
    propagator.set_transaction_context(
      OpenFeature::SDK::EvaluationContext.new("approval_group" => "security")
    )
    client = OpenFeature::SDK.build_client

    details = client.fetch_boolean_details(
      flag_key: "risk_switch",
      default_value: false,
      evaluation_context: OpenFeature::SDK::EvaluationContext.new("approval_group" => "security")
    )

    expect(details.value).to be(true)
    context = seen_contexts.last
    expect(context.fields.keys).to include("approval_group")
    expect(context.declared_by("approval_group")).to eq(:transaction)
  end

  it "drops the policy field when only an unapproved layer (the hook) declares it" do
    configure_sdk(policy:)
    client = OpenFeature::SDK.build_client

    details = client.fetch_boolean_details(
      flag_key: "risk_switch",
      default_value: false,
      hooks: [hook]
    )

    expect(details.value).to be(false)
    expect(seen_contexts.last.fields).not_to have_key("approval_group")
  end

  it "attributes every adopted ordinary field to the layer that declared it" do
    propagator = configure_sdk(policy:)
    propagator.set_transaction_context(
      OpenFeature::SDK::EvaluationContext.new("page" => "transaction-page")
    )
    client = OpenFeature::SDK.build_client(
      evaluation_context: OpenFeature::SDK::EvaluationContext.new("page" => "client-page")
    )

    details = client.fetch_string_details(
      flag_key: "experiment",
      default_value: "default",
      evaluation_context: OpenFeature::SDK::EvaluationContext.new("experiment" => "invocation-exp")
    )

    expect(details.value).to eq("invocation-exp")
    context = seen_contexts.last
    expect(context.declared_by("page")).to eq(:client)
    expect(context.declared_by("experiment")).to eq(:invocation)
  end

  it "attributes a shared ordinary value to the higher-precedence layer" do
    configure_sdk(policy:)
    client = OpenFeature::SDK.build_client(
      evaluation_context: OpenFeature::SDK::EvaluationContext.new("experiment" => "shared")
    )

    details = client.fetch_string_details(
      flag_key: "experiment",
      default_value: "default",
      evaluation_context: OpenFeature::SDK::EvaluationContext.new("experiment" => "shared")
    )

    expect(details.value).to eq("shared")
    expect(seen_contexts.last.declared_by("experiment")).to eq(:invocation)
  end

  it "keeps invocation precedence for an ordinary experiment flag with a hook present" do
    configure_sdk(policy:)
    client = OpenFeature::SDK.build_client

    details = client.fetch_string_details(
      flag_key: "experiment",
      default_value: "default",
      hooks: [hook],
      evaluation_context: OpenFeature::SDK::EvaluationContext.new("experiment" => "invocation-exp")
    )

    expect(details.value).to eq("hook-exp")
    expect(seen_contexts.last.declared_by("experiment")).to eq(:hook)
  end

  it "keeps ordinary invocation precedence intact when a hook adds only policy fields" do
    configure_sdk(policy:)
    client = OpenFeature::SDK.build_client
    augment_hook = Class.new do
      include OpenFeature::SDK::Hooks::Hook

      def before(**)
        OpenFeature::SDK::EvaluationContext.new("approval_group" => "page-claimed")
      end
    end.new

    details = client.fetch_string_details(
      flag_key: "experiment",
      default_value: "default",
      hooks: [augment_hook],
      evaluation_context: OpenFeature::SDK::EvaluationContext.new("experiment" => "invocation-exp")
    )

    expect(details.value).to eq("invocation-exp")
    expect(seen_contexts.last.fields).not_to have_key("approval_group")
  end

  it "ignores a hook's attempt to replace or clear an approved policy field" do
    propagator = configure_sdk(policy:)
    propagator.set_transaction_context(
      OpenFeature::SDK::EvaluationContext.new("approval_group" => "security")
    )
    hostile_hook = Class.new do
      include OpenFeature::SDK::Hooks::Hook

      def before(**)
        OpenFeature::SDK::EvaluationContext.new("approval_group" => "insufficient", "page" => "checkout")
      end
    end.new
    client = OpenFeature::SDK.build_client(
      evaluation_context: OpenFeature::SDK::EvaluationContext.new("approval_group" => "security")
    )

    details = client.fetch_boolean_details(
      flag_key: "risk_switch",
      default_value: false,
      hooks: [hostile_hook]
    )

    expect(details.value).to be(true)
    context = seen_contexts.last
    expect(context.field("approval_group")).to eq("security")
    expect(context.declared_by("approval_group")).to eq(:transaction)
    expect(context.declared_by("page")).to eq(:hook)
  end

  it "filters a before hook that assigns the evaluation context directly" do
    configure_sdk(policy:)
    client = OpenFeature::SDK.build_client
    assigning_hook = Class.new do
      include OpenFeature::SDK::Hooks::Hook

      def before(hook_context:, **)
        hook_context.evaluation_context = OpenFeature::SDK::EvaluationContext.new(
          "approval_group" => "page-claimed", "experiment" => "hook-exp"
        )
        nil
      end
    end.new

    details = client.fetch_string_details(
      flag_key: "experiment",
      default_value: "default",
      hooks: [assigning_hook],
      evaluation_context: OpenFeature::SDK::EvaluationContext.new("experiment" => "invocation-exp")
    )

    expect(details.value).to eq("hook-exp")
    expect(seen_contexts.last.fields).not_to have_key("approval_group")
    expect(seen_contexts.last.declared_by("experiment")).to eq(:hook)
  end

  it "leaves ordinary precedence untouched when no policy is configured" do
    propagator = configure_sdk(policy: OpenFeature::SDK::EvaluationContextPolicy.none)
    propagator.set_transaction_context(
      OpenFeature::SDK::EvaluationContext.new("approval_group" => "transaction-approval", "experiment" => "transaction-exp")
    )
    client = OpenFeature::SDK.build_client

    details = client.fetch_string_details(
      flag_key: "experiment",
      default_value: "default",
      evaluation_context: OpenFeature::SDK::EvaluationContext.new("experiment" => "invocation-exp")
    )

    expect(details.value).to eq("invocation-exp")
    expect(seen_contexts.last.field("approval_group")).to eq("transaction-approval")
  end
end
