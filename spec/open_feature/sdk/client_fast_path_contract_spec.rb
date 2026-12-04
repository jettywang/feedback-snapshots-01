# frozen_string_literal: true

require "spec_helper"

# Approval contract for the hook-free fast path in Client#fetch_details.
#
# Removing every monitoring hook must not change how a flag value is selected or how a
# default value is explained. Each fact below is evaluated twice — once with no hooks
# (the lightweight fast path) and once with an empty hook registered (the full hook
# lifecycle) — and the evaluation details, the direct return value, and the number of
# provider fetches must match. The fast path must stay lightweight: exactly one fetch,
# no hook executor, no extra observation of the provider before taking its value.
RSpec.describe OpenFeature::SDK::Client do
  subject(:client) { described_class.new(provider: provider) }

  let(:flag_key) { "safety-flag" }

  # Duck-type provider that records how many times each typed fetch ran, so the
  # contract can assert each path fetches exactly once (or never, when short-circuited).
  let(:counting_provider_class) do
    Class.new do
      attr_reader :fetch_counts, :metadata

      def initialize(resolution)
        @resolution = resolution
        @fetch_counts = Hash.new(0)
        @metadata = OpenFeature::SDK::Provider::ProviderMetadata.new(name: "counting-provider").freeze
      end

      OpenFeature::SDK::Client::RESULT_TYPE.each do |type|
        define_method(:"fetch_#{type}_value") do |flag_key:, default_value:, evaluation_context: nil|
          @fetch_counts[type] += 1
          @resolution
        end
      end
    end
  end

  # A hook that implements every lifecycle stage as a no-op.
  let(:empty_hook) { Class.new { include OpenFeature::SDK::Hooks::Hook }.new }

  let(:hooked_client) do
    described_class.new(provider: provider).tap { |c| c.add_hooks(empty_hook) }
  end

  # The parts of a result that must stay consistent once an empty hook is registered.
  def expect_same_details(fast, hooked)
    expect(hooked.flag_key).to eq(fast.flag_key)
    expect(hooked.value).to eq(fast.value)
    expect(hooked.reason).to eq(fast.reason)
    expect(hooked.variant).to eq(fast.variant)
    expect(hooked.error_code).to eq(fast.error_code)
    expect(hooked.error_message).to eq(fast.error_message)
    expect(hooked.flag_metadata).to eq(fast.flag_metadata)
  end

  context "Fact 1: provider value happens to equal the default" do
    # Value equals the default, but the details must show the provider is the real
    # source of the adopted value (reason/variant/metadata), not a default fallback.
    let(:provider) do
      counting_provider_class.new(
        OpenFeature::SDK::Provider::ResolutionDetails.new(
          value: false,
          reason: OpenFeature::SDK::Provider::Reason::TARGETING_MATCH,
          variant: "control",
          flag_metadata: {"source" => "provider"}
        )
      )
    end

    it "reports the provider as the source, with identical details in both paths" do
      fast = client.fetch_boolean_details(flag_key: flag_key, default_value: false)
      expect(provider.fetch_counts[:boolean]).to eq(1)

      expect(fast.value).to be(false)
      expect(fast.reason).to eq(OpenFeature::SDK::Provider::Reason::TARGETING_MATCH)
      expect(fast.variant).to eq("control")
      expect(fast.error_code).to be_nil
      expect(fast.error_message).to be_nil
      expect(fast.flag_metadata).to eq("source" => "provider")

      hooked = hooked_client.fetch_boolean_details(flag_key: flag_key, default_value: false)
      expect(provider.fetch_counts[:boolean]).to eq(2) # empty hook: exactly one more fetch

      expect_same_details(fast, hooked)
    end

    it "returns the same direct value in both paths" do
      expect(client.fetch_boolean_value(flag_key: flag_key, default_value: false)).to be(false)
      expect(hooked_client.fetch_boolean_value(flag_key: flag_key, default_value: false)).to be(false)
    end

    it "keeps the no-hook path lightweight: one fetch, no hook executor" do
      expect(OpenFeature::SDK::Hooks::HookExecutor).not_to receive(:new)

      client.fetch_boolean_details(flag_key: flag_key, default_value: false)

      expect(provider.fetch_counts[:boolean]).to eq(1)
    end
  end

  context "Fact 2: provider not ready" do
    before { OpenFeature::SDK.configuration.send(:reset) }
    after { OpenFeature::SDK.configuration.send(:reset) }

    let(:provider) do
      counting_provider_class.new(
        OpenFeature::SDK::Provider::ResolutionDetails.new(
          value: false,
          reason: OpenFeature::SDK::Provider::Reason::STATIC
        )
      )
    end

    subject(:client) { OpenFeature::SDK.build_client }

    let(:hooked_client) do
      OpenFeature::SDK.build_client.tap { |c| c.add_hooks(empty_hook) }
    end

    before do
      OpenFeature::SDK.set_provider_and_wait(provider)
      allow(OpenFeature::SDK.configuration).to receive(:provider_state)
        .with(provider).and_return(OpenFeature::SDK::ProviderState::NOT_READY)
    end

    it "short-circuits to the default with identical details in both paths, never consulting the provider" do
      fast = client.fetch_boolean_details(flag_key: flag_key, default_value: true)
      expect(provider.fetch_counts[:boolean]).to eq(0)

      expect(fast.value).to be(true)
      expect(fast.reason).to eq(OpenFeature::SDK::Provider::Reason::ERROR)
      expect(fast.error_code).to eq(OpenFeature::SDK::Provider::ErrorCode::PROVIDER_NOT_READY)

      hooked = hooked_client.fetch_boolean_details(flag_key: flag_key, default_value: true)
      expect(provider.fetch_counts[:boolean]).to eq(0) # hook ceremony must not add a fetch

      expect_same_details(fast, hooked)
    end

    it "returns the default as the direct value in both paths" do
      expect(client.fetch_boolean_value(flag_key: flag_key, default_value: true)).to be(true)
      expect(hooked_client.fetch_boolean_value(flag_key: flag_key, default_value: true)).to be(true)
      expect(provider.fetch_counts[:boolean]).to eq(0)
    end
  end

  context "Fact 3: provider result has the wrong type" do
    let(:provider) do
      counting_provider_class.new(
        OpenFeature::SDK::Provider::ResolutionDetails.new(
          value: "not-a-boolean",
          reason: OpenFeature::SDK::Provider::Reason::STATIC,
          flag_metadata: {"source" => "provider"}
        )
      )
    end

    it "falls back to the default with TYPE_MISMATCH, with identical details in both paths" do
      fast = client.fetch_boolean_details(flag_key: flag_key, default_value: false)
      expect(provider.fetch_counts[:boolean]).to eq(1)

      expect(fast.value).to be(false)
      expect(fast.reason).to eq(OpenFeature::SDK::Provider::Reason::ERROR)
      expect(fast.error_code).to eq(OpenFeature::SDK::Provider::ErrorCode::TYPE_MISMATCH)
      expect(fast.error_message).to eq("Expected boolean, got String")
      expect(fast.flag_metadata).to eq("source" => "provider")

      hooked = hooked_client.fetch_boolean_details(flag_key: flag_key, default_value: false)
      expect(provider.fetch_counts[:boolean]).to eq(2)

      expect_same_details(fast, hooked)
    end

    it "returns the default as the direct value in both paths" do
      expect(client.fetch_boolean_value(flag_key: flag_key, default_value: false)).to be(false)
      expect(hooked_client.fetch_boolean_value(flag_key: flag_key, default_value: false)).to be(false)
    end
  end

  context "Default-value type checks (unchanged by hooks)" do
    let(:provider) do
      counting_provider_class.new(
        OpenFeature::SDK::Provider::ResolutionDetails.new(
          value: {"on" => true},
          reason: OpenFeature::SDK::Provider::Reason::STATIC
        )
      )
    end

    it "rejects a non-boolean default before any fetch, in both paths" do
      expect { client.fetch_boolean_details(flag_key: flag_key, default_value: "false") }
        .to raise_error(ArgumentError, "Default value for boolean must be TrueClass or FalseClass, got String")
      expect { hooked_client.fetch_boolean_details(flag_key: flag_key, default_value: "false") }
        .to raise_error(ArgumentError, "Default value for boolean must be TrueClass or FalseClass, got String")

      expect(provider.fetch_counts[:boolean]).to eq(0)
    end

    it "rejects a non-object default before any fetch, in both paths" do
      expect { client.fetch_object_details(flag_key: flag_key, default_value: 42) }
        .to raise_error(ArgumentError, "Default value for object must be Array or Hash, got Integer")
      expect { hooked_client.fetch_object_details(flag_key: flag_key, default_value: 42) }
        .to raise_error(ArgumentError, "Default value for object must be Array or Hash, got Integer")

      expect(provider.fetch_counts[:object]).to eq(0)
    end

    it "accepts Hash and Array object defaults in both paths" do
      expect(client.fetch_object_value(flag_key: flag_key, default_value: {"on" => false})).to eq("on" => true)
      expect(hooked_client.fetch_object_value(flag_key: flag_key, default_value: ["fallback"])).to eq("on" => true)

      expect(provider.fetch_counts[:object]).to eq(2)
    end
  end
end
