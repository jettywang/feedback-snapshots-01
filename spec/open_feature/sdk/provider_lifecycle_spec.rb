# frozen_string_literal: true

require "spec_helper"

# Regression: provider instances are reference-counted by identity across domains
# (spec 1.1.2.3). Two providers may compare equal by value, share a metadata name,
# and resolve identical flag values, yet remain distinct instances with independent
# lifecycles. An instance may only be shut down once its last real reference leaves.
RSpec.describe "Provider lifecycle across domains" do
  # Countable in-memory provider. Records every evaluation it serves and every
  # shutdown that runs to completion, tagged with its own object_id. Equality is
  # value-based on purpose: two instances wrapping the same flags are ==, eql? and
  # hash-equal, so bookkeeping that merges them by comparison instead of identity
  # is observably wrong.
  let(:provider_class) do
    Class.new(OpenFeature::SDK::Provider::InMemoryProvider) do
      attr_reader :shutdown_attempts, :shutdown_completions

      def initialize(flags, timeline:)
        super(flags)
        @equivalence_key = flags
        @timeline = timeline
        @shutdown_attempts = 0
        @shutdown_completions = 0
        @shutdown_blocked = false
      end

      def block_shutdown!
        @shutdown_blocked = true
      end

      def shutdown
        @shutdown_attempts += 1
        raise StandardError, "shutdown blocked" if @shutdown_blocked

        @shutdown_completions += 1
        @timeline << [:shutdown, object_id]
      end

      def fetch_string_value(flag_key:, default_value:, evaluation_context: nil)
        @timeline << [:evaluate, object_id, flag_key]
        super
      end

      def ==(other)
        other.is_a?(self.class) && other.equivalence_key == equivalence_key
      end

      def eql?(other)
        self == other
      end

      def hash
        [self.class, equivalence_key].hash
      end

      protected

      attr_reader :equivalence_key
    end
  end

  let(:configuration) { OpenFeature::SDK::Configuration.new }
  let(:timeline) { [] }
  let(:flags) { {"greeting" => "hello"} }
  let(:first_provider) { provider_class.new(flags, timeline:) }
  let(:second_provider) { provider_class.new(flags, timeline:) }
  let(:third_provider) { provider_class.new(flags, timeline:) }

  def bind(domain, provider)
    configuration.set_provider_and_wait(provider, domain:)
    timeline << [:bind, domain, provider.object_id]
  end

  def evaluate(domain, flag_key = "greeting")
    timeline << [:call, domain, flag_key]
    OpenFeature::SDK::Client.new(domain:, configuration:).fetch_string_value(flag_key:, default_value: "default")
  end

  it "cannot tell the two instances apart by name, equality, or output" do
    expect(first_provider).not_to be(second_provider)
    expect(first_provider).to eq(second_provider)
    expect(first_provider).to eql(second_provider)
    expect(first_provider.hash).to eq(second_provider.hash)
    expect(Set[first_provider, second_provider].size).to eq(1)
    expect(first_provider.metadata.name).to eq(second_provider.metadata.name)

    first_output = first_provider.fetch_string_value(flag_key: "greeting", default_value: "default").value
    second_output = second_provider.fetch_string_value(flag_key: "greeting", default_value: "default").value
    expect(first_output).to eq(second_output)
  end

  it "shuts an instance down only when its last real reference leaves" do
    bind("alpha", first_provider)
    bind("beta", second_provider)
    bind("gamma", first_provider) # third domain reuses the first instance

    expect(configuration.provider(domain: "alpha")).to be(first_provider)
    expect(configuration.provider(domain: "beta")).to be(second_provider)
    expect(configuration.provider(domain: "gamma")).to be(first_provider)
    expect(timeline).to eq([
      [:bind, "alpha", first_provider.object_id],
      [:bind, "beta", second_provider.object_id],
      [:bind, "gamma", first_provider.object_id]
    ])

    # Each domain is evaluated by the instance it actually holds
    expect(evaluate("alpha")).to eq("hello")
    expect(timeline.last(2)).to eq([[:call, "alpha", "greeting"], [:evaluate, first_provider.object_id, "greeting"]])
    expect(evaluate("beta")).to eq("hello")
    expect(timeline.last(2)).to eq([[:call, "beta", "greeting"], [:evaluate, second_provider.object_id, "greeting"]])
    expect(evaluate("gamma")).to eq("hello")
    expect(timeline.last(2)).to eq([[:call, "gamma", "greeting"], [:evaluate, first_provider.object_id, "greeting"]])

    # Block the old provider's normal shutdown, then switch beta
    second_provider.block_shutdown!
    bind("beta", third_provider)
    expect(second_provider.shutdown_attempts).to eq(1)
    expect(second_provider.shutdown_completions).to eq(0)
    expect(first_provider.shutdown_attempts).to eq(0)

    # The other domains keep evaluating through the same live instances
    expect(evaluate("alpha")).to eq("hello")
    expect(timeline.last(2)).to eq([[:call, "alpha", "greeting"], [:evaluate, first_provider.object_id, "greeting"]])
    expect(evaluate("beta")).to eq("hello")
    expect(timeline.last(2)).to eq([[:call, "beta", "greeting"], [:evaluate, third_provider.object_id, "greeting"]])
    expect(evaluate("gamma")).to eq("hello")
    expect(timeline.last(2)).to eq([[:call, "gamma", "greeting"], [:evaluate, first_provider.object_id, "greeting"]])

    # Unbind alpha: gamma still holds the first instance, so nothing may end
    bind("alpha", third_provider)
    expect(first_provider.shutdown_attempts).to eq(0)
    expect(evaluate("gamma")).to eq("hello")
    expect(timeline.last(2)).to eq([[:call, "gamma", "greeting"], [:evaluate, first_provider.object_id, "greeting"]])

    # Unbind gamma: the last real reference leaves, shutdown runs exactly once
    bind("gamma", third_provider)
    expect(first_provider.shutdown_attempts).to eq(1)
    expect(first_provider.shutdown_completions).to eq(1)

    # Full shutdown: the third provider, bound to three domains, ends exactly once
    configuration.shutdown
    expect(third_provider.shutdown_completions).to eq(1)

    expect(timeline).to eq([
      [:bind, "alpha", first_provider.object_id],
      [:bind, "beta", second_provider.object_id],
      [:bind, "gamma", first_provider.object_id],
      [:call, "alpha", "greeting"], [:evaluate, first_provider.object_id, "greeting"],
      [:call, "beta", "greeting"], [:evaluate, second_provider.object_id, "greeting"],
      [:call, "gamma", "greeting"], [:evaluate, first_provider.object_id, "greeting"],
      [:bind, "beta", third_provider.object_id],
      [:call, "alpha", "greeting"], [:evaluate, first_provider.object_id, "greeting"],
      [:call, "beta", "greeting"], [:evaluate, third_provider.object_id, "greeting"],
      [:call, "gamma", "greeting"], [:evaluate, first_provider.object_id, "greeting"],
      [:bind, "alpha", third_provider.object_id],
      [:call, "gamma", "greeting"], [:evaluate, first_provider.object_id, "greeting"],
      [:shutdown, first_provider.object_id],
      [:bind, "gamma", third_provider.object_id],
      [:shutdown, third_provider.object_id]
    ])
  end

  it "keeps existing bindings working when registering a new provider fails" do
    bind("alpha", first_provider)
    bind("gamma", first_provider)

    failing_provider = provider_class.new(flags, timeline:)
    allow(failing_provider).to receive(:init).and_raise(StandardError, "init boom")

    expect do
      configuration.set_provider_and_wait(failing_provider, domain: "delta")
    end.to raise_error(OpenFeature::SDK::ProviderInitializationError)

    # The failed registration leaves the old relationships untouched
    expect(configuration.provider(domain: "alpha")).to be(first_provider)
    expect(configuration.provider(domain: "gamma")).to be(first_provider)
    expect(first_provider.shutdown_attempts).to eq(0)
    expect(failing_provider.shutdown_attempts).to eq(0)

    expect(evaluate("alpha")).to eq("hello")
    expect(timeline.last(2)).to eq([[:call, "alpha", "greeting"], [:evaluate, first_provider.object_id, "greeting"]])
    expect(evaluate("gamma")).to eq("hello")
    expect(timeline.last(2)).to eq([[:call, "gamma", "greeting"], [:evaluate, first_provider.object_id, "greeting"]])

    expect(timeline).to eq([
      [:bind, "alpha", first_provider.object_id],
      [:bind, "gamma", first_provider.object_id],
      [:call, "alpha", "greeting"], [:evaluate, first_provider.object_id, "greeting"],
      [:call, "gamma", "greeting"], [:evaluate, first_provider.object_id, "greeting"]
    ])
  end
end
