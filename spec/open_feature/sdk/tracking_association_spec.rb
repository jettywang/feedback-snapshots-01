# frozen_string_literal: true

require "spec_helper"

RSpec.describe OpenFeature::SDK::TrackingAssociation do
  let(:flag_key) { "account-settings-v2" }

  before(:each) do
    OpenFeature::SDK::API.instance.send(:configuration).send(:reset)
  end

  # In-memory provider where the flag is approved only for verified plan members,
  # recording every tracking event the SDK hands to it.
  def build_provider(recorded_events, with_tracking: true)
    provider = OpenFeature::SDK::Provider::InMemoryProvider.new(
      flag_key => OpenFeature::SDK::Provider::InMemoryProvider::Flag.new(
        variants: {"approved" => true, "denied" => false},
        default_variant: "denied",
        context_evaluator: ->(context) { "approved" if context&.field("plan") == "internal" }
      )
    )
    if with_tracking
      provider.define_singleton_method(:track) do |event_name, evaluation_context:, tracking_event_details:|
        recorded_events << [event_name, evaluation_context, tracking_event_details]
      end
    end
    provider
  end

  def evaluate_and_capture(client, context)
    details = client.fetch_boolean_details(flag_key: flag_key, default_value: false, evaluation_context: context)
    [details, described_class.capture(evaluation_details: details, evaluation_context: context)]
  end

  context "with a tracking-capable in-memory provider" do
    it "attributes deferred events to the original verified identity when two identities interleave" do
      recorded = []
      OpenFeature::SDK.set_provider_and_wait(build_provider(recorded))
      client = OpenFeature::SDK.build_client

      identity_a = OpenFeature::SDK::EvaluationContext.new(targeting_key: "user-a", plan: "internal", session: "a-1")
      identity_b = OpenFeature::SDK::EvaluationContext.new(targeting_key: "user-b", plan: "public", session: "b-1")

      # Interleaved evaluations across two identities
      details_a, association_a = evaluate_and_capture(client, identity_a)
      details_b, association_b = evaluate_and_capture(client, identity_b)
      details_a2, association_a2 = evaluate_and_capture(client, identity_a)

      # The approved flag still gates the business operation
      expect(details_a.value).to be(true)
      expect(details_b.value).to be(false)
      expect(details_a2.value).to be(true)

      # Background work emits stats in the reverse order of evaluation
      expect(association_a2.track(client, "account-settings-used")).to eq(described_class::TRACKED)
      expect(association_b.track(client, "account-settings-used")).to eq(described_class::TRACKED)
      expect(association_a.track(client, "account-settings-used")).to eq(described_class::TRACKED)

      # What actually reached the provider: identity labels in send order
      expect(recorded.map { |_, context, _| context.targeting_key }).to eq(%w[user-a user-b user-a])

      # The reason from the original verified evaluation travels with each event
      reasons = recorded.map { |_, _, details| details.fields[described_class::SOURCE_REASON_FIELD] }
      expect(reasons).to eq([
        OpenFeature::SDK::Provider::Reason::TARGETING_MATCH,
        OpenFeature::SDK::Provider::Reason::DEFAULT,
        OpenFeature::SDK::Provider::Reason::TARGETING_MATCH
      ])

      # The source flag is recorded and the whole original context is not leaked
      recorded.each do |event_name, context, details|
        expect(event_name).to eq("account-settings-used")
        expect(details.fields[described_class::SOURCE_FLAG_FIELD]).to eq(flag_key)
        expect(context.fields.keys).to eq([OpenFeature::SDK::EvaluationContext::TARGETING_KEY])
      end
    end

    it "merges caller-supplied tracking event details with the source fields" do
      recorded = []
      OpenFeature::SDK.set_provider_and_wait(build_provider(recorded))
      client = OpenFeature::SDK.build_client

      context = OpenFeature::SDK::EvaluationContext.new(targeting_key: "user-a", plan: "internal")
      _, association = evaluate_and_capture(client, context)

      details = OpenFeature::SDK::TrackingEventDetails.new(value: 1.5, action: "rotate-secret")
      expect(association.track(client, "account-settings-used", tracking_event_details: details)).to eq(described_class::TRACKED)

      _, _, sent_details = recorded.first
      expect(sent_details.value).to eq(1.5)
      expect(sent_details.fields["action"]).to eq("rotate-secret")
      expect(sent_details.fields[described_class::SOURCE_FLAG_FIELD]).to eq(flag_key)
      expect(sent_details.fields[described_class::SOURCE_REASON_FIELD]).to eq(OpenFeature::SDK::Provider::Reason::TARGETING_MATCH)
    end

    it "reports IDENTITY_UNAVAILABLE and sends nothing when no verified identity was captured" do
      recorded = []
      OpenFeature::SDK.set_provider_and_wait(build_provider(recorded))
      client = OpenFeature::SDK.build_client

      anonymous = OpenFeature::SDK::EvaluationContext.new(plan: "internal")
      details, association = evaluate_and_capture(client, anonymous)

      expect(details.value).to be(true) # business operation still allowed
      expect(association.identity_available?).to be(false)
      expect(association.track(client, "account-settings-used")).to eq(described_class::IDENTITY_UNAVAILABLE)
      expect(recorded).to be_empty
    end
  end

  context "with a legacy provider that does not implement track" do
    it "allows the business operation and reports ANALYTICS_UNAVAILABLE" do
      OpenFeature::SDK.set_provider_and_wait(build_provider([], with_tracking: false))
      client = OpenFeature::SDK.build_client

      context = OpenFeature::SDK::EvaluationContext.new(targeting_key: "user-a", plan: "internal")
      details, association = evaluate_and_capture(client, context)

      expect(details.value).to be(true) # business operation still allowed
      expect(client.tracking_supported?).to be(false)
      expect(association.track(client, "account-settings-used")).to eq(described_class::ANALYTICS_UNAVAILABLE)
    end
  end

  describe ".capture" do
    it "keeps only the internal identifier and source, not the evaluation context" do
      context = OpenFeature::SDK::EvaluationContext.new(targeting_key: "user-a", plan: "internal", session: "a-1")
      details = OpenFeature::SDK::EvaluationDetails.new(
        flag_key: flag_key,
        resolution_details: OpenFeature::SDK::Provider::ResolutionDetails.new(
          value: true, reason: OpenFeature::SDK::Provider::Reason::TARGETING_MATCH
        )
      )

      association = described_class.capture(evaluation_details: details, evaluation_context: context)

      expect(association.targeting_key).to eq("user-a")
      expect(association.flag_key).to eq(flag_key)
      expect(association.reason).to eq(OpenFeature::SDK::Provider::Reason::TARGETING_MATCH)
      expect(association).to be_frozen
      expect(association).not_to respond_to(:evaluation_context)
    end
  end
end
