# frozen_string_literal: true

require "spec_helper"

RSpec.describe OpenFeature::SDK::EvaluationContextBuilder do
  let(:builder) { described_class.new }
  let(:api_context) { OpenFeature::SDK::EvaluationContext.new("targeting_key" => "api", "api" => "key") }
  let(:client_context) { OpenFeature::SDK::EvaluationContext.new("targeting_key" => "client", "client" => "key") }
  let(:invocation_context) { OpenFeature::SDK::EvaluationContext.new("targeting_key" => "invocation", "invocation" => "key") }

  describe "#call" do
    context "when no available contexts" do
      it "returns nil" do
        result = builder.call(api_context: nil, client_context: nil, invocation_context: nil)

        expect(result).to be_nil
      end
    end

    context "when only api context" do
      it "returns api context" do
        result = builder.call(api_context:, client_context: nil, invocation_context: nil)

        expect(result).to eq(OpenFeature::SDK::EvaluationContext.new("targeting_key" => "api", "api" => "key"))
      end
    end

    context "when only client context" do
      it "returns client context" do
        result = builder.call(api_context: nil, client_context:, invocation_context: nil)

        expect(result).to eq(OpenFeature::SDK::EvaluationContext.new("targeting_key" => "client", "client" => "key"))
      end
    end

    context "when only invocation context" do
      it "returns invocation context" do
        result = builder.call(api_context: nil, client_context: nil, invocation_context:)

        expect(result).to eq(OpenFeature::SDK::EvaluationContext.new("targeting_key" => "invocation", "invocation" => "key"))
      end
    end

    context "when api and client contexts" do
      it "returns merged context" do
        result = builder.call(api_context:, client_context:, invocation_context: nil)

        expect(result).to eq(OpenFeature::SDK::EvaluationContext.new("targeting_key" => "client", "api" => "key", "client" => "key"))
      end
    end

    context "when client and invocation contexts" do
      it "returns merged context" do
        result = builder.call(api_context: nil, client_context:, invocation_context:)

        expect(result).to eq(OpenFeature::SDK::EvaluationContext.new("targeting_key" => "invocation", "client" => "key", "invocation" => "key"))
      end
    end

    context "when global and invocation contexts" do
      it "returns merged context" do
        result = builder.call(api_context:, client_context: nil, invocation_context:)

        expect(result).to eq(OpenFeature::SDK::EvaluationContext.new("targeting_key" => "invocation", "api" => "key", "invocation" => "key"))
      end
    end

    context "when all contexts" do
      it "returns merged context" do
        result = builder.call(api_context:, client_context:, invocation_context:)

        expect(result).to eq(OpenFeature::SDK::EvaluationContext.new("targeting_key" => "invocation", "api" => "key", "client" => "key", "invocation" => "key"))
      end
    end

    context "with a field policy" do
      let(:policy) do
        OpenFeature::SDK::EvaluationContextPolicy.new("approval_group" => :transaction)
      end
      let(:transaction_context) do
        OpenFeature::SDK::EvaluationContext.new("approval_group" => "security", "experiment" => "transaction-exp")
      end

      it "keeps ordinary fields merged with the usual precedence" do
        result = builder.call(
          api_context: OpenFeature::SDK::EvaluationContext.new("experiment" => "api-exp"),
          client_context: OpenFeature::SDK::EvaluationContext.new("experiment" => "client-exp"),
          invocation_context: OpenFeature::SDK::EvaluationContext.new("experiment" => "invocation-exp"),
          transaction_context:,
          field_policy: policy
        )

        expect(result.field("experiment")).to eq("invocation-exp")
        expect(result.declared_by("experiment")).to eq(:invocation)
      end

      it "lets only approved layers declare a policy field, even on equal values" do
        result = builder.call(
          api_context: OpenFeature::SDK::EvaluationContext.new("approval_group" => "security"),
          client_context: OpenFeature::SDK::EvaluationContext.new("approval_group" => "security"),
          invocation_context: OpenFeature::SDK::EvaluationContext.new("approval_group" => "security"),
          transaction_context:,
          field_policy: policy
        )

        expect(result.field("approval_group")).to eq("security")
        expect(result.declared_by("approval_group")).to eq(:transaction)
      end

      it "drops a policy field when no approved layer declares it" do
        result = builder.call(
          api_context: nil,
          client_context: nil,
          invocation_context: OpenFeature::SDK::EvaluationContext.new("approval_group" => "page-computed"),
          field_policy: policy
        )

        expect(result.fields).not_to have_key("approval_group")
      end

      it "reports provenance for an explicitly declared targeting key" do
        result = builder.call(
          api_context: OpenFeature::SDK::EvaluationContext.new("targeting_key" => "api-user"),
          client_context: OpenFeature::SDK::EvaluationContext.new("targeting_key" => "client-user"),
          invocation_context: nil,
          field_policy: policy
        )

        expect(result.targeting_key).to eq("client-user")
        expect(result.declared_by("targeting_key")).to eq(:client)
      end

      it "does not credit a synthesized targeting key to a layer" do
        result = builder.call(
          api_context: OpenFeature::SDK::EvaluationContext.new("page" => "checkout"),
          client_context: nil,
          invocation_context: nil,
          field_policy: policy
        )

        expect(result.targeting_key).to be_nil
        expect(result.declared_by("targeting_key")).to be_nil
        expect(result.declared_by("page")).to eq(:api)
      end
    end
  end
end
