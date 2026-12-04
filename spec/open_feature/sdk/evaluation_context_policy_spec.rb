# frozen_string_literal: true

require "spec_helper"

RSpec.describe OpenFeature::SDK::EvaluationContextPolicy do
  let(:policy) { described_class.new("approval_group" => :transaction, "approval_scope" => %i[transaction client]) }
  let(:context) { OpenFeature::SDK::EvaluationContext.new("approval_group" => "security", "page" => "checkout", "experiment" => "exp-1") }

  describe "#empty?" do
    it "is true with no fields and false once a field is protected" do
      expect(described_class.new).to be_empty
      expect(policy).not_to be_empty
      expect(described_class.none).to be_empty
    end
  end

  describe "validation" do
    it "accepts a single layer or an array of layers" do
      expect(policy.allowed_layers_for("approval_group")).to eq([:transaction])
      expect(policy.allowed_layers_for("approval_scope")).to eq(%i[transaction client])
    end

    it "rejects unknown layers" do
      expect { described_class.new("approval_group" => :bogus) }.to raise_error(ArgumentError, /Unknown context layer/)
    end

    it "rejects a field with no allowed layer" do
      expect { described_class.new("approval_group" => []) }.to raise_error(ArgumentError, /at least one layer/)
    end
  end

  describe "#apply" do
    it "keeps an allowed policy field and labels it with the layer" do
      applied = policy.apply(context, :transaction)

      expect(applied.field("approval_group")).to eq("security")
      expect(applied.declared_by("approval_group")).to eq(:transaction)
    end

    it "drops a policy field declared by a layer that may not declare it" do
      applied = policy.apply(context, :invocation)

      expect(applied.fields).not_to have_key("approval_group")
      expect(applied.fields).to include("page" => "checkout", "experiment" => "exp-1")
    end

    it "drops a policy field even when its value matches the allowed declaration" do
      approved = OpenFeature::SDK::EvaluationContext.new("approval_group" => "security")
      attempted = OpenFeature::SDK::EvaluationContext.new("approval_group" => "security")

      applied = policy.apply(attempted, :invocation)
      merged = policy.apply(approved, :transaction).merge(applied)

      expect(merged.field("approval_group")).to eq("security")
      expect(merged.declared_by("approval_group")).to eq(:transaction)
    end

    it "labels ordinary fields with the declaring layer" do
      applied = policy.apply(context, :invocation)

      expect(applied.declared_by("page")).to eq(:invocation)
      expect(applied.declared_by("experiment")).to eq(:invocation)
    end

    it "does not relabel an already attributed field when a later layer re-applies the policy" do
      approved = policy.apply(OpenFeature::SDK::EvaluationContext.new("approval_group" => "security"), :transaction)
      augmented = approved.merge(OpenFeature::SDK::EvaluationContext.new("experiment" => "hook-exp"))
      re_applied = policy.apply(augmented, :hook)

      expect(re_applied.field("approval_group")).to eq("security")
      expect(re_applied.declared_by("approval_group")).to eq(:transaction)
      expect(re_applied.declared_by("experiment")).to eq(:hook)
    end

    it "changes nothing when the policy is empty" do
      empty_policy = described_class.none

      expect(empty_policy.apply(context, :invocation)).to equal(context)
      expect(empty_policy.apply(nil, :invocation)).to be_nil
    end
  end
end
