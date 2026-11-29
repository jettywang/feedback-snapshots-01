# frozen_string_literal: true

require "dry/validation/contract"

RSpec.describe Dry::Validation::Contract, "authorization with a batch form" do
  subject(:contract) { contract_class.new }

  let(:contract_class) do
    Class.new(Dry::Validation::Contract) do
      def self.name
        "BatchFormContract"
      end

      register_macro(:supervisor_only) do
        key.failure("cannot change role") unless authorized_for?(:supervisor)
      end

      params do
        required(:batch).hash do
          required(:role).filled(:string)
          required(:action).filled(:string)

          optional(:items).array(:hash) do
            required(:id).filled(:integer)
            required(:status).filled(:string)
          end
        end
      end

      # Self-filled role remains ordinary business data and must stay readable.
      rule(batch: :role) do
        key.failure("role must be one of clerk/supervisor") unless %w[clerk supervisor].include?(value)
      end

      # Guarded at the rule level: blocked input never evaluates the block.
      rule(batch: :action).authorize(:supervisor) do
        key.failure("only a supervisor may approve") if value == "approve"
      end

      # Guarded inside a macro.
      rule(batch: :action).validate(:supervisor_only)

      # Guarded per nested item, each item records its own decision.
      rule(batch: :items).each do
        next unless authorized_for?(:supervisor, reason: "item status is supervisor-only")

        key.failure("status is not allowed") unless %w[draft approved].include?(value[:status])
      end
    end
  end

  let(:form) do
    {
      batch: {
        role: "clerk",
        action: "approve",
        items: [{id: 1, status: "draft"}, {id: 2, status: "rejected"}]
      }
    }
  end

  def call_with(roles)
    contract.(form, roles: roles)
  end

  it "denies guarded rules when only the form claims a role" do
    result = call_with([])

    expect(result).to be_failure
    expect(result.denied?).to be(true)

    # Self-filled role was still evaluated as regular data.
    expect(result.errors.to_h.dig(:batch, :role)).to be_nil
    expect(result.errors.to_h.dig(:batch, :action)).to include(
      a_hash_including(code: :rule_not_authorized)
    )
    expect(result.authorization.roles).to eql([])
  end

  it "allows guarded rules for a confirmed supervisor" do
    result = call_with(["supervisor"])

    expect(result.authorization.roles).to eql(["supervisor"])
    expect(result.denied?).to be(false)
    expect(result.errors.to_h.dig(:batch, :action)).to eql(["only a supervisor may approve"])
  end

  it "treats a confirmed clerk like no trusted role for guarded rules" do
    result = call_with(["clerk"])

    expect(result.denied?).to be(true)
    expect(result.errors.to_h.dig(:batch, :action)).to include(
      a_hash_including(code: :rule_not_authorized)
    )
  end

  it "records per-item decisions with reasons" do
    result = call_with([])

    item_decisions = result.authorization.decisions.select { |d| d[:path]&.first == :batch && d[:path]&.include?(:items) }
    expect(item_decisions.map { |d| d[:path] }).to eql(
      [[:batch, :items, 0], [:batch, :items, 1]]
    )
    expect(item_decisions.map { |d| d[:reason] }).to all(eq("item status is supervisor-only"))
  end

  it "only invokes rules that authorization permits" do
    denied = call_with([])
    allowed = call_with(["supervisor"])

    expect(denied.rule_trace.map { |t| [t[:rule], t[:outcome]] }).to eql(
      [[0, :applied], [1, :denied], [2, :denied], [3, :denied]]
    )
    expect(allowed.rule_trace.map { |t| [t[:rule], t[:outcome]] }).to eql(
      [[0, :applied], [1, :failed], [2, :applied], [3, :failed]]
    )
  end

  it "keeps the self-filled role readable to rules regardless of trusted roles" do
    result = contract.(
      {batch: {role: "nobody", action: "draft"}},
      roles: ["supervisor"]
    )

    expect(result.errors.to_h.dig(:batch, :role)).to eql(
      ["role must be one of clerk/supervisor"]
    )
  end
end
