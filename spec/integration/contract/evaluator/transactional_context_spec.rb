# frozen_string_literal: true

RSpec.describe Dry::Validation::Contract, "transactional rule context" do
  subject(:contract) { contract_class.new }

  let(:contract_class) do
    Class.new(Dry::Validation::Contract) do
      def self.name
        "TransactionalContract"
      end

      params do
        required(:order).hash do
          required(:items).filled(:array).each(:integer)
          required(:status).filled(:string)
          required(:checkpoint).filled(:string)
        end
      end

      # Passing rule: keeps a private observation but explicitly commits only
      # the evidence that satisfies its approval condition.
      rule(order: :items) do |context:|
        items = values[:order][:items]

        context[:items_scratch] = "private observation"
        context[:item_total] = items.sum
        context.commit(:item_total)
      end

      # Failing rule: writes intermediate state, then reports a failure. Its
      # writes must never reach later rules or the published context.
      rule(order: :status) do |context:|
        if values[:order][:status] == "ok"
          context[:status_note] = "ok"
        else
          context[:status_note] = "leftover intermediate state"
          context[:item_total] = :tampered
          key.failure("status must be ok")
        end
      end

      # Downstream rule registered last: observes only durable, committed state.
      rule(order: :checkpoint) do |context:|
        context[:observed_total] = context[:item_total]
        context[:observed_note] = context[:status_note]
      end
    end
  end

  let(:nested_input) do
    {order: {items: [1, 2, 3], status: "broken", checkpoint: "seen"}}
  end

  it "isolates the failing rule from the passing rule's published evidence" do
    result = contract.call(nested_input)

    expect(result.failure?).to be(true)
    expect(result.errors.to_h).to eql(order: {status: ["status must be ok"]})
  end

  it "lets the downstream rule read the committed value but not the failed writes" do
    result = contract.call(nested_input)

    expect(result.context[:observed_total]).to eql(6)
    expect(result.context[:observed_note]).to be_nil
  end

  it "publishes only evidence committed by successful rules" do
    result = contract.call(nested_input)

    expect(result.context.to_h).to include(
      item_total: 6,
      observed_total: 6,
      observed_note: nil
    )
    expect(result.context.to_h).not_to include(:status_note)
    expect(result.context[:item_total]).to eql(6)
  end

  it "treats context passed to the contract as shared, read-only input" do
    seed = {request_id: "req-1"}

    result = contract.call(nested_input, seed)

    expect(result.context[:request_id]).to eql("req-1")
    expect(seed).to eql(request_id: "req-1")
  end

  it "does not leak state across parallel calls" do
    ok_input = {order: {items: [10], status: "ok", checkpoint: "seen"}}
    other_input = {order: {items: [20, 5], status: "ok", checkpoint: "seen"}}

    first = contract.call(ok_input)
    second = contract.call(other_input)

    expect(first.context[:item_total]).to eql(10)
    expect(second.context[:item_total]).to eql(25)
    expect(first.context[:item_total]).to eql(10)
  end

  context "when every rule passes" do
    it "commits the passing rules' scratch and reports success" do
      result = contract.call(
        order: {items: [1, 2, 3], status: "ok", checkpoint: "seen"}
      )

      expect(result.success?).to be(true)
      expect(result.context[:item_total]).to eql(6)
      expect(result.context[:items_scratch]).to eql("private observation")
      expect(result.context[:observed_note]).to eql("ok")
      expect(result.errors.to_h).to eql({})
    end

    it "shares committed evidence with the downstream rule" do
      result = contract.call(
        order: {items: [1, 2, 3], status: "ok", checkpoint: "seen"}
      )

      expect(result.context[:observed_total]).to eql(6)
    end
  end
end
