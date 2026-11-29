# frozen_string_literal: true

require "dry/validation"

RSpec.describe Dry::Validation::Context do
  subject(:context) { described_class.seed(initial) }

  let(:initial) { {seeded: "original"} }

  let(:passing_rule) do
    # object double standing in for an evaluator that produced no failures
    double(:evaluator, failures: [])
  end

  let(:failing_rule) do
    double(:evaluator, failures: [{message: "bad", path: [:key]}])
  end

  describe ".seed" do
    it "exposes the shared, read-only input as committed values" do
      expect(context.to_h).to eql(seeded: "original")
      expect(context.key?(:seeded)).to be(true)
      expect(context[:seeded]).to eql("original")
    end

    it "does not mutate the original input hash" do
      original = {seeded: "original"}
      described_class.seed(original)

      expect(original).to eql(seeded: "original")
    end
  end

  describe "#transaction" do
    it "commits scratch writes when the rule produces no failures" do
      context.transaction do
        context[:answer] = 42
        passing_rule
      end

      expect(context.to_h).to eql(seeded: "original", answer: 42)
    end

    it "rolls back scratch writes when the rule fails" do
      context.transaction do
        context[:answer] = 42
        failing_rule
      end

      expect(context.to_h).to eql(seeded: "original")
      expect(context.key?(:answer)).to be(false)
    end

    it "keeps scratch writes private from the durable layer while running" do
      context.transaction do
        context[:answer] = 42

        expect(context[:answer]).to be(42)
        expect(context.key?(:answer)).to be(true)
        expect(context.to_h).to eql(seeded: "original")
        passing_rule
      end
    end

    it "restores an overridden seeded value when the rule fails" do
      context.transaction do
        context[:seeded] = "mutated"
        failing_rule
      end

      expect(context[:seeded]).to eql("original")
    end

    it "restores an overridden seeded value through explicit commit on failure" do
      context.transaction do
        context[:seeded] = "mutated"
        context.commit(:seeded)
        failing_rule
      end

      expect(context[:seeded]).to eql("original")
    end

    it "removes a value explicitly committed during a later failed rule" do
      context.transaction do
        context[:answer] = 1
        context.commit(:answer)
        failing_rule
      end

      expect(context.key?(:answer)).to be(false)
    end

    it "preserves an explicitly committed value when the rule succeeds" do
      context.transaction do
        context[:answer] = 1
        context.commit(:answer)
        passing_rule
      end

      expect(context[:answer]).to be(1)
    end

    it "lets a later transaction read values committed by an earlier one" do
      context.transaction { context[:first] = "done"; passing_rule }

      observed = nil
      context.transaction do
        observed = context[:first]
        passing_rule
      end

      expect(observed).to eql("done")
    end

    it "hides a failed transaction from a later transaction" do
      context.transaction { context[:poison] = "x"; failing_rule }

      observed = :unset
      context.transaction do
        observed = context[:poison]
        passing_rule
      end

      expect(observed).to be_nil
    end

    it "raises when writing outside of a transaction" do
      expect { context[:answer] = 1 }.to raise_error(described_class::TransactionMissingError)
    end

    it "raises when committing outside of a transaction" do
      expect { context.commit(:answer) }.to raise_error(described_class::TransactionMissingError)
    end

    it "raises when nesting transactions" do
      context.transaction do
        expect { context.transaction { passing_rule } }
          .to raise_error(described_class::TransactionAlreadyActiveError)
        passing_rule
      end
    end
  end

  describe "parallel isolation" do
    it "gives independent contexts their own durable state" do
      left = described_class.seed
      right = described_class.seed

      left.transaction { left[:owner] = "left"; double(:ok, failures: []) }
      right.transaction { right[:owner] = "right"; double(:ok, failures: []) }

      expect(left[:owner]).to eql("left")
      expect(right[:owner]).to eql("right")
    end
  end
end
