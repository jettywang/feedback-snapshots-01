# frozen_string_literal: true

require "dry/validation"
require "dry/validation/version"

module ApprovalDiagnostics
  # Parent contract: owns the cross-field rule and the single-field macro.
  #
  # The macro is intentionally written as a single-value check (`value`), the
  # kind you normally attach to a scalar rule. The child reuses it on a nested
  # path, so the diagnostic has to prove what `value` resolves to there.
  class BaseContract < Dry::Validation::Contract
    register_macro(:approved_note) do |macro:|
      expected = macro.args.fetch(0)
      observed = value

      key.failure("note #{observed.inspect} is not #{expected.inspect}") unless observed == expected
    end

    params do
      required(:decision).filled(:string)
      required(:amount).filled(:integer)
    end

    # Inherited cross-field rule: it is evaluated whenever either key passes
    # the schema gate, and it writes its failure on :amount.
    rule(:decision, :amount) do
      key(:amount).failure("amount must be positive when decision is approve") if
        values[:decision] == "approve" && values[:amount] <= 0
    end
  end

  class ChildContract < BaseContract
    params do
      required(:meta).hash do
        required(:note).filled(:string)
      end

      required(:ticket).filled(:string)
    end

    rule("meta.note").validate(approved_note: "approved")
  end

  Fixture = Data.define(:id, :description, :input) do
    def initialize(id:, description:, input:)
      super(id: id, description: description, input: input.freeze)
    end

    def build
      Marshal.load(Marshal.dump(input))
    end
  end

  FIXTURES = [
    Fixture.new(
      id: :schema_blocks_nested_path,
      description: "meta.note is nil, so the schema blocks the macro rule before it runs",
      input: {decision: "approve", amount: 5, meta: {note: nil}, ticket: "T-1"}
    ),
    Fixture.new(
      id: :macro_business_rejection,
      description: "every key passes the schema; the macro itself rejects meta.note",
      input: {decision: "approve", amount: 5, meta: {note: "pending"}, ticket: "T-1"}
    ),
    Fixture.new(
      id: :unrelated_schema_failure,
      description: "ticket fails the schema and is unrelated; both rules execute, " \
        "the inherited cross-field rule rejects on amount, and the macro accepts note",
      input: {decision: "approve", amount: 0, meta: {note: "approved"}, ticket: ""}
    )
  ].freeze
end
