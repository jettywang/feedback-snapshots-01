# frozen_string_literal: true

require "dry/validation/contract"
require_relative "../../../diagnostics/diagnose"
require_relative "../../../diagnostics/render"

RSpec.describe "Approval rule diagnostics" do
  let(:runs) { ApprovalDiagnostics.run_all }
  let(:by_id) { runs.to_h { |run| [run[:id], run] } }

  def rules_for(run)
    run[:rules].to_h { |rule| [rule[:keys], rule] }
  end

  it "uses one inherited contract for all three fixtures" do
    expect(ApprovalDiagnostics::ChildContract.superclass).to be(ApprovalDiagnostics::BaseContract)
    expect(ApprovalDiagnostics::ChildContract.rules.map(&:keys)).to eql(
      [[:decision, :amount], ["meta.note"]]
    )
    expect(ApprovalDiagnostics::BaseContract.rules.map(&:keys)).to eql([[:decision, :amount]])
  end

  it "ships exactly the three requested fixtures" do
    expect(runs.map { |run| run[:id] }).to eql(
      %i[schema_blocks_nested_path macro_business_rejection unrelated_schema_failure]
    )
  end

  describe "fixture: nested path fails the schema" do
    let(:run) { by_id.fetch(:schema_blocks_nested_path) }

    it "skips the macro rule with a schema-error blocker" do
      rule = rules_for(run).fetch(["meta.note"])

      expect(rule[:status]).to eql("skipped")
      expect(rule[:gate]).to eql(
        [{key: "meta.note", blocked: true,
          matching_schema_errors: [{path: [:meta, :note], text: "must be filled"}]}]
      )
      expect(rule).not_to have_key(:observed_value)
      expect(rule).not_to have_key(:failures)
    end

    it "still executes the unrelated cross-field rule" do
      rule = rules_for(run).fetch([:decision, :amount])

      expect(rule[:status]).to eql("executed")
      expect(rule[:outcome]).to eql("accepted")
      expect(rule[:failures]).to eql([])
    end

    it "keeps the field error and contract failure" do
      expect(run[:contract][:errors]).to eql(meta: {note: ["must be filled"]})
      expect(run[:contract][:failure]).to be(true)
      expect(run[:contract][:messages].map { |message| message[:class] })
        .to eql(["Dry::Schema::Message"])
    end
  end

  describe "fixture: macro business rejection" do
    let(:run) { by_id.fetch(:macro_business_rejection) }

    it "executes the macro rule with no schema errors" do
      rule = rules_for(run).fetch(["meta.note"])

      expect(rule[:status]).to eql("executed")
      expect(rule[:schema_errors_before]).to eql([])
      expect(rule[:gate]).to eql([{key: "meta.note", blocked: false, matching_schema_errors: []}])
      expect(rule[:evaluator_path]).to eql([:meta, :note])
    end

    it "records the nested value the macro actually read" do
      rule = rules_for(run).fetch(["meta.note"])

      expect(rule[:observed_value]).to eql("pending")
      expect(run[:contract][:values]).to eql(
        decision: "approve", amount: 5, meta: {note: "pending"}, ticket: "T-1"
      )
    end

    it "attributes the failure to the macro's rule path, not the schema" do
      rule = rules_for(run).fetch(["meta.note"])

      expect(rule[:outcome]).to eql("rejected")
      expect(rule[:failures]).to eql(
        [{path: [:meta, :note], message: "note \"pending\" is not \"approved\"", tokens: {}}]
      )
      expect(run[:contract][:schema_errors]).to eql([])
      expect(run[:contract][:messages].map { |message| message[:class] })
        .to eql(["Dry::Validation::Message"])
      expect(run[:contract][:messages].map { |message| message[:path] })
        .to eql([[:meta, :note]])
    end

    it "keeps the contract failure" do
      expect(run[:contract][:errors]).to eql(
        meta: {note: ["note \"pending\" is not \"approved\""]}
      )
      expect(run[:contract][:failure]).to be(true)
    end
  end

  describe "fixture: unrelated field fails the schema" do
    let(:run) { by_id.fetch(:unrelated_schema_failure) }

    it "executes both rules despite the contract-level field error" do
      cross_field = rules_for(run).fetch([:decision, :amount])
      macro = rules_for(run).fetch(["meta.note"])

      expect([cross_field[:status], macro[:status]]).to eql(%w[executed executed])
      expect(cross_field[:outcome]).to eql("rejected")
      expect(macro[:outcome]).to eql("accepted")
      expect(macro[:gate]).to eql([{key: "meta.note", blocked: false, matching_schema_errors: []}])
    end

    it "keeps the unrelated field error and contract failure" do
      expect(run[:contract][:errors]).to eql(
        ticket: ["must be filled"],
        amount: ["amount must be positive when decision is approve"]
      )
      expect(run[:contract][:failure]).to be(true)
      expect(run[:contract][:schema_errors]).to eql(
        [{path: [:ticket], text: "must be filled"}]
      )
      expect(run[:contract][:messages].map { |message| [message[:class], message[:path]] })
        .to eql(
          [
            ["Dry::Schema::Message", [:ticket]],
            ["Dry::Validation::Message", [:amount]]
          ]
        )
    end

    it "separates the macro's observed value from the rejected cross-field input" do
      cross_field = rules_for(run).fetch([:decision, :amount])
      macro = rules_for(run).fetch(["meta.note"])

      expect(cross_field[:input]).to eql(
        decision: "approve", amount: 0, meta: {note: "approved"}, ticket: ""
      )
      expect(cross_field[:observed_value]).to eql("approve")
      expect(macro[:observed_value]).to eql("approved")
    end
  end

  it "refutes 'every invalid return is a rule rejection'" do
    all_invalid = ApprovalDiagnostics::Render.naive_algorithms(runs)
      .select { |row| row[:algorithm] == "all-invalid-is-rule-rejection" }

    expect(all_invalid.size).to eql(3)
    expect(all_invalid).to all(include(refuted: true))

    schema_run = all_invalid.find { |row| row[:fixture] == :schema_blocks_nested_path }
    expect(schema_run[:actual]).to eql(
      [[[:decision, :amount], "accepted"], [["meta.note"], "not evaluated"]]
    )

    macro_run = all_invalid.find { |row| row[:fixture] == :macro_business_rejection }
    expect(macro_run[:actual]).to eql(
      [[[:decision, :amount], "accepted"], [["meta.note"], "rejected"]]
    )
  end

  it "refutes 'any field error means the rule did not run'" do
    any_error = ApprovalDiagnostics::Render.naive_algorithms(runs)
      .select { |row| row[:algorithm] == "any-field-error-means-not-executed" }

    expect(any_error.size).to eql(3)
    expect(any_error).to all(include(refuted: true))

    unrelated_run = any_error.find { |row| row[:fixture] == :unrelated_schema_failure }
    expect(unrelated_run[:actual]).to eql(
      [[[:decision, :amount], "executed"], [["meta.note"], "executed"]]
    )
  end

  it "does not mutate contract results while observing them" do
    plain = ApprovalDiagnostics::ChildContract.new
    instrumented = ApprovalDiagnostics.instrumented_contract

    ApprovalDiagnostics::FIXTURES.each do |fixture|
      plain_result = plain.call(fixture.build)
      instrumented_result = instrumented.call(fixture.build, ApprovalDiagnostics::RuleProbe::ENTRY_KEY => [])

      expect(instrumented_result.errors.to_h).to eql(plain_result.errors.to_h)
      expect(instrumented_result.success?).to eql(plain_result.success?)
    end
  end

  it "does not leave probe instrumentation on the shared rule objects" do
    expect(ApprovalDiagnostics::ChildContract.rules).to all(
      satisfy { |rule| !rule.singleton_class.include?(ApprovalDiagnostics::RuleProbe) }
    )
  end

  it "records the gate and schema errors as they were at call time" do
    run = by_id.fetch(:schema_blocks_nested_path)
    cross_field = rules_for(run).fetch([:decision, :amount])

    expect(cross_field[:schema_errors_before]).to eql(
      [{path: [:meta, :note], text: "must be filled"}]
    )
    expect(cross_field[:gate]).to eql(
      [
        {key: :decision, blocked: false, matching_schema_errors: []},
        {key: :amount, blocked: false, matching_schema_errors: []}
      ]
    )
  end

  it "renders the matrix with one row per rule per fixture" do
    markdown = ApprovalDiagnostics::Render.markdown(runs)

    expect(markdown.scan("| executed |").size + markdown.scan("| skipped |").size).to be >= 6
    expect(markdown).to include('`["meta.note"]`', '`approved_note(["approved"])`')
  end
end
