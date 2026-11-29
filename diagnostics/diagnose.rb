# frozen_string_literal: true

require_relative "approval_contract"

module ApprovalDiagnostics
  # Collects per-rule evidence while the contract runs.
  #
  # The gate is not re-implemented: it calls the same private `Contract#error?`
  # predicate that `Contract#call` uses before invoking a rule. An instrumented
  # rule records whether it was entered at all, which distinguishes "ran and
  # accepted" from "ran and rejected" and from "never ran".
  module RuleProbe
    ENTRY_KEY = :approval_rule_calls

    def call(contract, result)
      entry = {
        rule_index: contract.rules.index { |candidate| candidate.equal?(self) },
        keys: keys,
        macros: macros.map { |name, args| {name: name, args: args} },
        input: result.values.to_h,
        gate: keys.map { |key| ApprovalDiagnostics.gate_entry(contract, result, key) },
        schema_errors_before: result.schema_result.errors.to_a.map { |error|
          {path: error.path, text: error.text}
        }
      }
      (result.context[ENTRY_KEY] ||= []) << entry

      evaluator = super

      entry[:evaluator_path] = evaluator.path.to_a
      entry[:observed_value] = evaluator.value
      entry[:failures] = failure_opts(evaluator).map { |opt|
        {path: opt[:path].to_a, message: opt[:message], tokens: opt[:tokens]}
      }
      evaluator
    end

    private

    # `Evaluator#failures` appends its buckets to an internal accumulator on
    # every call, so reading it here would mutate the result being observed.
    # Read the raw buckets instead.
    def failure_opts(evaluator)
      base = evaluator.instance_variable_get(:@base)
      key = evaluator.instance_variable_get(:@key)

      opts = []
      opts.concat(base.opts) if base
      opts.concat(key.values.flat_map(&:opts)) if key
      opts
    end
  end

  class << self
    def instrumented_contract
      # Rules are class-level objects shared by every instance, so extending one
      # in place would leave the probe attached for all later calls. Copy them
      # and inject the copies instead; the contract only reads `rules`.
      rules = ChildContract.rules.map { |rule| rule.dup }
      rules.each { |rule| rule.extend(RuleProbe) }

      ChildContract.new(rules: rules)
    end

    def run(fixture)
      contract = instrumented_contract
      calls = []

      result = contract.call(fixture.build, RuleProbe::ENTRY_KEY => calls)

      indexes = contract.rules.each_with_index.to_h { |rule, index| [rule.object_id, index] }
      rules = contract.rules.map { |rule| describe_rule(contract, rule, indexes[rule.object_id], calls, result) }

      {
        id: fixture.id,
        description: fixture.description,
        input: fixture.build,
        rules: rules,
        contract: {
          success: result.success?,
          failure: result.failure?,
          values: result.values.to_h,
          errors: result.errors.to_h,
          messages: result.errors.to_a.map { |msg|
            {
              class: msg.class.name,
              path: msg.path,
              text: msg.text,
              base: msg.path.compact.empty?
            }
          },
          schema_errors: result.schema_result.errors.to_a.map { |msg|
            {path: msg.path, text: msg.text}
          }
        }
      }
    end

    def run_all
      FIXTURES.map { |fixture| run(fixture) }
    end

    # Whether dry-validation's own gate (`Contract#error?`) would block a rule
    # key, plus the schema messages responsible.
    def gate_entry(contract, result, key)
      blocked = contract.__send__(:error?, result, key)
      schema_errors = result.schema_result.errors.to_a.select { |msg|
        Dry::Schema::Path[msg.path].include?(Dry::Schema::Path[key])
      }

      {
        key: key,
        blocked: blocked,
        matching_schema_errors: schema_errors.map { |msg| {path: msg.path, text: msg.text} }
      }
    end

    private

    def describe_rule(contract, rule, index, calls, result)
      entry = calls.find { |candidate| candidate[:rule_index] == index }

      if entry.nil?
        gate = rule.keys.map { |key| gate_entry(contract, result, key) }

        {
          index: index,
          keys: rule.keys,
          macros: rule.macros.map { |name, args| {name: name, args: args} },
          gate: gate,
          status: "skipped",
          reason: "gate matched a schema error before the rule was invoked",
          blockers: gate.select { |candidate| candidate[:blocked] }
        }
      else
        {
          index: index,
          keys: rule.keys,
          macros: rule.macros.map { |name, args| {name: name, args: args} },
          gate: entry[:gate],
          status: "executed",
          input: entry[:input],
          schema_errors_before: entry[:schema_errors_before],
          evaluator_path: entry[:evaluator_path],
          observed_value: entry[:observed_value],
          failures: entry[:failures],
          outcome: entry[:failures].empty? ? "accepted" : "rejected"
        }
      end
    end
  end
end
