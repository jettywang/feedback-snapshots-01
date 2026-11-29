# frozen_string_literal: true

require "dry-validation"

# An approval-form contract that fills derived display values into the rule
# context. Classification declarations make the disclosure level of those
# derived values traceable, without changing validation semantics.
class ApprovalContract < Dry::Validation::Contract
  params do
    required(:applicant).filled(:string)
    required(:department).filled(:string)
    required(:salary_band).filled(:string)
    required(:performance_score).filled(:integer)
  end

  # Declared input levels. `performance_score` is intentionally left
  # undeclared to demonstrate the pending (待查) marker.
  classify_input :applicant, as: :public
  classify_input :department, as: :public
  classify_input :salary_band, as: :internal

  # Rule 1: reads only public fields
  rule(:applicant, :department) do |context:|
    context[:summary] = "PLACEHOLDER: #{values[:applicant]} / #{values[:department]}"
  end

  # Rule 2: combines internal data (and one undeclared input)
  rule(:salary_band, :performance_score) do |context:|
    context[:review_note] = "PLACEHOLDER: #{values[:salary_band]}##{values[:performance_score]}"
  end

  # Both outputs are declared public, but the effective level also accounts
  # for the inputs each rule actually read.
  classify_output :summary, as: :public
  classify_output :review_note, as: :public
end

result = ApprovalContract.new.call(
  applicant: "placeholder-applicant",
  department: "placeholder-department",
  salary_band: "placeholder-band",
  performance_score: 0
)

puts "valid? #{result.success?}"
puts "summary:     #{result.context[:summary]}"
puts "review_note: #{result.context[:review_note]}"
puts

result.classification_report.each do |entry|
  inputs = entry.inputs.map { |path, level| "#{path.join('.')}(#{level || 'undeclared'})" }

  puts "#{entry.output}:"
  puts "  declared:       #{entry.declared.inspect}"
  puts "  inputs read:    #{inputs.empty? ? '(none)' : inputs.join(', ')}"
  puts "  unknown inputs: #{entry.unknown_inputs.map { |path| path.join('.') }.join(', ')}" unless entry.unknown_inputs.empty?
  puts "  evidenced:      #{entry.evidenced_level.inspect}"
  puts "  effective:      #{entry.level}#{' (待查)' if entry.pending?}"
  puts
end
