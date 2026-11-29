# frozen_string_literal: true

# Approval evidence for shared security macros
#
# Run from the repository root:
#
#   ruby -Ilib examples/approval.rb
#
# The script:
#
# 1. Defines shared security macros on a base contract.
# 2. Builds two contracts using the shared macros.
# 3. Records an approval manifest for each contract.
# 4. Changes one registered macro as a staged rollout.
# 5. Shows which usage points need re-approval while existing contract
#    instances keep validating with the approved macro.

require "dry/validation"
require "tmpdir"

# Shared security conditions, written once and used by every contract
class SecurityContract < Dry::Validation::Contract
  register_macro(:https_only) do
    key.failure("must use https") unless value.to_s.start_with?("https://")
  end

  register_macro(:max_length) do |macro:|
    limit = macro.args[0]
    key.failure("must be at most #{limit} characters") if value.to_s.length > limit
  end
end

# Uses both shared macros
class PaymentsContract < SecurityContract
  params do
    required(:endpoint).filled(:string)
  end

  rule(:endpoint).validate(:https_only, max_length: 120)
end

# Uses the same macros with different arguments
class WebhookContract < SecurityContract
  params do
    required(:callback).filled(:string)
    required(:receiver).filled(:string)
  end

  rule(:callback).validate(:https_only)
  rule(:receiver).validate(:https_only, max_length: 255)
end

def show(title, report)
  puts
  puts title
  puts "-" * title.length
  puts report
end

def check(label, contract, input)
  result = contract.call(input)
  errors = result.errors.to_h
  puts format("  %-46s %s", label, errors.empty? ? "valid" : errors.inspect)
end

# 1. Record approval evidence for the effective rules
approval_dir = Dir.mktmpdir("dry-validation-approvals")

[PaymentsContract, WebhookContract].each do |contract_class|
  manifest = contract_class.new.approval_manifest
  path = File.join(approval_dir, "#{contract_class.name}.json")
  manifest.write(path)
  contract_class.approve!(manifest: path)
  puts "saved approvals for #{contract_class.name}: #{path}"
end

puts
puts "Effective rules recorded for PaymentsContract:"
PaymentsContract.approval_manifest.checks.each do |entry|
  puts format(
    "  %-12s %-10s %-16s args=%s",
    entry["macro"] || "(rule body)",
    entry["origin"],
    entry["macro_owner"] || entry["rule_owner"],
    entry["args"].inspect
  )
end

# Instances created now keep the approved macro definitions
approved_payments = PaymentsContract.new
approved_webhook = WebhookContract.new

show("Approval status before the change", PaymentsContract.approval_report)

puts
puts "Actual validation results before the change:"
check("payments endpoint http://pay.test", approved_payments, endpoint: "http://pay.test")
check("payments endpoint https://pay.test", approved_payments, endpoint: "https://pay.test")
check("webhook callback http://hook.test", approved_webhook,
      callback: "http://hook.test", receiver: "https://ok.test")

# 2. Change one shared macro as a staged rollout.
#
# Only contract instances created after `replace_macro` pick up the new
# definition. Existing instances keep the approved behavior.
SecurityContract.replace_macro(:https_only) do
  key.failure("must use https") unless value.to_s.start_with?("https://")
  key.failure("must not use localhost") if value.to_s.include?("localhost")
end

new_payments = PaymentsContract.new
new_webhook = WebhookContract.new

puts
puts "Actual validation results after the change:"
check("old payments instance https://localhost", approved_payments, endpoint: "https://localhost")
check("new payments instance https://localhost", new_payments, endpoint: "https://localhost")
check("old webhook callback https://localhost", approved_webhook,
      callback: "https://localhost", receiver: "https://ok.test")
check("new webhook callback https://localhost", new_webhook,
      callback: "https://localhost", receiver: "https://ok.test")

show("Approval report for PaymentsContract after the change", new_payments.approval_report)
show("Approval report for WebhookContract after the change", new_webhook.approval_report)

puts
puts "Usage points that need re-approval:"
[PaymentsContract, WebhookContract].each do |contract_class|
  contract_class.approval_report.reapproval_points.each do |entry|
    puts format("  %-16s %-8s %s", contract_class.name, entry["approval"], entry["id"])
    puts format("  %-16s %-8s %s", "", "", entry["reason"])
  end
end

puts
puts "Approval artifacts written to #{approval_dir}"
