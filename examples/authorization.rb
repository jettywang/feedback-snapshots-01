# frozen_string_literal: true

require "dry-validation"

contract = Class.new(Dry::Validation::Contract) do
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

  # The self-filled role stays visible as ordinary business data.
  rule(batch: :role) do
    key.failure("unknown role") unless %w[clerk supervisor].include?(value)
  end

  # Trusted roles come from the service-provided context, not from the form.
  rule(batch: :action).authorize(:supervisor) do
    key.failure("only a supervisor may approve") if value == "approve"
  end

  # Each nested item records its own authorization decision and reason.
  rule(batch: :items).each do |index:|
    next unless authorized_for?(:supervisor, reason: "item #{index} requires a supervisor")
    key.failure("status is not allowed") unless %w[draft approved].include?(value[:status])
  end
end.new

form = {
  batch: {
    role: "supervisor",
    action: "approve",
    items: [{id: 1, status: "draft"}, {id: 2, status: "rejected"}]
  }
}

without_trusted = contract.call(form)
puts "without trusted role: #{without_trusted.errors.to_h.inspect}"
puts "rule trace:           #{without_trusted.rule_trace.inspect}"

with_trusted = contract.call(form, roles: ["supervisor"])
puts "with trusted role:    #{with_trusted.errors.to_h.inspect}"
puts "trusted roles:        #{with_trusted.authorization.roles.inspect}"
puts "rule trace:           #{with_trusted.rule_trace.inspect}"
