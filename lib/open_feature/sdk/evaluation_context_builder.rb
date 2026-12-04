# frozen_string_literal: true

module OpenFeature
  module SDK
    # Used to combine evaluation contexts from different sources.
    #
    # Precedence stays invocation > client > transaction > API. When a field
    # policy is supplied, each layer is first filtered to the fields it may
    # declare and labelled with its source, so security-sensitive fields only
    # follow approved layers and every surviving field is attributable.
    class EvaluationContextBuilder
      LAYERS = {
        api_context: :api,
        transaction_context: :transaction,
        client_context: :client,
        invocation_context: :invocation
      }.freeze

      def call(api_context:, client_context:, invocation_context:, transaction_context: nil, field_policy: nil)
        contexts = {
          api_context: api_context,
          transaction_context: transaction_context,
          client_context: client_context,
          invocation_context: invocation_context
        }
        available_contexts = contexts.filter_map do |name, context|
          next if context.nil?

          field_policy ? field_policy.apply(context, LAYERS.fetch(name), credit_targeting_key: true) : context
        end

        return nil if available_contexts.empty?

        available_contexts.reduce(EvaluationContext.new) do |built_context, context|
          built_context.merge(context)
        end
      end
    end
  end
end
