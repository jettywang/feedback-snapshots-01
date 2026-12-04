# frozen_string_literal: true

module OpenFeature
  module SDK
    # An optional, opt-in convention for declaring which evaluation-context
    # layers may provide security-sensitive fields.
    #
    # Ordinary context fields keep the SDK's usual precedence
    # (invocation > client > transaction > API). Fields named here are
    # *policy fields*: only the listed layers may declare them. A declaration
    # from any other layer is ignored, even when its value happens to match an
    # approved declaration from an allowed layer.
    #
    # Layers are the places an evaluation context is supplied to the SDK:
    #
    #   :api         global/API context
    #   :transaction transaction context from the propagator
    #   :client      client context
    #   :invocation  per-call evaluation context
    #   :hook        context returned or assigned by a before hook
    #
    # Example:
    #
    #   policy = OpenFeature::SDK::EvaluationContextPolicy.new(
    #     "approval_group" => :transaction,
    #     "approval_scope" => %i[transaction client]
    #   )
    #
    #   OpenFeature::SDK.configure do |config|
    #     config.evaluation_context_policy = policy
    #   end
    #
    #   details = client.fetch_boolean_details(...)
    #   details.declared_by("approval_group") # => :transaction
    class EvaluationContextPolicy
      LAYERS = %i[api transaction client invocation hook].freeze

      attr_reader :fields

      def initialize(fields = {})
        unless fields.respond_to?(:each_pair)
          raise ArgumentError, "fields must be a Hash of field name to allowed layer(s)"
        end

        normalized = {}
        fields.each_pair do |field, layers|
          field_name = field.to_s
          allowed = Array(layers).map { |layer| layer.to_sym }
          raise ArgumentError, "Policy field #{field_name.inspect} must allow at least one layer" if allowed.empty?

          unknown = allowed - LAYERS
          unless unknown.empty?
            raise ArgumentError, "Unknown context layer(s) #{unknown.inspect}; expected one or more of #{LAYERS.inspect}"
          end

          normalized[field_name] = allowed.freeze
        end

        @fields = normalized.freeze
        freeze
      end

      # True when no policy fields are protected. In that case context merging
      # behaves exactly as it did before this convention existed.
      def empty?
        fields.empty?
      end

      # True when the named field may only be declared by the allowed layers.
      def policy_field?(field)
        fields.key?(field.to_s)
      end

      # The layers permitted to declare the named field, or nil for an
      # ordinary field.
      def allowed_layers_for(field)
        fields[field.to_s]
      end

      # Whether the given layer may declare the named field. Ordinary fields
      # are always allowed.
      def allows?(field, layer)
        return true unless policy_field?(field)

        allowed = allowed_layers_for(field)
        !layer.nil? && allowed.include?(layer.to_sym)
      end

      # Returns a context restricted to the fields this layer may declare,
      # with every kept field labelled by the layer that supplied it.
      #
      # A field that already carries a source has passed the policy at an
      # earlier layer, so it keeps that source: a hook merging into an
      # approved context must not strip or re-credit the approved field.
      # Unsourced fields are attributed to +layer+ and dropped when that layer
      # may not declare them.
      #
      # +credit_targeting_key+ defaults to false because a merged context
      # always carries an SDK-synthesized targeting key. Contexts built directly
      # from a layer declare it explicitly, so their callers pass true.
      def apply(context, layer, credit_targeting_key: false)
        return context if context.nil? || empty?

        kept_fields = context.fields.reject do |field, _|
          !context.field_sources.key?(field) && !allows?(field, layer)
        end

        sources = kept_fields.each_key.to_h do |field|
          source = context.field_sources[field]
          source ||= layer if field != EvaluationContext::TARGETING_KEY || credit_targeting_key
          [field, source]
        end.compact

        EvaluationContext.with_field_sources(kept_fields, sources)
      end

      def self.none
        EMPTY
      end

      EMPTY = new.freeze
    end
  end
end
