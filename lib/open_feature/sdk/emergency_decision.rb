# frozen_string_literal: true

module OpenFeature
  module SDK
    # The result of an emergency kill-switch evaluation: the standard
    # {EvaluationDetails} produced through the provider path (or a synthesized
    # safe-default resolution) together with the immutable {EvaluationTrace} that
    # records the binding source and fallback approval used for this one decision.
    EmergencyDecision = Struct.new(:flag_key, :details, :trace, keyword_init: true) do
      extend Forwardable

      def_delegators :details, :value, :reason, :variant, :error_code, :error_message

      # The emergency switch semantics: +true+ means the emergency shutdown is engaged.
      def engaged?
        value == true
      end

      def approval
        trace.fallback_approval
      end

      # The source that actually supplied the value (see {EvaluationTrace}).
      def source
        trace.source
      end

      def binding_source
        trace.binding_source
      end

      def fallback_used?
        trace.fallback_used?
      end

      def safe_default_applied?
        trace.safe_default_applied?
      end

      def trace_hash
        trace.audit_hash
      end

      def to_h
        {
          flag_key: flag_key,
          value: value,
          engaged: engaged?,
          reason: reason,
          error_code: error_code,
          approval: approval,
          binding_source: binding_source,
          source: source,
          fallback_used: fallback_used?,
          safe_default_applied: safe_default_applied?,
          trace: trace.audit_hash
        }
      end
    end
  end
end
