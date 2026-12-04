# frozen_string_literal: true

module OpenFeature
  module SDK
    # The explicit decision of one business-domain owner during the migration of the
    # emergency kill-switch from the global/default binding to domain bindings.
    #
    # The decision is kept separate from provider bindings: it answers the
    # emergency-only question "may this domain use the global/default provider when
    # the domain has no binding of its own?". Ordinary flag evaluation never consults
    # this policy, so a domain that denies emergency fallback keeps using the global
    # settings for ordinary product experiments.
    #
    # A domain without a registered policy keeps the pre-migration behavior
    # (the default binding is used), which is represented by
    # {EvaluationTrace::APPROVAL_LEGACY} rather than by an implicit policy.
    class DomainEmergencyPolicy
      attr_reader :domain, :safe_default, :decided_by, :decided_at, :revision

      # @param domain [String] the business domain this decision belongs to
      # @param allow_global_fallback [Boolean] whether the domain owner permits the
      #   global/default provider to decide the emergency switch when the domain is
      #   unbound
      # @param safe_default [Boolean] the fail-safe emergency value used when fallback
      #   is denied and the domain has no binding; +true+ means the emergency shutdown
      #   is engaged (fail closed)
      # @param decided_by [String, nil] the owner/operator that recorded the decision
      # @param decided_at [Time, nil] when the decision was made (defaults to registration)
      # @param revision [Integer, nil] configuration version at which the decision was recorded
      def initialize(domain:, allow_global_fallback:, safe_default: true, decided_by: nil,
        decided_at: nil, revision: nil)
        normalized = domain.nil? ? nil : domain.to_s
        if normalized.nil? || normalized.strip.empty?
          raise ArgumentError, "A domain is required for a domain emergency policy"
        end
        unless safe_default == true || safe_default == false
          raise ArgumentError, "safe_default must be a boolean for the emergency kill switch"
        end

        @domain = normalized.strip.freeze
        @allow_global_fallback = allow_global_fallback ? true : false
        @safe_default = safe_default
        @decided_by = decided_by&.to_s&.freeze
        @decided_at = decided_at
        @revision = revision
        freeze
      end

      # Whether the domain owner explicitly allows the global/default binding to
      # serve the emergency switch while the domain has no own binding.
      def allow_global_fallback?
        @allow_global_fallback
      end
      alias allow_fallback? allow_global_fallback?
      alias fallback_allowed? allow_global_fallback?

      # Whether the domain owner explicitly forbids global fallback; the registered
      # safe default then decides the emergency switch.
      def denies_global_fallback?
        !allow_global_fallback?
      end
      alias fallback_denied? denies_global_fallback?

      def to_h
        {
          domain: domain,
          allow_global_fallback: allow_global_fallback?,
          allow_fallback: allow_fallback?,
          safe_default: safe_default,
          decided_by: decided_by,
          decided_at: decided_at,
          revision: revision
        }
      end

      def ==(other)
        other.is_a?(DomainEmergencyPolicy) &&
          domain == other.domain &&
          allow_global_fallback? == other.allow_global_fallback? &&
          safe_default == other.safe_default &&
          decided_by == other.decided_by &&
          decided_at == other.decided_at &&
          revision == other.revision
      end
      alias eql? ==

      def hash
        [DomainEmergencyPolicy, domain, allow_global_fallback?, safe_default, decided_by, decided_at, revision].hash
      end
    end
  end
end
