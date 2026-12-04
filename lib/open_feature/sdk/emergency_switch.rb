# frozen_string_literal: true

require_relative "emergency_decision"

module OpenFeature
  module SDK
    # Domain-scoped emergency kill-switch control.
    #
    # This is the dedicated entry point for emergency control during the migration
    # from the global switch to business domains. Ordinary product experiments keep
    # using the unchanged +Client#fetch_boolean_value+ calls; the emergency switch uses
    # {Client#fetch_emergency_switch_details} so the domain owner's explicit fallback
    # decision and the per-evaluation source trace are always available.
    #
    #   switch = OpenFeature::SDK::EmergencySwitch.new(client)
    #   decision = switch.evaluate
    #   decision.engaged?          # true when the emergency shutdown is active
    #   decision.approval          # "APPROVED" / "DENIED" / "LEGACY" / "NOT_REQUIRED"
    #   switch.runtime_status      # auditable trace hash without evaluating a flag
    class EmergencySwitch
      DEFAULT_FLAG_KEY = "emergency_kill_switch"

      attr_reader :client, :flag_key

      # @param client [Client] a client bound to the business domain (or an explicit
      #   provider client); its metadata domain selects the domain policy
      # @param flag_key [String] the emergency kill-switch flag key
      def initialize(client, flag_key: DEFAULT_FLAG_KEY)
        @client = client
        @flag_key = flag_key
      end

      # Evaluates the emergency switch and returns the {EmergencyDecision} with its
      # audit trace.
      def evaluate(evaluation_context: nil, evaluated_at: nil)
        client.fetch_emergency_switch_details(
          flag_key: flag_key,
          evaluation_context: evaluation_context,
          evaluated_at: evaluated_at
        )
      end

      # Convenience predicate: whether the emergency shutdown is engaged.
      def engaged?(evaluation_context: nil, evaluated_at: nil)
        evaluate(evaluation_context: evaluation_context, evaluated_at: evaluated_at).engaged?
      end

      # The current runtime resolution state for the client's domain, including the
      # fallback approval and the binding/policy switch timestamps. This performs no
      # flag evaluation and never contacts a provider.
      def runtime_trace(evaluated_at: nil)
        client.configuration.resolve_evaluation_trace(
          domain: client.metadata.domain,
          explicit_provider: client.explicit_provider,
          evaluated_at: evaluated_at
        )
      end

      # JSON-friendly runtime status hash for operators and audit logs.
      def runtime_status(evaluated_at: nil)
        runtime_trace(evaluated_at:).audit_hash
      end
    end
  end
end
