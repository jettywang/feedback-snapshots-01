# frozen_string_literal: true

module OpenFeature
  module SDK
    # An immutable audit snapshot of one emergency-switch evaluation.
    #
    # A trace binds together, for a single evaluation version:
    #
    # * the binding tier that won the documented precedence order
    #   (explicit client provider > domain binding > default binding),
    # * the source that actually supplied the value (which may be the domain's
    #   safe default when global fallback was denied),
    # * the domain owner's fallback approval state,
    # * the exact provider instance and its name,
    # * the configuration version and the binding/policy switch timestamps.
    #
    # Because the record is frozen and holds the selected provider instance, a later
    # rebinding or policy change cannot rewrite the history of an earlier evaluation.
    class EvaluationTrace
      # The binding tier selected by provider precedence.
      SOURCE_EXPLICIT_CLIENT = "EXPLICIT_CLIENT"
      SOURCE_DOMAIN_BINDING = "DOMAIN_BINDING"
      SOURCE_DEFAULT_BINDING = "DEFAULT_BINDING"
      SOURCE_SAFE_DEFAULT = "SAFE_DEFAULT"
      SOURCE_NO_PROVIDER = "NO_PROVIDER"

      SOURCES = [
        SOURCE_EXPLICIT_CLIENT,
        SOURCE_DOMAIN_BINDING,
        SOURCE_DEFAULT_BINDING,
        SOURCE_SAFE_DEFAULT,
        SOURCE_NO_PROVIDER
      ].freeze

      # The fallback approval state for the domain at evaluation time.
      APPROVAL_NOT_REQUIRED = "NOT_REQUIRED"
      APPROVAL_LEGACY = "LEGACY"
      APPROVED = "APPROVED"
      DENIED = "DENIED"

      APPROVALS = [
        APPROVAL_NOT_REQUIRED,
        APPROVAL_LEGACY,
        APPROVED,
        DENIED
      ].freeze

      attr_reader :domain, :binding_source, :source, :fallback_approval, :provider,
        :provider_name, :policy, :safe_default, :config_version,
        :bound_at, :binding_updated_at, :policy_decided_at, :evaluated_at

      def initialize(domain:, binding_source:, source:, fallback_approval:, config_version:,
        provider: nil, provider_name: nil, policy: nil, safe_default: nil,
        bound_at: nil, binding_updated_at: nil, policy_decided_at: nil,
        evaluated_at: nil, fallback_used: false)
        unless SOURCES.include?(binding_source)
          raise ArgumentError, "Unknown binding source: #{binding_source.inspect}"
        end
        unless SOURCES.include?(source)
          raise ArgumentError, "Unknown evaluation source: #{source.inspect}"
        end
        unless APPROVALS.include?(fallback_approval)
          raise ArgumentError, "Unknown fallback approval: #{fallback_approval.inspect}"
        end

        @domain = domain.nil? ? nil : domain.to_s.dup.freeze
        @binding_source = binding_source
        @source = source
        @fallback_approval = fallback_approval
        @provider = provider
        @provider_name = provider_name
        @policy = policy
        @safe_default = safe_default
        @config_version = config_version
        @bound_at = bound_at
        @binding_updated_at = binding_updated_at
        @policy_decided_at = policy_decided_at
        @evaluated_at = evaluated_at
        @fallback_used = fallback_used ? true : false
        freeze
      end

      # True when the domain value came from the default/global binding via fallback.
      def fallback_used?
        @fallback_used
      end

      # True when the emergency value came from the domain policy's safe default.
      def safe_default_applied?
        source == SOURCE_SAFE_DEFAULT
      end

      def explicit_client?
        binding_source == SOURCE_EXPLICIT_CLIENT
      end

      def domain_bound?
        binding_source == SOURCE_DOMAIN_BINDING
      end

      def default_binding?
        binding_source == SOURCE_DEFAULT_BINDING
      end

      def approval_denied?
        fallback_approval == DENIED
      end

      def approval_approved?
        fallback_approval == APPROVED
      end

      # Plain data suitable for logging or serialization; timestamps stay as Time.
      def to_h
        {
          domain: domain,
          binding_source: binding_source,
          source: source,
          fallback_approval: fallback_approval,
          fallback_used: fallback_used?,
          safe_default_applied: safe_default_applied?,
          provider_name: provider_name,
          config_version: config_version,
          bound_at: bound_at,
          binding_updated_at: binding_updated_at,
          policy_decided_at: policy_decided_at,
          evaluated_at: evaluated_at,
          safe_default: safe_default,
          policy: policy&.to_h
        }
      end

      # Audit-friendly copy with ISO-8601 timestamps for printed reports and JSON probes.
      def audit_hash
        audit = to_h
        %i[bound_at binding_updated_at policy_decided_at evaluated_at].each do |key|
          timestamp = audit[key]
          audit[key] = timestamp.iso8601 if timestamp.respond_to?(:iso8601)
        end
        audit
      end
    end
  end
end
