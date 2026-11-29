# frozen_string_literal: true

require "dry/validation/constants"

module Dry
  module Validation
    # Trusted authorization snapshot for a contract call
    #
    # Authorization is built exclusively from the service-provided call context,
    # never from the values being validated. This keeps a self-filled `role`
    # field available to business rules while preventing it from granting
    # permissions.
    #
    # @example
    #   contract.call(form, roles: ["supervisor"])
    #
    # @api public
    class Authorization
      # Normalize a role collection into comparable strings
      #
      # @param [Array<Symbol, String>, Symbol, String, nil] roles
      #
      # @return [Array<String>]
      #
      # @api private
      def self.normalize_roles(roles)
        Array(roles).flatten.compact.map(&:to_s).uniq.freeze
      end

      # Trusted roles confirmed by the application
      #
      # @return [Array<String>]
      #
      # @api public
      attr_reader :roles

      alias_method :trusted_roles, :roles

      # Decisions recorded while rules were evaluated
      #
      # Each decision includes `:allowed`, `:path`, `:required_roles`,
      # `:trusted_roles`, `:reason`, `:rule`, and `:source`.
      #
      # @return [Array<Hash>]
      #
      # @api public
      attr_reader :decisions

      # @api private
      def initialize(roles = EMPTY_ARRAY)
        @roles = self.class.normalize_roles(roles)
        @decisions = []
      end

      # Check whether any of the trusted roles satisfies the requirement
      #
      # Multiple required roles are treated as alternatives: at least one must
      # be present in the trusted role collection. An empty requirement is
      # always allowed.
      #
      # @param [Array<Symbol, String>, Symbol, String] required_roles
      #
      # @return [Boolean]
      #
      # @api public
      def allowed?(*required_roles)
        required = self.class.normalize_roles(required_roles)
        required.empty? || (roles & required).any?
      end

      # Alias for {#allowed?} with an explicit name
      #
      # @see #allowed?
      #
      # @api public
      def trusted?(*required_roles)
        allowed?(*required_roles)
      end

      # Record an authorization decision
      #
      # @param [Array<Symbol, String>] required_roles
      # @param [Array, nil] path Path being guarded (a nested item path when
      #   called from `Rule#each`)
      # @param [Integer, nil] rule Rule index within the contract
      # @param [String, nil] reason Caller-provided explanation
      #
      # @return [Hash]
      #
      # @api private
      def authorize(required_roles, path: nil, rule: nil, reason: nil)
        required = self.class.normalize_roles(required_roles)
        allowed = required.empty? || (roles & required).any?

        decision = {
          allowed: allowed,
          source: :context,
          rule: rule,
          path: path && Array(path),
          required_roles: required,
          trusted_roles: roles,
          reason: reason || default_reason(required, allowed)
        }

        decisions << decision
        decision
      end

      # Check whether any recorded decision denied access
      #
      # @return [Boolean]
      #
      # @api public
      def denied?
        decisions.any? { |decision| !decision[:allowed] }
      end

      # @api private
      def freeze
        decisions.freeze
        super
      end

      private

      # @api private
      def default_reason(required, allowed)
        if required.empty?
          "no trusted role required"
        elsif allowed
          "trusted role satisfied: #{(roles & required).join(", ")}"
        else
          "requires one of: #{required.join(", ")}"
        end
      end
    end
  end
end
