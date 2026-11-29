# frozen_string_literal: true

require "concurrent/map"

require "dry/initializer"
require "dry/validation/constants"
require "dry/validation/schema_ext"

module Dry
  module Validation
    # Contract objects apply rules to input
    #
    # A contract consists of a schema and rules. The schema is applied to the
    # input before rules are applied, this way you can be sure that your rules
    # won't be applied to values that didn't pass schema checks.
    #
    # It's up to you how exactly you're going to separate schema checks from
    # your rules.
    #
    # @example
    #   class NewUserContract < Dry::Validation::Contract
    #     params do
    #       required(:email).filled(:string)
    #       required(:age).filled(:integer)
    #       optional(:login).maybe(:string, :filled?)
    #       optional(:password).maybe(:string, min_size?: 10)
    #       optional(:password_confirmation).maybe(:string)
    #     end
    #
    #     rule(:password) do
    #       key.failure('is required') if values[:login] && !values[:password]
    #     end
    #
    #     rule(:age) do
    #       key.failure('must be greater or equal 18') if values[:age] < 18
    #     end
    #   end
    #
    #   new_user_contract = NewUserContract.new
    #   new_user_contract.call(email: 'jane@doe.org', age: 21)
    #
    # @api public
    class Contract
      include ::Dry::Equalizer(:schema, :rules, :messages, inspect: false)

      extend ::Dry::Initializer
      extend ClassInterface

      config.messages.top_namespace = DEFAULT_ERRORS_NAMESPACE
      config.messages.load_paths << DEFAULT_ERRORS_PATH

      # @!attribute [r] config
      #   @return [Config] Contract's configuration object
      #   @api public
      option :config, default: -> { self.class.config }

      # @!attribute [r] macros
      #   @return [Macros::Container] Configured macros
      #   @see Macros::Container#register
      #   @api public
      option :macros, default: -> { config.macros }

      # @!attribute [r] default_context
      #   @return [Hash] Default context for rules
      #   @api public
      option :default_context, default: -> { EMPTY_HASH }

      # @!attribute [r] schema
      #   @return [Dry::Schema::Params, Dry::Schema::JSON, Dry::Schema::Processor]
      #   @api private
      option :schema, default: -> { self.class.__schema__ || raise(SchemaMissingError, self.class) }

      # @!attribute [r] rules
      #   @return [Hash]
      #   @api private
      option :rules, default: -> { self.class.rules }

      # @!attribute [r] message_resolver
      #   @return [Messages::Resolver]
      #   @api private
      option :message_resolver, default: -> { Messages::Resolver.new(messages) }

      # Apply the contract to an input
      #
      # @param [Hash] input The input to validate
      # @param [Hash] context Initial context for rules
      #
      # @return [Result]
      #
      # @api public
      # rubocop: disable Metrics/AbcSize
      def call(input, context = EMPTY_HASH)
        validate_input_type(input)

        context_map = ::Concurrent::Map.new.tap do |map|
          default_context.each { |key, value| map[key] = value }
          context.each { |key, value| map[key] = value }
        end

        authorization = Authorization.new(context_map[config.authorization_key])

        Result.new(schema.(input), context_map, authorization: authorization) do |result|
          rules.each_with_index do |rule, index|
            if rule.keys.any? { |key| error?(result, key) }
              result.add_rule_trace(
                rule: index,
                keys: rule.trace_keys,
                outcome: :skipped,
                reason: :schema_error
              )
              next
            end

            next unless __rule_authorized?(rule, result, index)

            decisions_before = result.authorization.decisions.size

            rule_result = rule.(self, result, rule_index: index)
            failures = rule_result.failures

            failures.each do |failure|
              result.add_error(message_resolver.(**failure))
            end

            rule_decisions = result.authorization.decisions[decisions_before..] || []
            denied_decisions = rule_decisions.reject { |decision| decision[:allowed] }

            denied_decisions.each do |decision|
              result.add_error(message_resolver.(**__denial_failure(decision, index)))
            end

            result.add_rule_trace(
              rule: index,
              keys: rule.trace_keys,
              outcome: denied_decisions.empty? ? (failures.empty? ? :applied : :failed) : :denied,
              failures: failures.size,
              denied: denied_decisions.map { |decision|
                {
                  path: decision[:path],
                  required_roles: decision[:required_roles],
                  reason: decision[:reason]
                }
              }
            )
          end
        end
      end
      # rubocop: enable Metrics/AbcSize

      # Return a nice string representation
      #
      # @return [String]
      #
      # @api public
      def inspect
        %(#<#{self.class} schema=#{schema.inspect} rules=#{rules.inspect}>)
      end

      private

      # Check rule-level authorization before the rule block is evaluated
      #
      # Denials are recorded in the result trace and produce an error for each
      # guarded path naming the reason. An empty or nil requirement means the
      # rule is not guarded.
      #
      # @api private
      def __rule_authorized?(rule, result, index)
        required = rule.authorization_roles
        return true if required.nil? || Array(required).flatten.compact.empty?

        paths = rule.guard_paths
        roles = Authorization.normalize_roles(required)
        allowed = required.empty? || (result.authorization.roles & roles).any?
        reason = allowed ? nil : "requires one of: #{roles.join(", ")}"

        decisions = paths.map do |path|
          result.authorization.authorize(
            required,
            path: path.to_a,
            rule: index,
            reason: reason
          )
        end

        return true if allowed

        decisions.each do |decision|
          result.add_error(message_resolver.(**__denial_failure(decision, index)))
        end

        result.add_rule_trace(
          rule: index,
          keys: rule.trace_keys,
          outcome: :denied,
          required_roles: roles,
          trusted_roles: result.authorization.roles,
          reason: :not_authorized,
          denied: decisions.map { |decision|
            {
              path: decision[:path],
              required_roles: decision[:required_roles],
              reason: decision[:reason]
            }
          }
        )

        false
      end

      # Build a failure description for an authorization denial recorded while
      # a rule was evaluated (including per-item denials in `rule.each`)
      #
      # @api private
      def __denial_failure(decision, index)
        reason = decision[:reason] || "not authorized"
        roles = decision[:required_roles]

        {
          message: "is not authorized: #{reason}",
          tokens: {},
          path: decision[:path] || ROOT_PATH,
          meta: {
            code: :rule_not_authorized,
            rule: index,
            path: decision[:path],
            required_roles: roles,
            trusted_roles: decision[:trusted_roles],
            source: decision[:source],
            reason: reason
          }
        }
      end

      # @api private
      def error?(result, spec)
        path = Schema::Path[spec]

        if path.multi_value?
          return path.expand.any? { |nested_path| error?(result, nested_path) }
        end

        return true if result.schema_error?(path)

        path
          .to_a[0..-2]
          .each_with_index
          .any? { |_key, index|
            curr_path = Schema::Path[path.keys[0..index]]

            return false unless result.schema_error?(curr_path)

            result.errors.any? { |err|
              (other = Schema::Path[err.path]).same_root?(curr_path) && other == curr_path
            }
          }
      end

      # Get a registered macro
      #
      # @return [Proc,#to_proc]
      #
      # @api private
      def macro(name, *args)
        (macros.key?(name) ? macros[name] : Macros[name]).with(args)
      end

      # Return configured messages backend
      #
      # @return [Dry::Schema::Messages::YAML, Dry::Schema::Messages::I18n]
      #
      # @api private
      def messages
        self.class.messages
      end

      def validate_input_type(input)
        return if input.is_a?(::Hash)

        raise ::ArgumentError, "Input must be a Hash. #{input.class} was given."
      end
    end
  end
end
