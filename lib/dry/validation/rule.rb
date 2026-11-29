# frozen_string_literal: true

require "dry/validation/constants"

module Dry
  module Validation
    # Rules capture configuration and evaluator blocks
    #
    # When a rule is applied, it creates an `Evaluator` using schema result and its
    # block will be evaluated in the context of the evaluator.
    #
    # @see Contract#rule
    #
    # @api public
    class Rule < Function
      include ::Dry::Equalizer(:keys, :block, inspect: false)

      # @!attribute [r] keys
      #   @return [Array<Symbol, String, Hash>]
      #   @api private
      option :keys

      # @!attribute [r] macros
      #   @return [Array<Symbol>]
      #   @api private
      option :macros, default: proc { EMPTY_ARRAY.dup }

      # @!attribute [r] authorization_roles
      #   Roles that must be confirmed by the service context before the rule
      #   is evaluated. Multiple roles are alternatives.
      #
      #   @return [Array<Symbol, String>, Symbol, String, nil]
      #   @api private
      option :authorization_roles, default: proc { nil }

      # Evaluate the rule within the provided context
      #
      # @param [Contract] contract
      # @param [Result] result
      # @param [Integer, nil] rule_index Position of the rule in the contract
      #
      # @api private
      def call(contract, result, rule_index: nil)
        Evaluator.new(
          contract,
          keys: keys,
          macros: macros,
          block_options: block_options,
          result: result,
          values: result.values,
          _context: result.context,
          authorization: result.authorization,
          rule_index: rule_index,
          &block
        )
      end

      # Paths used when a rule-level authorization check denies evaluation
      #
      # @return [Array<Dry::Schema::Path>]
      #
      # @api private
      def guard_paths
        rule_keys = trace_keys
        return [Schema::Path[ROOT_PATH]] if rule_keys.empty?

        rule_keys.flat_map { |key|
          path = Schema::Path[key]
          path.multi_value? ? path.expand : [path]
        }
      end

      # Keys to use when reporting the rule in a result trace
      #
      # `each` rules replace their keys with the current item path while
      # evaluating; the originally declared keys are kept here so the trace and
      # rule-level authorization still refer to the declared scope.
      #
      # @return [Array]
      #
      # @api private
      def trace_keys
        @trace_keys || keys
      end

      # Require trusted roles before a rule is evaluated
      #
      # Required roles are checked against the authorization snapshot built
      # from the service-provided context. Multiple roles are alternatives.
      # A denied rule is not evaluated; the contract records one error per
      # guarded path naming the reason.
      #
      # @example
      #   rule(:status).authorize(:supervisor) do
      #     key.failure("cannot approve") unless value == "approved"
      #   end
      #
      # @param [Array<Symbol, String>] roles
      #
      # @return [Rule]
      #
      # @api public
      def authorize(*roles, &block)
        @authorization_roles = roles.flatten.compact
        @block = block if block
        self
      end

      # Define which macros should be executed
      #
      # @see Contract#rule
      # @return [Rule]
      #
      # @api public
      def validate(*macros, &block)
        @macros = parse_macros(*macros)
        @block = block if block
        self
      end

      # Define a validation function for each element of an array
      #
      # The function will be applied only if schema checks passed
      # for a given array item.
      #
      # @example
      #   rule(:nums).each do |index:|
      #     key([:number, index]).failure("must be greater than 0") if value < 0
      #   end
      #   rule(:nums).each(min: 3)
      #   rule(address: :city) do
      #      key.failure("oops") if value != 'Munich'
      #   end
      #
      # @return [Rule]
      #
      # @api public
      #
      # rubocop:disable Metrics/AbcSize
      def each(*macros, &block)
        root = keys[0]
        @trace_keys = keys.dup
        macros = parse_macros(*macros)
        @keys = []

        @block = proc do
          unless result.base_error?(root) || !values.key?(root) || values[root].nil?
            values[root].each_with_index do |_, idx|
              path = [*Schema::Path[root].to_a, idx]

              next if result.schema_error?(path)

              evaluator = with(macros: macros, keys: [path], index: idx, &block)

              failures.concat(evaluator.failures)
            end
          end
        end

        @block_options = map_keywords(block) if block

        self
      end
      # rubocop:enable Metrics/AbcSize

      # Return a nice string representation
      #
      # @return [String]
      #
      # @api public
      def inspect
        %(#<#{self.class} keys=#{keys.inspect}>)
      end

      # Parse function arguments into macros structure
      #
      # @return [Array]
      #
      # @api private
      def parse_macros(*args)
        args.each_with_object([]) do |spec, macros|
          case spec
          when Hash
            add_macro_from_hash(macros, spec)
          else
            macros << Array(spec)
          end
        end
      end

      def add_macro_from_hash(macros, spec)
        spec.each do |k, v|
          macros << [k, v.is_a?(::Array) ? v : [v]]
        end
      end
    end
  end
end
