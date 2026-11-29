# frozen_string_literal: true

module Dry
  module Validation
    module Classification
      # Classification of a single rule output with its traceable rationale
      #
      # @api public
      class Entry
        # @return [Symbol] output (context key) name
        #
        # @api public
        attr_reader :output

        # @return [Symbol, nil] level declared via `classify_output`
        #
        # @api public
        attr_reader :declared

        # @return [Array] keys of the rule that wrote the output
        #
        # @api public
        attr_reader :rule_keys

        # @return [Hash{Array => Symbol, nil}] input paths read by the
        #   writing rule, mapped to their declared levels (nil = undeclared)
        #
        # @api public
        attr_reader :inputs

        # @return [Array<Array>] read input paths without a declared level
        #
        # @api public
        attr_reader :unknown_inputs

        # @api private
        def initialize(output:, declared:, rule_keys:, reads:, input_levels:)
          @output = output
          @declared = declared
          @rule_keys = rule_keys
          @inputs = reads.to_h { |path| [path, input_levels[path]] }
          @unknown_inputs = reads.reject { |path| input_levels.key?(path) }
        end

        # Effective classification level
        #
        # The highest of the declared level and the levels of the inputs
        # actually read. Returns {Classification::PENDING} (待查) when any
        # read input lacks a declared level, or when there is no evidence
        # to decide a level at all.
        #
        # @return [Symbol]
        #
        # @api public
        def level
          return Classification::PENDING unless unknown_inputs.empty?

          evidenced_level || Classification::PENDING
        end

        # The highest level evidenced by the declaration and known inputs,
        # regardless of pending status
        #
        # @return [Symbol, nil]
        #
        # @api public
        def evidenced_level
          Classification.max(declared, *inputs.values)
        end

        # @return [Bool]
        #
        # @api public
        def pending?
          level == Classification::PENDING
        end

        # @return [Hash]
        #
        # @api public
        def to_h
          {
            output: output,
            declared: declared,
            level: level,
            evidenced_level: evidenced_level,
            inputs: inputs,
            unknown_inputs: unknown_inputs,
            rule: rule_keys
          }
        end
      end
    end
  end
end
