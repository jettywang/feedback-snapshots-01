# frozen_string_literal: true

require "dry/validation/constants"

module Dry
  module Validation
    # A wrapper for macro validation blocks
    #
    # @api public
    class Macro < Function
      # @!attribute [r] name
      #   @return [Symbol]
      #   @api public
      param :name

      # @!attribute [r] args
      #   @return [Array]
      #   @api public
      option :args

      # @!attribute [r] block
      #   @return [Proc]
      #   @api private
      option :block

      # @!attribute [r] owner
      #   @return [Class, Module, nil]
      #   @api private
      option :owner, optional: true

      # @!attribute [r] overridden_owner
      #   @return [Class, Module, nil]
      #   @api private
      option :overridden_owner, optional: true

      # @api private
      def with(args)
        self.class.new(
          name,
          args: args,
          block: block,
          owner: owner,
          overridden_owner: overridden_owner
        )
      end

      # Return a stable digest of the macro definition
      #
      # The digest covers the block source, its parameters, the effective
      # default arguments, and simple values captured by the block closure.
      #
      # @return [String]
      #
      # @api private
      def fingerprint
        Approval::Fingerprint.call(block, owner: owner)
      end

      # @api private
      def extract_block_options(options)
        block_options.transform_values { options[_1] }
      end
    end
  end
end
