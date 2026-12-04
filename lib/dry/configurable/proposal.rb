# frozen_string_literal: true

module Dry
  module Configurable
    # A staged set of config values prepared outside of the live {Config}.
    #
    # A proposal is built by {Config#prepare} from a deep copy of the live config, so every
    # constructor has already run against an isolated object. The {#candidate} config can be
    # inspected by an approver before calling {#commit}, which re-runs the construction from the
    # original values and only then applies the result to the live config, atomically.
    #
    # @api public
    class Proposal
      # @return [Hash] the original, unconstructed values given to {Config#prepare}
      attr_reader :values

      # @return [Config] the fully-constructed candidate config, ready for review
      attr_reader :candidate

      # @api private
      def initialize(values, candidate)
        @values = values
        @candidate = candidate
      end

      # Re-runs every constructor against a fresh deep copy of the live config and, only when the
      # whole set builds successfully, applies the constructed values to the live config.
      #
      # @return [Config] the updated live config
      #
      # @raise [UpdateError] if any constructor fails during the verification pass
      #
      # @api public
      def commit(config)
        verified = config.dup
        verified._apply_update!(values, stage: :commit)
        config._import_prepared!(verified)
        config
      end
    end
  end
end
