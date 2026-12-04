# frozen_string_literal: true

module Dry
  # Shared errors
  #
  # @api public
  module Configurable
    extend Dry::Core::Deprecations["dry-configurable"]

    Error = Class.new(::StandardError)

    FrozenConfigError = Class.new(Error)

    # Raised while preparing or committing a staged set of config values.
    #
    # Carries the `field` that failed (a dotted path for nested settings), the `stage` at which
    # the failure happened (`:prepare` or `:commit`), and the original `cause` error so that the
    # live config is never left in a partially-updated state.
    class UpdateError < Error
      # @return [Symbol] the setting name, or a dotted path for nested settings
      attr_reader :field

      # @return [Symbol] either `:prepare` or `:commit`
      attr_reader :stage

      # @api private
      def initialize(message, field:, stage:, cause: nil)
        @field = field
        @stage = stage

        super(message)
      end
    end

    AlreadyIncludedError = Class.new(Error)
    deprecate_constant(
      :AlreadyIncludedError,
      message: "`include Dry::Configurable` more than once (if needed)"
    )
  end
end
