# frozen_string_literal: true

require "json"

module Dry
  module Validation
    # Approval evidence for effective validation rules
    #
    # A manifest records the rules and macros that actually apply to a
    # contract, including where each macro came from. Comparing a saved
    # manifest with a contract shows which usage points changed and therefore
    # need to be approved again.
    #
    # @see Approval::Manifest
    # @see Approval::Report
    #
    # @api public
    module Approval
    end
  end
end
