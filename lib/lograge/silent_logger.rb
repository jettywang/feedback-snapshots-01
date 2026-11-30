# frozen_string_literal: true

require 'delegate'

module Lograge
  class SilentLogger < SimpleDelegator
    %i[debug info warn error fatal unknown].each do |method_name|
      define_method(method_name) { |*_args| }
    end

    def add(*_args)
      nil
    end

    def <<(_message)
      nil
    end

    # Object#presence is delegated by SimpleDelegator, which would unwrap the
    # silent wrapper and hand a caller the unsilenced logger. Keep that lookup
    # on the wrapper.
    def presence
      self
    end
  end
end
