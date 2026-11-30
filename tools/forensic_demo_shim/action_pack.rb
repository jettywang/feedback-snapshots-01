# frozen_string_literal: true

# Local-only test shim: the sandbox has no action_pack gem available.
# lograge/log_subscribers/base.rb only needs the version constant and
# ActionDispatch::ExceptionWrapper.status_code_for_exception.
module ActionPack
  module VERSION
    MAJOR = 8
    MINOR = 1
    TINY  = 0
    PRE   = nil
    STRING = '8.1.0-shim'
  end
end

module ActionDispatch
  class ExceptionWrapper
    def self.status_code_for_exception(exception_class_name)
      exception_class_name.to_s.include?('NotFound') ? 404 : 500
    end
  end
end
