# frozen_string_literal: true

# Local-only test shim for the request_store gem (thread/fiber local store).
# The real gem delegates unknown class methods to the per-thread store hash.
module RequestStore
  STORE_KEY = :request_store

  class << self
    def store
      Thread.current[STORE_KEY] ||= {}
    end

    def clear!
      Thread.current[STORE_KEY] = {}
    end

    def method_missing(method_name, *args, &block)
      store.send(method_name, *args, &block)
    end

    def respond_to_missing?(method_name, include_private = false)
      store.respond_to?(method_name, include_private) || super
    end
  end
end
