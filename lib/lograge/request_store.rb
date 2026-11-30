# frozen_string_literal: true

require 'request_store'

module Lograge
  # Scoped, short-lived storage for the fragments of a Rails request that
  # Lograge is allowed to hold on to while it assembles its single summary
  # line. Everything lives under one namespaced key inside the thread-local
  # RequestStore so application code that uses RequestStore for its own data is
  # never touched, and every value is discarded as soon as the request has
  # been processed (see +scrub!+).
  module RequestStore
    # The only keys Lograge is permitted to keep for the duration of a request.
    # Nothing else may be written, so no request data can linger outside the
    # explicit allow list.
    PERMITTED_KEYS = %i[
      lograge_location
      lograge_unpermitted_params
    ].freeze

    NAMESPACE = :lograge_request_store
    private_constant :NAMESPACE

    module_function

    # The only keys Lograge is permitted to keep for the duration of a request.
    # Nothing else may be written, so no request data can linger outside the
    # explicit allow list.
    def permitted_keys
      PERMITTED_KEYS
    end

    def [](key)
      verify_key!(key)
      store[key]
    end

    def []=(key, value)
      verify_key!(key)
      store[key] = value
    end

    def fetch(key)
      verify_key!(key)
      store.fetch(key) { yield }
    end

    def key?(key)
      verify_key!(key)
      store.key?(key)
    end

    def delete(key)
      verify_key!(key)
      store.delete(key)
    end

    # Removes every temporary value Lograge stored for the current request and
    # returns the keys that were present before the wipe. The returned array is
    # what makes the cleanup auditable: callers (and the instrumentation event)
    # can prove which permitted fragments were held and that none remain.
    def scrub!
      present = store.keys
      store.clear
      present
    end

    # A snapshot of the keys currently held. Exposed for tests and audits so
    # the lifecycle can be verified without exposing any request values.
    def keys
      store.keys
    end

    def empty?
      store.empty?
    end

    def store
      ::RequestStore.store[NAMESPACE] ||= {}
    end

    def verify_key!(key)
      raise ArgumentError, "Lograge may not store :#{key}" unless PERMITTED_KEYS.include?(key)
    end
    private_class_method :verify_key!
  end
end
