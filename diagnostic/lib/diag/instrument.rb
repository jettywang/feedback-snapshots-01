# frozen_string_literal: true

require_relative "trace"

module Diag
  # Installs observation-only hooks into the real Rails / RequestStore code.
  #
  # The hooks only record:
  #   * every config.middleware registration call (with caller provenance),
  #   * the creation/build link between stack entries and live instances,
  #   * each RequestStore::Middleware#call enter/exit/raise and the
  #     RequestStore begin!/end!/clear! lifecycle.
  #
  # No hook adds, removes, reorders or replaces a stack member, and every
  # wrapper delegates to the original implementation and returns its result.
  module Instrument
    module ProxyRegistrationTrace
      REGISTRATION_METHODS = %w[use insert_before insert_after insert unshift
                                 swap delete move_before move_after].freeze

      REGISTRATION_METHODS.each do |method_name|
        define_method(method_name) do |*args, **kwargs, &block|
          Diag::TRACE.record_proxy_call(
            method: method_name,
            args: args,
            caller_locations: caller_locations(0, 80)
          )
          super(*args, **kwargs, &block)
        end
      end
    end

    def self.install_registration_tracing!
      unless Rails::Configuration::MiddlewareStackProxy.ancestors.include?(ProxyRegistrationTrace)
        Rails::Configuration::MiddlewareStackProxy.prepend(ProxyRegistrationTrace)
      end

      # Tag each real stack entry at creation and link built instances to it.
      ActionDispatch::MiddlewareStack.class_eval do
        alias_method :diag_orig_build_middleware, :build_middleware

        def build_middleware(klass, args, block)
          entry = diag_orig_build_middleware(klass, args, block)
          Diag::TRACE.record_entry_created(entry)
          entry
        end
        private :build_middleware
      end

      ActionDispatch::MiddlewareStack::Middleware.class_eval do
        alias_method :diag_orig_build, :build

        def build(app)
          instance = diag_orig_build(app)
          Diag::TRACE.link_instance(instance, self)
          instance
        end
      end

      true
    end

    def self.install_request_store_tracing!
      unless RequestStore::Middleware.method_defined?(:diag_traced_call?)
        RequestStore::Middleware.class_eval do
          alias_method :diag_orig_call, :call

          def call(env)
            record = Diag::TRACE.rs_call_start(self, env)
            begin
              result = diag_orig_call(env)
              Diag::TRACE.rs_call_end(self, env, record, result)
              result
            rescue Exception => error
              Diag::TRACE.rs_call_raised(self, env, record, error)
              raise
            end
          end

          def diag_traced_call?; true; end
        end
      end

      RequestStore.singleton_class.class_eval do
        alias_method :diag_orig_clear_bang, :clear!
        alias_method :diag_orig_begin_bang, :begin!
        alias_method :diag_orig_end_bang, :end!

        define_method(:clear!) do |*args, &block|
          Diag::TRACE.lifecycle_point("RequestStore.clear!")
          diag_orig_clear_bang(*args, &block)
        end

        define_method(:begin!) do |*args, &block|
          Diag::TRACE.lifecycle_point("RequestStore.begin!")
          diag_orig_begin_bang(*args, &block)
        end

        define_method(:end!) do |*args, &block|
          Diag::TRACE.lifecycle_point("RequestStore.end!")
          diag_orig_end_bang(*args, &block)
        end
      end

      true
    end
  end
end
