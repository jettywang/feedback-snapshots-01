# frozen_string_literal: true

require 'json'
require 'action_pack'
require 'active_support'
require 'active_support/core_ext/class/attribute'
require 'active_support/log_subscriber'
require 'lograge/request_store'

module Lograge
  module LogSubscribers
    class Base < ActiveSupport::LogSubscriber
      AUDIT_EVENT = 'scrub_request_store.lograge'
      private_constant :AUDIT_EVENT

      def logger
        Lograge.logger.presence || super
      end

      private

      def process_main_event(event)
        return scrub_request_store(event, reason: :ignored) if Lograge.ignore?(event)

        payload = event.payload
        data = extract_request(event, payload)
        data = before_format(data, payload)
        formatted_message = Lograge.formatter.call(data)
        logger.send(Lograge.log_level, formatted_message)
        scrub_request_store(event, reason: :completed)
      rescue StandardError
        # A failure while building the summary must not leave any permitted
        # request fragment behind in thread-local storage.
        scrub_request_store(event, reason: :error)
        raise
      end

      # Discards the temporary request fragments Lograge was allowed to hold
      # and emits an instrumentation event carrying only the names of the keys
      # that were present (never their values), so the cleanup can be audited
      # without retaining any request data itself.
      def scrub_request_store(event, reason:)
        discarded_keys = Lograge::RequestStore.scrub!
        ActiveSupport::Notifications.instrument(
          AUDIT_EVENT,
          keys: discarded_keys,
          reason: reason,
          event: event.name
        )
        discarded_keys
      end

      def extract_request(event, payload)
        data = initial_data(payload)
        data.merge!(extract_status(payload))
        data.merge!(extract_allocations(event))
        data.merge!(extract_runtimes(event, payload))
        data.merge!(extract_location)
        data.merge!(extract_unpermitted_params)
        merge_options(data, custom_options(event))
      end

      %i[initial_data extract_status extract_runtimes
         extract_location extract_unpermitted_params].each do |method_name|
        define_method(method_name) { |*_arg| {} }
      end

      def extract_status(payload)
        if (status = payload[:status])
          { status: status.to_i }
        elsif (error = payload[:exception])
          exception, message = error
          { status: get_error_status_code(exception), error: "#{exception}: #{message}" }
        else
          { status: default_status }
        end
      end

      def default_status
        0
      end

      def get_error_status_code(exception_class_name)
        ActionDispatch::ExceptionWrapper.status_code_for_exception(exception_class_name)
      end

      def extract_allocations(event)
        if (allocations = event.respond_to?(:allocations) && event.allocations)
          { allocations: allocations }
        else
          {}
        end
      end

      def custom_options(event)
        options = Lograge.custom_options(event) || {}
        merge_options(options.dup, event.payload[:custom_payload] || {})
      end

      # Merges +options+ into +data+. A String key overrides an existing Symbol
      # key of the same name (and vice versa) instead of being added alongside
      # it, so the two never end up serialized as duplicate keys.
      def merge_options(data, options)
        options.each do |key, value|
          data[existing_key(data, key)] = value
        end
        data
      end

      def existing_key(data, key)
        return key if data.key?(key)

        counterpart = case key
                      when Symbol then key.to_s
                      when String then key.to_sym
                      end
        counterpart && data.key?(counterpart) ? counterpart : key
      end

      def before_format(data, payload)
        Lograge.before_format(data, payload)
      end
    end
  end
end
