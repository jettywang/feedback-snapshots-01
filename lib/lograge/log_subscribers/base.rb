# frozen_string_literal: true

require 'json'
require 'action_pack'
require 'active_support'
require 'active_support/core_ext/class/attribute'
require 'active_support/log_subscriber'
require 'request_store'

module Lograge
  module LogSubscribers
    class Base < ActiveSupport::LogSubscriber
      def logger
        Lograge.logger.presence || super
      end

      private

      def process_main_event(event)
        return if Lograge.ignore?(event)

        payload = event.payload
        reset_field_sources
        data = extract_request(event, payload)
        data = before_format(data, payload)
        data = apply_field_policy(data, payload)
        formatted_message = Lograge.formatter.call(data)
        logger.send(Lograge.log_level, formatted_message)
      end

      def extract_request(event, payload)
        data = initial_data(payload)
        data.merge!(extract_status(payload))
        data.merge!(extract_allocations(event))
        data.merge!(extract_runtimes(event, payload))
        data.merge!(extract_location)
        data.merge!(extract_unpermitted_params)
        @lograge_built_in = data.dup
        merge_options(data, custom_options(event))
      end

      def reset_field_sources
        @lograge_built_in = nil
        @lograge_custom_options = nil
        @lograge_custom_payload = nil
      end

      def field_sources
        sources = {}
        sources[:built_in] = @lograge_built_in if @lograge_built_in
        sources[:custom_options] = @lograge_custom_options if @lograge_custom_options
        sources[:custom_payload] = @lograge_custom_payload if @lograge_custom_payload
        sources
      end

      def apply_field_policy(data, payload)
        policy = Lograge.field_policy
        if policy.empty?
          Lograge.field_diagnostics = nil
          return data
        end

        result = policy.enforce(
          data,
          payload: payload,
          sources: field_sources,
          flatten: Lograge.formatter.is_a?(Formatters::KeyValueDeep)
        )
        Lograge.record_field_diagnostics(result.diagnostics)
        result.data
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
        custom_payload = event.payload[:custom_payload] || {}
        @lograge_custom_options = options
        @lograge_custom_payload = custom_payload
        merge_options(options.dup, custom_payload)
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
