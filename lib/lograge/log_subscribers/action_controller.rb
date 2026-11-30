# frozen_string_literal: true

module Lograge
  module LogSubscribers
    class ActionController < Base
      def process_action(event)
        process_main_event(event)
      end

      def redirect_to(event)
        redirect_locations[event.transaction_id] = event.payload[:location]
      end

      def unpermitted_parameters(event)
        RequestStore.store[:lograge_unpermitted_params] ||= []
        RequestStore.store[:lograge_unpermitted_params].concat(event.payload[:keys])
      end

      private

      def initial_data(payload)
        {
          method: payload[:method],
          path: extract_path(payload),
          format: extract_format(payload),
          controller: payload[:controller],
          action: payload[:action]
        }
      end

      def extract_path(payload)
        path = payload[:path]
        strip_query_string(path)
      end

      def strip_query_string(path)
        index = path.index('?')
        index ? path[0, index] : path
      end

      if ::ActionPack::VERSION::MAJOR == 3 && ::ActionPack::VERSION::MINOR.zero?
        def extract_format(payload)
          payload[:formats].first
        end
      else
        def extract_format(payload)
          payload[:format]
        end
      end

      def extract_runtimes(event, payload)
        data = { duration: event.duration.to_f.round(2) }
        data[:view] = payload[:view_runtime].to_f.round(2) if payload.key?(:view_runtime)
        data[:db] = payload[:db_runtime].to_f.round(2) if payload.key?(:db_runtime)
        data
      end

      def extract_location(event)
        location = redirect_locations.delete(event.transaction_id)
        return {} unless location

        location = strip_query_string(location)
        return {} if filtered_location?(location, event)

        { location: location }
      end

      def redirect_locations
        RequestStore.store[:lograge_locations] ||= {}
      end

      def filtered_location?(location, event)
        filter = Lograge.location_filter
        return false unless filter.respond_to?(:call)

        filter.call(location, event) == false
      end

      def extract_unpermitted_params
        unpermitted_params = RequestStore.store[:lograge_unpermitted_params]
        return {} unless unpermitted_params

        RequestStore.store[:lograge_unpermitted_params] = nil
        { unpermitted_params: unpermitted_params }
      end
    end
  end
end
