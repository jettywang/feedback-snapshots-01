# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2017-2026, by Samuel Williams.

require "async/http/server"

require "protocol/http/middleware/builder"
require "protocol/http/content_encoding"

require "async/http/cache"
require "async/utilization"
require_relative "body/request_finished"
require_relative "middleware/verbose"
require_relative "access_log"
require "protocol/rack"

module Falcon
	# A server listening on a specific endpoint, hosting a specific middleware.
	class Server < Async::HTTP::Server
		# @deprecated Use {rack_middleware} instead.
		def self.middleware(...)
			warn("`Falcon::Server.middleware` is deprecated, use `.rack_middleware` instead.", uplevel: 1, category: :deprecated) if $VERBOSE
			
			return self.rack_middleware(...)
		end
		
		# Wrap a Rack application with the standard server middleware.
		# @parameter rack_app [Proc | Object] A rack application/middleware.
		# @parameter verbose [Boolean] Whether to add the {Middleware::Verbose} middleware.
		# @parameter cache [Boolean] Whether to add the {Async::HTTP::Cache} middleware.
		def self.rack_middleware(rack_app, verbose: false, cache: true, access_log: nil, access_log_capacity: AccessLog::Sink::DEFAULT_CAPACITY)
			return self.protocol_middleware(::Protocol::Rack::Adapter.new(rack_app), verbose: verbose, cache: cache, access_log: access_log, access_log_capacity: access_log_capacity)
		end
		
		# Wrap a protocol application with the standard server middleware.
		# @parameter application [Protocol::HTTP::Middleware] The protocol application/middleware.
		# @parameter verbose [Boolean] Whether to add the {Middleware::Verbose} middleware.
		# @parameter cache [Boolean] Whether to add the {Async::HTTP::Cache} middleware.
		# @parameter access_log [AccessLog::Dispatcher | String | nil] An optional asynchronous access log dispatcher (or destination).
		# @parameter access_log_capacity [Integer] The maximum number of buffered access log bytes.
		def self.protocol_middleware(application, verbose: false, cache: true, access_log: nil, access_log_capacity: AccessLog::Sink::DEFAULT_CAPACITY)
			::Protocol::HTTP::Middleware.build do
				if verbose
					use Middleware::Verbose
				end
				
				if access_log
					use AccessLog::Middleware, self.access_log_dispatcher(access_log, access_log_capacity)
				end
				
				if cache
					use Async::HTTP::Cache::General
				end
				
				use ::Protocol::HTTP::ContentEncoding
				run application
			end
		end
		
		# Resolve an access log dispatcher.
		#
		# @parameter access_log [AccessLog::Dispatcher | String | nil]
		# @parameter capacity [Integer]
		# @returns [AccessLog::Dispatcher]
		def self.access_log_dispatcher(access_log, capacity = AccessLog::Sink::DEFAULT_CAPACITY)
			case access_log
			when AccessLog::Dispatcher then access_log
			else AccessLog::Dispatcher.new(access_log, capacity: capacity)
			end
		end
		
		# Initialize the server and set up statistics tracking.
		#
		# @parameter utilization_registry [Registry, nil] The utilization registry to use for metrics tracking.
		#   If nil, a new registry instance is created.
		def initialize(app, *arguments, access_log: nil, access_log_capacity: AccessLog::Sink::DEFAULT_CAPACITY, utilization_registry: nil, **options)
			# If the middleware stack already installed an access log middleware,
			# use its dispatcher instead of creating a second one:
			if app.is_a?(AccessLog::Middleware)
				@access_log_dispatcher = app.dispatcher
			elsif access_log
				@access_log_dispatcher = self.class.access_log_dispatcher(access_log, access_log_capacity)
				app = AccessLog::Middleware.new(app, @access_log_dispatcher)
			end
			
			super(app, *arguments, **options)
			
			utilization_registry ||= Async::Utilization::Registry.new
			
			# Get metric references for utilization tracking:
			@connections_total_metric = utilization_registry.metric(:connections_total)
			@connections_active_metric = utilization_registry.metric(:connections_active)
			@requests_total_metric = utilization_registry.metric(:requests_total)
			@requests_active_metric = utilization_registry.metric(:requests_active)
		end
		
		# @attribute [AccessLog::Dispatcher | nil] The access log dispatcher, if access logging is enabled.
		attr :access_log_dispatcher
		
		# Close the server, draining any buffered access log records.
		#
		# @parameter timeout [Numeric] The maximum time to wait for access log records to drain.
		def close(timeout = 1.0)
			@access_log_dispatcher&.close(timeout)
			
			super()
		end
		
		# Accept a new connection and track connection statistics.
		def accept(...)
			@connections_total_metric.increment
			@connections_active_metric.track do
				super
			end
		end
		
		# Handle a request and track request statistics.
		#
		# Uses manual increment/decrement so requests_active stays elevated until the
		# response body is closed (including rack.response_finished). The
		# Body::RequestFinished wrapper runs the decrement after the body closes,
		# so response_finished callbacks are counted as active.
		def call(...)
			decrement = false
			
			@requests_total_metric.increment
			@requests_active_metric.increment
			decrement = true
			
			# Roll back `requests_active` unless the full `super` + wrap path completes. Covers
			# `super` raising before `wrap` runs, errors inside `wrap`, and other abnormal exits.
			response = Body::RequestFinished.wrap(super, @requests_active_metric)
			decrement = false
			
			return response
		ensure
			if decrement
				@requests_active_metric.decrement
			end
		end
		
		# Generates a human-readable string representing the current statistics.
		#
		# e.g. `C=23/3.42K R=2/3.42K L=0.273`
		#
		# This can be interpreted as:
		#
		# - `C=23/3.42K` - The number of connections currently open and the total number of connections accepted.
		# - `R=2/3.42K` - The number of requests currently being processed and the total number of requests received.
		# - `L=0.273` - The average scheduler load of the server, where 0.0 is idle and 1.0 is fully loaded.
		#
		# @returns [String] A string representing the current statistics.
		def statistics_string
			"C=#{format_count @connections_active_metric.value}/#{format_count @connections_total_metric.value} R=#{format_count @requests_active_metric.value}/#{format_count @requests_total_metric.value}"
		end
		
		private
		
		def format_count(value)
			if value > 1_000_000
				"#{(value/1_000_000.0).round(2)}M"
			elsif value > 1_000
				"#{(value/1_000.0).round(2)}K"
			else
				value
			end
		end
	end
end
