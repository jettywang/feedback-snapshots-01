# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "async/clock"
require "console"
require "protocol/http/middleware"

module Falcon
	module AccessLog
		# An asynchronous access logging middleware.
		#
		# Unlike {Falcon::Middleware::Verbose}, which writes each record directly
		# to the console (and therefore to whatever stream the console is attached
		# to), this middleware serializes the record immediately and hands it to a
		# {Dispatcher}. Serialization happens on the request fiber, but the actual
		# write happens on a dedicated writer thread, so a blocked receiver cannot
		# stall the event loop.
		class Middleware < ::Protocol::HTTP::Middleware
			# Initialize the middleware.
			# @parameter app [Protocol::HTTP::Middleware] The application to wrap.
			# @parameter dispatcher [Dispatcher] The dispatcher to append records to.
			def initialize(app, dispatcher)
				super(app)
				
				@dispatcher = dispatcher
			end
			
			# @attribute [Dispatcher] The dispatcher.
			attr :dispatcher
			
			# Handle the request, recording both its outcome and any error.
			# @parameter request [Protocol::HTTP::Request]
			# @returns [Protocol::HTTP::Response]
			def call(request)
				start_time = ::Async::Clock.now
				
				response = super
				
				# The record is written as soon as the response headers are known.
				# Waiting for the body would couple logging to the response stream,
				# which is exactly what this middleware is meant to avoid.
				self.write(request, response, ::Async::Clock.now - start_time)
				
				return response
			rescue => error
				self.write(request, nil, ::Async::Clock.now - start_time, error)
				
				raise
			end
			
			# Serialize and enqueue a record.
			#
			# @parameter request [Protocol::HTTP::Request]
			# @parameter response [Protocol::HTTP::Response | nil]
			# @parameter duration [Float]
			# @parameter error [Exception | nil]
			def write(request, response, duration, error = nil)
				@dispatcher.append do |sequence|
					Record.dump(request, response, sequence: sequence, duration: duration.round(6), error: error)
				end
			rescue => error
				# Access logging must never change the behaviour of the request:
				::Console.debug(self, "Failed to record access log!", exception: error)
			end
			
			# Close the middleware. The dispatcher is owned by the server, so it is
			# not closed here.
			def close(...)
				super
			end
		end
	end
end
