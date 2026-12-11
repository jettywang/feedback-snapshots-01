# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "uri"

module Falcon
	module AccessLog
		# Describes where access log records should be delivered.
		#
		# A destination is resolved and bound when a record is enqueued, so a
		# record can never be sent to more than one receiver.
		class Destination
			# Parse a destination specification.
			#
			# Supported forms:
			#
			# - `tcp://host:port` (or `http://host:port`)
			# - `unix:/path` / `unix:///path`
			# - `file:/path`
			# - `stderr`, `stdout`, `-`
			# - any object responding to `write`.
			#
			# @parameter value [String | IO | Destination]
			# @returns [Destination]
			def self.parse(value)
				case value
				when ::String
					self.parse_string(value)
				else
					if value.is_a?(Destination)
						value
					elsif value.respond_to?(:write)
						new(:io, io: value)
					else
						raise ArgumentError, "Unsupported access log destination: #{value.inspect}!"
					end
				end
			end
			
			# Parse a string destination.
			# @parameter value [String]
			# @returns [Destination]
			def self.parse_string(value)
				case value
				when "stderr", "-"
					new(:io, io: $stderr, name: "stderr")
				when "stdout"
					new(:io, io: $stdout, name: "stdout")
				else
					uri = ::URI.parse(value)
					
					case uri.scheme
					when "tcp", "http"
						raise ArgumentError, "Access log destination requires a port: #{value.inspect}!" unless uri.port
						new(:tcp, host: uri.host, port: uri.port, name: value)
					when "unix", "file"
						new(uri.scheme.to_sym, path: uri.path, name: value)
					when nil
						# A bare path is treated as a unix socket path, which is a
						# convenient default for local receivers.
						new(:unix, path: value, name: value)
					else
						raise ArgumentError, "Unsupported access log destination: #{value.inspect}!"
					end
				end
			end
			
			# Initialize the destination.
			# @parameter scheme [Symbol] One of `:tcp`, `:unix`, `:file` or `:io`.
			# @parameter options [Hash]
			def initialize(scheme, **options)
				@name = options.delete(:name)
				@scheme = scheme
				@options = options.freeze
			end
			
			# Compare destinations by transport and options, so that setting the
			# same destination again is a no-op.
			# @parameter other [Object]
			# @returns [Boolean]
			def ==(other)
				other.is_a?(Destination) and @scheme == other.scheme and @options == other.options
			end
			
			alias eql? ==
			
			# @returns [Integer] A hash suitable for use as a hash key.
			def hash
				[@scheme, @options].hash
			end
			
			# @attribute [Symbol] The transport scheme.
			attr :scheme
			
			# @attribute [Hash] Transport specific options.
			attr :options
			
			# @returns [String] A human readable destination.
			def to_s
				@name || case @scheme
					when :tcp then "tcp://#{@options[:host]}:#{@options[:port]}"
					when :unix then "unix:#{@options[:path]}"
					when :file then "file:#{@options[:path]}"
					when :io then @options[:io].inspect
					else @scheme.to_s
				end
			end
			
			# @returns [String] The destination.
			def inspect
				"\#<#{self.class} #{self}>"
			end
		end
	end
end
