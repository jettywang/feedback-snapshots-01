# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "json"
require "time"

module Falcon
	module AccessLog
		# A single access log record.
		#
		# The record is serialized when it is created, so its sequence number and
		# body are fixed before it is enqueued. This is what makes the destination
		# binding reliable: a record cannot change receiver halfway through.
		class Record
			# @attribute [Integer] The monotonically increasing sequence number.
			attr :sequence
			
			# @attribute [String] The serialized record, including a trailing newline.
			attr :data
			
			# Initialize the record.
			# @parameter sequence [Integer] The sequence number.
			# @parameter data [String] The serialized record.
			def initialize(sequence, data)
				@sequence = sequence
				@data = data
			end
			
			# @returns [Integer] The number of bytes in the serialized record.
			def bytesize
				@data.bytesize
			end
			
			# Build the serialized form of a request/response pair.
			#
			# @parameter request [Protocol::HTTP::Request]
			# @parameter response [Protocol::HTTP::Response | Nil]
			# @parameter sequence [Integer | nil] The global log sequence number.
			# @returns [String]
			def self.dump(request, response, status: nil, duration: nil, error: nil, pid: Process.pid, sequence: nil)
				record = {
					"time" => ::Time.now.iso8601(6),
					"pid" => pid,
					"sequence" => sequence,
					"method" => string(request.method),
					"path" => string(request.path),
					"version" => string(request.version),
					"authority" => string(request.authority),
					"address" => self.address(request),
					"status" => response ? response.status : status,
					"duration" => duration,
					"error" => string(error ? error.to_s : nil),
				}
				
				return ::JSON.generate(record) << "\n"
			end
			
			# Resolve the remote address of a request.
			# @parameter request [Protocol::HTTP::Request]
			# @returns [String | nil]
			def self.address(request)
				if address = request.remote_address
					if address.respond_to?(:ip_address)
						string(address.ip_address)
					else
						string(address.to_s)
					end
				elsif peer = request.peer
					string(peer.ip_address || peer.address&.to_s)
				end
			rescue
				nil
			end
			
			# Convert a value to a UTF-8 string, replacing invalid bytes.
			# @parameter value [String | nil]
			# @returns [String | nil]
			def self.string(value)
				return nil if value.nil?
				
				value = value.to_s
				
				if value.encoding == ::Encoding::UTF_8
					return value.valid_encoding? ? value : value.scrub
				end
				
				value.encode(::Encoding::UTF_8, invalid: :replace, undef: :replace)
			rescue ::EncodingError
				value.b
			end
		end
	end
end
