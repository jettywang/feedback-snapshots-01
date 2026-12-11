# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "socket"
require "io/wait"

require_relative "destination"
require_relative "budget"

module Falcon
	module AccessLog
		# A writer thread which owns an outbound connection to a single destination.
		#
		# The writer is deliberately a plain thread rather than a fiber: a receiver
		# which stops reading must not be able to block the server's event loop.
		# Records are handed over through a bounded queue, and the queue's capacity
		# is what keeps memory usage bounded when the receiver is slow.
		class Sink
			# The default maximum amount of queued data (in bytes) shared by the sinks
			# owned by a dispatcher.
			DEFAULT_CAPACITY = 1024 * 1024
			
			# Initialize the sink.
			# @parameter destination [Destination] The destination to write to.
			# @parameter capacity [Integer] The maximum number of queued bytes.
			def initialize(destination, capacity: DEFAULT_CAPACITY, budget: nil, connection: nil)
				@capacity = capacity
				@budget = budget || Budget.new(capacity)
				@connection = connection
				
				# We do not read the destination until the writer actually has a
				# record to send. This means switching to a receiver that is not
				# yet listening does not fail eagerly, and switching away from a
				# receiver which will never read again does not block the control
				# path.
				@destination = destination
				
				@queue = ::Thread::Queue.new
				@dropped_records = 0
				@dropped_bytes = 0
				@closed = false
				@write_errors = 0
				@lock = ::Thread::Mutex.new
				
				@thread = ::Thread.new(&self.method(:run))
			end
			
			# @attribute [Destination] The destination being written to.
			attr :destination
			
			# @attribute [Integer] The maximum number of queued bytes.
			attr :capacity
			
			# @returns [Integer] The current number of queued bytes.
			def queued_bytes
				@budget.used
			end
			
			# @returns [Boolean] Whether the writer has finished draining and exited.
			def finished?
				!@thread.alive?
			end
			
			# @returns [Integer] The number of records dropped due to back-pressure.
			def dropped_records
				@dropped_records
			end
			
			# @returns [Integer] The number of bytes dropped due to back-pressure.
			def dropped_bytes
				@dropped_bytes
			end
			
			# @returns [Integer] The number of write errors seen by the writer.
			def write_errors
				@write_errors
			end
			
			# Whether the sink can accept more data without blocking.
			# @returns [Boolean]
			def writable?
				@lock.synchronize{!@closed} && @budget.available > 0
			end
			
			# Enqueue a serialized record.
			#
			# This method never blocks the caller. If the sink is closed or the
			# record would exceed the configured capacity, the record is dropped
			# and accounted for in `dropped_records`.
			#
			# @parameter record [String] The serialized record, including a trailing newline.
			# @parameter bytes [Integer] The size of the record.
			# @returns [Boolean] Whether the record was accepted.
			def enqueue(record, bytes = record.bytesize)
				@lock.synchronize do
					return self.drop(bytes) if @closed
				end
				
				unless @budget.acquire(bytes)
					@lock.synchronize{self.drop(bytes)}
					return false
				end
				
				@lock.synchronize do
					unless @closed
						@queue.push([record, bytes])
						return true
					end
				end
				
				# The sink was closed while we were reserving the budget:
				@budget.release(bytes)
				@lock.synchronize{self.drop(bytes)}
				return false
			end
			
			# Close the sink for new records, allowing already queued records to be
			# written and the writer thread to exit once the queue is drained.
			def finish
				@lock.synchronize do
					return if @closed
					@closed = true
				end
				
				@queue.close
			end
			
			# Close the sink, allowing already queued records to be written first.
			#
			# @parameter timeout [Numeric] The maximum time to wait for the writer to drain.
			def close(timeout = 1.0)
				self.finish
				
				# We deliberately never kill the writer: a record which has already
				# started writing must be completed, even if the receiver is slow.
				# If the receiver never drains, the thread remains blocked on that
				# single record, and the queue memory has already been released.
				@thread.join(timeout) if @thread.alive?
			end
			
			private
			
			def drop(bytes)
				@dropped_records += 1
				@dropped_bytes += bytes
				return false
			end
			
			def connect
				if @connection
					return @connection
				end
				
				destination = @destination
				
				case destination.scheme
				when :io
					destination.options[:io]
				when :tcp
					::Socket.tcp(destination.options[:host], destination.options[:port], connect_timeout: 1.0)
				when :unix
					::UNIXSocket.new(destination.options[:path])
				when :file
					::File.open(destination.options[:path], "ab")
				else
					raise ArgumentError, "Unsupported destination: #{destination}!"
				end
			end
			
			def disconnect
				if connection = @connection
					@connection = nil
					begin
						connection.close
					rescue
						# Ignore.
					end
				end
			end
			
			def write(record)
				connection = (@connection ||= connect)
				
				# Write the record as an unbroken unit. `IO#write` may perform
				# multiple system calls for a large buffer, but it either writes
				# everything or raises, so a record is never partially reported as
				# delivered.
				connection.write(record)
			end
			
			def run
				while item = @queue.pop
					record, bytes = item
					begin
						self.write(record)
					rescue => error
						# If the receiver goes away, drop this record and try to
						# reconnect on the next one. The record is not retried, so
						# it cannot be delivered twice.
						self.disconnect
						@lock.synchronize{@write_errors += 1}
					end
					
					@budget.release(bytes)
				end
			ensure
				self.disconnect
			end
		end
	end
end
