# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require_relative "budget"
require_relative "destination"
require_relative "sink"

module Falcon
	module AccessLog
		# Routes access log records to at most one destination at a time.
		#
		# The dispatcher is intentionally small and allocation-light. Each record
		# takes a snapshot of the currently active sink under a mutex, and then
		# writes to that sink outside the lock. Changing or clearing the
		# destination swaps the sink; the previous sink is closed after it has
		# drained, and no record is ever written to two sinks.
		class Dispatcher
			# The default number of previous sinks retained while they drain.
			DEFAULT_MAX_PREVIOUS_SINKS = 2
			
			# Initialize the dispatcher.
			# @parameter destination [Destination | String | nil] The initial destination.
			# @parameter capacity [Integer] The maximum number of buffered bytes shared by all sinks (default 1 MiB).
			# @parameter max_previous_sinks [Integer] The maximum number of draining sinks to retain.
			def initialize(destination = nil, capacity: Sink::DEFAULT_CAPACITY, max_previous_sinks: DEFAULT_MAX_PREVIOUS_SINKS)
				@capacity = capacity
				@max_previous_sinks = max_previous_sinks
				@budget = Budget.new(capacity)
				
				@destination = nil
				@sink = nil
				@previous_sinks = []
				@sequence = 0
				@lock = ::Thread::Mutex.new
				
				self.destination = destination if destination
			end
			
			# @attribute [Destination | nil] The current destination.
			def destination
				@lock.synchronize{@destination}
			end
			
			# Change the destination.
			#
			# Passing `nil` (or `"none"` / `"off"`) clears the destination; new
			# records are dropped, while records already queued for the previous
			# destination continue to be written. Assigning the same destination
			# again is a no-op.
			#
			# @parameter value [Destination | String | nil]
			# @returns [Destination | nil] The new destination.
			def destination=(value)
				destination = case value
					when nil, "none", "off" then nil
					else Destination.parse(value)
				end
				
				old_sink = nil
				
				old_sink = @lock.synchronize do
					return @destination if destination == @destination
					
					previous = @sink
					@destination = destination
					@sink = destination ? Sink.new(destination, capacity: @capacity, budget: @budget) : nil
					previous
				end
				
				# All sinks share a single byte budget, and the number of retained
				# previous sinks is bounded. A blocked receiver therefore cannot
				# grow memory without limit. If too many old receivers are stuck,
				# the oldest sink is closed; this only discards records which have
				# not started writing yet, never a record already in flight.
				reap = []
				@lock.synchronize do
					@previous_sinks.reject! do |sink|
						if sink.finished?
							reap << sink
							false
						else
							true
						end
					end
					
					while @previous_sinks.size > @max_previous_sinks
						reap << @previous_sinks.shift
					end
				end
				
				reap.each{|sink| sink.close(0.25)}
				
				# Ask the previous sink to drain. We deliberately do not join it
				# here: the old sink owns already-accepted records and a blocked
				# receiver must not hold up the control path. The sink exits once
				# its queue is drained, and its thread is reaped by the dispatcher.
				if old_sink
					old_sink.finish
					@lock.synchronize do
						@previous_sinks << old_sink
						
						# Reap any sinks which finished between the checks above:
						@previous_sinks.reject!(&:finished?)
					end
				end
				
				return destination
			end
			
			# @returns [Boolean] Whether a destination is configured.
			def enabled?
				@lock.synchronize{!@sink.nil?}
			end
			
			# Append a record.
			#
			# This never performs I/O. The sink is selected and the record is
			# enqueued while holding the dispatcher lock, so a destination change
			# is a clean cut.
			#
			# @parameter data [String] The serialized record.
			# @parameter bytes [Integer] The size of the record.
			# @yields {|sequence| ...} If given, called with the record's sequence number to build the data.
			# @returns [Boolean] Whether the record was accepted.
			def append(data = nil, bytes = nil, &block)
				# The dispatcher lock is held while the record is serialized and
				# enqueued. Serialization is bounded work and enqueueing never
				# performs I/O, so this does not couple the request path to the
				# receiver. Holding the lock is what makes a destination change a
				# clean cut: once a switch returns, no in-flight record can still
				# be delivered to the previous destination.
				@lock.synchronize do
					sink = @sink
					
					# We still consume a sequence number when no destination is
					# configured, so sequence numbers always reflect the order in
					# which records were produced.
					@sequence += 1
					
					return false unless sink
					
					# The caller may build the serialized record lazily so that the
					# sequence number can be embedded in it:
					if block
						data = block.call(@sequence)
					end
					
					bytes ||= data.bytesize
					
					# `Sink#enqueue` only takes the sink's own lock and the budget
					# lock, never the dispatcher lock, so calling it here cannot
					# deadlock with a destination change.
					return sink.enqueue(data, bytes)
				end
			end
			
			# @returns [Integer] The next sequence number.
			def next_sequence
				@lock.synchronize{@sequence += 1}
			end
			
			# Wait for all previous sinks to finish draining.
			# @parameter timeout [Numeric] The maximum time to wait.
			# @returns [Boolean] Whether all previous sinks finished draining.
			def drain(timeout = 1.0)
				deadline = ::Process.clock_gettime(::Process::CLOCK_MONOTONIC) + timeout
				
				while @lock.synchronize{@previous_sinks.any?}
					@lock.synchronize do
						@previous_sinks.reject!(&:finished?)
					end
					
					return false if ::Process.clock_gettime(::Process::CLOCK_MONOTONIC) >= deadline
					
					::Kernel.sleep(0.005)
				end
				
				return true
			end
			
			# @returns [Hash] A snapshot of the dispatcher state.
			def status
				@lock.synchronize do
					sinks = [@sink, *@previous_sinks].compact
					
					{
						"destination" => @destination&.to_s,
						"sink" => @sink ? {
							"capacity" => @capacity,
							"dropped_records" => @sink.dropped_records,
							"dropped_bytes" => @sink.dropped_bytes,
							"write_errors" => @sink.write_errors,
						} : nil,
						"queued_bytes" => @budget.used,
						"dropped_records" => sinks.sum(&:dropped_records),
						"write_errors" => sinks.sum(&:write_errors),
						"sequence" => @sequence,
						"previous_sinks" => @previous_sinks.size,
						"max_previous_sinks" => @max_previous_sinks,
					}
				end
			end
			
			# @returns [Integer] The number of bytes currently buffered across all sinks.
			def queued_bytes
				@budget.used
			end
			
			# @returns [Integer] The number of records dropped due to back-pressure.
			def dropped_records
				@lock.synchronize do
					[@sink, *@previous_sinks].compact.sum(&:dropped_records)
				end
			end
			
			# @returns [Integer] The number of write errors seen by all sinks.
			def write_errors
				@lock.synchronize do
					[@sink, *@previous_sinks].compact.sum(&:write_errors)
				end
			end
			
			# Close the dispatcher and drain all sinks.
			# @parameter timeout [Numeric] The maximum time to wait for each sink to drain.
			def close(timeout = 1.0)
				sinks = @lock.synchronize do
					list = [@sink, *@previous_sinks].compact
					@sink = nil
					@previous_sinks = []
					@destination = nil
					list
				end
				
				sinks.each do |sink|
					sink.close(timeout)
				end
			end
		end
	end
end
