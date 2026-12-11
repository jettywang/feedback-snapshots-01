# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

module Falcon
	module AccessLog
		# A shared byte budget for all sinks owned by a dispatcher.
		#
		# When a destination is changed, the old sink keeps draining any records
		# which were already accepted. Those records still occupy memory until they
		# are written, so every sink shares the same budget. This keeps the total
		# amount of buffered access log data bounded even if the destination is
		# changed repeatedly while a receiver is blocked.
		class Budget
			# Initialize the budget.
			# @parameter capacity [Integer] The maximum number of bytes which may be buffered.
			def initialize(capacity)
				@capacity = capacity
				@used = 0
				@lock = ::Thread::Mutex.new
			end
			
			# @attribute [Integer] The maximum number of buffered bytes.
			attr :capacity
			
			# @returns [Integer] The number of bytes currently buffered.
			def used
				@lock.synchronize{@used}
			end
			
			# @returns [Integer] The number of bytes which can still be buffered.
			def available
				@lock.synchronize{@capacity - @used}
			end
			
			# Reserve the given number of bytes.
			# @parameter bytes [Integer]
			# @returns [Boolean] Whether the bytes could be reserved.
			def acquire(bytes)
				@lock.synchronize do
					if @used + bytes > @capacity
						return false
					end
					
					@used += bytes
					
					return true
				end
			end
			
			# Release the given number of bytes.
			# @parameter bytes [Integer]
			def release(bytes)
				@lock.synchronize do
					@used -= bytes
				end
			end
		end
	end
end
