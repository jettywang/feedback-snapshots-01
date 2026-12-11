# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2018-2024, by Samuel Williams.

require_relative "list"

module Async
	# A synchronization primitive, which limits access to a given resource.
	# @public Since *Async v1*.
	class Semaphore
		# @parameter limit [Integer] The maximum number of times the semaphore can be acquired before it blocks.
		# @parameter parent [Task | Semaphore | Nil] The parent for holding any children tasks.
		def initialize(limit = 1, parent: nil)
			@count = 0
			@limit = limit
			@waiting = List.new
			
			@parent = parent
		end
		
		# The current number of tasks that have acquired the semaphore.
		attr :count
		
		# The maximum number of tasks that can acquire the semaphore.
		attr :limit
		
		# The tasks waiting on this semaphore.
		attr :waiting
		
		# Allow setting the limit. This is useful for cases where the semaphore is used to limit the number of concurrent tasks, but the number of tasks is not known in advance or needs to be modified.
		#
		# On increasing the limit, some tasks may be immediately resumed. On decreasing the limit, some tasks may execute until the count is < than the limit. 
		#
		# @parameter limit [Integer] The new limit.
		def limit= limit
			difference = limit - @limit
			@limit = limit
			
			# We can't suspend
			if difference > 0
				difference.times do
					break unless node = @waiting.first
					
					if node.resume
						# If the node is still in the list, the fiber is still
						# blocking (e.g. the semaphore is over-committed), so
						# there is no capacity to hand out to later waiters:
						break if node.head
					else
						# The fiber could not be resumed (e.g. it is dead), so we
						# discard the node and try the next one, without
						# consuming any of the difference:
						@waiting.shift
						redo
					end
				end
			end
		end
		
		# Is the semaphore currently acquired?
		def empty?
			@count.zero?
		end
		
		# Whether trying to acquire this semaphore would block.
		def blocking?
			@count >= @limit
		end
		
		# Run an async task. Will wait until the semaphore is ready until spawning and running the task.
		def async(*arguments, parent: (@parent or Task.current), **options)
			wait
			
			parent.async(**options) do |task|
				@count += 1
				
				begin
					yield task, *arguments
				ensure
					self.release
				end
			end
		end
		
		# Acquire the semaphore, block if we are at the limit.
		# If no block is provided, you must call release manually.
		# @yields {...} When the semaphore can be acquired.
		# @returns The result of the block if invoked.
		def acquire
			wait
			
			@count += 1
			
			return unless block_given?
			
			begin
				return yield
			ensure
				self.release
			end
		end
		
		# Release the semaphore. Must match up with a corresponding call to `acquire`. Will release waiting fibers in FIFO order.
		def release
			@count -= 1
			
			while (@limit - @count) > 0 and node = @waiting.first
				if node.resume
					# If the node is still in the list, the fiber is still
					# blocking, so there is no capacity to hand out:
					break if node.head
				else
					# The fiber could not be resumed (e.g. it is dead), so we
					# discard the node and move on to the next one, otherwise
					# we would loop forever on a node that can never be woken:
					@waiting.shift
				end
			end
		end
		
		private
		
		class FiberNode < List::Node
			def initialize(fiber)
				@fiber = fiber
			end
			
			# Resume the waiting fiber, if it can be resumed.
			#
			# @returns [Boolean] Whether the fiber was resumed.
			def resume
				if @fiber.alive? and scheduler = Fiber.scheduler
					begin
						scheduler.resume(@fiber)
					rescue FiberError
						# The fiber cannot be resumed (e.g. it belongs to a
						# different thread or a closed scheduler), so we treat
						# it as if it was dead:
						return false
					end
					
					return true
				end
				
				return false
			end
		end
		
		private_constant :FiberNode
		
		# Wait until the semaphore becomes available.
		def wait
			return unless blocking?
			
			node = @waiting.append(FiberNode.new(Fiber.current))
			
			begin
				Fiber.scheduler.transfer while blocking?
			ensure
				# The node may have already been removed (e.g. discarded by
				# `release`/`limit=` if the fiber could not be resumed), so we
				# only remove it if it is still in the list:
				@waiting.remove?(node)
			end
		end
	end
end
