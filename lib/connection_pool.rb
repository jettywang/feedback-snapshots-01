require "timeout"
require_relative "connection_pool/version"

class ConnectionPool
  class Error < ::RuntimeError; end

  class PoolShuttingDownError < ::ConnectionPool::Error; end

  class TimeoutError < ::Timeout::Error; end

  # A single checked-out connection together with the spec (checkout kwargs)
  # it was leased with. Frames are stacked per thread so nested checkouts can
  # be tracked independently.
  Lease = Struct.new(:conn, :spec, :count, keyword_init: true)
  private_constant :Lease

  # Policies controlling a nested checkout whose spec differs from the
  # connection the calling thread already holds:
  # - +:raise+ rejects the nested checkout with a ConnectionPool::Error
  # - +:independent+ leases a separate connection for the nested spec
  NESTED_SPEC_POLICIES = [nil, :raise, :independent].freeze
  private_constant :NESTED_SPEC_POLICIES
end

# Generic connection pool class for sharing a limited number of objects or network connections
# among many threads.  Note: pool elements are lazily created.
#
# Example usage with block (faster):
#
#    @pool = ConnectionPool.new { Redis.new }
#    @pool.with do |redis|
#      redis.lpop('my-list') if redis.llen('my-list') > 0
#    end
#
# Using optional timeout override (for that single invocation)
#
#    @pool.with(timeout: 2.0) do |redis|
#      redis.lpop('my-list') if redis.llen('my-list') > 0
#    end
#
# Example usage replacing an existing connection (slower):
#
#    $redis = ConnectionPool.wrap { Redis.new }
#
#    def do_work
#      $redis.lpop('my-list') if $redis.llen('my-list') > 0
#    end
#
# Accepts the following options:
# - :size - number of connections to pool, defaults to 5
# - :timeout - amount of time to wait for a connection if none currently available, defaults to 5 seconds
# - :auto_reload_after_fork - automatically drop all connections after fork, defaults to true
# - :nested_spec_policy - how to treat a nested checkout whose keyword spec
#   differs from the connection the calling thread already holds. +nil+ (the
#   default) preserves historical reentrant behavior, +:raise+ rejects the
#   nested checkout, and +:independent+ leases a separate connection for it.
#
class ConnectionPool
  # Built once: a Hash literal argument costs a Hash and its keyword copy per call.
  DEFER_INTERRUPTS = {Exception => :never}.freeze
  IMMEDIATE_INTERRUPTS = {Exception => :immediate}.freeze
  private_constant :DEFER_INTERRUPTS, :IMMEDIATE_INTERRUPTS

  def self.wrap(**kwargs, &block)
    Wrapper.new(**kwargs, &block)
  end

  attr_reader :size, :nested_spec_policy

  def initialize(timeout: 5, size: 5, auto_reload_after_fork: true, name: nil, nested_spec_policy: nil, &block)
    raise ArgumentError, "Connection pool requires a block" unless block_given?

    unless NESTED_SPEC_POLICIES.include?(nested_spec_policy)
      raise ArgumentError,
        "nested_spec_policy must be one of #{NESTED_SPEC_POLICIES.compact.inspect} (or nil)"
    end

    @size = Integer(size)
    raise ArgumentError, "Connection pool size cannot be negative" if @size.negative?

    @nested_spec_policy = nested_spec_policy
    @timeout = Float(timeout)
    @available = TimedStack.new(size: @size, &block)
    @key = :"pool-#{@available.object_id}"
    @stack_key = :"pool-#{@available.object_id}-stack"
    @discard_key = :"pool-#{@available.object_id}-discard"
    INSTANCES[self] = self if auto_reload_after_fork && INSTANCES
  end

  def with(**kwargs)
    # We need to manage exception handling manually here in order
    # to work correctly with `Timeout.timeout` and `Thread#raise`.
    # Otherwise an interrupted Thread can leak connections.
    Thread.handle_interrupt(DEFER_INTERRUPTS) do
      conn = checkout(**kwargs)
      begin
        Thread.handle_interrupt(IMMEDIATE_INTERRUPTS) do
          yield conn
        end
      ensure
        checkin
      end
    end
  end
  alias_method :then, :with

  ##
  # Marks the current thread's checked-out connection for discard.
  #
  # When a connection is marked for discard, it will not be returned to the pool
  # when checked in. Instead, the connection will be discarded.
  # This is useful when a connection has become invalid or corrupted
  # and should not be reused.
  #
  # Takes an optional block that will be called with the connection to be discarded.
  # The block should perform any necessary clean-up on the connection.
  #
  # @yield [conn]
  # @yieldparam conn [Object] The connection to be discarded.
  # @yieldreturn [void]
  #
  #
  # Note: This only affects the connection currently checked out by the calling thread.
  # The connection will be discarded when +checkin+ is called.
  #
  # @return [void]
  #
  # @example
  #   pool.with do |conn|
  #     begin
  #       conn.execute("SELECT 1")
  #     rescue SomeConnectionError
  #       pool.discard_current_connection  # Mark connection as bad
  #       raise
  #     end
  #   end
  def discard_current_connection(&block)
    ::Thread.current[@discard_key] = block || proc { |conn| conn }
  end

  def checkout(timeout: @timeout, **kwargs)
    frame = current_lease

    if frame
      if reuse_current_lease?(frame.spec, kwargs)
        frame.count += 1
        return frame.conn
      end

      if @nested_spec_policy == :raise
        raise ConnectionPool::Error,
          "nested checkout spec #{kwargs.inspect} differs from current spec #{frame.spec.inspect}"
      end

      conn = @available.pop(timeout:, **kwargs)
    else
      conn = @available.pop(timeout:, **kwargs)
    end

    lease_stack.push(Lease.new(conn: conn, spec: kwargs, count: 1))
    ::Thread.current[@key] = conn
    conn
  end

  def checkin(force: false)
    stack = lease_stack

    if (frame = stack.last)
      if force
        # A forced checkin (e.g. after fork) releases every lease the thread
        # still holds, returning each connection to its registered spec queue.
        while (current = stack.pop)
          release_lease(current)
        end
        ::Thread.current[@key] = nil
        ::Thread.current[@stack_key] = nil
      elsif frame.count == 1
        release_lease(frame)
        stack.pop
        if (outer = stack.last)
          ::Thread.current[@key] = outer.conn
        else
          ::Thread.current[@key] = nil
          ::Thread.current[@stack_key] = nil
        end
      else
        frame.count -= 1
      end
    elsif !force
      raise ConnectionPool::Error, "no connections are checked out"
    end

    nil
  end

  private

  def lease_stack
    ::Thread.current[@stack_key] ||= []
  end

  def current_lease
    lease_stack.last
  end

  # Without a configured policy the pool keeps its historical behavior and any
  # nested checkout reuses the current connection. With a policy, reentry is
  # limited to unspecified checkouts and checkouts whose spec matches the lease.
  def reuse_current_lease?(current_spec, kwargs)
    @nested_spec_policy.nil? || kwargs.empty? || kwargs.eql?(current_spec)
  end

  def release_lease(frame)
    if ::Thread.current[@discard_key]
      begin
        @available.decrement_created
        ::Thread.current[@discard_key].call(frame.conn)
      rescue
        nil
      ensure
        ::Thread.current[@discard_key] = nil
      end
    else
      @available.push(frame.conn, **frame.spec)
    end
  end

  public

  ##
  # Shuts down the ConnectionPool by passing each connection to +block+ and
  # then removing it from the pool. Attempting to checkout a connection after
  # shutdown will raise +ConnectionPool::PoolShuttingDownError+.
  def shutdown(&block)
    @available.shutdown(&block)
  end

  ##
  # Reloads the ConnectionPool by passing each connection to +block+ and then
  # removing it the pool. Subsequent checkouts will create new connections as
  # needed.
  def reload(&block)
    @available.shutdown(reload: true, &block)
  end

  ## Reaps idle connections that have been idle for over +idle_seconds+.
  # +idle_seconds+ defaults to 60.
  def reap(idle_seconds: 60, &block)
    @available.reap(idle_seconds:, &block)
  end

  # Number of pool entries available for checkout at this instant.
  def available
    @available.length
  end

  # Number of pool entries created and idle in the pool.
  def idle
    @available.idle
  end
end

require_relative "connection_pool/timed_stack"
require_relative "connection_pool/wrapper"
require_relative "connection_pool/fork"
