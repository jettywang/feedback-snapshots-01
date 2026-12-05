require "timeout"
require_relative "connection_pool/version"

class ConnectionPool
  class Error < ::RuntimeError; end

  class PoolShuttingDownError < ::ConnectionPool::Error; end

  class TimeoutError < ::Timeout::Error; end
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
#
class ConnectionPool
  # Built once: a Hash literal argument costs a Hash and its keyword copy per call.
  DEFER_INTERRUPTS = {Exception => :never}.freeze
  IMMEDIATE_INTERRUPTS = {Exception => :immediate}.freeze
  DEFAULT_DISCARD_CLEANER = proc { |conn| conn }.freeze
  private_constant :DEFER_INTERRUPTS, :IMMEDIATE_INTERRUPTS, :DEFAULT_DISCARD_CLEANER

  def self.wrap(**kwargs, &block)
    Wrapper.new(**kwargs, &block)
  end

  attr_reader :size

  # The most recent discard receipt finalized through this pool, for ops
  # integrations that only hold the pool handle rather than the receipt object.
  attr_reader :last_discard_receipt

  def initialize(timeout: 5, size: 5, auto_reload_after_fork: true, name: nil, &block)
    raise ArgumentError, "Connection pool requires a block" unless block_given?

    @size = Integer(size)
    raise ArgumentError, "Connection pool size cannot be negative" if @size.negative?

    @timeout = Float(timeout)
    @available = TimedStack.new(size: @size, &block)
    @key = :"pool-#{@available.object_id}"
    @key_count = :"pool-#{@available.object_id}-count"
    @key_kwargs = :"pool-#{@available.object_id}-kwargs"
    @discard_key = :"pool-#{@available.object_id}-discard"
    @discard_receipt_key = :"pool-#{@available.object_id}-discard-receipt"
    # Receipts whose capacity slot was released and which are waiting for the
    # next outer checkout to record the object the recovering borrower got.
    @recovery_mutex = Thread::Mutex.new
    @awaiting_recovery = []
    @last_discard_receipt = nil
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
  # @param receipt [ConnectionPool::DiscardReceipt, nil] Optional status receipt
  #   finalized when the outermost lease is checked in. It records the nested
  #   borrow counts, the discarded object, any error raised by the clean-up
  #   block, and the object a waiting borrower receives as capacity recovers.
  #   Without a receipt the historical behavior is unchanged and clean-up errors
  #   are still swallowed as before.
  #
  # @return [ConnectionPool::DiscardReceipt, nil] the supplied receipt, or +nil+
  #   when no receipt was requested.
  #
  # @example
  #   pool.with do |conn|
  #     begin
  #       conn.execute("SELECT 1")
  #     rescue SomeConnectionError
  #       receipt = ConnectionPool::DiscardReceipt.new
  #       pool.discard_current_connection(receipt: receipt) { |c| c.close }
  #       raise
  #     end
  #   end
  #   receipt.close_error # => the close callback's original exception, if any
  def discard_current_connection(receipt: nil, &block)
    if receipt
      receipt.register!(pool: self, borrow_depth: ::Thread.current[@key_count] || 0)
      ::Thread.current[@discard_receipt_key] = receipt
    end
    ::Thread.current[@discard_key] = block || DEFAULT_DISCARD_CLEANER
    receipt
  end

  ##
  # Marks the current thread's checked-out connection for discard and returns a
  # {DiscardReceipt} that is populated when the outermost lease is checked in.
  # This is the convenient form of {#discard_current_connection} for operators
  # that want a status receipt without constructing one themselves.
  #
  # @yield [conn] The optional clean-up block invoked with the discarded
  #   connection during the final check-in.
  # @return [ConnectionPool::DiscardReceipt]
  def discard_current_connection_with_receipt(&block)
    receipt = DiscardReceipt.new
    discard_current_connection(receipt: receipt, &block)
    receipt
  end

  def checkout(timeout: @timeout, **kwargs)
    if ::Thread.current[@key]
      ::Thread.current[@key_count] += 1
      ::Thread.current[@key]
    else
      conn = @available.pop(timeout:, **kwargs)
      ::Thread.current[@key] = conn
      ::Thread.current[@key_count] = 1
      ::Thread.current[@key_kwargs] = kwargs
      observe_recovery_checkout(conn)
      conn
    end
  end

  def checkin(force: false)
    if ::Thread.current[@key]
      if ::Thread.current[@key_count] == 1 || force
        connection = ::Thread.current[@key]
        receipt = ::Thread.current[@discard_receipt_key]
        begin
          if (discard_cleaner = ::Thread.current[@discard_key])
            @last_discard_receipt = receipt if receipt
            begin
              # Register the receipt for recovery attribution before releasing
              # the slot: decrement_created broadcasts to waiters, which may
              # check out a replacement on another thread immediately.
              receipt&.note_discarded!(object: connection, borrow_depth: ::Thread.current[@key_count])
              enqueue_recovery_receipt(receipt)
              @available.decrement_created
              receipt&.mark_removed!
              receipt&.mark_close_started!
              discard_cleaner.call(connection)
              receipt&.mark_close_succeeded!
            rescue => error
              # A failing close cleaner must not lose the original exception,
              # requeue the discarded object, or leak the thread lease. With no
              # receipt the historical swallow-and-continue behavior is kept.
              receipt&.mark_close_failed!(error)
            ensure
              ::Thread.current[@discard_key] = nil
              ::Thread.current[@discard_receipt_key] = nil
            end
          else
            @available.push(connection, **::Thread.current[@key_kwargs])
          end
        ensure
          ::Thread.current[@key] = nil
          ::Thread.current[@key_count] = nil
          ::Thread.current[@key_kwargs] = nil
        end
      else
        ::Thread.current[@key_count] -= 1
      end
    elsif !force
      raise ConnectionPool::Error, "no connections are checked out"
    end

    nil
  end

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

  private

  # Arms a receipt so the next outer checkout can record the object that
  # recovered the freed capacity slot. Called before the stack broadcast wakes
  # waiting borrowers.
  def enqueue_recovery_receipt(receipt)
    return unless receipt
    @recovery_mutex.synchronize { @awaiting_recovery << receipt }
  end

  # Associates the oldest receipt awaiting recovery with the object an outer
  # checkout just obtained. In a saturated pool this is the woken waiter's
  # replacement connection.
  def observe_recovery_checkout(connection)
    @recovery_mutex.synchronize do
      receipt = @awaiting_recovery.shift
      receipt&.mark_recovered!(connection)
    end
  end
end

require_relative "connection_pool/discard_receipt"
require_relative "connection_pool/timed_stack"
require_relative "connection_pool/wrapper"
require_relative "connection_pool/fork"
