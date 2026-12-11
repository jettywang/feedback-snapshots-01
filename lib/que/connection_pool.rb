# frozen_string_literal: true

# A wrapper around whatever connection pool we're using. Mainly just asserts
# that the source connection pool is reentrant and thread-safe.

module Que
  class ConnectionPool
    # Thread-local stack of connection wrappers that currently own an outer
    # checkout frame. The per-pool +thread_key below handles reentrancy inside
    # a single pool; this stack additionally preserves transaction affinity
    # when Que.connection_proc is reassigned (for example during a cutover to
    # an independent database) while a transaction started through the previous
    # pool is still open on this thread.
    CHECKOUT_STACK_KEY = :que_connection_checkout_stack

    def self.checkout_stack
      Thread.current[CHECKOUT_STACK_KEY] ||= []
    end

    # The connection of the innermost outer checkout frame on this thread that
    # is still inside a database transaction, if any.
    def self.active_transaction_connection
      stack = Thread.current[CHECKOUT_STACK_KEY]
      return nil if stack.nil? || stack.empty?

      wrapper = stack.last
      wrapper.in_transaction? ? wrapper : nil
    end

    def initialize(&block)
      @connection_proc = block
      @checked_out     = Set.new
      @mutex           = Mutex.new
      @thread_key      = "que_connection_pool_#{object_id}".to_sym
    end

    def checkout
      # Do some asserting to ensure that the connection pool we're using is
      # behaving properly.
      @connection_proc.call do |conn|
        # Did this pool already have a connection for this thread?
        preexisting = current_connection

        # A nested checkout through a different pool while an outer Que
        # checkout frame still owns an open transaction means the connection
        # source was reloaded (e.g. a cutover to an independent database) after
        # the transaction began. Stay on that transaction's connection so the
        # nested work (notably Job.enqueue) commits or rolls back with the
        # surrounding business write rather than landing on the replacement
        # target. This path borrows nothing from the newly yielded connection.
        if preexisting.nil? && (affinity = self.class.active_transaction_connection)
          yield(affinity)
        else
          wrapped = preexisting

          begin
            if preexisting
              # If so, check that the connection we just got is the one we expect.
              if preexisting.wrapped_connection.backend_pid != conn.backend_pid
                raise Error, "Connection pool is not reentrant! previous: #{preexisting.wrapped_connection.inspect} now: #{conn.inspect}"
              end
            else
              # If not, make sure that it wasn't promised to any other threads.
              sync do
                Que.assert(@checked_out.add?(conn.backend_pid)) do
                  "Connection pool didn't synchronize access properly! (entrance: #{conn.backend_pid})"
                end
              end

              self.current_connection = wrapped = Connection.wrap(conn)
              self.class.checkout_stack.push(wrapped)
              adopted_stack_frame = true
            end

            yield(wrapped)
          ensure
            if preexisting.nil?
              # We're at the top level (about to return this connection to the
              # pool we got it from), so mark it as no longer ours.
              self.class.checkout_stack.pop if adopted_stack_frame
              self.current_connection = nil

              sync do
                Que.assert(@checked_out.delete?(conn.backend_pid)) do
                  "Connection pool didn't synchronize access properly! (exit: #{conn.backend_pid})"
                end
              end
            end
          end
        end
      end
    end

    def execute(*args)
      checkout { |conn| conn.execute(*args) }
    end

    def in_transaction?
      checkout { |conn| conn.in_transaction? }
    end

    private

    def sync(&block)
      @mutex.synchronize(&block)
    end

    def current_connection
      Thread.current[@thread_key]
    end

    def current_connection=(c)
      Thread.current[@thread_key] = c
    end
  end
end
