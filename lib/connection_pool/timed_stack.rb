##
# The TimedStack manages a pool of homogeneous connections (or any resource
# you wish to manage). Connections are created lazily up to a given maximum
# number.
#
# Examples:
#
#    ts = TimedStack.new(size: 1) { MyConnection.new }
#
#    # fetch a connection
#    conn = ts.pop
#
#    # return a connection
#    ts.push conn
#
#    conn = ts.pop
#    ts.pop timeout: 5
#    #=> raises ConnectionPool::TimeoutError after 5 seconds
class ConnectionPool::TimedStack
  attr_reader :max, :queues

  ##
  # Creates a new pool with +size+ connections that are created from the given
  # +block+.
  #
  # Connections are registered in separate queues keyed by the checkout
  # options (their "spec"). Checkouts without options use the +nil+ key while
  # each distinct options hash gets its own queue. The +size+ limit is shared
  # across every queue.
  def initialize(size: 0, &block)
    @create_block = block
    @created = 0
    @queues = {nil => []}
    @max = size
    @mutex = Thread::Mutex.new
    @resource = Thread::ConditionVariable.new
    @shutdown_block = nil
  end

  ##
  # Returns +obj+ to the stack. Additional kwargs are ignored in TimedStack but may be
  # used by subclasses that extend TimedStack.
  def push(obj, **kwargs)
    @mutex.synchronize do
      if @shutdown_block
        @created -= 1 unless @created == 0
        @shutdown_block.call(obj)
      else
        store_connection obj, **kwargs
      end

      @resource.broadcast
    end
  end
  alias_method :<<, :push

  ##
  # Retrieves a connection from the stack. If a connection is available it is
  # immediately returned. If no connection is available within the given
  # timeout a ConnectionPool::TimeoutError is raised.
  #
  # @option options [Float] :timeout (0.5) Wait this many seconds for an available entry
  # @option options [Class] :exception (ConnectionPool::TimeoutError) Exception class to raise
  #   if an entry was not available within the timeout period. Use `exception: false` to return nil.
  #
  # Other options may be used by subclasses that extend TimedStack.
  def pop(timeout: 0.5, exception: ConnectionPool::TimeoutError, **kwargs)
    deadline = current_time + timeout
    @mutex.synchronize do
      loop do
        raise ConnectionPool::PoolShuttingDownError if @shutdown_block
        if (conn = try_fetch_connection(**kwargs))
          return conn
        end

        connection = try_create(**kwargs)
        return connection if connection

        to_wait = deadline - current_time
        if to_wait <= 0
          if exception
            raise exception, "Waited #{timeout} sec, #{length}/#{@max} available"
          else
            return nil
          end
        end
        @resource.wait(@mutex, to_wait)
      end
    end
  end

  ##
  # Shuts down the TimedStack by passing each connection to +block+ and then
  # removing it from the pool. Attempting to checkout a connection after
  # shutdown will raise +ConnectionPool::PoolShuttingDownError+ unless
  # +:reload+ is +true+.
  def shutdown(reload: false, &block)
    raise ArgumentError, "shutdown must receive a block" unless block

    @mutex.synchronize do
      @shutdown_block = block
      @resource.broadcast

      shutdown_connections
      @shutdown_block = nil if reload
    end
  end

  ##
  # Reaps connections that were checked in more than +idle_seconds+ ago.
  def reap(idle_seconds:)
    raise ArgumentError, "reap must receive a block" unless block_given?
    raise ArgumentError, "idle_seconds must be a number" unless idle_seconds.is_a?(Numeric)
    raise ConnectionPool::PoolShuttingDownError if @shutdown_block

    count = idle
    count.times do
      conn = @mutex.synchronize do
        raise ConnectionPool::PoolShuttingDownError if @shutdown_block
        reserve_idle_connection(idle_seconds)
      end
      break unless conn

      yield conn
    end
  end

  ##
  # Returns +true+ if there are no available connections.
  def empty?
    (@created - total_idle) >= @max
  end

  ##
  # The number of connections available on the stack across every spec queue.
  def length
    @max - @created + total_idle
  end

  ##
  # The number of connections created and available on the stack.
  def idle
    total_idle
  end

  ##
  # Reduce the created count
  def decrement_created
    @mutex.synchronize do
      @created -= 1 unless @created == 0
      @resource.broadcast
    end
  end

  private

  def current_time
    Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end

  # Hash used to register each spec's return queue. Empty checkouts are keyed
  # by +nil+, matching the kwargs stored against a checked-out connection.
  def queue_for(**kwargs)
    @queues[spec_for(**kwargs)] ||= []
  end

  def spec_for(**kwargs)
    kwargs.empty? ? nil : kwargs
  end

  def total_idle
    @queues.sum { |_spec, que| que.length }
  end

  def each_queue
    @queues.each_value do |que|
      yield que
    end
  end

  ##
  # This is an extension point for TimedStack and is called with a mutex.
  #
  # This method must returns a connection from the stack if one exists. Allows
  # subclasses with expensive match/search algorithms to avoid double-handling
  # their stack.
  def try_fetch_connection(**kwargs)
    connection_stored?(**kwargs) && fetch_connection(**kwargs)
  end

  ##
  # This is an extension point for TimedStack and is called with a mutex.
  #
  # This method must returns true if a connection is available on the stack.
  def connection_stored?(**kwargs)
    !queue_for(**kwargs).empty?
  end

  ##
  # This is an extension point for TimedStack and is called with a mutex.
  #
  # This method must return a connection from the stack.
  def fetch_connection(**kwargs)
    queue_for(**kwargs).pop&.first
  end

  ##
  # This is an extension point for TimedStack and is called with a mutex.
  #
  # This method must shut down all connections on the stack.
  def shutdown_connections(**_kwargs)
    each_queue do |que|
      until que.empty?
        conn = que.pop&.first
        next unless conn

        @created -= 1 unless @created == 0
        @shutdown_block.call(conn)
      end
    end
  end

  ##
  # This is an extension point for TimedStack and is called with a mutex.
  #
  # This method returns the oldest idle connection if it has been idle for more than idle_seconds.
  # Each spec queue is drained independently, oldest connection first.
  # This requires that the queues are kept in order of checked in time (oldest first).
  def reserve_idle_connection(idle_seconds)
    @queues.each_value do |que|
      next if que.empty?
      next unless idle_connections?(idle_seconds, que)

      @created -= 1 unless @created == 0

      # Most active elements are at the tail of the array.
      # Most idle will be at the head so `shift` rather than `pop`.
      return que.shift.first
    end

    nil
  end

  ##
  # This is an extension point for TimedStack and is called with a mutex.
  #
  # Returns true if the oldest connection on the given queue has been idle
  # for more than idle_seconds.
  def idle_connections?(idle_seconds, que)
    return if que.empty?

    # Most idle will be at the head so `first`
    age = (current_time - que.first.last)
    age > idle_seconds
  end

  ##
  # This is an extension point for TimedStack and is called with a mutex.
  #
  # This method must return +obj+ to the stack.
  def store_connection(obj, **kwargs)
    queue_for(**kwargs).push [obj, current_time]
  end

  ##
  # This is an extension point for TimedStack and is called with a mutex.
  #
  # This method must create a connection if and only if the total number of
  # connections allowed has not been met.
  def try_create(**_kwargs)
    unless @created == @max
      object = @create_block.call
      @created += 1
      object
    end
  end
end
