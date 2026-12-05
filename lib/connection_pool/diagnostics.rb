require "time"

class ConnectionPool
  # Internal bookkeeping for a single registered pool. The raw exception and
  # checkout/checkin counters stay in-process; only #public_snapshot is safe to
  # publish.
  class Diagnostics
    # A fault as observed internally. `error` is the original exception, so the
    # application keeps raising and rescuing exactly what it did before.
    Fault = Struct.new(:kind, :at, :error, :origin_id, keyword_init: true)

    # Pools created without a name are private implementation details and are
    # never registered for publication.
    REGISTRY_MUTEX = Thread::Mutex.new
    private_constant :REGISTRY_MUTEX
    REGISTRY = ObjectSpace::WeakMap.new
    private_constant :REGISTRY

    def self.register(recorder)
      REGISTRY_MUTEX.synchronize { REGISTRY[recorder.pool] = true }
    end

    # Publishable report of every named, still-live pool. The returned Hash is
    # frozen and contains only allowed diagnostic values: no exceptions, no
    # backtraces and no application objects.
    def self.snapshot
      REGISTRY_MUTEX.synchronize do
        REGISTRY.keys.each_with_object({}) do |pool, report|
          entry = pool.diagnostics.public_snapshot
          (report[entry[:name]] ||= []) << entry
        end
      end.freeze
    end

    def self.reset_registry!
      REGISTRY_MUTEX.synchronize do
        REGISTRY.keys.each { |pool| REGISTRY.delete(pool) }
      end
    end

    # Public, frozen view of one recorded fault.
    PublicEvent = Struct.new(:kind, :at, :origin, keyword_init: true) do
      def to_h
        result = {kind: kind, at: at.utc.iso8601(3)}
        result[:origin] = origin if origin
        result.freeze
      end
    end

    attr_reader :id, :name, :checkouts, :checkins, :events

    def initialize(pool, name, registered:)
      @pool = pool
      @name = name
      @id = "#{name}-0x#{pool.object_id.to_s(16)}"
      @mutex = Thread::Mutex.new
      @checkouts = 0
      @checkins = 0
      @events = []
      register! if registered
    end

    def pool
      @pool
    end

    def record_checkout
      @mutex.synchronize { @checkouts += 1 }
    end

    def record_checkin
      @mutex.synchronize { @checkins += 1 }
    end

    # The caller waited but never received a connection. This is the direct
    # borrow / proxy request entry point.
    def record_checkout_timeout(error)
      error.origin_pool = @pool
      record(Fault.new(kind: :checkout_timeout, at: Time.now.utc, error: error))
    end

    # The caller already held a connection. A nested timeout coming from a
    # different, possibly same-named, pool is reported as the real inner
    # failure; every other failure is the business work itself timing out.
    def record_held_failure(error)
      case error
      when ConnectionPool::TimeoutError
        if error.origin_pool && error.origin_pool != @pool
          origin = error.origin_pool.diagnostics.id
          record(Fault.new(kind: :nested_checkout_timeout, at: Time.now.utc,
            error: error, origin_id: origin))
        else
          record(Fault.new(kind: :business_timeout, at: Time.now.utc, error: error))
        end
      else
        record(Fault.new(kind: :business_timeout, at: Time.now.utc, error: error))
      end
    end

    def public_snapshot
      @mutex.synchronize do
        {
          id: @id,
          name: @name,
          size: @pool.size,
          timeout: @pool.timeout,
          available: @pool.available,
          idle: @pool.idle,
          checkouts: @checkouts,
          checkins: @checkins,
          faults: @events.map { |fault|
            PublicEvent.new(
              kind: fault.kind,
              at: fault.at,
              origin: fault.origin_id
            ).to_h
          }.freeze
        }.freeze
      end
    end

    private

    def register!
      self.class.register(self)
    end

    def record(fault)
      @mutex.synchronize { @events << fault }
    end
  end

  attr_reader :timeout, :name, :diagnostics

  def self.pool_diagnostics
    Diagnostics.snapshot
  end
end
