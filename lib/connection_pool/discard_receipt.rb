class ConnectionPool
  ##
  # An optional, thread-safe status receipt for a connection that was marked for
  # discard with {ConnectionPool#discard_current_connection}.
  #
  # Discarding spans two moments that must stay distinguishable for operators:
  #
  # 1. The discard is *registered* while the calling thread still holds the
  #    lease. A nested `with`/`checkout` only records the marker; the connection
  #    is not touched yet.
  # 2. The connection is actually *removed* when the outermost lease is checked
  #    in: the pool releases the creation slot and wakes waiting borrowers, then
  #    the user-supplied close cleaner runs.
  #
  # The receipt keeps the outcomes of removal, capacity recovery and closing
  # apart. In particular, a failing close cleaner never hides the original
  # exception: it is retained on the receipt while the pool still completes the
  # removal and lets a waiting borrower take a replacement.
  #
  #   receipt = ConnectionPool::DiscardReceipt.new
  #   pool.with do |outer|
  #     pool.with do |inner|
  #       pool.discard_current_connection(receipt: receipt) do |conn|
  #         conn.close
  #       end
  #     end
  #   end
  #
  #   receipt.removed_from_pool? # => true, the object left pool accounting
  #   receipt.close_pending?      # => true if the close cleaner raised
  #   receipt.close_error         # => the original exception
  #   receipt.recovered_object    # => the replacement a waiting borrower got
  class DiscardReceipt
    attr_reader :id, :pool
    attr_reader :registered_at, :removed_at, :close_started_at, :closed_at, :recovered_at
    attr_reader :discarded_object, :recovered_object, :close_error
    attr_reader :registered_borrow_count, :removal_borrow_count

    def initialize(pool: nil)
      @mutex = Thread::Mutex.new
      @id = :"discard-receipt-#{object_id}"
      @pool = pool
      @registered_at = nil
      @removed_at = nil
      @close_started_at = nil
      @closed_at = nil
      @recovered_at = nil
      @discarded_object = nil
      @recovered_object = nil
      @close_error = nil
      @close_confirmed = false
      @registered_borrow_count = 0
      @removal_borrow_count = 0
    end

    ##
    # Records the pool and the thread's nested borrow depth at the moment the
    # discard marker is registered (the inner layer in a nested `with`).
    def register!(pool:, borrow_depth:)
      synchronize do
        @pool = pool
        @registered_at = monotonic_now
        @registered_borrow_count = borrow_depth || 0
      end
      self
    end

    ##
    # Records the object that will be removed and the borrow depth at the final,
    # outermost check-in. Called before the pool releases the capacity slot so
    # recovery attribution can be armed before waiters are woken.
    def note_discarded!(object:, borrow_depth:)
      synchronize do
        @discarded_object = object
        @removal_borrow_count = borrow_depth || 0
      end
    end

    ##
    # Marks the moment the pool completed the capacity-accounting removal
    # (creation slot released, object never re-queued).
    def mark_removed!
      synchronize { @removed_at = monotonic_now }
    end

    def mark_close_started!
      synchronize { @close_started_at = monotonic_now }
    end

    def mark_close_succeeded!
      synchronize do
        @closed_at = monotonic_now
        @close_confirmed = true
      end
    end

    ##
    # Retains the exact exception raised by the local close cleaner so an
    # operator can re-check the original failure after the fact.
    def mark_close_failed!(error)
      synchronize do
        @closed_at = monotonic_now
        @close_confirmed = false
        @close_error = error
      end
    end

    ##
    # Records the object an outer checkout obtained after the discard freed the
    # capacity slot. Usually this is the woken waiting borrower's replacement.
    # The first recovery wins so later check-ins cannot overwrite the handoff.
    def mark_recovered!(object)
      synchronize do
        return if @recovered_object
        @recovered_object = object
        @recovered_at = monotonic_now
      end
    end

    def registered?
      !@registered_at.nil?
    end

    # The discarded object has been removed from the pool's capacity accounting
    # (the created slot was released and the object was never re-queued).
    def removed_from_pool?
      !@removed_at.nil?
    end
    alias_method :removed?, :removed_from_pool?

    # The close cleaner was invoked with the discarded object.
    def close_attempted?
      !@close_started_at.nil?
    end

    # The close cleaner returned normally, so closing was confirmed.
    def close_confirmed?
      @close_confirmed
    end

    # The close cleaner raised: removal is done but whether the underlying
    # client was actually closed remains unconfirmed.
    def close_pending?
      close_attempted? && !close_confirmed?
    end

    # A waiting borrower actually received a (replacement) object after the
    # slot was released.
    def capacity_recovered?
      !@recovered_object.nil?
    end
    alias_method :recovered?, :capacity_recovered?

    alias_method :error, :close_error

    # Number of borrow frames held by the discarding thread at registration.
    # The outermost lease always contributes one frame; any frames above it are
    # nested inner borrows (for example an inner `pool.with` inside an outer).
    def borrow_depth
      @registered_borrow_count
    end

    # The outermost lease frame that owns the checked-out connection.
    def outer_borrow_count
      @registered_borrow_count.positive? ? 1 : 0
    end

    # Nested inner borrow frames active when the discard was registered.
    def inner_borrow_count
      [@registered_borrow_count - 1, 0].max
    end

    # The raw nesting counters observed at registration and at final removal,
    # plus the derived outer/inner frame counts.
    def borrow_counts
      {
        outer: outer_borrow_count,
        inner: inner_borrow_count,
        registered_depth: @registered_borrow_count,
        removal_depth: @removal_borrow_count
      }
    end

    # A logging-friendly snapshot. Object identities are exposed as ids only so
    # receipts can be shipped to an ops ticket without retaining clients.
    def to_h
      {
        id: id,
        registered: registered?,
        removed_from_pool: removed_from_pool?,
        close_attempted: close_attempted?,
        close_confirmed: close_confirmed?,
        close_pending: close_pending?,
        capacity_recovered: capacity_recovered?,
        discarded_object_id: @discarded_object&.object_id,
        recovered_object_id: @recovered_object&.object_id,
        close_error_class: @close_error&.class&.name,
        close_error_message: @close_error&.message,
        borrow_counts: borrow_counts
      }
    end

    def summary
      to_h
    end

    def inspect
      "#<#{self.class} id=#{id} removed_from_pool=#{removed_from_pool?} " \
        "close=#{close_status} capacity_recovered=#{capacity_recovered?}>"
    end

    private

    def synchronize(&block)
      @mutex.synchronize(&block)
    end

    def monotonic_now
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end

    def close_status
      return :not_attempted unless close_attempted?
      close_confirmed? ? :confirmed : :pending_error
    end
  end
end
