# Tracks which in-process check is actually running on a worker thread.
#
# A single thread alternates between checks implemented with Fibers. The
# business label is not unique, so it cannot be used as the state key: each
# check is registered by its Fiber object and given its own id. Ending one
# check only invalidates that check's state, and a later check that reuses
# the same label starts with a fresh state.
#
# The request store itself stays untouched and remains read inside the
# thread/fiber through RequestStore.store, which is fiber-local storage.

module RequestStore
  class Scheduler
    # The runtime state of one check while it is known to the scheduler.
    class Check
      attr_reader :id, :label, :status, :fiber

      def initialize(id, label, fiber)
        @id = id
        @label = label
        @fiber = fiber
        @status = :running
      end

      def mark_paused
        @status = :paused
      end

      def mark_running
        @status = :running
      end

      def finish
        @status = :ended
      end

      def alive?
        @status != :ended
      end
    end

    def initialize
      @checks = {}
      @current = nil
      @next_id = 0
    end

    # Starts a check under the given label and returns its Fiber. The block
    # runs inside the Fiber, so RequestStore.store reads its own fiber-local
    # values even while another fiber on the same thread is paused.
    def start(label, &block)
      id = @next_id
      @next_id += 1
      fiber = Fiber.new do
        begin
          block.call
        ensure
          check = @checks[Fiber.current]
          if check
            check.finish
            @current = nil if @current.equal?(Fiber.current)
          end
        end
      end
      @checks[fiber] = Check.new(id, label, fiber)
      fiber
    end

    # Runs the check until it yields (paused) or finishes (ended). Returns the
    # value the Fiber yielded, or its return value when it completes.
    def advance(fiber)
      check = @checks.fetch(fiber)
      raise ArgumentError, "check #{check.id} has already ended" unless check.alive?
      @current = fiber
      check.mark_running
      result = fiber.resume
      if fiber.alive?
        check.mark_paused
        @current = nil
      end
      result
    end

    # The check currently executing on the thread, if any. A check that has
    # yielded is paused, not current; an ended check is never reported.
    def current
      check = @checks[@current]
      check if check && check.alive?
    end

    # Every check still in flight. Ended checks are invalidated and excluded.
    def checks
      @checks.values.select(&:alive?)
    end

    def state_for(fiber)
      @checks[fiber]
    end

    def status_of(fiber)
      check = @checks[fiber]
      check ? check.status : :unknown
    end

    # A check is active while its Fiber is in flight. Ending a Fiber
    # invalidates only that check; every other check stays active.
    def active?(fiber)
      check = @checks[fiber]
      !check.nil? && check.alive?
    end
  end
end
