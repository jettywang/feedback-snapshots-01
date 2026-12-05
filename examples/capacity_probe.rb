# frozen_string_literal: true

# Reproducible capacity probe for a single ConnectionPool (size: 1).
#
# It walks the four lifecycle states an on-call engineer must distinguish and,
# for each one, samples the exact numbers the pool exposes:
#
#   * size      - configured maximum number of objects (ConnectionPool#size)
#   * available - free slots right now   (ConnectionPool#available, TimedStack#length)
#   * idle      - created objects sitting unused in the stack (ConnectionPool#idle)
#   * created   - objects built so far    (internal TimedStack @created, read-only)
#   * shutdown  - whether shutdown/reload is in effect (internal, read-only)
#
# For every state it then performs the *next real borrow* and records the actual
# outcome (an object identity, a TimeoutError, or a PoolShuttingDownError).
#
# All blocking is driven by thread events (a Queue used as a gate), never by
# sleeps, so the run is deterministic and can be replayed by monitoring tooling.
#
# Run it with:
#   ruby -Ilib examples/capacity_probe.rb
require "thread"
require_relative "../lib/connection_pool"

# A named stand-in for a real connection so object identities stay readable.
class Resource
  attr_reader :name

  def initialize(name)
    @name = name
  end

  def inspect
    "#<Resource id=#{object_id} name=#{name.inspect}>"
  end
end

module CapacityProbe
  module_function

  # Read-only snapshot. `shutdown` is not exposed publicly, so it is read without
  # mutating anything purely to make the lifecycle state visible in the output.
  def snapshot(pool)
    stack = pool.instance_variable_get(:@available)
    {
      size: pool.size,
      available: pool.available,
      idle: pool.idle,
      created: stack.instance_variable_get(:@created),
      shutdown: !stack.instance_variable_get(:@shutdown_block).nil?
    }  end

  def borrow(pool, timeout:)
    conn = pool.checkout(timeout: timeout)
    pool.checkin
    [:borrowed, conn]
  rescue ConnectionPool::PoolShuttingDownError => e
    [:shutdown_error, e.class]
  rescue ConnectionPool::TimeoutError => e
    [:timeout_error, e.class]
  end

  # Runs a block and returns either the produced value or the raised exception
  # class. ConnectionPool::TimeoutError is a Timeout::Error (not a
  # ConnectionPool::Error), so a StandardError rescue is required to catch both.
  def fate
    yield
  rescue StandardError => e
    e.class
  end

  def print_row(state, snap, outcome)
    result, conn_or_klass = outcome
    verdict = case result
    when :borrowed then "borrow OK  -> #{conn_or_klass.inspect} (id #{conn_or_klass.object_id})"
    when :timeout_error then "rejected    -> #{conn_or_klass} (no free slot within timeout)"
    when :shutdown_error then "rejected    -> #{conn_or_klass} (pool closed, never recovers)"
    end
    printf "%-22s size=%d available=%d idle=%d created=%d shutdown=%-5s | %s\n",
      state, snap[:size], snap[:available], snap[:idle], snap[:created], snap[:shutdown], verdict
  end

  # Holds the pool's only object on a worker thread until `release` is signaled.
  def hold_on_worker(pool)
    acquired = Queue.new
    release = Queue.new
    finished = Queue.new
    worker = Thread.new do
      pool.with do |conn|
        acquired.push(conn)
        release.pop
      end
      finished.push(:done)
    end
    held = acquired.pop
    [worker, held, release, finished]
  end
end

if __FILE__ == $PROGRAM_NAME
  puts "== Single pool, size 1: the four capacity states =="
  puts
  pool = ConnectionPool.new(size: 1, timeout: 0) { Resource.new(:conn) }

  # State 1 - never created. Lazily built, so nothing exists yet, but every slot
  # is still free. The snapshot is taken before any borrow so the numbers are real.
  fresh_snap = CapacityProbe.snapshot(pool)
  fresh_outcome = CapacityProbe.borrow(pool, timeout: 0)
  CapacityProbe.print_row("never created", fresh_snap, fresh_outcome)

  # State 2 - one object already created and idle (checked back in, reusable).
  # Use a fresh pool and build exactly one object, then leave it on the stack.
  pool = ConnectionPool.new(size: 1, timeout: 0) { Resource.new(:conn) }
  idle_conn = pool.checkout
  pool.checkin
  idle_snap = CapacityProbe.snapshot(pool)
  idle_outcome = CapacityProbe.borrow(pool, timeout: 0)
  CapacityProbe.print_row("idle (reusable)", idle_snap, idle_outcome)
  puts "  idle object identity: #{idle_conn.inspect} (id #{idle_conn.object_id}), " \
    "next borrow returns same object? #{idle_outcome.last.equal?(idle_conn)}"

  # State 3 - the only object is in use: no idle object and no room to create.
  worker, held, release, finished = CapacityProbe.hold_on_worker(pool)
  saturated_snap = CapacityProbe.snapshot(pool)
  saturated_outcome = CapacityProbe.borrow(pool, timeout: 0)
  CapacityProbe.print_row("saturated (in use)", saturated_snap, saturated_outcome)
  puts "  held object identity: #{held.inspect} (id #{held.object_id})"

  # A patient borrower blocks on the condition variable until the holder returns.
  # The borrower owns the checkout, so it also performs the matching checkin.
  patient_result = Queue.new
  patient = Thread.new do
    conn = pool.checkout(timeout: 5)
    identity = conn.object_id
    pool.checkin
    patient_result.push(identity)
  end
  Thread.pass until patient.status == "sleep"
  puts "  waiting borrower status while held: #{patient.status} (blocked, not failed)"
  release.push(:go) # return event -> TimedStack#push broadcasts, waking the waiter
  finished.pop
  borrowed_id = patient_result.pop
  patient.join
  puts "  after return event, waiter borrows object id #{borrowed_id} " \
    "(same object? #{borrowed_id == held.object_id})"

  # State 4 - normal shutdown: idle object is closed and creation is disabled.
  pool.shutdown { |conn| puts "  shutdown closing #{conn.inspect}" }
  shutdown_snap = CapacityProbe.snapshot(pool)
  shutdown_outcome = CapacityProbe.borrow(pool, timeout: 0)
  CapacityProbe.print_row("after shutdown", shutdown_snap, shutdown_outcome)
  worker.join

  puts
  puts "== Same capacity numbers, different borrow fate =="
  puts
  # Two pools with identical size. At the sampled instant the saturated pool reads
  # available=0; the contrast is whether an event (return) can change the answer.
  saturated = ConnectionPool.new(size: 1, timeout: 5) { Resource.new(:sat) }
  closed = ConnectionPool.new(size: 1, timeout: 5) { Resource.new(:dead) }
  sat_worker, _held, sat_release, sat_finished = CapacityProbe.hold_on_worker(saturated)
  closed.shutdown { |_| }

  printf "saturated pool: %s\n", CapacityProbe.snapshot(saturated).inspect
  printf "closed pool   : %s\n", CapacityProbe.snapshot(closed).inspect

  # The waiter owns its own checkout and must check the object back in itself.
  borrowed = Queue.new
  waiter = Thread.new do
    conn = saturated.checkout
    borrowed.push(conn.class)
    saturated.checkin
  end
  Thread.pass until waiter.status == "sleep"
  sat_release.push(:go)
  sat_finished.pop
  sat_worker.join
  puts "  saturated + return event => #{borrowed.pop} (recovered, capacity was transient)"
  waiter.join
  begin
    closed.checkout
  rescue ConnectionPool::PoolShuttingDownError
    puts "  closed pool + any event   => PoolShuttingDownError (terminal, needs lifecycle signal)"
  end

  puts
  puts "== What an available-only dashboard conflates =="
  puts
  # A panel showing only `available` cannot separate these pairs.
  fresh = ConnectionPool.new(size: 1) { Resource.new(:fresh) }
  closed = ConnectionPool.new(size: 1) { Resource.new(:closed) }
  closed.shutdown { |_| }
  fresh_avail = fresh.available
  fresh_fate = CapacityProbe.fate { fresh.checkout.class }
  closed_fate = CapacityProbe.fate { closed.checkout }
  puts "  never-created pool available=#{fresh_avail} -> borrow: #{fresh_fate}"
  puts "  shutdown pool  available=#{closed.available} -> borrow: #{closed_fate}"
  puts "  Both panels read available=#{fresh_avail} (identical), but only one can serve work."
  puts

  # The holder runs on its own thread: a same-thread re-checkout is re-entrant and
  # would be handed the same object, so the contender must be a different thread.
  busy = ConnectionPool.new(size: 1, timeout: 0) { Resource.new(:busy) }
  busy_worker, _busy_held, busy_release, busy_finished = CapacityProbe.hold_on_worker(busy)
  busy_fate = CapacityProbe.fate { busy.checkout(timeout: 0) }
  puts "  saturated (in-use) pool available=#{busy.available} idle=#{busy.idle} -> " \
    "fast borrow: #{busy_fate}"
  puts "  shutdown pool         available=#{closed.available} idle=#{closed.idle} -> " \
    "fast borrow: #{closed_fate}"
  puts "  The in-use pool also reads available=0; a single count cannot tell transient"
  puts "  saturation (recovers on a return event) from a closed pool (never recovers)."
  busy_release.push(:go)
  busy_finished.pop
  busy_worker.join
end
