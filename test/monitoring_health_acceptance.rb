# frozen_string_literal: true

# Reproducible acceptance record for optional ConnectionPool::Wrapper
# monitoring permissions.
#
#   ruby test/monitoring_health_acceptance.rb
#
# The script drives the exact scenario from the task:
#   1. a pair of fake clients with different capabilities (one exposes a
#      dynamically implemented health check, the other does not);
#   2. the monitoring entry probes the first object, then the pool replaces
#      it and the real call borrows the second object;
#   3. an unregistered business method is blocked without borrowing;
#   4. the internal application keeps using the unrestricted full proxy;
#   5. a saturated pool produces the existing timeout failure and the pool
#      keeps correct borrow/return accounting afterwards.
#
# Every step asserts on observed checkout/checkin traffic, actual method
# calls and probe return values. A non-zero exit code means an expectation
# failed.

require_relative "../lib/connection_pool"

$failures = []

def check(condition, label)
  if condition
    puts "  PASS  #{label}"
  else
    $failures << label
    puts "  FAIL  #{label}"
  end
end

def section(title)
  puts
  puts "== #{title} =="
end

# Client with a health check implemented through dynamic dispatch.
class DynamicHealthClient
  attr_reader :label, :probes, :health_calls, :business_calls

  def initialize(label)
    @label = label
    @probes = []
    @health_calls = 0
    @business_calls = []
  end

  def business_report
    @business_calls << :business_report
    "business-#{@label}"
  end

  def respond_to?(method, include_all = false)
    @probes << method
    super
  end

  def respond_to_missing?(method, _include_all = false)
    method == :health_check
  end

  def method_missing(method, *args, **kwargs, &block)
    if method == :health_check
      @health_calls += 1
      "healthy-#{@label}"
    else
      super
    end
  end
end

# Client with ordinary business methods only; no health check at all.
class PlainBusinessClient
  attr_reader :label, :probes, :business_calls

  def initialize(label)
    @label = label
    @probes = []
    @business_calls = []
  end

  def business_report
    @business_calls << :business_report
    "business-#{@label}"
  end

  def respond_to?(method, include_all = false)
    @probes << method
    super
  end
end

class SequencedClientFactory
  def initialize(clients)
    @clients = clients.dup
    @created = []
  end

  def call
    client = @clients.shift
    raise "unexpected extra client creation" unless client

    @created << client
    client
  end

  attr_reader :created
end

class CountingPool < ConnectionPool
  attr_reader :checkout_count, :checkin_count

  def initialize(**options, &block)
    @checkout_count = 0
    @checkin_count = 0
    super(**options, &block)
  end

  def checkout(**kwargs)
    @checkout_count += 1
    super
  end

  def checkin(**kwargs)
    @checkin_count += 1
    super
  end
end

def assert_raises(klass, label)
  yield
  check(false, "#{label} (expected #{klass} to be raised)")
rescue klass => error
  check(true, "#{label} -> #{error.class}: #{error.message}")
  error
end

section "Scenario 1: probe on the previous client, call lands on the replacement"

first = DynamicHealthClient.new("previous")
second = PlainBusinessClient.new("replacement")
factory = SequencedClientFactory.new([first, second])
pool = CountingPool.new(size: 1, timeout: 1) { factory.call }
monitor = ConnectionPool::Wrapper.monitoring([:health_check], pool: pool)
app = ConnectionPool::Wrapper.new(pool: pool)

check(monitor.monitoring_methods == [:health_check], "monitoring wrapper registers only [:health_check]")
check(monitor.respond_to?(:health_check) == true, "probe on the previous capable client returns true")
check(first.probes == [:health_check], "the probe reached the previous object's respond_to?")
check(first.health_calls == 0, "probing did not execute the health check")
check(pool.checkout_count == 1 && pool.checkin_count == 1, "probe produced one borrow and one return")
check(pool.idle == 1, "the probed connection is idle again")
check(factory.created == [first], "only the previous client has been created")

before_blocked = pool.checkout_count
check(monitor.respond_to?(:business_report) == false, "unregistered business method probe returns false")
blocked_error = assert_raises(NoMethodError, "unregistered business call is rejected") do
  monitor.business_report
end
check(blocked_error.message.include?("monitoring permission"), "rejection names the monitoring permission rule")
check(pool.checkout_count == before_blocked, "blocked probe and call triggered no borrow")
check(first.business_calls.empty? && second.business_calls.empty?, "no business method was forwarded to either client")

discarded = []
pool.with do |connection|
  check(connection.equal?(first), "discard path holds the previously probed object")
  pool.discard_current_connection { |client| discarded << client }
end
check(discarded == [first], "the previous client is discarded so the pool replaces it")
check(pool.idle == 0, "pool queue is empty after discard")

call_checkouts = pool.checkout_count
call_checkins = pool.checkin_count
swap_error = assert_raises(NoMethodError, "registered health call on the replacement fails") do
  monitor.health_check
end
check(swap_error.message.include?("current pooled connection"), "failure confirms capability on the current object")
check(pool.checkout_count == call_checkouts + 1, "the real call borrowed once")
check(pool.checkin_count == call_checkins + 1, "the failed call still returned the connection")
check(factory.created == [first, second], "the subsequent borrow created the second client")
check(first.health_calls == 0, "the stale probe result never invoked the previous client's check")
check(second.probes == [:health_check], "the call-time rule probed the replacement object")
check(pool.idle == 1, "the replacement connection is returned after the failed call")

reprobe_checkouts = pool.checkout_count
check(monitor.respond_to?(:health_check) == false, "a fresh probe on the replacement returns false")
check(pool.checkout_count == reprobe_checkouts + 1, "the re-probe borrowed the current object again")
check(second.probes == [:health_check, :health_check], "probe results are evaluated live, never cached")

app_probe_before = pool.checkout_count
check(app.respond_to?(:business_report) == true, "full-proxy application wrapper still sees the business method")
check(pool.checkout_count == app_probe_before + 1, "full-proxy probe borrowed normally")
check(app.business_report == "business-replacement", "full-proxy call reaches the current business method")
check(second.business_calls == [:business_report], "the business call was actually executed on the replacement")
check(app.respond_to?(:health_check) == false, "full proxy reports the replacement's real lack of health")
assert_raises(NoMethodError, "full proxy forwards the missing health call") { app.health_check }
check(pool.idle == 1, "pool remains balanced after all role checks")

derived = app.monitoring([:health_check])
check(derived.is_a?(ConnectionPool::Wrapper), "app.monitoring derives a Wrapper view")
check(derived.wrapped_pool.equal?(pool), "derived monitoring view shares the full proxy's pool")
check(derived.respond_to?(:health_check) == false, "derived view evaluates the current replacement (no health)")
check(app.monitoring_methods.nil?, "the original app wrapper stays the unrestricted full proxy")

section "Scenario 2: wait failure keeps timeout and return behavior"

held_client = DynamicHealthClient.new("held")
wait_factory = SequencedClientFactory.new([held_client])
wait_pool = CountingPool.new(size: 1, timeout: 0.05) { wait_factory.call }
wait_monitor = ConnectionPool::Wrapper.monitoring([:health_check], pool: wait_pool)

started = Queue.new
release = Queue.new
holder = Thread.new do
  wait_pool.with do |connection|
    started.push(connection)
    release.pop
  end
end
held_connection = started.pop
check(held_connection.equal?(held_client), "holder owns the only pooled connection")

begin
  probe_timeout = assert_raises(ConnectionPool::TimeoutError, "monitor probe times out while waiting") do
    wait_monitor.respond_to?(:health_check)
  end
  check(probe_timeout.is_a?(Timeout::Error), "timeout remains a Timeout::Error")
  call_timeout = assert_raises(ConnectionPool::TimeoutError, "monitor call times out while waiting") do
    wait_monitor.health_check
  end
  check(call_timeout.is_a?(Timeout::Error), "call timeout preserves the existing exception type")
ensure
  release.push(true)
  holder.join
end

check(wait_factory.created == [held_client], "timed-out waits created no extra connections")
check(wait_pool.idle == 1, "holder returned the connection after release")
check(wait_pool.available == 1, "pool capacity is restored")
check(wait_monitor.health_check == "healthy-held", "monitoring check succeeds once a connection is available")
check(held_client.health_calls == 1, "the health check executed exactly once after recovery")
check(wait_pool.idle == 1, "successful call returned the connection")

section "Recorded traffic summary"
puts "  swap pool: checkouts=#{pool.checkout_count} checkins=#{pool.checkin_count} created=#{factory.created.size}"
puts "  wait pool: checkouts=#{wait_pool.checkout_count} checkins=#{wait_pool.checkin_count} created=#{wait_factory.created.size}"
puts "  first client probes=#{first.probes.inspect} health_calls=#{first.health_calls}"
puts "  second client probes=#{second.probes.inspect} business_calls=#{second.business_calls.inspect}"
puts "  held client probes=#{held_client.probes.inspect} health_calls=#{held_client.health_calls}"

if $failures.empty?
  puts
  puts "ACCEPTANCE PASSED"
  exit 0
else
  puts
  puts "ACCEPTANCE FAILED (#{$failures.size}):"
  $failures.each { |label| puts "  - #{label}" }
  exit 1
end
