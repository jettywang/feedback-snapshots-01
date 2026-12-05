#!/usr/bin/env ruby
# frozen_string_literal: true

# Independent acceptance scenario for the optional DiscardReceipt.
#
# It reproduces the operational hand-off described in the task:
#   * an outer borrow with a nested inner borrow;
#   * the inner layer only registers the discard + receipt;
#   * the outermost return performs the real removal;
#   * a second waiter is parked on the single-slot pool;
#   * a local failure cleaner closes the discarded object and raises the
#     original exception, using queues to order itself after the waiter has
#     actually borrowed the replacement;
#   * the receipt records inner/outer counts, the discarded object, the
#     waiter's object and the original error;
#   * the old connection is never sent out again and capacity is restored.
#
# Run: ruby -Ilib acceptance/discard_receipt_acceptance.rb
# Exits 0 on success, 1 on the first failed expectation.

require "connection_pool"

def check(condition, message)
  if condition
    puts "  ok - #{message}"
  else
    puts "  FAIL - #{message}"
    exit 1
  end
end

class OriginalCloseFailure < StandardError
end

clients = []
factory = lambda do
  client = Object.new
  clients << client
  client
end

pool = ConnectionPool.new(size: 1, timeout: 10, auto_reload_after_fork: false, &factory)
receipt = ConnectionPool::DiscardReceipt.new

old_client = nil
discarded_by_cleaner = nil
waiter_client = nil
waiter_error = nil
raised_error = nil

cleaner_entered = Thread::Queue.new
waiter_got_client = Thread::Queue.new
release_waiter = Thread::Queue.new

waiter = nil

pool.with do |outer|
  old_client = outer
  check(old_client.equal?(outer), "outer lease receives the first client")

  # The second waiter is started while the single slot is held by the outer
  # lease, so it blocks in TimedStack#pop until the discard frees the slot.
  waiter = Thread.new do
    begin
      pool.with(timeout: 10) do |client|
        waiter_client = client
        waiter_got_client.push(client)
        release_waiter.pop(timeout: 10)
      end
    rescue => error
      waiter_error = error
    end
  end

  pool.with do |inner|
    check(inner.equal?(outer), "nested inner borrow reuses the outer client")

    pool.discard_current_connection(receipt: receipt) do |client|
      discarded_by_cleaner = client
      cleaner_entered.push(client)

      # Arrange ordering with the second waiter: only proceed with the failing
      # close once the waiter has really checked out the replacement.
      borrowed = waiter_got_client.pop(timeout: 10)
      check(borrowed.equal?(waiter_client), "cleaner observes the waiter's borrowed object")

      raised_error = OriginalCloseFailure.new("local cleaner failed on #{client.object_id}")
      raise raised_error
    end
  end

  check(receipt.registered?, "receipt is registered by the inner discard")
  check(!receipt.removed_from_pool?, "inner check-in only decrements nesting; removal waits for outer return")
end

# The outer check-in ran removal and the cleaner; the cleaner's error was
# captured on the receipt instead of escaping the return.
check(waiter&.alive?, "second waiter is still holding its replacement")
check(waiter_error.nil?, "waiter thread has no error before release")

check(receipt.removed_from_pool?, "receipt: object removed from pool capacity accounting")
check(pool.last_discard_receipt.equal?(receipt), "pool exposes the latest discard receipt for ops")
check(receipt.close_attempted?, "receipt: close cleaner was attempted")
check(receipt.close_pending?, "receipt: close failure is still unconfirmed")
check(!receipt.close_confirmed?, "receipt: close was not confirmed")
check(receipt.close_error.equal?(raised_error), "receipt retains the exact original exception object")
check(receipt.close_error.is_a?(OriginalCloseFailure), "receipt retains the original close exception class")
check(receipt.close_error.message.include?("local cleaner failed"), "receipt retains the original exception message")
check(receipt.discarded_object.equal?(old_client), "receipt records the actually discarded object")
check(discarded_by_cleaner.equal?(old_client), "the local cleaner received the old connection")

counts = receipt.borrow_counts
check(counts[:registered_depth] == 2, "registered borrow depth is 2 (outer + inner)")
check(counts[:outer] == 1 && counts[:inner] == 1, "inner/outer borrow counts are recorded as 1/1")
check(counts[:removal_depth] == 1, "final removal happens at the outermost count of 1")

check(receipt.capacity_recovered?, "receipt: capacity recovery observed via checkout")
check(receipt.recovered_object.equal?(waiter_client), "receipt records the object the waiter actually borrowed")
check(!old_client.equal?(waiter_client), "waiter borrowed a distinct replacement object")
check(clients.size == 2, "factory created exactly the old client and one replacement")
check(pool.idle == 0, "no idle entries while the waiter holds the replacement")
check(pool.available == 0, "pool reports the single slot as in use by the recovering waiter")

cleaner_client = cleaner_entered.pop(timeout: 10)
check(cleaner_client.equal?(old_client), "cleaner entry queue carries the discarded old client")

release_waiter.push(:done)
waiter.join(10)
check(!waiter.alive?, "second waiter finishes after release")
check(waiter_error.nil?, "waiter completed its block and check-in cleanly: #{waiter_error&.class}")

check(pool.idle == 1, "replacement returned to the idle stack")
check(pool.available == 1 && pool.size == 1, "pool capacity is restored to its configured size")

rechecked = pool.checkout
check(rechecked.equal?(waiter_client), "subsequent checkout lends the waiter's replacement")
check(!rechecked.equal?(old_client), "the discarded old connection was never re-sent")
pool.checkin

# The optional factory entry point with a successful cleaner confirms close.
receipt2 = nil
factory_client = nil
pool.with do |client|
  factory_client = client
  receipt2 = pool.discard_current_connection_with_receipt { |c| c.object_id }
  check(receipt2.registered?, "factory receipt is registered while the lease is open")
  check(receipt2.discarded_object.nil?, "discarded object is recorded only at final removal")
end
check(receipt2.discarded_object.equal?(factory_client), "factory receipt records the discarded client")
check(receipt2.removed_from_pool?, "factory receipt finalizes removal")
check(receipt2.close_confirmed? && !receipt2.close_pending?, "successful cleaner confirms close")
check(receipt2.close_error.nil?, "successful cleaner records no error")

puts
puts "receipt summary: #{receipt.summary.inspect}"
puts "ALL ACCEPTANCE CHECKS PASSED"
exit 0
