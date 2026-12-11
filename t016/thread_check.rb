# frozen_string_literal: true
# Mirrors the threaded guard cases in spec/que/connection_pool_spec.rb.
require_relative 'harness'

cfg = T016::Config.side('old')
new_conn = -> { T016::Db.connect(cfg) }
failures = []
def check(name); yield; puts "PASS #{name}"; rescue => e; $failures ||= []; $failures << [name,e]; puts "FAIL #{name}: #{e.class}: #{e.message}"; end
$failures = failures

# Case 1: a non-reentrant pool that yields different connections on nested calls.
check('non-reentrant pool raises and restores connections') do
  conns = 3.times.map { new_conn.call }
  q1, q2 = Queue.new, Queue.new
  holder = Que::ConnectionPool.new { |&b| b.call(new_conn.call) }
  threads = Array.new(3) do
    Thread.new do
      holder.checkout do |c|
        q1.push(nil)
        q2.pop
        c.wrapped_connection
      end
    end
  end
  3.times { q1.pop }
  3.times { q2.push(nil) }
  held = threads.map { |t| t.value }

  test_pool = Que::ConnectionPool.new do |&block|
    c = held.pop
    block.call(c)
  ensure
    held << c
  end

  test_pool.checkout do |c|
    raise unless c.is_a?(Que::Connection)
    raise "expected 2 free, got #{held.length}" unless held.length == 2
    err = begin; test_pool.checkout {}; nil; rescue Que::Error => e; e; end
    raise 'expected reentrancy error' unless err && err.message.include?('is not reentrant')
    raise "expected 2 free after failed nested, got #{held.length}" unless held.length == 2
  end
  raise "expected 3 restored, got #{held.length}" unless held.length == 3
  conns.each(&:close)
end

# Case 2: a proc yielding a connection already checked out by another thread.
check('already-checked-out connection triggers entrance then exit guards') do
  extra = new_conn.call
  test_pool = Que::ConnectionPool.new { |&block| block.call(extra) }
  q1, q2 = Queue.new, Queue.new
  t = Thread.new do
    test_pool.checkout do |conn|
      raise unless conn.wrapped_connection == extra
      q1.push(nil)
      q2.pop
    end
  end
  q1.pop

  entrance =
    begin
      test_pool.checkout {}
      nil
    rescue Que::Error => e
      e
    end
  raise "expected entrance error for pid #{extra.backend_pid}" unless entrance && entrance.message.include?("didn't synchronize access properly! (entrance: #{extra.backend_pid})")

  q2.push(nil)
  exit_err =
    begin
      t.join
      nil
    rescue Que::Error => e
      e
    end
  raise 'expected the holder thread to surface the exit guard' unless exit_err && exit_err.message.include?("(exit: #{extra.backend_pid})")
  extra.close
end

puts "THREAD_CHECK_RESULT failures=#{failures.length}"
exit(failures.empty? ? 0 : 2)
