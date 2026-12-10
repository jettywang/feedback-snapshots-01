# frozen_string_literal: true

# FB-20261209-SS-W34 acceptance harness.
#
# Reproduces the Ruby inventory service failure described in the task and
# verifies the fix end to end:
#
#   1. waitable write locks (SQLITE_BUSY) and expired WAL read snapshots
#      (SQLITE_BUSY_SNAPSHOT, 517) raise distinguishable results;
#   2. the busy handler is invoked for a waitable lock but not for an expired
#      snapshot;
#   3. checkpoint ("日志整理"), parallel writers and reopen interleave while
#      every confirmed revision appears exactly once and stock deltas are
#      applied exactly once;
#   4. an abruptly killed writer process leaves recoverable WAL state and a
#      restart replay neither duplicates nor loses confirmed revisions;
#   5. healthy short ledger writes have P99 latency <= 35 ms.
#
# Run with the task environment:
#
#   bash .feedback/ruby-env.sh verification/w34_inventory_recovery.rb
#
# The --crash-writer mode is an internal subprocess entry point used by the
# crash stage.

require "fileutils"
require "tmpdir"
require_relative "../test/support/inventory_ledger"

ITEMS = InventoryLedger::SEED_ITEMS.keys
P99_BUDGET_MS = 35.0

CHECKS = []

def check(name, ok, detail = "")
  CHECKS << [name, !!ok, detail]
  puts format("W34_CHECK %s  %s%s", ok ? "PASS" : "FAIL", name, detail.empty? ? "" : "  -- #{detail}")
end

def percentile_ms(samples, p)
  sorted = samples.sort
  index = (sorted.length * p).ceil - 1
  (sorted[[index, 0].max] * 1000.0).round(3)
end

def run_crash_writer(db_path, receipt_path, count)
  ledger = InventoryLedger.new(db_path, busy_timeout_ms: 5000, synchronous: "FULL")
  File.open(receipt_path, "a") do |receipt|
    count.times do |i|
      id = format("crash-%02d", i)
      ledger.enroll(id, "widget", (i % 3) + 1, 1000 + i)
      receipt.puts(id)
      receipt.flush
      sleep(0.03)
    end
  end
  ledger.close
  puts "crash writer finished all #{count} revisions"
end

if ARGV[0] == "--crash-writer"
  _, db_path, receipt_path, count = ARGV
  run_crash_writer(db_path, receipt_path, count.to_i)
  exit(0)
end

ROOT_LIB = File.expand_path("../lib", __dir__)
dir = Dir.mktmpdir("w34-inventory-")
puts "W34_SCENARIO_DIR #{dir}"

# ---------------------------------------------------------------------------
# Phase 1: distinguishable busy outcomes
# ---------------------------------------------------------------------------
  puts "\n== Phase 1: busy lock vs expired read snapshot =="
  distinction_db = File.join(dir, "distinction.db")
  setup = InventoryLedger.new(distinction_db, busy_timeout_ms: 0)
  setup.close

  # 1a. Ordinary lock contention: a lock that can still be waited on.
  holder = SQLite3::Database.new(distinction_db)
  waiter = SQLite3::Database.new(distinction_db)
  holder.execute("PRAGMA busy_timeout=0")
  waiter.execute("PRAGMA busy_timeout=0")
  holder.execute("BEGIN IMMEDIATE")
  holder.execute("INSERT INTO revisions (revision_id, item_id, delta, seq) VALUES ('lock-holder', 'widget', 1, 1)")
  begin
    waiter.execute("INSERT INTO revisions (revision_id, item_id, delta, seq) VALUES ('lock-waiter', 'widget', 1, 2)")
    check("ordinary lock raises BusyException", false, "insert unexpectedly succeeded")
  rescue SQLite3::BusySnapshotException => e
    check("ordinary lock is not a snapshot error", false, "#{e.class} code=#{e.code}")
  rescue SQLite3::BusyException => e
    exact_class = e.class == SQLite3::BusyException
    check("ordinary lock raises plain SQLite3::BusyException", exact_class, "#{e.class} code=#{e.code}")
    check("ordinary lock code is primary BUSY=5", e.code == 5, "code=#{e.code} extended=#{e.extended_code}")
    check("ordinary lock is reported waitable", e.waitable_lock? && !e.busy_snapshot?, "waitable=#{e.waitable_lock?}")
  end
  holder.commit
  waiter.close
  holder.close

  # 1b. Expired snapshot: immediate BUSY_SNAPSHOT, busy handler not called.
  reader = SQLite3::Database.new(distinction_db)
  broker = SQLite3::Database.new(distinction_db)
  handler_calls = []
  reader.busy_handler { |count| handler_calls << count; true }
  reader.execute("BEGIN")
  reader.get_first_value("SELECT COUNT(*) FROM revisions")
  broker.execute("INSERT INTO revisions (revision_id, item_id, delta, seq) VALUES ('snapshot-broker', 'widget', 1, 3)")
  broker.close
  snapshot_started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  snapshot_error = nil
  begin
    reader.execute("INSERT INTO revisions (revision_id, item_id, delta, seq) VALUES ('stale-append', 'widget', 1, 4)")
    check("expired snapshot raises", false, "stale append unexpectedly succeeded")
  rescue SQLite3::BusySnapshotException => e
    snapshot_error = e
    elapsed_ms = ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - snapshot_started) * 1000).round(2)
    check("expired snapshot raises BusySnapshotException", true, "code=#{e.code} extended=#{e.extended_code}")
    check("snapshot code is 517 even with extended codes off", e.code == 517 && e.extended_code == 517,
          "code=#{e.code} extended=#{e.extended_code}")
    check("snapshot flagged non-waitable", e.busy_snapshot? && !e.waitable_lock?)
    check("snapshot failure is immediate (no lock wait)", elapsed_ms < 500, "elapsed=#{elapsed_ms}ms")
    check("busy handler is not invoked for BUSY_SNAPSHOT", handler_calls.empty?, "calls=#{handler_calls.size}")
  rescue SQLite3::BusyException => e
    check("expired snapshot raises dedicated class", false, "#{e.class} code=#{e.code}")
  end
  reader.rollback rescue nil
  reader.execute("SELECT COUNT(*) FROM revisions")
  check("reader connection stays usable after snapshot recovery", !reader.closed?)
  reader.close

  # 1c. A waitable lock is retried through the Ruby busy callback and succeeds
  #     once the holder commits from another thread.
  holder2 = SQLite3::Database.new(distinction_db)
  waiter2 = SQLite3::Database.new(distinction_db)
  holder2.execute("BEGIN IMMEDIATE")
  holder2.execute("INSERT INTO revisions (revision_id, item_id, delta, seq) VALUES ('outwait-holder', 'widget', 1, 5)")
  calls = []
  waiter2.busy_handler do |count|
    calls << count
    sleep(0.005)
    true
  end
  release_thread = Thread.new do
    sleep(0.12)
    holder2.commit
  end
  wait_started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  begin
    waiter2.execute("INSERT INTO revisions (revision_id, item_id, delta, seq) VALUES ('outwait-writer', 'widget', 1, 6)")
    waited_ms = ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - wait_started) * 1000).round
    check("waitable lock retry succeeds via busy callback", calls.size > 0, "handler calls=#{calls.size} waited=#{waited_ms}ms")
  rescue SQLite3::BusyException => e
    check("waitable lock retry succeeds via busy callback", false, "#{e.class} #{e.code} calls=#{calls.size}")
  ensure
    release_thread.join
  end
  waiter2.close
  holder2.close

  # ---------------------------------------------------------------------------
  # Phase 2: interleaved checkpoint + parallel writes + pinned old reader
  # ---------------------------------------------------------------------------
  puts "\n== Phase 2: checkpoint, parallel writers and an old read snapshot =="
  scenario_path = File.join(dir, "inventory.db")
  admin = InventoryLedger.new(scenario_path, busy_timeout_ms: 5000)

  confirmed_ids = (0...12).map { |i| format("seed-rev-%03d", i) }
  confirmed_ids.each_with_index do |id, i|
    admin.enroll(id, ITEMS[i % ITEMS.size], ((i % 5) - 2), 100 + i)
  end
  seed_count = admin.revision_count

  old_reader = SQLite3::Database.new(scenario_path)
  old_reader.execute("PRAGMA busy_timeout=5000")
  old_reader.execute("BEGIN")
  old_snapshot_count = old_reader.get_first_value("SELECT COUNT(*) FROM revisions")
  old_snapshot_stock = old_reader.get_first_value("SELECT stock FROM inventory WHERE item_id='widget'")

  counters = Hash.new(0)
  counter_mutex = Mutex.new
  checkpoint_results = []

  checkpointer = SQLite3::Database.new(scenario_path)
  checkpointer.execute("PRAGMA busy_timeout=5000")
  checkpoint_thread = Thread.new do
    48.times do |i|
      mode = (i % 3).zero? ? "TRUNCATE" : "PASSIVE"
      row = checkpointer.get_first_row("PRAGMA wal_checkpoint(#{mode})")
      checkpoint_results << [mode, row]
      sleep(0.004)
    end
  end

  writer_threads = 4.times.map do |worker|
    Thread.new do
      ledger = InventoryLedger.new(scenario_path, busy_timeout_ms: 3000, create_schema: false)
      16.times do |i|
        id = format("w%d-rev-%03d", worker, i)
        item = ITEMS[(worker + i) % ITEMS.size]
        delta = ((i + worker) % 5) - 2
        outcome = ledger.enroll(id, item, delta, 200 + worker * 100 + i)
        counter_mutex.synchronize { counters[outcome] += 1 }
      end
      ledger.close
    end
  end

  # Legacy service path: an already-open read transaction appends directly.
  # It must observe the distinguishable snapshot result and recover through
  # the idempotent helper instead of blindly re-enrolling.
  legacy_thread = Thread.new do
    leg = SQLite3::Database.new(scenario_path)
    leg.execute("PRAGMA busy_timeout=0")
    recovery = InventoryLedger.new(scenario_path, busy_timeout_ms: 3000, create_schema: false)
    10.times do |i|
      leg.execute("BEGIN")
      leg.get_first_value("SELECT COUNT(*) FROM revisions")
      recovery.enroll(format("leg-comp-%02d", i), "widget", 1, 900 + i)
      begin
        leg.execute(
          "INSERT INTO revisions (revision_id, item_id, delta, seq) VALUES (?, 'widget', 1, ?)",
          [format("legacy-append-%02d", i), 950 + i]
        )
        leg.commit
        counter_mutex.synchronize { counters[:naive_committed] += 1 }
      rescue SQLite3::BusySnapshotException => e
        counter_mutex.synchronize { counters[:snapshot_distinguished] += 1 }
        raise "expected code 517, got #{e.code}" unless e.code == 517
        leg.rollback rescue nil
        recovery.enroll(format("legacy-append-%02d", i), "widget", 1, 950 + i)
      rescue SQLite3::BusyException
        counter_mutex.synchronize { counters[:ordinary_busy] += 1 }
        leg.rollback rescue nil
        recovery.enroll(format("legacy-append-%02d", i), "widget", 1, 950 + i)
      end
    end
    leg.close
    recovery.close
  end

  (writer_threads + [checkpoint_thread, legacy_thread]).each(&:join)
  checkpointer.close

  old_count_after = old_reader.get_first_value("SELECT COUNT(*) FROM revisions")
  old_stock_after = old_reader.get_first_value("SELECT stock FROM inventory WHERE item_id='widget'")
  old_reader.rollback
  old_reader.close

  truncate_busy = checkpoint_results.count { |_mode, row| row && row[0].to_i == 1 }
  check("old reader keeps its pinned snapshot view", old_count_after == old_snapshot_count,
        "before=#{old_snapshot_count} after=#{old_count_after}")
  check("old reader keeps its pinned stock value", old_stock_after == old_snapshot_stock,
        "before=#{old_snapshot_stock} after=#{old_stock_after}")
  check("checkpoints ran interleaved (PASSIVE/TRUNCATE)", checkpoint_results.size == 48,
        "checkpoints=#{checkpoint_results.size} truncated-busy=#{truncate_busy}")
  check("legacy stale appends all hit the distinguishable snapshot",
        counters[:snapshot_distinguished] == 10 && counters[:naive_committed].zero?,
        "snapshot=#{counters[:snapshot_distinguished]} naive_committed=#{counters[:naive_committed]} ordinary=#{counters[:ordinary_busy]}")

  admin.close

  # ---------------------------------------------------------------------------
  # Phase 3: reopen + restart replay of every revision id
  # ---------------------------------------------------------------------------
  puts "\n== Phase 3: reopen and idempotent restart replay =="
  reopened = InventoryLedger.new(scenario_path, busy_timeout_ms: 5000)
  all_ids = reopened.revision_ids
  replay_results = Hash.new(0)
  all_ids.each_with_index do |id, index|
    row = reopened.db.get_first_row("SELECT item_id, delta, seq FROM revisions WHERE revision_id = ?", id)
    outcome = reopened.enroll(id, row[0], row[1], row[2])
    replay_results[outcome] += 1
  end

  dup_groups = reopened.duplicate_revision_groups
  check("no revision id is duplicated after replay", dup_groups.empty?, dup_groups.inspect)
  check("replay reports every id as duplicate (confirmed set stable)",
        replay_results[:duplicate] == all_ids.length && replay_results[:applied].zero?,
        "ids=#{all_ids.length} replay=#{replay_results.inspect}")

  InventoryLedger::SEED_ITEMS.each do |item_id, seed_stock|
    actual = reopened.stock(item_id)
    expected = seed_stock + reopened.ledger_delta(item_id)
    check("stock for #{item_id} equals seed plus ledger deltas exactly once", actual == expected,
          "stock=#{actual} expected=#{expected}")
  end

  post_reopen_count = reopened.revision_count
  gadget_stock_before_write = reopened.stock("gadget")
  reopened.enroll("after-reopen-write", "gadget", 4, 5000)
  check("reads and writes continue after reopen",
        reopened.stock("gadget") == gadget_stock_before_write + 4,
        "gadget stock #{gadget_stock_before_write} -> #{reopened.stock('gadget')}")
  reopened.wal_checkpoint("TRUNCATE")
  reopened.close
  check("scenario revision count is the unique id count", post_reopen_count == all_ids.length,
        "count=#{post_reopen_count} unique=#{all_ids.length}")

  # Reopen once more to prove repeated recovery is stable.
  again = InventoryLedger.new(scenario_path, busy_timeout_ms: 5000)
  check("second reopen sees the same unique revisions", again.revision_count == all_ids.length + 1,
        "count=#{again.revision_count} expected=#{all_ids.length + 1}")
  again.close

  # ---------------------------------------------------------------------------
  # Phase 4: abruptly killed writer subprocess + WAL recovery + replay
  # ---------------------------------------------------------------------------
  puts "\n== Phase 4: killed writer process and WAL recovery =="
  crash_path = File.join(dir, "crash.db")
  receipt_path = File.join(dir, "crash-committed.txt")
  crash_log = File.join(dir, "crash-child.log")
  FileUtils.rm_f([receipt_path, crash_log, crash_path, crash_path + "-wal", crash_path + "-shm"])

  InventoryLedger.new(crash_path, busy_timeout_ms: 1000, synchronous: "FULL").close

  # The spawned child inherits the parent's tracked connections; the fork
  # safety hook would discard them in the child. We hold no open connection
  # here and clear the tracking list so the post-fork hook is a no-op before
  # exec replaces the image.
  SQLite3::ForkSafety.instance_variable_get(:@databases).clear
  child_args = [RbConfig.ruby, "-I#{ROOT_LIB}", __FILE__, "--crash-writer", crash_path, receipt_path, "24"]
  pid = Process.spawn(*child_args, out: crash_log, err: crash_log)
  # Wait for the child to finish startup and commit its first revision instead
  # of using a fixed delay that can expire during process startup under load.
  first_receipt_deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 10.0
  until File.exist?(receipt_path) && !File.read(receipt_path).empty?
    break if Process.clock_gettime(Process::CLOCK_MONOTONIC) > first_receipt_deadline
    sleep(0.02)
  end
  # Let a few more revisions commit, then kill the writer mid-batch.
  sleep(0.2)
  Process.kill("KILL", pid) rescue nil
  _pid, wait_status = Process.waitpid2(pid)
  killed_by_signal = wait_status.signaled? && wait_status.termsig == 9
  acknowledged = File.exist?(receipt_path) ? File.readlines(receipt_path, chomp: true).reject(&:empty?) : []
  check("crash writer was killed with SIGKILL mid-batch", killed_by_signal, "status=#{wait_status.inspect}")
  check("receipts identify revisions committed before the kill", acknowledged.size >= 1 && acknowledged.size < 24,
        "acknowledged=#{acknowledged.size}")

  recovered_crash = InventoryLedger.new(crash_path, busy_timeout_ms: 5000)
  visible_crash_ids = recovered_crash.revision_ids
  check("WAL recovery exposes the committed crash revisions", (acknowledged & visible_crash_ids).length == acknowledged.length,
        "ack=#{acknowledged.size} visible=#{visible_crash_ids.length}")

  # Restart replay of the whole crash batch, exactly like the service's
  # at-least-once redelivery after reopening.
  crash_replay = Hash.new(0)
  24.times do |i|
    id = format("crash-%02d", i)
    outcome = recovered_crash.enroll(id, "widget", (i % 3) + 1, 1000 + i)
    crash_replay[outcome] += 1
  end
  crash_dups = recovered_crash.duplicate_revision_groups
  crash_count = recovered_crash.revision_count
  crash_stock = recovered_crash.stock("widget")
  expected_crash_stock = 100 + (0...24).sum { |i| (i % 3) + 1 }
  check("crash batch has no duplicated revision after replay", crash_dups.empty? && crash_count == 24,
        "count=#{crash_count} dups=#{crash_dups.inspect} replay=#{crash_replay.inspect}")
  check("crash batch stock applied exactly once", crash_stock == expected_crash_stock,
        "stock=#{crash_stock} expected=#{expected_crash_stock}")
  recovered_crash.close

  # ---------------------------------------------------------------------------
  # Phase 5: healthy short-write P99 budget
  # ---------------------------------------------------------------------------
  puts "\n== Phase 5: healthy short-write latency (P99 <= #{P99_BUDGET_MS}ms) =="
  bench_path = File.join(dir, "bench.db")
  bench = InventoryLedger.new(bench_path, busy_timeout_ms: 5000)
  200.times { |i| bench.enroll(format("warm-%04d", i), "gadget", 1, 90_000 + i) }

  samples = []
  1000.times do |i|
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    bench.enroll(format("hot-%04d", i), "gadget", 1, 100_000 + i)
    samples << Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
  end
  p50 = percentile_ms(samples, 0.50)
  p95 = percentile_ms(samples, 0.95)
  p99 = percentile_ms(samples, 0.99)
  max_ms = (samples.max * 1000.0).round(3)
  puts format("W34_LATENCY ledger-enroll n=1000 p50=%.3fms p95=%.3fms p99=%.3fms max=%.3fms", p50, p95, p99, max_ms)
  check("healthy ledger short-write P99 <= #{P99_BUDGET_MS} ms", p99 <= P99_BUDGET_MS, "p99=#{p99}ms")

  raw_samples = []
  bench.db.execute("CREATE TABLE IF NOT EXISTS latency_probe (id INTEGER PRIMARY KEY, at TEXT)")
  200.times { bench.db.execute("INSERT INTO latency_probe(at) VALUES (datetime('now'))") }
  2000.times do |_|
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    bench.db.execute("INSERT INTO latency_probe(at) VALUES (datetime('now'))")
    raw_samples << Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
  end
  raw_p99 = percentile_ms(raw_samples, 0.99)
  puts format("W34_LATENCY raw-insert n=2000 p99=%.3fms max=%.3fms", raw_p99, (raw_samples.max * 1000).round(3))
  check("healthy raw short-insert P99 <= #{P99_BUDGET_MS} ms", raw_p99 <= P99_BUDGET_MS, "p99=#{raw_p99}ms")
  bench.close

  # ---------------------------------------------------------------------------
  # Summary
  # ---------------------------------------------------------------------------
  failed = CHECKS.reject { |_name, ok, _detail| ok }
  puts "\nW34_SUMMARY total=#{CHECKS.length} passed=#{CHECKS.length - failed.length} failed=#{failed.length}"
  if failed.empty?
    puts "W34_RESULT PASS"
    exit(0)
  else
    failed.each { |name, _ok, detail| puts "W34_FAILED #{name} #{detail}" }
    puts "W34_RESULT FAIL"
    exit(1)
  end
