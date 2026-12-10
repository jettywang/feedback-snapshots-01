# frozen_string_literal: true

require "helper"
require "tmpdir"
require "fileutils"
require_relative "support/inventory_ledger"

# FB-20261209-SS-W34: distinguish a waitable write lock (SQLITE_BUSY) from
# an expired WAL read snapshot (SQLITE_BUSY_SNAPSHOT) and recover the latter by
# restarting the transaction with a fresh snapshot.
class TestW34BusySnapshotRecovery < SQLite3::TestCase
  def setup
    super
    @dir = Dir.mktmpdir("w34-test-")
    @path = File.join(@dir, "w34.db")
    @ledger_path = File.join(@dir, "ledger.db")
    admin = SQLite3::Database.new(@path)
    admin.execute("PRAGMA journal_mode=WAL")
    admin.execute("CREATE TABLE revisions (id TEXT PRIMARY KEY, n INTEGER NOT NULL)")
    admin.execute("INSERT INTO revisions VALUES ('seed', 0)")
    admin.close
  end

  def teardown
    FileUtils.remove_entry(@dir) if @dir && File.directory?(@dir)
    super
  end

  def test_extended_busy_constants
    assert_equal 5, SQLite3::Constants::ErrorCode::BUSY
    assert_equal 261, SQLite3::Constants::ErrorCode::BUSY_RECOVERY
    assert_equal 517, SQLite3::Constants::ErrorCode::BUSY_SNAPSHOT
    assert_equal 773, SQLite3::Constants::ErrorCode::BUSY_TIMEOUT
  end

  def test_busy_snapshot_is_a_distinct_busy_subclass
    assert_operator SQLite3::BusySnapshotException, :<, SQLite3::BusyException
    assert_raises(SQLite3::BusyException) do
      raise SQLite3::BusySnapshotException, "database is locked"
    end
  end

  def test_expired_snapshot_raises_dedicated_exception_with_extended_code
    reader = SQLite3::Database.new(@path)
    writer = SQLite3::Database.new(@path)
    handler_calls = []
    reader.busy_handler { |count| handler_calls << count; true }

    reader.execute("BEGIN")
    reader.get_first_value("SELECT COUNT(*) FROM revisions")
    writer.execute("INSERT INTO revisions VALUES ('writer-row', 1)")
    writer.close

    error = assert_raises(SQLite3::BusySnapshotException) do
      reader.execute("INSERT INTO revisions VALUES ('stale-row', 2)")
    end

    # Extended codes are not enabled on the connection, yet the gem classifies
    # the detailed cause and exposes the precise code.
    assert_equal 517, error.code
    assert_equal 517, error.extended_code
    assert_equal 5, error.primary_code
    assert(error.busy_snapshot?)
    refute(error.waitable_lock?)
    assert_empty(handler_calls, "BUSY_SNAPSHOT must not invoke the busy handler")

    reader.rollback
    assert_equal 1, reader.get_first_value("SELECT COUNT(*) FROM revisions WHERE id = 'seed'")
    reader.close
  end

  def test_plain_lock_busy_stays_waitable_busy_exception
    holder = SQLite3::Database.new(@path)
    waiter = SQLite3::Database.new(@path)
    holder.execute("PRAGMA busy_timeout=0")
    waiter.execute("PRAGMA busy_timeout=0")
    holder.execute("BEGIN IMMEDIATE")
    holder.execute("INSERT INTO revisions VALUES ('holder', 1)")

    error = assert_raises(SQLite3::BusyException) do
      waiter.execute("INSERT INTO revisions VALUES ('waiter', 2)")
    end

    assert_equal SQLite3::BusyException, error.class
    assert_equal 5, error.code
    assert_equal 5, error.extended_code
    refute(error.busy_snapshot?)
    assert(error.waitable_lock?)
    refute_instance_of SQLite3::BusySnapshotException, error

    holder.commit
    waiter.execute("INSERT INTO revisions VALUES ('waiter', 2)")
    waiter.close
    holder.close
  end

  def test_busy_handler_retries_a_waitable_lock_until_release
    holder = SQLite3::Database.new(@path)
    waiter = SQLite3::Database.new(@path)
    holder.execute("BEGIN IMMEDIATE")
    holder.execute("INSERT INTO revisions VALUES ('holder2', 1)")

    calls = []
    waiter.busy_handler do |count|
      calls << count
      sleep(0.005)
      true
    end

    releaser = Thread.new do
      sleep(0.12)
      holder.commit
    end

    assert_nothing_raised do
      waiter.execute("INSERT INTO revisions VALUES ('waiter2', 2)")
    end
    assert_predicate calls.length, :positive?
    releaser.join
    waiter.close
    holder.close
  end

  def test_transaction_with_retry_restarts_expired_snapshot_once
    db = SQLite3::Database.new(@path)
    interferer = SQLite3::Database.new(@path)
    attempts = 0

    result = db.transaction_with_retry(max_attempts: 6, initial_delay: 0.001) do |txn|
      attempts += 1
      txn.get_first_value("SELECT COUNT(*) FROM revisions")
      if attempts == 1
        Thread.new { interferer.execute("INSERT INTO revisions VALUES ('interferer', 9)") }.join
        txn.execute("INSERT INTO revisions VALUES ('retried', 7)")
      else
        txn.execute("INSERT INTO revisions VALUES ('retried', 7)")
        :ok
      end
    end

    assert_equal :ok, result
    assert_equal 2, attempts
    assert_equal 1, db.get_first_value("SELECT COUNT(*) FROM revisions WHERE id = 'retried'")
    interferer.close
    db.close
  end

  def test_transaction_with_retry_gives_up_after_budget
    db = SQLite3::Database.new(@path)
    holder = SQLite3::Database.new(@path)
    holder.execute("PRAGMA busy_timeout=0")
    db.busy_handler { false }
    holder.execute("BEGIN IMMEDIATE")

    assert_raises(SQLite3::BusyException) do
      db.transaction_with_retry(max_attempts: 2, initial_delay: 0.001, max_delay: 0.001) do |txn|
        txn.execute("INSERT INTO revisions VALUES ('doomed', 1)")
      end
    end

    holder.rollback
    holder.close
    db.close
  end

  def test_inventory_ledger_exactly_once_under_concurrent_interleaving
    ledger = InventoryLedger.new(@ledger_path, busy_timeout_ms: 3000)
    (0...8).each { |i| ledger.enroll(format("seed-%03d", i), "widget", (i % 3) - 1, 100 + i) }

    old_reader = SQLite3::Database.new(@ledger_path)
    old_reader.execute("BEGIN")
    pinned_count = old_reader.get_first_value("SELECT COUNT(*) FROM revisions")

    checkpointer = SQLite3::Database.new(@ledger_path)
    checkpoint_thread = Thread.new do
      16.times do |i|
        checkpointer.get_first_row("PRAGMA wal_checkpoint(#{(i % 4).zero? ? 'TRUNCATE' : 'PASSIVE'})")
        sleep(0.002)
      end
    end

    threads = 3.times.map do |worker|
      Thread.new do
        worker_ledger = InventoryLedger.new(@ledger_path, busy_timeout_ms: 3000, create_schema: false)
        12.times do |i|
          worker_ledger.enroll(format("w%d-%03d", worker, i),
                              InventoryLedger::SEED_ITEMS.keys[(worker + i) % 3],
                              (i % 5) - 2,
                              200 + worker * 100 + i)
        end
        worker_ledger.close
      end
    end

    (threads + [checkpoint_thread]).each(&:join)
    checkpointer.close

    assert_equal pinned_count, old_reader.get_first_value("SELECT COUNT(*) FROM revisions")
    old_reader.rollback
    old_reader.close
    ledger.close

    reopened = InventoryLedger.new(@ledger_path, busy_timeout_ms: 3000)
    ids = reopened.revision_ids
    ids.each do |id|
      row = reopened.db.get_first_row("SELECT item_id, delta, seq FROM revisions WHERE revision_id = ?", id)
      reopened.enroll(id, row[0], row[1], row[2])
    end

    assert_empty reopened.duplicate_revision_groups
    InventoryLedger::SEED_ITEMS.each do |item_id, seed_stock|
      assert_equal seed_stock + reopened.ledger_delta(item_id), reopened.stock(item_id)
    end
    reopened.close
  end

  def test_healthy_short_write_p99_within_budget
    skip_if_timing_unreliable

    ledger = InventoryLedger.new(@ledger_path, busy_timeout_ms: 5000)
    100.times { |i| ledger.enroll(format("warm-%04d", i), "gadget", 1, 90_000 + i) }

    samples = []
    400.times do |i|
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      ledger.enroll(format("hot-%04d", i), "gadget", 1, 100_000 + i)
      samples << Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
    end

    sorted = samples.sort
    p99_ms = sorted[(sorted.length * 0.99).ceil - 1] * 1000.0
    assert_operator p99_ms, :<=, 35.0, "P99 was #{p99_ms.round(3)}ms"
    ledger.close
  end
end
