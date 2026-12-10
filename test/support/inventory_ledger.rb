# frozen_string_literal: true

require "sqlite3"

# Reference implementation of the Ruby inventory (盘点) revision service used
# by the FB-20261209-SS-W34 acceptance checks.
#
# The service appends "revisions" to an SQLite WAL database. The failure mode
# under test is an append performed from a connection that already holds an
# open read snapshot: when parallel writers and a WAL checkpoint advance the
# WAL, upgrading that read transaction raises SQLite3::BusySnapshotException
# (517), which waiting cannot resolve. The corrected service:
#
# 1. lets the gem distinguish that expired snapshot from a waitable lock
#    (SQLite3::BusyException, code 5 / 261 / 525);
# 2. runs every enrollment through Database#transaction_with_retry, which
#    rolls back and restarts the whole transaction for a stale snapshot and
#    backs off for ordinary lock contention;
# 3. gives every revision a stable client-generated id and inserts the ledger
#    row with ON CONFLICT DO NOTHING in the same transaction as the stock
#    delta, so a retried attempt or a restart replay applies a confirmed
#    revision at most once.
class InventoryLedger
  SCHEMA = <<~SQL
    CREATE TABLE IF NOT EXISTS inventory (
      item_id TEXT PRIMARY KEY,
      stock   INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS revisions (
      revision_id TEXT PRIMARY KEY,
      item_id     TEXT NOT NULL,
      delta       INTEGER NOT NULL,
      seq         INTEGER NOT NULL,
      created_at  TEXT NOT NULL DEFAULT (datetime('now','subsecond'))
    );
    CREATE INDEX IF NOT EXISTS idx_revisions_item_seq
      ON revisions (item_id, seq);
  SQL

  INSERT_REVISION = <<~SQL
    INSERT INTO revisions (revision_id, item_id, delta, seq)
    VALUES (?, ?, ?, ?)
    ON CONFLICT(revision_id) DO NOTHING
  SQL

  APPLY_STOCK = "UPDATE inventory SET stock = stock + ? WHERE item_id = ?"

  SEED_ITEMS = { "widget" => 100, "gadget" => 50, "gizmo" => 7 }.freeze

  attr_reader :db, :path

  # +create_schema:+ false lets worker connections attach to a database whose
  # schema was created once by the setup connection.
  def initialize(path, busy_timeout_ms: 2000, create_schema: true, synchronous: "NORMAL")
    @path = path
    @db = SQLite3::Database.new(path)
    @db.execute("PRAGMA journal_mode=WAL")
    @db.execute("PRAGMA synchronous=#{synchronous}")
    # Session-associated Ruby busy callback that releases the GVL while it
    # waits and gives up after the deadline, after which the retry helper
    # takes over at the transaction level.
    @db.busy_handler_timeout = busy_timeout_ms if busy_timeout_ms&.positive?
    if create_schema
      @db.execute_batch(SCHEMA)
      seed_items
    end
  end

  def seed_items
    SEED_ITEMS.each do |item_id, stock|
      @db.execute("INSERT OR IGNORE INTO inventory (item_id, stock) VALUES (?, ?)", [item_id, stock])
    end
  end

  # Enroll one revision atomically. Returns :applied when the revision was new
  # and its stock delta was applied, or :duplicate when the stable id was
  # already committed (retry / reopen replay).
  def enroll(revision_id, item_id, delta, seq)
    @db.transaction_with_retry(
      :deferred,
      max_attempts: 16,
      initial_delay: 0.002,
      max_delay: 0.05
    ) do |txn|
      txn.execute(INSERT_REVISION, [revision_id, item_id, delta, seq])
      if txn.changes == 1
        txn.execute(APPLY_STOCK, [delta, item_id])
        :applied
      else
        :duplicate
      end
    end
  end

  def stock(item_id)
    @db.get_first_value("SELECT stock FROM inventory WHERE item_id = ?", item_id)
  end

  def ledger_delta(item_id)
    @db.get_first_value("SELECT COALESCE(SUM(delta), 0) FROM revisions WHERE item_id = ?", item_id)
  end

  def revision_count
    @db.get_first_value("SELECT COUNT(*) FROM revisions")
  end

  def revision_ids
    @db.execute("SELECT revision_id FROM revisions ORDER BY seq, revision_id").flatten
  end

  def duplicate_revision_groups
    @db.execute(
      "SELECT revision_id, COUNT(*) AS n FROM revisions
       GROUP BY revision_id HAVING n > 1"
    )
  end

  def wal_checkpoint(mode = "PASSIVE")
    @db.get_first_row("PRAGMA wal_checkpoint(#{mode})")
  end

  def close
    @db.close unless @db.closed?
  rescue SQLite3::Exception
    nil
  end
end
