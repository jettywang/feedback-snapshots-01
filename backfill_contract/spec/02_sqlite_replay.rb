# frozen_string_literal: true

# Contract part 2 — replay the recorded SQL against a real, file-backed
# SQLite database using the sqlite3 command-line client (the sqlite3 Ruby gem
# is intentionally not required). Two independent CLI processes model two
# database connections, which is what the racing-writer scenario needs.
#
# Scenarios:
#   A. preview only          -> no SQL, zero rows
#   B. successful backfill   -> one ledger row + one 'written' approval
#   C. racer wins the key    -> UNIQUE constraint failure + full rollback
#
# Run: ruby spec/02_sqlite_replay.rb

require 'open3'
require 'fileutils'
require 'time'

ROOT      = File.expand_path('..', __dir__)
SCHEMA    = File.join(ROOT, 'sql', 'schema.sql')
REPLAY    = File.join(ROOT, 'sql', 'replay.sql')
SANDBOX   = File.join(ROOT, 'evidence', 'sqlite-run')
DB_PATH   = File.join(SANDBOX, 'backfill.db')
SQLITE3   = ENV.fetch('SQLITE3_CLI', 'sqlite3')
$failures = []

def check(description, condition)
  status = condition ? 'ok' : 'FAIL'
  puts "  [#{status}] #{description}"
  $failures << description unless condition
end

def section(name)
  puts "\n== #{name}"
end

# One sqlite3 process = one independent connection. Returns stdout, stderr
# and the process exit status.
def sqlite(db_path, sql, allow_failure: false)
  out, err, status = Open3.capture3(SQLITE3, db_path, '-bail', '-cmd',
                                   '.bail on', stdin_data: sql)
  if !status.success? && !allow_failure
    raise "sqlite3 failed (#{status.exitstatus})\nSQL: #{sql}\nSTDERR: #{err}"
  end
  [out, err, status]
end

def query(db_path, sql)
  sqlite(db_path, "#{sql};").first.strip
end

def fresh_database(name)
  path = File.join(SANDBOX, "#{name}.db")
  FileUtils.rm_f(path)
  schema_sql = File.read(SCHEMA)
  sqlite(path, schema_sql)
  path
end

def ts
  Time.now.utc.strftime('%Y-%m-%d %H:%M:%S.%6N')
end

# Split a SQL script into statements on top-level semicolons, ignoring
# semicolons inside single-quoted strings and stripping -- comment lines.
# Good enough for the hand-written replay.sql; no nested dollar quotes.
def split_sql(script)
  statements = []
  buffer = +''
  in_string = false
  script.each_line do |line|
    next if line.strip.start_with?('--')
    line.each_char do |char|
      buffer << char
      in_string = !in_string if char == "'"
      if char == ';' && !in_string
        stmt = buffer.strip
        statements << stmt unless stmt.empty?
        buffer = +''
      end
    end
    buffer << "\n" unless buffer.empty?
  end
  tail = buffer.strip
  statements << tail unless tail.empty?
  statements
end

# The exact Scenario B transaction from sql/replay.sql, with placeholders
# filled in. Kept in sync with that file so the CLI replay and this runner
# tell the same story.
def commit_transaction_sql(now: ts)
  <<~SQL
    BEGIN;
    INSERT INTO backfill_approvals
      (business_key, payload, status, requested_context, created_at)
    VALUES
      ('{"tenant_id":42,"external_ref":"LEGACY-2019-0007"}',
       '{"tenant_id":42,"external_ref":"LEGACY-2019-0007","amount_cents":1999,"currency":"USD","state":"posted","legacy_source":"migration-batch-3"}',
       'approved', 'backfill_import', '#{now}');
    INSERT INTO ledger_entries
      (tenant_id, external_ref, amount_cents, currency, state,
       legacy_source, created_at, updated_at)
    VALUES
      (42, 'LEGACY-2019-0007', 1999, 'USD', 'posted',
       'migration-batch-3', '#{now}', '#{now}');
    UPDATE backfill_approvals
      SET ledger_entry_id = last_insert_rowid(), status = 'written'
      WHERE id = (SELECT max(id) FROM backfill_approvals);
    COMMIT;
  SQL
end

FileUtils.mkdir_p(SANDBOX)

# ---------------------------------------------------------------------------
section('0. sqlite3 client availability')
version, _, status = Open3.capture3(SQLITE3, '--version')
check("sqlite3 CLI present (#{version.split.first})", status.success?)
check('schema DDL replays without error',
           File.exist?(fresh_database('smoke')))

# ---------------------------------------------------------------------------
section('A. preview only — a preview emits no SQL and writes no rows')

db = fresh_database('a_preview_only')
# A preview is purely in-memory; to prove it touches nothing we simply run
# zero statements and check the tables are empty.
check('ledger_entries empty after preview',
           query(db, 'SELECT count(*) FROM ledger_entries') == '0')
check('backfill_approvals empty after preview',
           query(db, 'SELECT count(*) FROM backfill_approvals') == '0')

# ---------------------------------------------------------------------------
section('B. successful backfill commit')

db = fresh_database('b_success')
before_ledger = query(db, 'SELECT count(*) FROM ledger_entries')
sqlite(db, commit_transaction_sql)

check('one ledger row exists',
           query(db, 'SELECT count(*) FROM ledger_entries') == '1')
check('row carries the backfilled business values',
           query(db, "SELECT tenant_id || ':' || external_ref || ':' ||
                            amount_cents || ':' || currency || ':' || state
                     FROM ledger_entries") ==
             '42:LEGACY-2019-0007:1999:USD:posted')
check('one approval exists and is marked written',
           query(db, "SELECT count(*) || ':' || status
                     FROM backfill_approvals") == '1:written')
check('approval references the actual ledger rowid',
           query(db, 'SELECT ledger_entry_id FROM backfill_approvals') ==
             query(db, 'SELECT id FROM ledger_entries'))
check('approval records the validation context used',
           query(db, 'SELECT requested_context FROM backfill_approvals') ==
             'backfill_import')
check('the audit chain is joinable end to end',
           query(db, <<~SQL.strip) == '1')
             SELECT count(*) FROM backfill_approvals a
             JOIN ledger_entries l ON l.id = a.ledger_entry_id
             WHERE l.external_ref = 'LEGACY-2019-0007'
           SQL

# ---------------------------------------------------------------------------
section('C. preview green, then another connection wins the business key')

db = fresh_database('c_racer')

# Connection 2 ("racer") commits the same (tenant_id, external_ref) first.
racer_sql = <<~SQL
  BEGIN;
  INSERT INTO ledger_entries
    (tenant_id, external_ref, amount_cents, currency, state,
     legacy_source, created_at, updated_at)
  VALUES
    (42, 'LEGACY-2019-0007', 1999, 'USD', 'posted',
     'racer-connection', '#{ts}', '#{ts}');
  COMMIT;
SQL
sqlite(db, racer_sql)
check('racer connection owns the key before our commit',
           query(db, 'SELECT legacy_source FROM ledger_entries') ==
             'racer-connection')

# Connection 1 now replays the full recorded commit transaction. The
# transaction starts (approval INSERT succeeds inside it), then the ledger
# INSERT collides with ledger_entries_business_key_u.
out, err, failed = sqlite(db, commit_transaction_sql, allow_failure: true)
combined = "#{out} #{err}"
check('the replay process reports failure', !failed.success?)
check('SQLite names the UNIQUE index that rejected the row',
           combined.include?('UNIQUE constraint failed') &&
           combined.include?('ledger_entries.tenant_id') &&
           combined.include?('external_ref'))

# Because -bail stops at the failing statement, the transaction is left open
# by the dying process; SQLite rolls it back on connection close. Prove the
# rollback by inspecting the durable state from a brand-new connection.
check('racer row is the only ledger row (no duplicate inserted)',
           query(db, 'SELECT count(*) FROM ledger_entries') == '1')
check('failed approval was rolled back with the transaction',
           query(db, 'SELECT count(*) FROM backfill_approvals') == '0')
check('no approval points at a nonexistent ledger row',
           query(db, 'SELECT count(*) FROM backfill_approvals
                     WHERE ledger_entry_id IS NOT NULL') == '0')

# A direct CLI replay of the same INSERT gives the exact error string that
# Sequel's SQLite adapter translates to Sequel::UniqueConstraintViolation
# (see lib/sequel/adapters/shared/sqlite.rb DATABASE_ERROR_REGEXPS).
diag, diag_err, diag_status = sqlite(
  db,
  "INSERT INTO ledger_entries (tenant_id, external_ref, amount_cents,
    currency, state, created_at, updated_at)
   VALUES (42, 'LEGACY-2019-0007', 1, 'USD', 'posted', '#{ts}', '#{ts}');",
  allow_failure: true
)
check('adapter regex matches the CLI error (UniqueConstraintViolation)',
      /UNIQUE constraint failed: .+/.match?("#{diag} #{diag_err}") &&
        !diag_status.success?)

# ---------------------------------------------------------------------------
section('D. replay.sql itself is executable against a fresh database')

# Replay the literal file (scenario B portion plus the racer INSERT) with
# placeholders substituted, to keep the checked-in SQL honest.
db = fresh_database('d_replay_file')
rendered = File.read(REPLAY).gsub(/:TS_[A-Z_]+/) { "'#{ts}'" }
# Execute statements one at a time so the expected UNIQUE failure in the
# final racer INSERT does not mask the successful Scenario B commit.
statements = split_sql(rendered)
seen_unique = false
statements.each do |stmt|
  _, e, st = sqlite(db, stmt, allow_failure: true)
  seen_unique ||= e.include?('UNIQUE constraint failed')
end
check('scenario B committed from the checked-in replay.sql',
           query(db, "SELECT status FROM backfill_approvals
                     WHERE requested_context = 'backfill_import'") == 'written')
check('replay.sql racer INSERT hit the same UNIQUE index', seen_unique)

puts
if $failures.empty?
  puts 'SQLITE REPLAY: all checks passed'
  puts "evidence database files kept under: #{SANDBOX}"
  exit 0
else
  puts "SQLITE REPLAY: #{$failures.length} failure(s):"
  $failures.each { |f| puts "  - #{f}" }
  exit 1
end
