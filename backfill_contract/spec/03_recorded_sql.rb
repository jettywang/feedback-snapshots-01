# frozen_string_literal: true

# Emit the exact SQL statements Sequel generates for each phase, captured
# from Sequel::Mock::Database#sqls. This is the source of truth that
# sql/replay.sql and the sqlite3 runner are hand-synced against. Run via
# run_contract.sh; output lands in evidence/recorded_sql.txt.

$LOAD_PATH.unshift(File.expand_path('../../lib', __dir__))
$LOAD_PATH.unshift(File.expand_path('../lib', __dir__))
require 'sequel'
Sequel::Model.db = Sequel.mock
require 'ledger_entry'
require 'backfill_service'

COLUMNS = %i[id tenant_id external_ref amount_cents currency state
             confirmation_channel operator_id legacy_source created_at updated_at].freeze
ATTRS = { tenant_id: 42, external_ref: 'LEGACY-2019-0007', amount_cents: 1999,
          currency: 'USD', state: 'posted',
          legacy_source: 'migration-batch-3' }.freeze

def fresh_service
  counter = { approval: 100, ledger: 101 }
  db = Sequel.mock(
    autoid: proc { |sql| sql.include?('backfill_approvals') ? counter[:approval] += 1 : counter[:ledger] += 1 },
    numrows: 1,
    fetch: proc { { id: counter[:approval], status: 'written',
                    requested_context: 'backfill_import',
                    ledger_entry_id: counter[:ledger] } }
  )
  LedgerEntry.set_dataset(db[:ledger_entries])
  LedgerEntry.send(:set_columns, COLUMNS)
  LedgerEntry.define_method(:_save_refresh) { @this = nil }
  [db, BackfillService.new(db: db)]
end

def dump(title)
  puts "----- #{title} -----"
  yield
  puts
end

dump('preview (valid legacy payload): expect ZERO statements') do
  _, service = fresh_service
  result = service.preview(ATTRS)
  puts "ok=#{result.ok} sql_count=#{result.sql.length}"
  result.sql.each { |s| puts "  #{s}" }
end

dump('successful commit: full ordered transaction') do
  _, service = fresh_service
  result = service.commit(ATTRS)
  puts "ok=#{result.ok} status=#{result.approval[:status]}"
  result.sql.each_with_index { |s, i| puts "  #{i + 1}. #{s}" }
end

dump('commit rejected by the UNIQUE index (simulated database error)') do
  db, service = fresh_service
  db.autoid = lambda do |sql|
    raise Sequel::UniqueConstraintViolation,
          'SQLite3::ConstraintException: UNIQUE constraint failed: ' \
          'ledger_entries.tenant_id, ledger_entries.external_ref'
  end
  result = service.commit(ATTRS)
  puts "ok=#{result.ok} cause=#{result.cause.class}"
  puts "error=#{result.cause.message}"
  result.sql.each_with_index { |s, i| puts "  #{i + 1}. #{s}" }
end
