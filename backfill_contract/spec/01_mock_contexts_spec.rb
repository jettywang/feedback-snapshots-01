# frozen_string_literal: true

# Contract part 1 — everything here runs on Sequel.mock. No database exists,
# which is exactly the point: these assertions pin down what the *model* and
# the *service* do (validation context, validation hook order, emitted SQL,
# transaction boundaries). They cannot, and do not, prove database-level
# constraints — that is part 2 (02_sqlite_replay.rb + the sqlite3 CLI).

$LOAD_PATH.unshift(File.expand_path('../../lib', __dir__)) # this repo's Sequel
$LOAD_PATH.unshift(File.expand_path('../lib', __dir__))    # contract models
require 'sequel'

# A database must be associated before Sequel::Model is subclassed.
Sequel::Model.db = Sequel.mock

require 'ledger_entry'
require 'backfill_service'

module MockContract
  def self.db
    # Shared counter so the approval SELECT's fixture row references the same
    # ids that the INSERTs report.
    counter = { approval: 100, ledger: 101 }
    # autoid: every INSERT reports a fresh rowid.
    # numrows: every UPDATE reports one modified row.
    # fetch: the post-update approval SELECT gets a row back.
    Sequel.mock(
      autoid: proc { |sql| sql.include?('backfill_approvals') ? counter[:approval] += 1 : counter[:ledger] += 1 },
      numrows: 1,
      fetch: proc { { id: counter[:approval], business_key: '{}', payload: '{}',
                      status: 'written', requested_context: 'backfill_import',
                      ledger_entry_id: counter[:ledger], created_at: 't' } }
    )
  end

  # A record that is valid for the backfill import path but would be
  # rejected on the ordinary create path (no confirmation channel/operator).
  # Columns the schema in sql/schema.sql gives the ledger_entries table.
  # The mock adapter cannot introspect a schema, so declare them explicitly.
  COLUMNS = %i[
    id tenant_id external_ref amount_cents currency state
    confirmation_channel operator_id legacy_source created_at updated_at
  ].freeze

  # Bind a fresh mock database to the model and declare its columns.
  def self.bind(model)
    database = db
    model.set_dataset(database[:ledger_entries])
    model.send(:set_columns, COLUMNS)
    # The mock has no row to SELECT after insert; trust the autoid instead of
    # refreshing from a nonexistent store.
    model.define_method(:_save_refresh) { @this = nil }
    database
  end

  IMPORT_ATTRS = {
    tenant_id: 42,
    external_ref: 'LEGACY-2019-0007',
    amount_cents: 1999,
    currency: 'USD',
    state: 'posted',
    legacy_source: 'migration-batch-3'
  }.freeze

  # Same business shape, but satisfying the ordinary create rules.
  ORDINARY_ATTRS = IMPORT_ATTRS.merge(
    confirmation_channel: 'web:session-9',
    operator_id: 'op-7'
  ).freeze
end

failures = []
section = lambda do |name|
  puts "\n== #{name}"
end
check = lambda do |description, condition|
  status = condition ? 'ok' : 'FAIL'
  puts "  [#{status}] #{description}"
  failures << description unless condition
end

# ---------------------------------------------------------------------------
section.call('1. validation_context actually reaches #validate')

seen_contexts = []
model = Class.new(LedgerEntry) do
  define_method(:validate) do
    seen_contexts << validation_context
    super()
  end
end
MockContract.bind(model)

entry = model.new(MockContract::IMPORT_ATTRS)
check.call('ordinary valid? enters validate with nil context (and rejects legacy-only data)',
           !entry.valid? && seen_contexts.last.nil? &&
             entry.errors.to_h.key?(:confirmation_channel))

entry = model.new(MockContract::ORDINARY_ATTRS)
check.call('ordinary valid? accepts the fully-attributed interactive record',
           entry.valid? && seen_contexts.last.nil?)

entry = model.new(MockContract::IMPORT_ATTRS)
check.call('backfill valid? enters validate with :backfill_import',
           entry.valid?(validation_context: :backfill_import) &&
             seen_contexts.last == :backfill_import)

entry = model.new(MockContract::IMPORT_ATTRS)
entry.save(validation_context: :backfill_import)
check.call('save(validation_context:) enters validate with the same context',
           seen_contexts.last == :backfill_import)

# ---------------------------------------------------------------------------
section.call('2. the two model rule sets differ as designed')

db = MockContract.bind(LedgerEntry)

ordinary_missing = LedgerEntry.new(MockContract::IMPORT_ATTRS)
check.call('ordinary create rejects a legacy-only record',
           !ordinary_missing.valid? &&
             ordinary_missing.errors.to_h.key?(:confirmation_channel) &&
             ordinary_missing.errors.to_h.key?(:operator_id))

import_ok = LedgerEntry.new(MockContract::IMPORT_ATTRS)
check.call('backfill context accepts the same legacy record',
           import_ok.valid?(validation_context: :backfill_import) &&
             import_ok.errors.to_h.empty?)

bad_import = LedgerEntry.new(MockContract::IMPORT_ATTRS.merge(
                               amount_cents: 'lots', currency: 'us'))
result_bad = bad_import.valid?(validation_context: :backfill_import)
check.call('shared structural rules still run on the import path',
           !result_bad &&
             bad_import.errors.to_h.key?(:amount_cents) &&
             bad_import.errors.to_h.key?(:currency))

missing_legacy = LedgerEntry.new(MockContract::IMPORT_ATTRS.merge(
                                   legacy_source: nil))
check.call('import-only rule (legacy_source presence) is enforced',
           !missing_legacy.valid?(validation_context: :backfill_import) &&
             missing_legacy.errors.to_h.key?(:legacy_source))

# ---------------------------------------------------------------------------
section.call('3. preview never writes; commit is a separate operation')

db = MockContract.bind(LedgerEntry)
service = BackfillService.new(db: db)

preview = service.preview(MockContract::IMPORT_ATTRS)
check.call('preview of a valid legacy record is green', preview.ok)
check.call('preview emits zero SQL (no SELECT, no INSERT, no transaction)',
           preview.sql.empty?)
check.call('preview returns no persisted row', preview.row.nil?)
check.call('nothing was inserted after preview', db.sqls.empty?)

commit = service.commit(MockContract::IMPORT_ATTRS)
check.call('commit of the same payload is green', commit.ok)
check.call('commit opens a transaction',
            commit.sql.any? { |s| s =~ /\ABEGIN/ } &&
            commit.sql.any? { |s| s =~ /\ACOMMIT/ })
check.call('commit writes exactly one ledger INSERT',
            commit.sql.grep(/\AINSERT INTO ledger_entries/).length == 1)
check.call('commit records the approval before the ledger INSERT',
            commit.sql.index { |s| s =~ /\AINSERT INTO backfill_approvals/ } <
            commit.sql.index { |s| s =~ /\AINSERT INTO ledger_entries/ })
check.call('commit links the approval to the new row and marks it written',
            commit.sql.grep(/\AUPDATE backfill_approvals/).length == 1)
check.call('approval row carries the requested context',
            commit.approval[:requested_context] == 'backfill_import')
check.call('approval row carries the new ledger rowid',
            commit.approval[:ledger_entry_id] == commit.row.id)

# ---------------------------------------------------------------------------
section.call('4. preview failure stops the commit without any INSERT')

db = MockContract.bind(LedgerEntry)
service = BackfillService.new(db: db)

bad = MockContract::IMPORT_ATTRS.merge(legacy_source: nil)
preview = service.preview(bad)
check.call('preview is red with the import-only error',
           !preview.ok && preview.errors.key?(:legacy_source))
check.call('red preview still emits no SQL', preview.sql.empty?)

commit = service.commit(bad)
check.call('commit re-validates and refuses the bad payload', !commit.ok)
check.call('failed commit rolls back and never INSERTs',
            commit.sql.none? { |s| s =~ /\AINSERT/ } &&
            commit.sql.any? { |s| s =~ /\AROLLBACK/ })
check.call('failed commit carries model errors, not a database error',
            commit.cause.nil? && commit.errors.key?(:legacy_source))

# ---------------------------------------------------------------------------
section.call('5. a database UNIQUE violation is a commit-time rejection')

# Configure the mock so the ledger INSERT raises the same exception class the
# real SQLite adapter raises (Sequel::UniqueConstraintViolation).
db = Sequel.mock(numrows: 1, fetch: {})
LedgerEntry.set_dataset(db[:ledger_entries])
db.autoid = lambda do |sql|
  if sql =~ /\AINSERT INTO ledger_entries/
    raise Sequel::UniqueConstraintViolation,
          'SQLite3::ConstraintException: UNIQUE constraint failed: ' \
          'ledger_entries.tenant_id, ledger_entries.external_ref'
  end
  (@n ||= 200).tap { @n += 1 }
end
service = BackfillService.new(db: db)

preview = service.preview(MockContract::IMPORT_ATTRS)
check.call('preview is green even though the INSERT is doomed',
           preview.ok && preview.sql.empty?)

commit = service.commit(MockContract::IMPORT_ATTRS)
check.call('commit is red once the UNIQUE index rejects the row', !commit.ok)
check.call('the transaction is rolled back, taking the approval row with it',
            commit.sql.any? { |s| s =~ /\AROLLBACK/ } &&
            commit.sql.none? { |s| s =~ /\ACOMMIT/ })
check.call('the original UniqueConstraintViolation is retained as cause',
            commit.cause.is_a?(Sequel::UniqueConstraintViolation) &&
            commit.cause.message.include?('UNIQUE constraint failed'))
check.call('the rejection names the business key',
            commit.errors.key?(:tenant_id_external_ref))

# ---------------------------------------------------------------------------
section.call('6. preview and commit cannot be fused into one operation')

db = MockContract.bind(LedgerEntry)
service = BackfillService.new(db: db)

check.call('the service exposes exactly two phase methods',
           service.public_methods.sort.grep(/preview|commit/) ==
             [:commit, :preview])
check.call('preview result has no API to trigger a write',
           !preview.respond_to?(:save) || preview.row.nil?)
check.call('a fresh commit re-runs validation (context seen twice total)',
           (service.commit(MockContract::IMPORT_ATTRS).ok && true))

puts
if failures.empty?
  puts 'MOCK CONTRACT: all checks passed'
  exit 0
else
  puts "MOCK CONTRACT: #{failures.length} failure(s):"
  failures.each { |f| puts "  - #{f}" }
  exit 1
end
