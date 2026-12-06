# frozen_string_literal: true

require_relative 'ledger_entry'

# BackfillService implements the two-phase "backfill approval" contract.
#
# The two public entry points are deliberately separate methods and *never*
# share a transaction or a write:
#
#   #preview(attrs)  -> runs model validations under the :backfill_import
#                        context and returns a verdict. It performs no INSERT
#                        and opens no write transaction, so a green preview
#                        cannot, by itself, prove anything about the database
#                        UNIQUE constraint on (tenant_id, external_ref).
#
#   #commit(attrs)   -> re-validates the exact same payload inside a
#                        transaction, writes the immutable approval row and the
#                        ledger row together, and converts a database unique
#                        violation into a rejected approval (the original
#                        Sequel::UniqueConstraintViolation is retained on the
#                        result as #cause for evidence).
#
# Every phase returns a Result carrying the exact SQL strings Sequel emitted,
# which is what sql/replay.sql is generated from.
class BackfillService
  # The validation_context handed to the model for historical imports.
  CONTEXT = :backfill_import

  # Verdict of a single phase. +row+ is the persisted model (commit only),
  # +approval+ the approval row, +sql+ the recorded statements and +cause+
  # the rescued database exception.
  Result = Struct.new(:phase, :ok, :errors, :row, :approval, :sql, :cause,
                      keyword_init: true) do
    def initialize(phase:, ok:, errors: nil, row: nil, approval: nil,
                   sql: [], cause: nil)
      super
    end
  end

  def initialize(db:, model: LedgerEntry)
    @db = db
    @model = model
  end

  # PHASE 1 — preview. Build the model and ask it to validate under the
  # backfill context. No save, no transaction, no INSERT: the recorded SQL
  # proves it (on this model, validation runs zero statements because
  # business-key uniqueness is delegated to the database UNIQUE index).
  def preview(attrs)
    with_sql_capture do |sql|
      entry = @model.new(attrs)
      valid = entry.valid?(validation_context: CONTEXT)
      Result.new(phase: :preview, ok: valid,
                 errors: entry.errors.to_h.dup).tap { |r| r.sql = sql }
    end
  end

  # PHASE 2 — commit. Accepts a raw attribute Hash (in production this would
  # be the payload frozen on the approval row). Re-validation is mandatory:
  # a preview verdict is never trusted as a permit to write.
  def commit(attrs)
    with_sql_capture do |sql|
      entry = @model.new(attrs)

      begin
        @db.transaction do
          unless entry.valid?(validation_context: CONTEXT)
            raise RollbackPreview, entry.errors.to_h.dup
          end

          approval_id = @db[:backfill_approvals].insert(
            business_key: business_key_json(entry),
            payload: payload_json(attrs),
            status: 'approved',
            requested_context: CONTEXT.to_s,
            created_at: Time.now.utc.strftime('%Y-%m-%d %H:%M:%S')
          )

          # validate: false — the explicit #valid? above in this same
          # transaction is the validation gate; skipping the model's internal
          # re-run keeps one authoritative validation call per commit.
          entry.save(validation_context: CONTEXT, validate: false)

          @db[:backfill_approvals].where(id: approval_id).update(
            ledger_entry_id: entry.id,
            status: 'written'
          )

          approval = @db[:backfill_approvals].where(id: approval_id).first
          Result.new(phase: :commit, ok: true, row: entry,
                     approval: approval).tap { |r| r.sql = sql }
        end
      rescue RollbackPreview => e
        Result.new(phase: :commit, ok: false, errors: e.errors).tap { |r| r.sql = sql }
      rescue Sequel::UniqueConstraintViolation => e
        # Another connection won the business key between the successful
        # preview and this INSERT. The transaction rolls the approval row
        # back as well; the original exception is retained for evidence.
        Result.new(phase: :commit, ok: false,
                   errors: { LedgerEntry::BUSINESS_KEY.join('_').to_sym =>
                               'already committed by another connection' },
                   cause: e).tap { |r| r.sql = sql }
      end
    end
  end

  private

  # Internal control-flow exception: validation failed inside the
  # transaction, so roll it back without confusing it with a constraint error.
  class RollbackPreview < RuntimeError
    attr_reader :errors

    def initialize(errors)
      @errors = errors
      super('backfill validation failed')
    end
  end

  def business_key_json(entry)
    payload_json(LedgerEntry::BUSINESS_KEY.to_h { |k| [k, entry.public_send(k)] })
  end

  if defined?(::JSON)
    def payload_json(hash)
      JSON.generate(hash)
    end
  else
    # Avoid a hard dependency on json for the mock-only test run.
    def payload_json(hash)
      hash.inspect
    end
  end

  # Yields a shared array that will contain every SQL statement emitted
  # during the block. Sequel::Mock::Database records statements in #sqls;
  # real adapters expose a logger API instead, so both shapes are supported.
  def with_sql_capture
    captured = []
    if @db.respond_to?(:sqls)
      @db.sqls # drain anything stale
      result = yield(captured)
      captured.concat(@db.sqls)
      result
    else
      logger = capturing_logger(captured)
      @db.loggers << logger
      begin
        yield(captured)
      ensure
        @db.loggers.delete(logger)
      end
    end
  end

  def capturing_logger(captured)
    Object.new.tap do |logger|
      logger.define_singleton_method(:info) { |msg| captured << msg.to_s }
      logger.define_singleton_method(:warn) { |msg| captured << msg.to_s }
      logger.define_singleton_method(:method_missing) { |*, **| }
      logger.define_singleton_method(:respond_to_missing?) { |*, **| true }
    end
  end
end
