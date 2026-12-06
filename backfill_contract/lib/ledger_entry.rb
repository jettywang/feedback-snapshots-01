# frozen_string_literal: true

require 'sequel'

# LedgerEntry is the business row an administrator may backfill from a
# historical feed. It demonstrates the two distinct validation paths that the
# contract relies on:
#
#   * ordinary creation through the public API runs every validation
#     (validation_context +nil+ -> the ":create" set);
#   * an administrative history import runs under validation_context
#     :backfill_import, which deliberately relaxes rules only an interactive
#     user can satisfy (e.g. a confirmation channel), while keeping the
#     structural rules that protect every row.
#
# Nothing in this file touches a real database connection: it works against
# any Sequel::Database, including Sequel.mock, so the context that actually
# reaches #validate can be asserted deterministically in spec/01.
#
# Subclassing Sequel::Model requires Sequel::Model.db to be set first; each
# runner assigns a database (Sequel.mock or a file-backed one) before
# requiring this file, then binds the :ledger_entries dataset.
class LedgerEntry < Sequel::Model
  plugin :validation_contexts
  plugin :validation_helpers
  plugin :timestamps, update_on_create: true

  # Business key. (tenant_id, external_ref) is covered by a UNIQUE index in
  # schema.sql; the symbol is also referenced by the service when it converts
  # a database-level collision into an approval rejection.
  BUSINESS_KEY = %i[tenant_id external_ref].freeze

  # Values allowed for the entry state.
  STATES = %w[pending posted].freeze

  def validate
    super

    # ---- Rules shared by every path --------------------------------------
    validates_presence BUSINESS_KEY
    validates_presence :amount_cents
    validates_integer :amount_cents
    validates_format(/\A[A-Z]{3}\z/, :currency)
    validates_includes STATES, :state, allow_nil: true

    case validation_context
    when :backfill_import
      validate_backfill_import
    else
      validate_ordinary_create
    end
  end

  private

  # Ordinary, interactive creation. These rules are intentionally *absent*
  # from the import path because historical records predate them.
  def validate_ordinary_create
    validates_presence :confirmation_channel
    validates_format(/\A(web|mobile|api):\S+\z/, :confirmation_channel,
                     allow_nil: true)
    validates_presence :operator_id
  end

  # Historical import. The legacy feed has no confirmation channel and may
  # carry a legacy operator tag instead of the modern operator_id. It still
  # has to satisfy the shared rules above, and it must not silently truncate
  # the source reference.
  def validate_backfill_import
    validates_max_length 128, :external_ref
    validates_presence :legacy_source
  end
end
