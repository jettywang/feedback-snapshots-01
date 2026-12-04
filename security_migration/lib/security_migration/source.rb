# frozen_string_literal: true

module SecurityMigration
  # Where a candidate value came from during migration resolution.
  module Origin
    # Explicitly written under the new nested subsection, e.g.
    # `security.tls.min_version`.
    NEW_KEY = :new_key

    # Explicitly written under the legacy flat key, e.g. `tls_min_version`.
    LEGACY_KEY = :legacy_key

    # Filled from the mapping default. The default preserves the configuration
    # mode the normal program used before the hierarchy move; it was never
    # explicitly set in the file and never went through approval.
    DEFAULT = :default
  end

  # Approval status of a resolved decision.
  module ApprovalState
    # An explicitly set value matched a grant bound to this setting/source.
    APPROVED = :approved

    # An explicitly set value has no matching grant in the approval ledger.
    UNAPPROVED = :unapproved

    # The effective value comes from a default. Defaults have their own state
    # and are never treated as approved registrations.
    DEFAULT_UNAPPROVED = :default_unapproved
  end

  # One observed value candidate plus its provenance.
  #
  # `explicit` is the crux of the migration semantics: a candidate produced from
  # a mapping default is `explicit == false` even when its value compares equal
  # to an explicitly written key.
  class Source
    attr_reader :origin, :key, :value, :file, :explicit, :note

    def initialize(origin:, key:, value:, file: nil, explicit: true, note: nil)
      @origin = origin
      @key = key.to_s
      @value = value
      @file = file
      @explicit = explicit
      @note = note
    end

    def explicit?
      @explicit
    end

    def default?
      @origin == Origin::DEFAULT
    end

    def fingerprint
      Fingerprint.of(@value)
    end

    def origin_label
      case @origin
      when Origin::NEW_KEY then "新子节键"
      when Origin::LEGACY_KEY then "旧键"
      when Origin::DEFAULT then "默认值"
      else @origin.to_s
      end
    end

    def to_h
      hash = {
        origin: @origin,
        origin_label: origin_label,
        key: @key,
        value: @value,
        file: @file,
        explicit: @explicit
      }
      hash[:note] = @note if @note
      hash
    end
  end
end
