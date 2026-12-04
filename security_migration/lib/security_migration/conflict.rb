# frozen_string_literal: true

module SecurityMigration
  # A detected disagreement between explicitly written old and new keys.
  class Conflict
    attr_reader :canonical_key, :new_source, :legacy_sources, :policy,
                :selected_source, :action, :reason

    def initialize(canonical_key:, new_source:, legacy_sources:, policy:,
                   selected_source:, action:, reason: :value_mismatch)
      @canonical_key = canonical_key
      @new_source = new_source
      @legacy_sources = legacy_sources.dup
      @policy = policy
      @selected_source = selected_source
      @action = action
      @reason = reason
    end

    def candidates
      [@new_source, *@legacy_sources].compact
    end

    def conflicting_legacy_source
      @legacy_sources.find { |source| source.value != @new_source.value } || @legacy_sources.first
    end

    def fallback?
      @action == :fallback_to_legacy
    end

    def warning_message
      legacy = conflicting_legacy_source
      "键冲突 #{@canonical_key}: 新键 #{@new_source.key}=#{@new_source.value.inspect} " \
        "与旧键 #{legacy.key}=#{legacy.value.inspect} 不一致；" \
        "按策略 #{@policy.inspect} 回退采用 #{@selected_source.key} 的值。"
    end

    def to_h
      {
        canonical_key: @canonical_key,
        reason: @reason,
        policy: @policy,
        action: @action,
        selected_key: @selected_source&.key,
        selected_origin: @selected_source&.origin,
        new_source: @new_source&.to_h,
        legacy_sources: @legacy_sources.map(&:to_h),
        warning: warning_message
      }
    end
  end

  # Raised when conflict_policy is :raise and old/new explicit values disagree.
  class ConflictError < StandardError
    attr_reader :conflict

    def initialize(conflict)
      @conflict = conflict
      super(conflict.warning_message)
    end
  end
end
