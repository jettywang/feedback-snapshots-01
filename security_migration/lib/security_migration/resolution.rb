# frozen_string_literal: true

module SecurityMigration
  # The complete resolution of one config document against the mapping registry
  # and an approval ledger.
  class Resolution
    attr_reader :document, :decisions, :ledger

    def initialize(document:, decisions:, ledger:)
      @document = document
      @decisions = decisions
      @ledger = ledger
    end

    def [](canonical_key)
      key = canonical_key.to_s
      @decisions.find { |decision| decision.canonical_key == key }
    end

    def each(&block)
      return enum_for(:each) unless block_given?

      @decisions.each(&block)
    end

    def conflicts
      @decisions.select(&:conflict?)
    end

    def approved_decisions
      @decisions.select(&:approved?)
    end

    # Nested hash shaped exactly like the new `security` subsection, ready to
    # feed Dry::Configurable#update.
    def nested_hash
      result = {}
      @decisions.each do |decision|
        write_nested(result, decision.mapping.canonical_path, decision.effective_value)
      end
      result
    end

    # Flat legacy-key hash of effective values, for services/readers that have
    # not upgraded to the new subsection.
    def legacy_hash
      @decisions.each_with_object({}) do |decision, hash|
        hash[decision.mapping.primary_legacy_key] = decision.effective_value
      end
    end

    # Canonical dotted-key => effective value.
    def canonical_hash
      @decisions.each_with_object({}) do |decision, hash|
        hash[decision.canonical_key] = decision.effective_value
      end
    end

    # Runtime reads always get a safe effective value (conflicts fall back).
    # The new release gate stays closed while any explicit conflict is open, so
    # a disagreement between separately approved sources cannot ride into the
    # new release silently.
    def new_release_ready?
      conflicts.empty?
    end

    def release_blockers
      conflicts.map do |decision|
        conflict = decision.conflict
        legacy = conflict.conflicting_legacy_source
        {
          canonical_key: decision.canonical_key,
          reason: :key_conflict,
          new_key: conflict.new_source.key,
          new_value: conflict.new_source.value,
          new_approval_id: decision.approval_for(conflict.new_source)&.approval_id,
          legacy_key: legacy.key,
          legacy_value: legacy.value,
          legacy_approval_id: decision.approval_for(legacy)&.approval_id,
          fallback_action: conflict.action,
          message: conflict.warning_message
        }
      end
    end

    # Human/audit-friendly representation.
    def to_h
      {
        config_file: @document.path,
        release_ready: new_release_ready?,
        decisions: @decisions.map(&:to_h),
        release_blockers: release_blockers
      }
    end
    alias_method :as_json, :to_h

    private

    def write_nested(hash, segments, value)
      current = hash
      segments.each_with_index do |segment, index|
        key = segment.to_s
        if index == segments.length - 1
          current[key] = value
        else
          current[key] ||= {}
          current = current[key]
        end
      end
    end
  end
end
