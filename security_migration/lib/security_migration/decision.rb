# frozen_string_literal: true

module SecurityMigration
  # The resolved outcome for one KeyMapping: the effective value, the chosen
  # source with provenance, every observed candidate, the migration state,
  # any conflict/fallback, and the approval status.
  class Decision
    attr_reader :mapping, :effective_value, :selected_source, :sources,
                :state, :conflict, :approval, :source_approvals, :warnings

    def initialize(mapping:, effective_value:, selected_source:, sources:,
                   state:, conflict:, approval:, source_approvals:, warnings:)
      @mapping = mapping
      @effective_value = effective_value
      @selected_source = selected_source
      @sources = sources
      @state = state
      @conflict = conflict
      @approval = approval
      @source_approvals = source_approvals
      @warnings = warnings
    end

    def canonical_key
      @mapping.canonical_key
    end

    def label
      @mapping.label
    end

    def explicit_sources
      @sources.select(&:explicit?)
    end

    def new_key_source
      @sources.find { |source| source.origin == Origin::NEW_KEY }
    end

    def legacy_key_sources
      @sources.select { |source| source.origin == Origin::LEGACY_KEY }
    end

    def default_source
      @sources.find { |source| source.origin == Origin::DEFAULT }
    end

    # True only when the new subsection key was actually written in the file.
    # Value equality with the default does not count.
    def new_key_present?
      !new_key_source.nil?
    end

    def legacy_key_present?
      !legacy_key_sources.empty?
    end

    def dual_write?
      @state == :dual_write_consistent
    end

    def conflict?
      !@conflict.nil?
    end

    def approved?
      @approval&.approved? || false
    end

    def approval_state
      return ApprovalState::DEFAULT_UNAPPROVED if @selected_source.default?

      @approval ? ApprovalState::APPROVED : ApprovalState::UNAPPROVED
    end

    # Approval link for an observed source. Accepts the {Source} object itself
    # (candidate loop) or a source key string/symbol (looks up the explicit
    # registration carrying that key; default candidates never hold approvals).
    def approval_for(source_or_key)
      if source_or_key.is_a?(Source)
        @source_approvals[source_or_key]
      else
        key = source_or_key.to_s
        explicit_source = @sources.find { |source| source.explicit? && source.key == key }
        explicit_source ? @source_approvals[explicit_source] : nil
      end
    end

    def to_h
      {
        canonical_key: canonical_key,
        label: label,
        state: @state,
        approval_state: approval_state,
        effective_value: @effective_value,
        selected_source: @selected_source&.to_h,
        approval: @approval&.to_h,
        sources: @sources.map(&:to_h),
        source_approvals: @source_approvals.map do |source, link|
          { origin: source.origin, key: source.key, approval: link&.to_h }
        end,
        conflict: @conflict&.to_h,
        warnings: @warnings
      }
    end
  end
end
