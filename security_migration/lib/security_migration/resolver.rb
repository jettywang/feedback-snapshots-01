# frozen_string_literal: true

module SecurityMigration
  # The migration adapter entry point.
  #
  # For every mapped security item it:
  #   1. reads legacy flat keys safely (old services keep working);
  #   2. confirms explicitly written new-subsection keys (presence, not value
  #      coincidence with defaults);
  #   3. detects old/new conflicts and applies the fallback policy
  #      (default: keep the legacy value for mixed-version fleets);
  #   4. attaches source-aware approval state, including rollback lineage.
  class Resolver
    VALID_POLICIES = %i[legacy new raise].freeze

    attr_reader :mappings, :ledger, :conflict_policy

    def initialize(mappings: Registry.mappings, ledger: ApprovalLedger.new, conflict_policy: :legacy)
      @mappings = mappings
      @ledger = ledger
      @conflict_policy = conflict_policy
    end

    def resolve(document)
      decisions = @mappings.map { |mapping| resolve_mapping(mapping, document) }
      Resolution.new(document: document, decisions: decisions, ledger: @ledger)
    end

    def resolve_file(path)
      resolve(Document.load(path))
    end

    private

    def resolve_mapping(mapping, document)
      sources = build_sources(mapping, document)
      new_source = sources.find { |source| source.origin == Origin::NEW_KEY }
      legacy_sources = sources.select { |source| source.origin == Origin::LEGACY_KEY }
      default_source = sources.find { |source| source.origin == Origin::DEFAULT }

      conflicting_legacy = find_conflict(new_source, legacy_sources)

      conflict = nil
      warnings = []

      if conflicting_legacy
        selected, state, action = select_on_conflict(mapping, new_source, conflicting_legacy)

        conflict = Conflict.new(
          canonical_key: mapping.canonical_key,
          new_source: new_source,
          legacy_sources: legacy_sources,
          policy: @conflict_policy,
          selected_source: selected,
          action: action
        )

        if action == :raise
          raise ConflictError, conflict
        end

        warnings << conflict.warning_message
      else
        selected = new_source || legacy_sources.first || default_source
        state = derive_state(new_source, legacy_sources)
      end

      source_approvals = {}
      sources.select(&:explicit?).each do |source|
        source_approvals[source] = @ledger.approval_for(mapping, source)
      end

      approval =
        if selected.explicit?
          @ledger.approval_for(mapping, selected)
        else
          nil
        end

      Decision.new(
        mapping: mapping,
        effective_value: selected.value,
        selected_source: selected,
        sources: sources,
        state: state,
        conflict: conflict,
        approval: approval,
        source_approvals: source_approvals,
        warnings: warnings
      )
    end

    def build_sources(mapping, document)
      sources = []

      if document.present?(mapping.canonical_path)
        sources << Source.new(
          origin: Origin::NEW_KEY,
          key: mapping.canonical_key,
          value: document.dig(mapping.canonical_path),
          file: document.path,
          explicit: true
        )
      end

      mapping.legacy_keys.each do |legacy_key|
        if document.key_present?(legacy_key) || document.present?([legacy_key])
          sources << Source.new(
            origin: Origin::LEGACY_KEY,
            key: legacy_key,
            value: document.dig([legacy_key]),
            file: document.path,
            explicit: true
          )
        end
      end

      sources << Source.new(
        origin: Origin::DEFAULT,
        key: mapping.canonical_key,
        value: dup_default(mapping.default),
        file: nil,
        explicit: false,
        note: "映射默认值：程序此前采用的配置模式，未在配置文件中显式设置，不经历审批"
      )

      sources
    end

    def find_conflict(new_source, legacy_sources)
      return nil unless new_source

      legacy_sources.find { |legacy| !values_equal?(new_source.value, legacy.value) }
    end

    def select_on_conflict(mapping, new_source, conflicting_legacy)
      policy = @conflict_policy

      case policy
      when :legacy
        [conflicting_legacy, :conflict_fallback_legacy, :fallback_to_legacy]
      when :new
        [new_source, :conflict_fallback_new, :prefer_new]
      when :raise
        conflict = Conflict.new(
          canonical_key: mapping.canonical_key,
          new_source: new_source,
          legacy_sources: [conflicting_legacy],
          policy: policy,
          selected_source: new_source,
          action: :raise
        )
        raise ConflictError, conflict
      else
        if policy.respond_to?(:call)
          chosen = policy.call(new_source, conflicting_legacy)
          [chosen, :conflict_policy_custom, :policy_call]
        else
          raise ArgumentError,
                "conflict_policy must be one of #{VALID_POLICIES.inspect} or a callable, got #{policy.inspect}"
        end
      end
    end

    def derive_state(new_source, legacy_sources)
      if new_source && !legacy_sources.empty?
        if values_equal?(new_source.value, legacy_sources.first.value)
          :dual_write_consistent
        else
          :conflict_unexpected
        end
      elsif new_source
        :new_only
      elsif !legacy_sources.empty?
        :legacy_only
      else
        :default_only
      end
    end

    def values_equal?(left, right)
      left == right
    end

    def dup_default(value)
      case value
      when Array then value.dup
      when Hash then value.dup
      else value
      end
    end
  end
end
