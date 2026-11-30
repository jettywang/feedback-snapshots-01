# frozen_string_literal: true

module Lograge
  # Locks protected log fields (for example the audit actor identifier carried
  # by a Rails notification) to an explicitly approved source.
  #
  # Values for a protected field coming from `custom_options`, `custom_payload`
  # or `before_format` are never allowed to become the protected identity. They
  # are moved to a `custom_` prefixed key so the custom data remains available
  # in a position that cannot be mistaken for the identity.
  #
  # The policy runs after `before_format` and before the formatter, so every
  # approved and rejected value is decided on the data that would actually be
  # logged. When the formatter flattens nested data it also renames nested
  # leaves whose flattened name would collide with a protected field, which
  # keeps Formatters::KeyValueDeep from synthesizing an identity out of
  # unrelated nested keys.
  class FieldPolicy
    APPROVED_SOURCES = %i[built_in payload custom_options custom_payload].freeze
    DEFAULT_SOURCE = :payload

    Field = Struct.new(:name, :key, :source)
    Result = Struct.new(:data, :diagnostics)

    # The public shape of a controlled diagnostic. Diagnostics are never written
    # to the shared log line; see Lograge.field_diagnostics.
    class Diagnostic
      attr_reader :field, :approved_source, :value, :decision, :candidates

      def initialize(field:, approved_source:, value:, decision:, candidates:)
        @field = field
        @approved_source = approved_source
        @value = value
        @decision = decision
        @candidates = candidates
      end

      def to_h
        {
          field: field,
          approved_source: approved_source,
          value: value,
          decision: decision,
          candidates: candidates.map(&:dup)
        }
      end
    end

    def initialize(config)
      @fields = normalize_config(config)
      @names = @fields.map(&:name).freeze
    end

    def empty?
      @fields.empty?
    end

    # Returns a Result whose +data+ is safe to hand to a formatter and whose
    # +diagnostics+ explain which candidate source supplied each protected
    # value and what happened to the others.
    #
    # +flatten+ tells the policy that the configured formatter flattens nested
    # data into underscore-separated keys, so nested values that would flatten
    # onto a protected name must be renamed before the formatter runs.
    def enforce(data, payload:, sources: {}, flatten: false)
      return Result.new(data, []) if empty? || !data.is_a?(Hash)

      containers = build_containers(payload, sources)
      diagnostics = []
      data = relocate_flattening_collisions(data, diagnostics) if flatten
      enforce_fields(data, containers, diagnostics)

      Result.new(data, diagnostics)
    end

    private

    def normalize_config(config)
      case config
      when nil
        []
      when Hash
        config.map { |key, source| Field.new(key.to_s, key, normalize_source(source)) }
      else
        Array(config).map { |key| Field.new(key.to_s, key, DEFAULT_SOURCE) }
      end
    end

    def normalize_source(source)
      source = source.to_sym if source.respond_to?(:to_sym)
      APPROVED_SOURCES.include?(source) ? source : DEFAULT_SOURCE
    end

    def build_containers(payload, sources)
      containers = { payload: payload }
      sources.each { |source, container| containers[source.to_sym] = container }
      containers
    end

    def enforce_fields(data, containers, diagnostics)
      @fields.each do |field|
        existing_key = find_key(data, field.name)
        existing_value = existing_key && data[existing_key]
        approved_source, approved_value = approved_value(field, containers)
        approved = !approved_source.nil?
        candidates = approved_candidates(field, containers, approved_value)
        relocate_custom_values(data, field, candidates, existing_value)

        if approved
          key = existing_key || field.key
          remove_counterpart(data, key)
          data[key] = approved_value
        elsif existing_key
          data.delete(existing_key)
        end

        if before_format_candidate?(existing_value, approved_value, candidates)
          candidates << rejected_candidate(:before_format, existing_value, data, field)
        end

        diagnostics << Diagnostic.new(
          field: field.name,
          approved_source: approved_source,
          value: approved ? approved_value : nil,
          decision: approved ? :approved : :missing_approved_source,
          candidates: candidates
        )
      end
    end

    # Custom values for a protected name always stay available under a
    # `custom_` key. The value that won the custom merge keeps the plain
    # `custom_<field>` name; other distinct candidates are suffixed.
    def relocate_custom_values(data, field, candidates, existing_value)
      custom_sources = %i[custom_payload custom_options]
      custom = candidates.select { |candidate| custom_sources.include?(candidate[:source]) }
      # custom_payload wins over custom_options, matching the merge order used
      # by the log subscriber, so it keeps the plain custom_ key.
      order = { custom_payload: 0, custom_options: 1 }
      ordered = custom.sort_by { |candidate| [order[candidate[:source]], candidate[:value] == existing_value ? 0 : 1] }
      seen = []

      ordered.each do |candidate|
        next if candidate[:approved] || candidate[:value].nil? || seen.include?(candidate[:value])

        seen << candidate[:value]
        candidate[:relocated_to] = relocate_public_value(data, field, candidate[:value])
      end
    end

    def before_format_candidate?(existing_value, approved_value, candidates)
      return false if existing_value.nil? || existing_value == approved_value

      candidates.none? { |candidate| candidate[:value] == existing_value }
    end

    # Returns [source, value] for the first container that can supply the
    # field. `:payload` and `:built_in` describe the same trusted Rails data, so
    # either may satisfy the other.
    def approved_value(field, containers)
      candidate_sources(field.source).each do |source|
        container = containers[source]
        next unless container.is_a?(Hash)

        key = find_key(container, field.name)
        return [source, container[key]] if key
      end

      [nil, nil]
    end

    def candidate_sources(approved_source)
      if %i[payload built_in].include?(approved_source)
        [approved_source, (approved_source == :payload ? :built_in : :payload)]
      else
        [approved_source]
      end
    end

    def approved_candidates(field, containers, approved_value)
      containers.each_with_object([]) do |(source, container), candidates|
        next unless container.is_a?(Hash)

        key = find_key(container, field.name)
        next unless key

        value = container[key]
        candidates << {
          source: source,
          value: value,
          approved: value == approved_value && !approved_value.nil?,
          relocated_to: nil
        }
      end
    end

    def rejected_candidate(source, value, data, field)
      candidate = {
        source: source,
        value: value,
        approved: false,
        relocated_to: nil
      }
      candidate[:relocated_to] = relocate_public_value(data, field, value) unless value.nil?
      candidate
    end

    # Moves an unapproved value that occupied the protected key to a
    # `custom_` prefixed key. This keeps existing custom fields usable without
    # letting them decide the protected identity.
    # Never clobbers an existing `custom_<field>` key; the next suffix is used
    # instead so a legitimate custom field keeps its value and position.
    def relocate_public_value(data, field, value)
      return nil if value.nil?

      target = available_custom_key(data, field)
      data[target] = value
      target
    end

    def available_custom_key(data, field)
      index = 0

      loop do
        suffix = index.zero? ? '' : "_#{index + 1}"
        candidate_name = "custom_#{field.name}#{suffix}"
        unless key_present?(data, candidate_name) || protected_name?(candidate_name)
          return field.key.is_a?(Symbol) ? candidate_name.to_sym : candidate_name
        end

        index += 1
      end
    end

    # Relocates nested leaves whose flattened name would collide with a
    # protected field. This runs before the formatter, so KeyValueDeep cannot
    # synthesize a protected identity from an unrelated nested key. Only the
    # colliding leaf is renamed, so neighbouring custom fields keep their
    # legitimate positions.
    def relocate_flattening_collisions(data, diagnostics)
      data.each_with_object({}) do |(key, value), result|
        sanitized = value
        if nested?(value)
          sanitized, collisions = sanitize_nested(value, key.to_s)
          collisions.each do |collision|
            diagnostics << Diagnostic.new(
              field: collision[:flattened],
              approved_source: nil,
              value: collision[:value],
              decision: :relocated_flattening_collision,
              candidates: [{
                source: :nested_flattening,
                value: collision[:value],
                approved: false,
                relocated_to: collision[:relocated_to]
              }]
            )
          end
        end

        target = key
        if sanitized.nil?
          # A colliding scalar inside an array cannot be renamed in place, so
          # move the whole subtree under a safe top-level key instead.
          target = available_relocation_key(data, result, key)
          diagnostics << Diagnostic.new(
            field: key.to_s,
            approved_source: nil,
            value: value,
            decision: :relocated_flattening_collision,
            candidates: [{
              source: :nested_flattening,
              value: value,
              approved: false,
              relocated_to: target
            }]
          )
          sanitized = value
        end

        result[target] = sanitized
      end
    end

    # Returns [sanitized_value, collisions]. A nil sanitized value means the
    # whole subtree had to be moved because a colliding scalar could not be
    # renamed in place (for example inside an array).
    def sanitize_nested(value, prefix)
      if value.instance_of?(Hash)
        sanitize_hash(value, prefix)
      elsif value.instance_of?(Array)
        sanitize_array(value, prefix)
      else
        [value, []]
      end
    end

    def sanitize_hash(hash, prefix)
      collisions = []
      result = {}

      hash.each do |key, element|
        name = "#{prefix}_#{key}"

        if nested?(element)
          sanitized, nested_collisions = sanitize_nested(element, name)
          return [nil, collisions] if sanitized.nil?

          collisions.concat(nested_collisions)
          result[key] = sanitized
        elsif protected_name?(name)
          new_key = available_nested_key(hash, result, prefix, key)
          return [nil, collisions] if new_key.nil?

          result[new_key] = element
          collisions << {
            flattened: name,
            value: element,
            relocated_to: "#{prefix}.#{new_key}"
          }
        else
          result[key] = element
        end
      end

      [result, collisions]
    end

    def sanitize_array(array, prefix)
      collisions = []
      result = []

      array.each_with_index do |element, index|
        name = "#{prefix}_#{index}"

        if nested?(element)
          sanitized, nested_collisions = sanitize_nested(element, name)
          return [nil, collisions] if sanitized.nil?

          collisions.concat(nested_collisions)
          result << sanitized
        elsif protected_name?(name)
          return [nil, collisions]
        else
          result << element
        end
      end

      [result, collisions]
    end

    def available_nested_key(original_hash, result, prefix, key)
      index = 0

      loop do
        suffix = index.zero? ? '' : "_#{index + 1}"
        candidate_name = "custom_#{key}#{suffix}"
        candidate = key.is_a?(Symbol) ? candidate_name.to_sym : candidate_name
        flattened = "#{prefix}_#{candidate_name}"

        unless key_present?(original_hash, candidate) || key_present?(result, candidate) ||
               protected_name?(flattened)
          return candidate
        end

        index += 1
      end
    end

    def available_relocation_key(data, result, key)
      base = key.to_s
      index = 0

      loop do
        candidate_name = index.zero? ? "custom_#{base}" : "custom#{index + 1}_#{base}"
        candidate = key.is_a?(Symbol) ? candidate_name.to_sym : candidate_name

        unless key_present?(data, candidate) || key_present?(result, candidate) ||
               flatten_collision_for_key?(candidate, data[key])
          return candidate
        end

        index += 1
      end
    end

    def flatten_collision_for_key?(candidate, value)
      return false unless nested?(value)

      sanitized, = sanitize_nested(value, candidate.to_s)
      sanitized.nil?
    end

    def nested?(value)
      [Hash, Array].include?(value.class)
    end

    def protected_name?(name)
      @names.include?(name.to_s)
    end

    def find_key(hash, name)
      return name.to_sym if hash.key?(name.to_sym)
      return name.to_s if hash.key?(name.to_s)

      nil
    end

    def remove_counterpart(hash, key)
      counterpart = key.is_a?(Symbol) ? key.to_s : key.to_sym
      hash.delete(counterpart) if counterpart != key
    end

    def key_present?(hash, key)
      hash.key?(key) || hash.key?(key.is_a?(Symbol) ? key.to_s : key.to_sym)
    end
  end
end
