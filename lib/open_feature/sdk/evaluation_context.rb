# frozen_string_literal: true

module OpenFeature
  module SDK
    class EvaluationContext
      TARGETING_KEY = "targeting_key"
      EMPTY_SOURCES = {}.freeze

      # +field_sources+ maps a field name to the layer that declared it
      # (see EvaluationContextPolicy::LAYERS). A context built directly has no
      # sources; the SDK labels fields as it applies the field policy.
      attr_reader :fields, :field_sources

      def initialize(**fields)
        @fields = fields.transform_keys(&:to_s)
        @field_sources = EMPTY_SOURCES
      end

      # Builds a context whose fields carry declaring-layer provenance.
      def self.with_field_sources(fields, field_sources)
        allocate.tap { |context| context.send(:initialize_fields, fields, field_sources) }
      end

      def targeting_key
        fields[TARGETING_KEY]
      end

      def field(key)
        fields[key]
      end

      # The layer that declared the given field, or nil when it is unknown
      # (for example a context built directly without the SDK's field policy).
      def declared_by(key)
        field_sources[key.to_s]
      end
      alias source_of declared_by

      def merge(overriding_context)
        overriding_fields = overriding_context.fields
        merged_fields = fields.merge(overriding_fields).except(TARGETING_KEY)
        # Keep the existing behavior for the targeting key: it is always the
        # first field and present, an explicitly declared (even nil) value in
        # the overriding context wins, and this context's value is the fallback.
        merged_fields = {
          TARGETING_KEY => overriding_fields.key?(TARGETING_KEY) ? overriding_fields[TARGETING_KEY] : targeting_key
        }.merge(merged_fields)

        # Fast path: contexts built directly have no provenance, and the result
        # must stay an ordinary context (exactly as before this convention).
        return EvaluationContext.new(**merged_fields) if field_sources.empty? && overriding_context.field_sources.empty?

        sources = {}
        merged_fields.each_key do |name|
          # An explicit declaration carries its own provenance. If the
          # overriding context declares a field without a source, the result
          # is unattributed rather than inheriting the old source, so a value
          # a later layer supplied can never be credited to an earlier layer.
          source = overriding_fields.key?(name) ? overriding_context.field_sources[name] : field_sources[name]
          sources[name] = source if source
        end

        EvaluationContext.with_field_sources(merged_fields, sources)
      end

      def initialize_copy(source)
        super
        @fields = @fields.dup
        @field_sources = @field_sources.dup
      end

      def freeze
        fields.freeze
        field_sources.freeze
        super
      end

      def ==(other)
        fields == other.fields
      end

      private

      def initialize_fields(fields, field_sources)
        @fields = fields.dup
        @field_sources = field_sources.dup
      end
    end
  end
end
