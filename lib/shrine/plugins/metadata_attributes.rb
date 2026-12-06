# frozen_string_literal: true

class Shrine
  module Plugins
    # Documentation can be found on https://shrinerb.com/docs/plugins/metadata_attributes
    module MetadataAttributes
      # Metadata key used to remember which source authorized each public
      # record attribute. It lives inside the attachment data so provenance
      # survives serialization and round trips.
      PROVENANCE_KEY = "shrine_attribute_provenance"

      # Returned when a persisted attachment predates provenance tracking, so
      # callers can distinguish "source unknown" from a real source.
      UNKNOWN_PROVENANCE = :unknown

      def self.load_dependencies(uploader, **)
        uploader.plugin :entity
      end

      def self.configure(uploader, **opts)
        registry = uploader.opts[:metadata_attributes] ||= { mappings: {} }
        registry[:mappings] ||= {}
        opts.each do |destination, config|
          register_in(registry[:mappings], destination, config)
        end
      end

      # Builds an AttributeMapping from either declaration style.
      def self.build_mapping(destination, config)
        if config.is_a?(Hash)
          # Explicit declaration: the public attribute names its own source
          # and the origin that authorized the value.
          source     = config.fetch(:source)
          provenance = config.fetch(:provenance)
          column     = config[:column] || destination
          full_name  = column.is_a?(String) ? column : nil
          suffix     = full_name ? nil : column.to_sym
        else
          # Shorthand declaration: the mapping key is the metadata source and
          # the value (symbol) is the record column suffix, or the full record
          # column name when given as a string.
          source     = destination
          provenance = nil
          full_name  = config.is_a?(String) ? config : nil
          suffix     = full_name ? nil : config.to_sym
        end

        AttributeMapping.new(
          source: source,
          provenance: provenance,
          column_suffix: suffix,
          full_name: full_name,
        )
      end

      # Registers a mapping, rejecting conflicting re-declarations under the
      # same key. Re-declaring the identical mapping is allowed (idempotent).
      def self.register_in(registry, destination, config)
        key     = destination.to_sym
        mapping = build_mapping(destination, config)
        existing = registry[key]

        if existing && !existing.same_declaration?(mapping)
          fail Shrine::Error,
               "metadata attribute #{key.inspect} is already mapped to " \
               "#{existing.source.inspect} (provenance " \
               "#{existing.provenance.inspect}); cannot re-map it to " \
               "#{mapping.source.inspect} (provenance " \
               "#{mapping.provenance.inspect})"
        end

        registry[key] = mapping
      end

      # One declared public record attribute together with the metadata field
      # allowed to populate it and the origin that authorized the value.
      class AttributeMapping
        attr_reader :source, :provenance, :column_suffix, :full_name

        def initialize(source:, provenance:, column_suffix: nil, full_name: nil)
          @source        = source.to_s
          @provenance    = provenance
          @column_suffix = column_suffix
          @full_name     = full_name
        end

        # The record attribute name for a given attachment name.
        def column_name(attachment_name)
          full_name ? full_name.to_sym : :"#{attachment_name}_#{column_suffix}"
        end

        # A re-declaration under the same key is identical when it points at
        # the same metadata source and remembers the same provenance.
        def same_declaration?(other)
          source == other.source && provenance == other.provenance
        end
      end

      module AttacherClassMethods
        # Declares which metadata fields may populate public record
        # attributes. Two declaration styles are supported:
        #
        #   # Shorthand: the source comes from the mapping key; no provenance
        #   # is recorded (legacy behaviour).
        #   Attacher.metadata_attributes size: :size, mime_type: :type
        #
        #   # Explicit: the public attribute names its own metadata source and
        #   # the origin that authorized the value.
        #   Attacher.metadata_attributes(
        #     original_filename: { source: :filename, provenance: :user }
        #   )
        #
        # Re-declaring the exact same attribute is a no-op. Re-pointing an
        # already declared attribute at a different source raises instead of
        # letting a later merge silently decide which source wins.
        def metadata_attributes(mappings = nil)
          if mappings
            registry = shrine_class.opts[:metadata_attributes][:mappings]
            mappings.each do |destination, config|
              MetadataAttributes.register_in(registry, destination, config)
            end
          else
            shrine_class.opts[:metadata_attributes][:mappings]
          end
        end
      end

      module AttacherMethods
        def set(*)
          result = super
          remember_attribute_provenance
          result
        end

        # Returns the provenance that authorized the value written to the
        # given public record attribute. Attachments persisted before
        # provenance tracking existed report :unknown.
        def attribute_provenance(column_name)
          mapping = metadata_attribute_mapping(column_name)
          return nil unless mapping

          recorded          = file && file.metadata[PROVENANCE_KEY]
          source_provenance = recorded && recorded[mapping.source]

          source_provenance ? source_provenance.to_sym : UNKNOWN_PROVENANCE
        end

        # Whether the value for the given record attribute traces back to a
        # declared, specific source.
        def attribute_source_known?(column_name)
          attribute_provenance(column_name) != UNKNOWN_PROVENANCE
        end

        def column_values
          super.merge(metadata_attributes)
        end

        private

        def metadata_attributes
          ensure_unique_columns!

          values = {}

          self.class.metadata_attributes.each_value do |mapping|
            column = mapping.column_name(name)

            next unless record.respond_to?(column)

            values[column] = file && file.metadata[mapping.source]
          end

          values
        end

        def metadata_attribute_mapping(column_name)
          self.class.metadata_attributes.values.find do |mapping|
            mapping.column_name(name) == column_name.to_sym
          end
        end

        # Two declarations can resolve to the same record column even when
        # their keys differ (e.g. :filename => :name and a "file_name" full
        # name). Such ambiguity is rejected rather than resolved by merge
        # order, so the public column's source stays explicit.
        def ensure_unique_columns!
          columns = self.class.metadata_attributes.values.map do |mapping|
            mapping.column_name(name)
          end

          duplicates = columns.group_by(&:itself).select { |_, group| group.size > 1 }

          return if duplicates.empty?

          fail Shrine::Error,
               "multiple metadata attributes resolve to the same record " \
               "column(s): #{duplicates.keys.map(&:inspect).join(", ")}"
        end

        # Records the declared provenance for every mapped source present on
        # the current attachment. Provenance captured by an earlier write is
        # preserved, so a later assignment to the internal metadata column can
        # never overwrite an already authorized external name. No provenance
        # key is written when the attachment has no explicit mappings.
        def remember_attribute_provenance
          return unless file

          ensure_unique_columns!

          explicit_mappings = self.class.metadata_attributes.values.select(&:provenance)
          return if explicit_mappings.empty?

          recorded = file.metadata[PROVENANCE_KEY] ||= {}

          explicit_mappings.each do |mapping|
            next unless file.metadata.key?(mapping.source)

            recorded[mapping.source] ||= mapping.provenance
          end

          file.metadata.delete(PROVENANCE_KEY) if recorded.empty?
        end
      end
    end

    register_plugin(:metadata_attributes, MetadataAttributes)
  end
end
