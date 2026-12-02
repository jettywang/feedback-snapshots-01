# frozen_string_literal: true

module ReleaseAudit
  # Loads and validates the caller-supplied disposition manifest.
  #
  # The manifest is the *only* place where names and their meaning are
  # declared. The verifier never invents path conventions: every raw entry
  # name is mapped to a logical name through the manifest's explicit
  # `logical_names` table, and every disposition is keyed by that logical
  # name.
  #
  # Expected structure (see manifest.example.yml):
  #
  #   logical_names:
  #     "<logical name>":
  #       aliases: ["<raw member name>", ...]
  #   dispositions:
  #     "<logical name>":
  #       action: retain | replace | remove
  #       allow_shared_content: true|false   # optional, default false
  #       expected_content: "..."            # optional, for replace/retain
  #   candidate_changes:                      # optional
  #     - "<logical name>"
  module ManifestSchema
    ACTIONS = %w[retain replace remove].freeze

    class ManifestError < StandardError; end

    class Manifest
      attr_reader :logical_names, :dispositions, :candidate_changes

      def initialize(logical_names, dispositions, candidate_changes)
        @logical_names = logical_names
        @dispositions = dispositions
        @candidate_changes = candidate_changes
      end

      # Maps a raw on-disk member name to the caller-declared logical name.
      # Returns nil when the manifest does not declare the raw name.
      def logical_name_for(raw_name)
        @logical_names.each do |logical, spec|
          return logical if spec.aliases.include?(raw_name)
        end
        nil
      end

      def disposition_for(logical_name)
        @dispositions[logical_name]
      end

      def declared_raw_names
        @logical_names.values.flat_map(&:aliases)
      end
    end

    class LogicalSpec
      attr_reader :name, :aliases

      def initialize(name, aliases)
        @name = name
        @aliases = aliases
      end
    end

    class Disposition
      attr_reader :action, :allow_shared_content, :expected_content, :source

      def initialize(action, allow_shared_content, expected_content, source)
        @action = action
        @allow_shared_content = allow_shared_content
        @expected_content = expected_content
        @source = source
      end

      def shared_content_allowed?
        @allow_shared_content == true
      end

      def content_declared?
        !@expected_content.nil?
      end
    end

    module_function

    def load(path)
      require 'yaml'
      data = YAML.safe_load(File.read(path), permitted_classes: [], permitted_symbols: [],
                                            aliases: false)
      build(data, source: File.basename(path))
    rescue Errno::ENOENT => e
      raise ManifestError, "manifest not found: #{path} (#{e.message})"
    rescue Psych::SyntaxError => e
      raise ManifestError, "manifest is not valid YAML: #{e.message}"
    end

    def build(data, source:)
      raise ManifestError, 'manifest root must be a mapping' unless data.is_a?(Hash)

      logical_names = parse_logical_names(data.fetch('logical_names', {}), source)
      dispositions = parse_dispositions(data.fetch('dispositions', {}), source)
      candidate_changes = parse_candidate_changes(data.fetch('candidate_changes', []), source)

      validate_references(logical_names, dispositions, candidate_changes, source)

      Manifest.new(logical_names, dispositions, candidate_changes)
    end

    def parse_logical_names(raw, source)
      raise ManifestError, 'logical_names must be a mapping' unless raw.is_a?(Hash)

      raw.each_with_object({}) do |(logical, spec), out|
        unless spec.is_a?(Hash) && spec['aliases'].is_a?(Array) &&
               !spec['aliases'].empty? &&
               spec['aliases'].all? { |a| a.is_a?(String) }
          raise ManifestError,
                "#{source}: logical_names.#{logical} needs a non-empty 'aliases' array of strings"
        end

        out[logical] = LogicalSpec.new(logical, spec['aliases'].map(&:dup))
      end
    end

    def parse_dispositions(raw, source)
      raise ManifestError, 'dispositions must be a mapping' unless raw.is_a?(Hash)

      raw.each_with_object({}) do |(logical, spec), out|
        unless spec.is_a?(Hash) && ACTIONS.include?(spec['action'])
          raise ManifestError,
                "#{source}: dispositions.#{logical}.action must be one of #{ACTIONS.join(', ')}"
        end

        out[logical] = Disposition.new(
          spec['action'],
          spec['allow_shared_content'] == true,
          spec['expected_content'],
          source
        )
      end
    end

    def parse_candidate_changes(raw, source)
      unless raw.is_a?(Array) && raw.all? { |n| n.is_a?(String) }
        raise ManifestError, "#{source}: candidate_changes must be an array of logical names"
      end

      raw.dup
    end

    def validate_references(logical_names, dispositions, candidate_changes, source)
      dispositions.each_key do |logical|
        unless logical_names.key?(logical)
          raise ManifestError,
                "#{source}: disposition for '#{logical}' has no matching logical_names entry"
        end
      end

      candidate_changes.each do |logical|
        unless logical_names.key?(logical)
          raise ManifestError,
                "#{source}: candidate_changes references undeclared logical name '#{logical}'"
        end
      end

      all_aliases = logical_names.values.flat_map(&:aliases)
      duplicates = all_aliases.group_by(&:itself).select { |_, group| group.size > 1 }
      return if duplicates.empty?

      raise ManifestError,
            "#{source}: raw member name(s) declared under more than one logical name: " \
            "#{duplicates.keys.join(', ')}"
    end
  end
end
