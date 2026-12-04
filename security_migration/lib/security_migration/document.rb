# frozen_string_literal: true

require "json"
require "set"
require "yaml"

module SecurityMigration
  # A loaded YAML/JSON config document with an explicit presence map.
  #
  # The presence map records exactly which keys were written in the file. It is
  # the adapter's defense against the migration counterexample: when the new
  # key is absent but its default happens to equal the explicitly written old
  # key, the resolver must not report a dual write or treat the default as a
  # registered new source.
  class Document
    UNDEFINED = Object.new.freeze

    attr_reader :path, :data, :present_paths

    def initialize(path, data)
      @path = path.to_s
      @data = data || {}
      @present_paths = build_presence(@data)
    end

    def self.load(path)
      content = File.read(path)
      data =
        case File.extname(path).downcase
        when ".json"
          JSON.parse(content)
        when ".yml", ".yaml"
          YAML.safe_load(content, aliases: false)
        else
          raise ArgumentError, "unsupported config format (want .yml/.yaml/.json): #{path}"
        end

      new(path, data)
    end

    # Parse a YAML string as a document (used by tests and in-memory callers).
    def self.parse_yaml(content, source: "<yaml>")
      new(source, YAML.safe_load(content, aliases: false))
    end

    # Fetch a value by path segments; returns {UNDEFINED} when any segment is
    # missing. String and symbol keys are both accepted.
    def dig(path)
      current = @data
      Array(path).each do |segment|
        return UNDEFINED unless current.is_a?(Hash)

        fetched = hash_fetch(current, segment)
        return UNDEFINED if fetched.equal?(UNDEFINED)

        current = fetched
      end
      current
    end

    # True when every segment of `path` was written as a key in the document.
    def present?(path)
      @present_paths.include?(Array(path).map(&:to_s).join("."))
    end

    # True when the exact dotted key was written.
    def key_present?(dotted_key)
      @present_paths.include?(dotted_key.to_s)
    end

    private

    def hash_fetch(hash, key)
      string_key = key.to_s
      symbol_key = key.to_sym
      return hash[string_key] if hash.key?(string_key)
      return hash[symbol_key] if hash.key?(symbol_key)

      UNDEFINED
    end

    def build_presence(node)
      paths = Set.new

      walk = lambda do |value, segments|
        return unless value.is_a?(Hash)

        value.each do |key, child|
          next_segments = segments + [key.to_s]
          paths << next_segments.join(".")
          walk.call(child, next_segments)
        end
      end

      walk.call(node, [])
      paths
    end
  end
end
