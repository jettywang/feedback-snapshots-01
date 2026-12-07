# frozen_string_literal: true

require "json"
require "pathname"
require "time"

class Shrine
  module Cutover
    # Append-only JSONL trace of every routing-relevant action in a drill or
    # migration run. Each entry gets a monotonic sequence number and a UTC
    # timestamp so open/url/write records can be ordered and audited.
    class RecordLog
      attr_reader :path, :records

      def initialize(path = nil)
        @path = path ? Pathname(path) : nil
        @records = []
        @sequence = 0

        if @path
          @path.dirname.mkpath
          @path.write("")
        end
      end

      def record(kind, **fields)
        @sequence += 1
        entry = { "seq" => @sequence, "at" => Time.now.utc.iso8601(3), "kind" => kind }
        fields.each { |key, value| entry[key.to_s] = json_safe(value) }
        @records << entry

        @path.open("a") { |file| file.puts(JSON.generate(entry)) } if @path

        entry
      end

      def for_kind(kind)
        @records.select { |entry| entry["kind"] == kind }
      end

      def to_jsonl
        @records.map { |entry| JSON.generate(entry) }.join("\n")
      end

      private

      def json_safe(value)
        case value
        when Hash
          value.transform_keys(&:to_s).transform_values { |item| json_safe(item) }
        when Array
          value.map { |item| json_safe(item) }
        when Symbol
          value.to_s
        when Pathname
          value.to_s
        when String
          value.dup.force_encoding(Encoding::UTF_8)
        else
          value
        end
      end
    end
  end
end
