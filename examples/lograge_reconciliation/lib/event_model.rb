# frozen_string_literal: true

require 'json'
require_relative 'ruby_literal_parser'

module LogrageReconciliation
  # A single value exactly as it arrived, keeping its original Ruby class so
  # explicit nulls, strings and integers never blur together.
  TypedValue = Struct.new(:value, keyword_init: true) do
    def type
      case value
      when nil then 'null'
      when true, false then 'boolean'
      when Integer then 'integer'
      when Float then 'float'
      when String then 'string'
      when Symbol then 'symbol'
      when Array then 'array'
      when Hash then 'object'
      else value.class.name
      end
    end

    def present?
      !value.nil?
    end

    def to_h
      { 'value' => value, 'type' => type }
    end
  end

  # One parsed log line. Provenance (which application stream, file and line
  # number) and the exact wire format stay attached for support lookups.
  Observation = Struct.new(
    :source_app, :file, :line_number, :format, :raw, :fields, :receipt_order,
    keyword_init: true
  ) do
    def identity
      fields['request_id']&.value
    end

    def formatted_at
      fields['time']&.value
    end
  end

  # A record that could not be turned into an Observation. It is kept separate
  # instead of being dropped or force-merged, and the parser position says
  # exactly where the record breaks.
  ParseFailure = Struct.new(
    :source_app, :file, :line_number, :format, :raw, :reason, :position,
    keyword_init: true
  ) do
    def location
      "#{file}:#{line_number}"
    end
  end

  # Reads one Lograge wire line. JSON lines come from Lograge::Formatters::Json;
  # raw lines are the Hash#inspect output produced when Lograge::Formatters::Raw
  # hands the event hash straight to the logger.
  class LogLineReader
    ParseResult = Struct.new(:observation, :failure, keyword_init: true)

    def self.read(source_app:, file:, line_number:, raw:, receipt_order:)
      new(source_app, file, line_number, raw, receipt_order).read
    end

    def initialize(source_app, file, line_number, raw, receipt_order)
      @source_app = source_app
      @file = file
      @line_number = line_number
      @raw = raw
      @receipt_order = receipt_order
    end

    def read
      format = detect_format
      case format
      when :json then read_json
      when :ruby_literal then read_ruby_literal
      else
        failure(format, 'unrecognised wire format', nil)
      end
    rescue RubyLiteralParser::ParseError => e
      failure(:ruby_literal, e.message, { 'line' => e.line, 'column' => e.column })
    end

    private

    def detect_format
      stripped = @raw.strip
      return :unknown if stripped.empty?
      return :json if stripped.start_with?('{') && looks_like_json?(stripped)

      :ruby_literal if stripped.start_with?('{')
    end

    def looks_like_json?(stripped)
      # JSON hash keys are quoted ("request_id":) while Ruby's shorthand is
      # unquoted (request_id:). Peek past the opening brace to disambiguate.
      second = stripped[1..]&.lstrip
      second.nil? ? false : second.start_with?('"')
    end

    def read_json
      parsed = JSON.parse(@raw)
      success(:json, parsed)
    rescue JSON::ParserError => e
      failure(:json, e.message, extract_json_position(e))
    end

    def read_ruby_literal
      parsed = RubyLiteralParser.parse(@raw.strip)
      success(:ruby_literal, stringify_keys(parsed))
    end

    def stringify_keys(object)
      case object
      when Hash
        object.each_with_object({}) do |(key, value), memo|
          memo[key.to_s] = stringify_keys(value)
        end
      when Array
        object.map { |element| stringify_keys(element) }
      else
        object
      end
    end

    def success(format, parsed_hash)
      fields = parsed_hash.each_with_object({}) do |(key, value), memo|
        memo[key] = TypedValue.new(value: value)
      end
      observation = Observation.new(
        source_app: @source_app,
        file: @file,
        line_number: @line_number,
        format: format,
        raw: @raw,
        fields: fields,
        receipt_order: @receipt_order
      )
      ParseResult.new(observation: observation, failure: nil)
    end

    def failure(format, reason, position)
      parse_failure = ParseFailure.new(
        source_app: @source_app,
        file: @file,
        line_number: @line_number,
        format: format,
        raw: @raw,
        reason: reason,
        position: position
      )
      ParseResult.new(observation: nil, failure: parse_failure)
    end

    def extract_json_position(error)
      message = error.message
      match = message.match(/at line (\d+), column (\d+)/)
      return nil unless match

      { 'line' => Integer(match[1]), 'column' => Integer(match[2]) }
    end
  end
end
