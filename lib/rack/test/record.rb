# frozen_string_literal: true

require 'json'

module Rack
  module Test
    # Canonicalize an HTTP header name into the shared report spelling.
    #
    # Request environments use CGI spellings (`HTTP_X_REGRESSION_TAG`,
    # `CONTENT_TYPE`) while response headers use HTTP spellings
    # (`x-regression-tag`, `Location`). Both are projected to the same
    # canonical form (`X-Regression-Tag`) so a same-named header can be
    # compared across the request and response stages of a hop.
    def self.canonical_header_name(name)
      key = name.to_s
      return 'Content-Type' if key == 'CONTENT_TYPE' || key.downcase == 'content-type'
      return 'Content-Length' if key == 'CONTENT_LENGTH' || key.downcase == 'content-length'

      key = key.sub(/\AHTTP_/, '') if key.start_with?('HTTP_')
      key = key.tr('_', '-') unless key.include?('-')
      key.split('-').reject(&:empty?).map(&:capitalize).join('-')
    end

    # One projected field observation for a single request hop.
    #
    # A field has an explicit delivery state:
    #
    # * +:delivered+      - the stage (request environment or response) supplied
    #   the field. Its value may still be an empty string or empty collection;
    #   use {#empty?} to tell a delivered-empty value apart from absence.
    # * +:not_delivered+  - the stage did not provide the field for this hop.
    #
    # The distinction is what lets a release report say "this field was not
    # delivered at this stage" instead of silently collapsing it into an empty
    # value.
    class RecordedField
      DELIVERED = :delivered
      NOT_DELIVERED = :not_delivered
      STATES = [DELIVERED, NOT_DELIVERED].freeze

      attr_reader :name, :stage, :state, :value

      def initialize(name, value = nil, stage: :request, state: DELIVERED)
        @name = name.to_s
        @stage = stage.to_sym
        @state = state.to_sym
        unless STATES.include?(@state)
          raise ArgumentError, "unknown recorded field state: #{@state.inspect}"
        end
        @value = value
      end

      def delivered?
        @state == DELIVERED
      end

      def not_delivered?
        @state == NOT_DELIVERED
      end

      # True when the stage delivered the field but its value is empty
      # (+nil+, +""+, or an empty collection). This is deliberately separate
      # from {#not_delivered?}.
      def empty?
        return false unless delivered?
        return @value.nil? if @value.nil?

        @value.respond_to?(:empty?) ? @value.empty? : false
      end

      # JSON-safe report representation.
      def to_h
        {
          'name' => @name,
          'stage' => @stage.to_s,
          'state' => @state.to_s,
          'delivered' => delivered?,
          'value' => delivered? ? @value : nil
        }
      end

      def as_json(*_args)
        to_h
      end

      def inspect
        "#<#{self.class} name=#{@name.inspect} stage=#{@stage} state=#{@state} value=#{@value.inspect}>"
      end
    end

    # A hash-like, frozen projection of the headers observed at one stage of
    # one hop. Every header actually present is a {RecordedField} in the
    # +:delivered+ state (empty values are preserved); querying a name that the
    # stage did not deliver returns a synthesized +:not_delivered+ field via
    # {#field}.
    class HeaderProjection
      include Enumerable

      attr_reader :stage, :observations

      def initialize(stage, header_pairs)
        @stage = stage.to_sym
        @observations = {}
        (header_pairs || {}).each do |name, value|
          canonical = Rack::Test.canonical_header_name(name)
          @observations[canonical] = RecordedField.new(canonical, value, stage: @stage)
        end
      end

      # Project only the header entries of a Rack request environment
      # (`HTTP_*`, `CONTENT_TYPE`, `CONTENT_LENGTH`).
      def self.for_request(env)
        pairs = {}
        env.each do |key, value|
          if key.start_with?('HTTP_') || key == 'CONTENT_TYPE' || key == 'CONTENT_LENGTH'
            pairs[key] = value
          end
        end
        new(:request, pairs)
      end

      # Project the headers of the response produced for the hop.
      def self.for_response(headers)
        new(:response, headers)
      end

      # Return the delivered observation for +name+, or +nil+ when the header
      # was not present at this stage.
      def [](name)
        @observations[Rack::Test.canonical_header_name(name)]
      end

      # Return the observation for +name+, synthesizing an explicit
      # +:not_delivered+ record when the stage did not supply the header.
      def field(name)
        self[name] || RecordedField.new(
          Rack::Test.canonical_header_name(name), nil,
          stage: @stage, state: RecordedField::NOT_DELIVERED
        )
      end

      def each(&block)
        @observations.each_value(&block)
      end

      def names
        @observations.keys
      end

      # Plain name => raw value view used by direct debugging.
      def to_h
        @observations.each_with_object({}) do |(name, field), hash|
          hash[name] = field.value
        end
      end

      # Delivery-aware name => observation hash view used by the report.
      def to_report_h
        @observations.each_with_object({}) do |(name, field), hash|
          hash[name] = field.to_h
        end
      end

      def empty?
        @observations.empty?
      end
    end

    # The internal, untrimmed record of one request hop in a session chain.
    #
    # It keeps the exact environment hash the application received together
    # with the original {Rack::Request} and {Rack::MockResponse} objects, so
    # assertions and debugging can still inspect the complete objects. The
    # public {RequestExcerpt} is a separate frozen projection built from the
    # same snapshot.
    class RequestRecord
      attr_reader :sequence, :chain_id, :env, :request, :response, :recorded_at, :excerpt

      def initialize(sequence:, chain_id:, env:, request:, response:)
        @sequence = sequence
        @chain_id = chain_id
        @env = env
        @request = request
        @response = response
        @recorded_at = Time.now
        @excerpt = nil
      end

      def excerpt=(excerpt)
        @excerpt = excerpt
      end

      def status
        @response.status
      end

      def request_headers
        HeaderProjection.for_request(@env)
      end

      def response_headers
        HeaderProjection.for_response(@response.headers)
      end
    end

    # One field in the shared excerpt field list.
    #
    # A field has a stable key used as the debug-object reader/report key, a
    # stage (+:chain+, +:request+, or +:response+) and an extractor that reads
    # the frozen {RequestRecord}. The same list drives the direct debug object
    # and the final report structure.
    class ExcerptField
      attr_reader :name, :stage

      def initialize(name, stage:, source: nil, &block)
        @name = name.to_sym
        @stage = stage.to_sym
        @source = source || block
        raise ArgumentError, 'an extractor (source or block) is required' unless @source
      end

      def extract(record)
        @source.call(record)
      end

      # Declare a named header field. The extracted value is a
      # {RecordedField} whose state records whether that stage delivered the
      # header for the hop (an empty string stays +:delivered+ with an empty
      # value).
      def self.header(key, header_name, stage:)
        canonical = Rack::Test.canonical_header_name(header_name)
        new(key, stage: stage) do |record|
          projection =
            if stage == :request
              HeaderProjection.for_request(record.env)
            else
              HeaderProjection.for_response(record.response.headers)
            end
          projection.field(canonical)
        end
      end
    end

    # The public excerpt for one hop: the direct debug object and the unit
    # serialized into the release report.
    #
    # Every excerpt is projected through one ordered {ExcerptField} list. The
    # instance exposes a reader per field key (for example +excerpt.status+
    # or +excerpt.x_regression_tag.value+); {#to_h} gives the same field list as
    # a debug hash and {#to_report} gives the JSON-safe report structure built
    # from the identical list.
    class RequestExcerpt
      DEFAULT_FIELDS = [
        ExcerptField.new(:sequence, stage: :chain, source: ->(record) { record.sequence }),
        ExcerptField.new(:chain_id, stage: :chain, source: ->(record) { record.chain_id }),
        ExcerptField.new(:method, stage: :request, source: ->(record) { record.request.request_method }),
        ExcerptField.new(:uri, stage: :request, source: ->(record) { record.request.url }),
        ExcerptField.new(:path, stage: :request, source: ->(record) { record.env['PATH_INFO'] }),
        ExcerptField.new(:query_string, stage: :request, source: ->(record) { record.env['QUERY_STRING'].to_s }),
        ExcerptField.new(:request_headers, stage: :request,
                         source: ->(record) { HeaderProjection.for_request(record.env) }),
        ExcerptField.new(:status, stage: :response, source: ->(record) { record.response.status }),
        ExcerptField.new(:response_headers, stage: :response,
                         source: ->(record) { HeaderProjection.for_response(record.response.headers) }),
        ExcerptField.new(:body, stage: :response, source: ->(record) { record.response.body })
      ].freeze

      # The canonical default field list shared by debug objects and reports.
      def self.default_fields
        DEFAULT_FIELDS
      end

      attr_reader :record, :fields, :values

      def initialize(record, fields = DEFAULT_FIELDS)
        @record = record
        @fields = fields.to_a.freeze
        @values = {}
        @fields.each do |field|
          @values[field.name] = field.extract(record)
        end
        define_field_readers
      end

      def self.from_record(record, fields = DEFAULT_FIELDS)
        new(record, fields)
      end

      # Read a projected field by its key.
      def [](key)
        @values[key.to_sym]
      end

      # Delivery-aware observation for a request header on this hop.
      def request_header(name)
        HeaderProjection.for_request(@record.env).field(name)
      end

      # Delivery-aware observation for a response header on this hop.
      def response_header(name)
        HeaderProjection.for_response(@record.response.headers).field(name)
      end

      # Debug hash using the shared field list. Header sections remain
      # {HeaderProjection} objects and named header fields remain
      # {RecordedField} objects.
      def to_h
        @fields.each_with_object({}) do |field, hash|
          hash[field.name] = @values[field.name]
        end
      end

      # JSON-safe report structure using the SAME field list as {#to_h} and
      # the debug readers. Observation objects are rendered with their
      # explicit delivery state.
      def to_report
        @fields.each_with_object({}) do |field, hash|
          hash[field.name.to_s] = render_report_value(@values[field.name])
        end
      end

      def as_json(*_args)
        to_report
      end

      def inspect
        "#<#{self.class} sequence=#{@values[:sequence].inspect} " \
          "method=#{@values[:method].inspect} path=#{@values[:path].inspect} " \
          "status=#{@values[:status].inspect}>"
      end

      private

      def define_field_readers
        @fields.each do |field|
          key = field.name
          define_singleton_method(key) { @values[key] }
        end
      end

      def render_report_value(value)
        case value
        when RecordedField
          value.to_h
        when HeaderProjection
          value.to_report_h
        when Array
          value.map { |item| render_report_value(item) }
        when Hash
          value.each_with_object({}) do |(key, item), hash|
            hash[key.to_s] = render_report_value(item)
          end
        else
          value
        end
      end
    end

    # The release report for a whole session request chain.
    #
    # The envelope records the field list the excerpts were projected with and
    # an ordered array of per-hop report structures. It is the external
    # maintainer-facing artifact; the {RequestExcerpt} debug objects and this
    # report share one field manifest.
    class RequestReport
      include Enumerable

      attr_reader :chain_id, :field_list, :excerpts

      def initialize(excerpts, fields: nil, chain_id: nil)
        @excerpts = excerpts.to_a
        @field_list = fields || @excerpts.map(&:fields).find(&:itself) || RequestExcerpt::DEFAULT_FIELDS
        first_excerpt = @excerpts.first
        @chain_id = chain_id || (first_excerpt && first_excerpt[:chain_id])
      end

      # JSON-safe report hash.
      def to_h
        {
          'chain_id' => @chain_id,
          'field_list' => @field_list.map { |field| { 'name' => field.name.to_s, 'stage' => field.stage.to_s } },
          'excerpts' => @excerpts.map(&:to_report)
        }
      end

      def to_json(*args)
        JSON.generate(to_h, *args)
      end

      def pretty_json
        JSON.pretty_generate(to_h)
      end

      def each(&block)
        @excerpts.each(&block)
      end

      def size
        @excerpts.size
      end
    end
  end
end
