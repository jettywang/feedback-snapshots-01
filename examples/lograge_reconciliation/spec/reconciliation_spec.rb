# frozen_string_literal: true

require 'minitest/autorun'
require 'tmpdir'
require_relative '../lib/spool_generator'
require_relative '../lib/pipeline'
require_relative '../lib/query_service'
require_relative '../lib/ruby_literal_parser'

module LogrageReconciliation
  class ReconciliationTest < Minitest::Test
    def setup
      @spool = File.join(Dir.tmpdir, "lr-spec-#{Process.pid}-#{object_id}")
      SpoolGenerator.generate!(@spool)
      @report = Pipeline.run(@spool)
      @query = QueryService.new(@report)
    end

    def test_raw_and_json_observations_of_one_request_merge
      record = @report.find(source_app: 'billing-app', request_id: 'R-1001')
      refute_nil record
      assert_equal 3, record.delivery_count
      assert_equal [:json, :ruby_literal], record.formats
    end

    def test_legacy_observation_arrives_after_json_but_still_merges
      record = @report.find(source_app: 'billing-app', request_id: 'R-1001')
      formats_in_receipt_order = record.observations.map(&:format)
      assert_equal :json, formats_in_receipt_order.first
      assert_equal :ruby_literal, formats_in_receipt_order.last
    end

    def test_duplicate_notification_is_retained_not_double_counted_as_a_request
      record = @report.find(source_app: 'billing-app', request_id: 'R-1001')
      assert_equal 3, record.delivery_count
      assert_equal 1, @report.request_records.count { |_, candidate| candidate.request_id == 'R-1001' && candidate.source_app == 'billing-app' }
    end

    def test_same_request_id_from_another_application_stays_separate
      billing = @report.find(source_app: 'billing-app', request_id: 'R-1001')
      warehouse = @report.find(source_app: 'warehouse-app', request_id: 'R-1001')
      refute_same billing.identity_key, warehouse.identity_key
      assert_equal '/inventory/status', warehouse.field('path').value
      assert_equal 503, warehouse.field('status').value
      assert_equal 1, warehouse.delivery_count
    end

    def test_explicit_null_is_distinct_from_missing_key
      anonymous = @report.find(source_app: 'billing-app', request_id: 'R-1002')
      assert anonymous.explicit_null?('user_id')
      assert_equal 'null', anonymous.field('user_id').type
      assert anonymous.missing?('referrer')
      refute anonymous.explicit_null?('referrer')

      known = @report.find(source_app: 'billing-app', request_id: 'R-1001')
      refute known.explicit_null?('user_id')
      assert_equal 'integer', known.field('user_id').type
    end

    def test_original_value_types_are_preserved
      record = @report.find(source_app: 'billing-app', request_id: 'R-1001')
      assert_equal 'integer', record.field('status').type
      assert_equal 'float', record.field('duration').type
      assert_equal 'object', record.field('instrumentation').type
    end

    def test_legacy_only_request_remains_queryable_without_rewrite
      record = @report.find(source_app: 'billing-app', request_id: 'R-1003')
      refute_nil record
      assert_equal [:ruby_literal], record.formats
      assert_equal 'DELETE', record.field('method').value
    end

    def test_provenance_keeps_source_location_and_wire_format
      result = @query.find(source_app: 'billing-app', request_id: 'R-1001')
      locations = result['provenance'].map { |entry| entry['location'] }
      assert(locations.all? { |location| location.end_with?('.log:1', '.log:3', '.log:4') })
      formats = result['provenance'].map { |entry| entry['format'] }.sort.uniq
      assert_equal %w[json ruby_literal], formats
    end

    def test_unlinkable_record_is_isolated_and_never_merged
      assert_equal 1, @report.unlinkable.length
      entry = @report.unlinkable.first
      assert_includes entry.reason, 'request_id'
      assert entry.location.end_with?('.log:6')
      refute_includes @report.request_records.keys, [:billing, nil]
    end

    def test_unparseable_record_reports_failure_position_and_raw_bytes
      assert_equal 1, @report.failures.length
      failure = @report.failures.first
      assert failure.location.end_with?('.log:7')
      assert_equal :ruby_literal, failure.format
      refute_nil failure.position
      assert failure.position['column'].positive?
      assert_includes failure.raw, 'unterminated'
    end

    def test_summary_counts_line_up
      summary = @report.summary
      assert_equal 4, summary['requests']
      assert_equal 6, summary['observations']
      assert_equal 1, summary['unlinkable']
      assert_equal 1, summary['parse_failures']
    end
  end

  class FingerprintConflictTest < Minitest::Test
    def test_same_identity_with_conflicting_business_fields_is_flagged
      results = [
        observation(source_app: 'app', request_id: 'X-1', status: 200, path: '/a', order: 0),
        observation(source_app: 'app', request_id: 'X-1', status: 500, path: '/a', order: 1)
      ]
      report = Reconciler.reconcile(results)
      record = report.find(source_app: 'app', request_id: 'X-1')
      assert_equal 1, record.conflicts.length
      assert_equal 'status', record.conflicts.first['field']
    end

    def test_string_and_integer_status_compare_equal_but_keep_their_types
      results = [
        observation(source_app: 'app', request_id: 'X-2', status: 200, order: 0),
        observation(source_app: 'app', request_id: 'X-2', status: '200', order: 1)
      ]
      report = Reconciler.reconcile(results)
      record = report.find(source_app: 'app', request_id: 'X-2')
      assert_empty record.conflicts
      types = record.observations.map { |entry| entry.fields['status'].type }.sort
      assert_equal %w[integer string], types
    end

    private

    def observation(source_app:, request_id:, status:, path: '/a', order:)
      fields = {
        'request_id' => TypedValue.new(value: request_id),
        'status' => TypedValue.new(value: status),
        'path' => TypedValue.new(value: path)
      }
      result = LogLineReader::ParseResult.new(
        observation: Observation.new(
          source_app: source_app,
          file: 'memory.log',
          line_number: order + 1,
          format: :json,
          raw: 'memory',
          fields: fields,
          receipt_order: order
        ),
        failure: nil
      )
      result
    end
  end

  class RubyLiteralParserTest < Minitest::Test
    PARSER = RubyLiteralParser

    def test_round_trips_hash_inspect_output
      event = {
        request_id: 'R-1', status: 200, duration: 1.5, user_id: nil,
        tags: %w[a b], nested: { x: 1 }, 'legacy_key' => -9
      }
      assert_equal event, PARSER.parse(event.inspect)
    end

    def test_parses_classic_rocket_syntax
      parsed = PARSER.parse(%q({:id => "r", "key" => true}))
      assert_equal({ id: 'r', 'key' => true }, parsed)
    end

    def test_reports_position_on_broken_input
      error = assert_raises(RubyLiteralParser::ParseError) do
        PARSER.parse('{request_id: "x", status: }')
      end
      assert error.column.positive?
      assert_equal 1, error.line
    end

    def test_never_executes_ruby_code
      assert_raises(RubyLiteralParser::ParseError) do
        PARSER.parse('system("true")')
      end
    end
  end
end
