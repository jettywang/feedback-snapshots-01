# frozen_string_literal: true

require_relative 'reconciler'

module LogrageReconciliation
  # Support-facing business lookup. A request is addressed by its real
  # identity: the source application plus request id. The response carries the
  # business projection, the original value types, every provenance entry and
  # any conflict markers.
  class QueryService
    def initialize(report)
      @report = report
    end

    def find(source_app:, request_id:)
      record = @report.find(source_app: source_app, request_id: request_id)
      return nil if record.nil?

      {
        'identity' => {
          'source_app' => record.source_app,
          'request_id' => record.request_id
        },
        'delivery_count' => record.delivery_count,
        'formats' => record.formats.map(&:to_s),
        'canonical_fields' => project_fields(record),
        'provenance' => record.provenance,
        'conflicts' => record.conflicts
      }
    end

    # Returns every request that carries an explicit null for a field,
    # separately from requests where the field is simply absent.
    def explicit_nulls(field)
      @report.request_records.values.select { |record| record.explicit_null?(field) }.map do |record|
        {
          'source_app' => record.source_app,
          'request_id' => record.request_id,
          'field' => field,
          'typed_value' => record.field(field).to_h
        }
      end
    end

    def missing_field(field)
      @report.request_records.values.select { |record| record.missing?(field) }.map do |record|
        {
          'source_app' => record.source_app,
          'request_id' => record.request_id,
          'missing_field' => field
        }
      end
    end

    def failures
      @report.failures.map do |failure|
        {
          'location' => failure.location,
          'source_app' => failure.source_app,
          'format' => failure.format.to_s,
          'reason' => failure.reason,
          'position' => failure.position,
          'raw' => failure.raw
        }
      end
    end

    def unlinkable
      @report.unlinkable.map do |entry|
        {
          'location' => entry.location,
          'source_app' => entry.observation.source_app,
          'reason' => entry.reason,
          'format' => entry.observation.format.to_s,
          'raw' => entry.observation.raw
        }
      end
    end

    private

    def project_fields(record)
      record.canonical.fields.each_with_object({}) do |(name, typed), memo|
        memo[name] = typed.to_h
      end
    end
  end
end
