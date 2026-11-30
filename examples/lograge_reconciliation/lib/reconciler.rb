# frozen_string_literal: true

require_relative 'event_model'

module LogrageReconciliation
  # One real request, assembled from every observation that is genuinely about
  # the same identity. All raw observations (both formats, every duplicate
  # delivery) are retained; nothing is rewritten in the archive.
  RequestRecord = Struct.new(
    :source_app, :request_id, :observations, :conflicts,
    keyword_init: true
  ) do
    def identity_key
      [source_app, request_id]
    end

    def formats
      observations.map(&:format).uniq.sort
    end

    def delivery_count
      observations.length
    end

    def canonical
      return nil if observations.empty?

      # Prefer the newest JSON view for the business projection, but never
      # discard the raw observations behind it.
      observations.min_by { |observation| [-format_rank(observation.format), -observation.receipt_order] }
    end

    def field(name)
      canonical&.fields&.fetch(name, nil)
    end

    # Explicit null and "key absent" are different answers.
    def explicit_null?(name)
      canonical_fields = canonical&.fields || {}
      canonical_fields.key?(name) && canonical_fields[name].value.nil?
    end

    def missing?(name)
      !(canonical&.fields || {}).key?(name)
    end

    def provenance
      observations.map do |observation|
        {
          'source_app' => observation.source_app,
          'location' => "#{observation.file}:#{observation.line_number}",
          'format' => observation.format.to_s,
          'receipt_order' => observation.receipt_order
        }
      end
    end

    private

    def format_rank(format)
      format == :json ? 1 : 0
    end
  end

  # Holds observations whose real request identity cannot be established.
  # They stay out of the merge groups entirely so they can never be absorbed
  # into another request by accident.
  UnlinkableRecord = Struct.new(:observation, :reason, keyword_init: true) do
    def location
      "#{observation.file}:#{observation.line_number}"
    end
  end

  ReconciliationReport = Struct.new(
    :request_records, :unlinkable, :failures,
    keyword_init: true
  ) do
    def find(source_app:, request_id:)
      request_records[[source_app, request_id]]
    end

    def summary
      {
        'requests' => request_records.length,
        'observations' => request_records.values.sum(&:delivery_count),
        'unlinkable' => unlinkable.length,
        'parse_failures' => failures.length,
        'conflicts' => request_records.values.count { |record| !record.conflicts.empty? }
      }
    end
  end

  class Reconciler
    # Fields that must describe the same physical request before two
    # observations are allowed to merge. Identity alone is not enough: a
    # colliding id from a different status/action is flagged, not merged.
    FINGERPRINT_FIELDS = %w[method path status].freeze
    IDENTITY_FIELD = 'request_id'

    def self.reconcile(results)
      new.reconcile(results)
    end

    def reconcile(results)
      groups = Hash.new { |hash, key| hash[key] = [] }
      failures = []
      unlinkable = []

      results.each do |result|
        if result.failure
          failures << result.failure
          next
        end

        observation = result.observation
        identity = observation.identity
        if identity.nil? || identity.to_s.strip.empty?
          unlinkable << UnlinkableRecord.new(
            observation: observation,
            reason: "missing or empty #{IDENTITY_FIELD}"
          )
          next
        end

        groups[[observation.source_app, identity]] << observation
      end

      records = groups.each_with_object({}) do |(key, observations), memo|
        memo[key] = build_record(key, observations)
      end

      ReconciliationReport.new(
        request_records: records,
        unlinkable: unlinkable,
        failures: failures
      )
    end

    private

    def build_record(key, observations)
      ordered = observations.sort_by(&:receipt_order)
      conflicts = detect_conflicts(ordered)
      RequestRecord.new(
        source_app: key[0],
        request_id: key[1],
        observations: ordered,
        conflicts: conflicts
      )
    end

    def detect_conflicts(observations)
      baseline = observations.first
      observations.drop(1).each_with_object([]) do |observation, memo|
        FINGERPRINT_FIELDS.each do |field|
          baseline_value = baseline.fields[field]
          current_value = observation.fields[field]
          next if baseline_value.nil? || current_value.nil?
          next if values_comparable?(baseline_value.value, current_value.value)

          memo << {
            'field' => field,
            'expected' => baseline_value.to_h,
            'actual' => current_value.to_h,
            'location' => "#{observation.file}:#{observation.line_number}"
          }
        end
      end
    end

    # Status may arrive as an integer in JSON and a string in legacy lines, so
    # compare on a normalised scalar while the original typed value is still
    # retained on each observation.
    def values_comparable?(left, right)
      return left == right if left.nil? || right.nil?

      if scalar?(left) && scalar?(right)
        left.to_s == right.to_s
      else
        left == right
      end
    end

    def scalar?(value)
      value.nil? || value.is_a?(String) || value.is_a?(Numeric) || value == true || value == false
    end
  end
end
