# frozen_string_literal: true

require 'fileutils'
# Point at the real Lograge formatters living in this repository (three levels
# up from examples/lograge_reconciliation/lib).
LOGRAGE_LIB = File.expand_path('../../../lib', __dir__)
require File.join(LOGRAGE_LIB, 'lograge/formatters/helpers/safe_json')
require File.join(LOGRAGE_LIB, 'lograge/formatters/raw')
require File.join(LOGRAGE_LIB, 'lograge/formatters/json')

module LogrageReconciliation
  # Builds a realistic migration-period spool using Lograge's own formatters,
  # not hand-written lookalikes:
  #
  # * Lograge::Formatters::Json emits the new JSON line.
  # * Lograge::Formatters::Raw returns the event hash; the logger then writes
  #   Hash#inspect, which is the legacy raw line.
  #
  # The combined stream deliberately arrives out of order: the legacy raw
  # observation for a request shows up after its JSON observation.
  class SpoolGenerator
    JSON_FORMATTER = Lograge::Formatters::Json.new
    RAW_FORMATTER = Lograge::Formatters::Raw.new

    # A single wire entry with the exact bytes the logging pipeline would
    # append, plus the application stream it belongs to.
    SpoolEntry = Struct.new(:source_app, :wire_line, keyword_init: true)

    def self.generate!(directory)
      new(directory).generate!
    end

    def initialize(directory)
      @directory = directory
    end

    def generate!
      FileUtils.mkdir_p(@directory)
      ordered = build_entries

      ordered.group_by(&:source_app).each do |source_app, stream|
        path = File.join(@directory, "#{source_app}.log")
        File.write(path, stream.map(&:wire_line).join("\n") + "\n")
      end

      ordered
    end

    private

    def json_line(event)
      JSON_FORMATTER.call(event)
    end

    # Raw formatter hands the hash back untouched; the logger's default
    # rendering of a hash argument is Hash#inspect.
    def raw_line(event)
      RAW_FORMATTER.call(event).inspect
    end

    def build_entries
      entries = []

      # Request R-1001: both formats, same real request. The JSON observation
      # is emitted first; the legacy raw observation is delayed and arrives
      # later in the stream.
      r1001_json = {
        request_id: 'R-1001',
        time: '2026-12-01T09:00:01Z',
        method: 'GET', path: '/orders/1001', status: 200,
        duration: 41.2, user_id: 77, customer_id: nil,
        format: :json_format, instrumentation: { view_runtime: 12.0, db_runtime: 3.1 }
      }
      r1001_raw = {
        request_id: 'R-1001',
        time: '2026-12-01T09:00:01Z',
        method: 'GET', path: '/orders/1001', status: 200,
        duration: 41.2, user_id: 77,
        # Explicit null is present in the legacy event too, while the JSON
        # event additionally carries instrumentation the old emitter lacks.
        customer_id: nil,
        format: :legacy_raw
      }

      # A duplicate JSON notification for R-1001 (retry after a timeout).
      r1001_duplicate = r1001_json.dup

      # Request R-1002: JSON only. user_id is explicitly null, meaning "known
      # anonymous", which must stay distinct from a missing key. referrer is
      # absent entirely.
      r1002_json = {
        request_id: 'R-1002',
        time: '2026-12-01T09:00:05Z',
        method: 'POST', path: '/checkout', status: 202,
        duration: 88.0, user_id: nil
      }

      # Request R-1003: legacy raw only, proving old archives do not need to
      # be rewritten before the reconciliation path goes live.
      r1003_raw = {
        request_id: 'R-1003',
        time: '2026-12-01T09:00:10Z',
        method: 'DELETE', path: '/sessions/9', status: 204,
        duration: 7.5, user_id: 42
      }

      # A different application reuses the same request id R-1001. It must
      # never merge with the billing-app request because identity is scoped to
      # the source application.
      other_app_r1001 = {
        request_id: 'R-1001',
        time: '2026-12-01T09:00:20Z',
        method: 'GET', path: '/inventory/status', status: 503,
        duration: 19.0, user_id: 900
      }

      # A legacy record whose request id never made it onto the event. It
      # cannot be linked to any request and must be isolated.
      unlinkable_raw = {
        time: '2026-12-01T09:00:30Z',
        method: 'GET', path: '/health', status: 200,
        duration: 1.4
      }

      entries << SpoolEntry.new(source_app: 'billing-app', wire_line: json_line(r1001_json))
      entries << SpoolEntry.new(source_app: 'billing-app', wire_line: json_line(r1002_json))
      entries << SpoolEntry.new(source_app: 'billing-app', wire_line: json_line(r1001_duplicate))
      entries << SpoolEntry.new(source_app: 'warehouse-app', wire_line: json_line(other_app_r1001))
      # Delayed legacy observations arrive after the new-format ones.
      entries << SpoolEntry.new(source_app: 'billing-app', wire_line: raw_line(r1001_raw))
      entries << SpoolEntry.new(source_app: 'billing-app', wire_line: raw_line(r1003_raw))
      entries << SpoolEntry.new(source_app: 'billing-app', wire_line: raw_line(unlinkable_raw))
      # A record that neither formatter could have produced and that the
      # literal parser cannot recover, to exercise failure positioning.
      entries << SpoolEntry.new(
        source_app: 'billing-app',
        wire_line: '{request_id: "R-1004", status: 500, error: "unterminated'
      )

      entries
    end
  end
end
