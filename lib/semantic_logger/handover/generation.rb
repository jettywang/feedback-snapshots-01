# frozen_string_literal: true
# Extracted collaborator of the Semantic Logger appender handover protocol (see handover.rb).
module SemanticLogger
  module Handover
    # Lifecycle record of one exit instance bound to a route. The same logical name may be
    # shared by several generations; identity is the instance and this record's id, never the
    # name.
    class Generation
      attr_reader :id, :route, :sink, :role, :started_at
      attr_accessor :proxy, :status, :prepared_at, :boundary, :closed_at,
                    :close_confirmed, :failed_at, :error

      def initialize(id:, route:, sink:, role:)
        @id         = id
        @route      = route
        @sink       = sink
        @role       = role
        @started_at = Time.now
        @status     = :preparing
      end

      def name
        sink.respond_to?(:name) ? sink.name : sink.class.name
      end

      def sink_object_id
        sink.object_id
      end

      def to_h
        {
          id: id, route: route, role: role, name: name, sink_class: sink.class.name,
          sink_object_id: sink_object_id, status: status, started_at: started_at,
          prepared_at: prepared_at, closed_at: closed_at, close_confirmed: close_confirmed,
          error: error ? "#{error.class}: #{error.message}" : nil
        }
      end
    end
  end
end
