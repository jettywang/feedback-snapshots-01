# frozen_string_literal: true

module OpenFeature
  module SDK
    # Captures the verified identity of a request at flag-evaluation time so
    # that asynchronous work (background jobs, queue consumers) can later
    # record tracking events attributed to the original caller, even after
    # the request-scoped context is gone or the work has changed hands.
    #
    # The association is deliberately minimal: it retains only the internal
    # identifier (targeting key) and the necessary source (flag key and
    # evaluation reason). The full evaluation context is never kept, so
    # nothing beyond those fields can leak to an analytics provider.
    #
    #   details = client.fetch_boolean_details(flag_key: "account-settings-v2", default_value: false,
    #                                          evaluation_context: request_context)
    #   association = OpenFeature::SDK::TrackingAssociation.capture(
    #     evaluation_details: details, evaluation_context: request_context
    #   )
    #   # ...later, in a background worker...
    #   association.track(client, "account-settings-used")
    #
    # The standard Client#track behavior is unchanged; this helper only
    # decides *whether* and *with what identity* to call it.
    class TrackingAssociation
      # Outcomes of #track, kept distinct so operators can tell why an event
      # did not reach the analytics provider.
      TRACKED = :tracked # event was handed to the provider
      ANALYTICS_UNAVAILABLE = :analytics_unavailable # provider does not implement track; nothing was sent
      IDENTITY_UNAVAILABLE = :identity_unavailable # no verified targeting key was captured; nothing was sent

      SOURCE_FLAG_FIELD = "source_flag"
      SOURCE_REASON_FIELD = "source_reason"

      attr_reader :targeting_key, :flag_key, :reason

      def self.capture(evaluation_details:, evaluation_context: nil)
        new(
          targeting_key: evaluation_context&.targeting_key,
          flag_key: evaluation_details&.flag_key,
          reason: evaluation_details&.reason
        )
      end

      def initialize(targeting_key:, flag_key:, reason:)
        @targeting_key = targeting_key
        @flag_key = flag_key
        @reason = reason
        freeze
      end

      def identity_available?
        !@targeting_key.nil? && !@targeting_key.to_s.empty?
      end

      # Records the event through the client's standard track path using only
      # the captured identity. Returns one of TRACKED, ANALYTICS_UNAVAILABLE
      # or IDENTITY_UNAVAILABLE instead of raising, so business operations
      # proceed regardless of analytics support.
      def track(client, tracking_event_name, tracking_event_details: nil)
        return IDENTITY_UNAVAILABLE unless identity_available?
        return ANALYTICS_UNAVAILABLE unless client.tracking_supported?

        client.track(
          tracking_event_name,
          evaluation_context: EvaluationContext.new(targeting_key: @targeting_key),
          tracking_event_details: build_details(tracking_event_details)
        )
        TRACKED
      end

      private

      def build_details(details)
        fields = details ? details.fields.dup : {}
        fields[SOURCE_FLAG_FIELD] = @flag_key unless @flag_key.nil?
        fields[SOURCE_REASON_FIELD] = @reason unless @reason.nil?
        TrackingEventDetails.new(value: details&.value, **fields)
      end
    end
  end
end
