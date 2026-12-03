# frozen_string_literal: true

require "sidekiq/approved_redelivery/sidekiq_adapter"

module Sidekiq
  class Web
    # Route helpers for the approval-bound, one-time manual redelivery
    # endpoints (`POST /approved-redelivery`,
    # `GET /approved-redelivery/:approval_id`,
    # `POST /approved-redelivery/:approval_id/recover`).
    #
    # The routes never call `SortedEntry#retry` directly: every execution goes
    # through `Sidekiq::ApprovedRedelivery::Service`, which verifies the
    # record-version + source-collection + job-identity binding, consumes the
    # approval once and keeps a recoverable operation/evidence trail.
    module ApprovedRedeliveryRoutes
      def approved_redelivery_service
        Sidekiq::ApprovedRedelivery.web_service ||=
          Sidekiq::ApprovedRedelivery.build_web_service
      end

      def approved_redelivery_wants_json?
        accept = env["HTTP_ACCEPT"].to_s
        accept.include?("application/json") || url_params("format") == "json"
      end

      def approved_redelivery_status_for(outcome)
        case outcome.status
        when :denied then 403
        when :failed then 409
        when :uncertain then 202
        else 200
        end
      end

      def render_approved_redelivery_outcome(outcome)
        status = approved_redelivery_status_for(outcome)
        if approved_redelivery_wants_json?
          return [
            status,
            {"content-type" => "application/json", "cache-control" => "private, no-store"},
            [Sidekiq.dump_json(outcome.to_h)]
          ]
        end

        @approved_outcome = outcome
        @approved_report = Sidekiq::ApprovedRedelivery::Reporter.case_report(
          title: "approval-bound redelivery / 一次批准重投 (#{outcome.status})",
          outcome: outcome
        )
        erb(:approved_redelivery)
      end

      def render_approved_redelivery_view(view)
        if approved_redelivery_wants_json?
          return json(view)
        end

        @approved_view = view
        @approved_report = Sidekiq::ApprovedRedelivery::Reporter.view_report(view)
        erb(:approved_redelivery)
      end

      def approved_redelivery_not_found(approval_id)
        [
          404,
          {"content-type" => "application/json", "cache-control" => "private, no-store"},
          [Sidekiq.dump_json(
            "status" => "denied",
            "reason" => "approval_not_found",
            "approval_id" => approval_id
          )]
        ]
      end
    end
  end
end
