# frozen_string_literal: true

module Rack
  module Test
    # An in-memory multi-hop Rack application used by the request-excerpt
    # release regression.
    #
    # The chain is driven through one Rack::Test::Session:
    #
    #   1. GET /chain/start       - the session default X-Regression-Tag is
    #                               delivered with the baseline value.
    #   2. GET /chain/step-two   - the same-named session default header is
    #                               overwritten before this hop; while building
    #                               its response the app also overwrites the
    #                               same-name X-Hop entry of a shared base map
    #                               and delivers X-Empty as an empty value.
    #   3. GET /chain/step-three  - the app checks X-Regression-Tag and returns
    #                               early with 409 when it sees the overwrite
    #                               value, so this hop delivers no Location or
    #                               X-Optional field.
    #
    # Every call records the exact request headers the application received
    # and the exact response headers it generated. Those arrays are the
    # ground truth used to compare the public excerpts and the internal
    # records.
    class RequestChainApp
      TRACKED_HEADER = 'X-Regression-Tag'
      TRACKED_ENV_KEY = 'HTTP_X_REGRESSION_TAG'
      BASELINE_TAG = 'baseline-default'
      OVERWRITE_TAG = 'hop-two-overwrite'
      MUTATED_TAG = 'after-chain-mutation'

      HOP_ONE = '1'
      HOP_TWO_BASE = 'hop-base'
      HOP_TWO_OVERWRITTEN = '2-overwritten'
      HOP_THREE_EARLY = '3-early-return'
      HOP_THREE_COMPLETE = '3-complete'

      attr_reader :requests, :responses

      # The approved field manifest for this release regression: the default
      # structural excerpt list plus the same-name headers the multi-hop
      # scenario tracks. The direct debug object and the JSON report are both
      # projected through this list.
      def self.excerpt_fields
        Rack::Test::RequestExcerpt.default_fields + [
          Rack::Test::ExcerptField.header(:x_regression_tag, TRACKED_HEADER, stage: :request),
          Rack::Test::ExcerptField.header(:location, 'Location', stage: :response),
          Rack::Test::ExcerptField.header(:x_hop, 'X-Hop', stage: :response),
          Rack::Test::ExcerptField.header(:x_empty, 'X-Empty', stage: :response),
          Rack::Test::ExcerptField.header(:x_optional, 'X-Optional', stage: :response)
        ]
      end

      def initialize
        @requests = []
        @responses = []
      end

      def call(env)
        request_snapshot = capture_request(env)
        @requests << request_snapshot

        status, headers, body = dispatch(request_snapshot[:path], request_snapshot[:tag])
        @responses << { path: request_snapshot[:path], status: status, headers: headers.dup }
        [status, headers, body]
      end

      private

      def dispatch(path, tag)
        case path
        when '/chain/start'
          [302, {
            'Location' => '/chain/step-two',
            'X-Hop' => HOP_ONE,
            'X-Shared' => 'shared-at-hop-one',
            'X-Optional' => 'optional-at-hop-one'
          }, []]
        when '/chain/step-two'
          # Start from a shared base header map and overwrite the same-name
          # X-Hop entry while generating this hop's response.
          headers = {
            'Location' => '/chain/step-three',
            'X-Hop' => HOP_TWO_BASE,
            'X-Shared' => 'shared-at-hop-two',
            'X-Empty' => ''
          }
          headers['X-Hop'] = HOP_TWO_OVERWRITTEN
          [302, headers, []]
        when '/chain/step-three'
          if tag == OVERWRITE_TAG
            # Guard check on the overwritten same-named header: return early as
            # a normal rejection. No redirect Location or X-Optional is
            # delivered for this stage.
            [409, {
              'X-Hop' => HOP_THREE_EARLY,
              'X-Decision' => 'early-return',
              'X-Shared' => 'shared-at-hop-three'
            }, ['chain stopped at step three']]
          else
            [200, {
              'X-Hop' => HOP_THREE_COMPLETE,
              'X-Decision' => 'completed',
              'X-Shared' => 'shared-at-hop-three',
              'X-Optional' => 'optional-at-hop-three'
            }, ['chain completed at step three']]
          end
        else
          [404, { 'X-Hop' => 'unknown' }, ['not found']]
        end
      end

      def capture_request(env)
        headers = {}
        env.each do |key, value|
          if key.start_with?('HTTP_') || key == 'CONTENT_TYPE' || key == 'CONTENT_LENGTH'
            headers[Rack::Test.canonical_header_name(key)] = value
          end
        end
        { path: env['PATH_INFO'], tag: env[TRACKED_ENV_KEY], headers: headers }
      end
    end
  end
end
