# frozen_string_literal: true

require_relative '../../spec_helper'
require_relative '../../fixtures/request_chain_app'

module RequestExcerptScenario
  APP = Rack::Test::RequestChainApp

  # The shared field list for the release manifest, declared by the scenario
  # fixture and used by both the debug excerpts and the report.
  def self.release_fields
    APP.excerpt_fields
  end

  # Hop 1 carries the baseline session default. The same-named default header
  # is overwritten before hop 2, which is reached through the redirect, and
  # hop 3 follows the second redirect into the app's early-return guard.
  def self.drive_chain(session)
    session.header(APP::TRACKED_HEADER, APP::BASELINE_TAG)
    session.get('/chain/start')

    session.header(APP::TRACKED_HEADER, APP::OVERWRITE_TAG)
    session.follow_redirect! # hop 2: /chain/step-two

    session.follow_redirect! # hop 3: /chain/step-three (early return)
  end
end

describe Rack::Test::RequestRecord, 'request chain recording' do
  include RequestExcerptScenario

  it 'records chain order and keeps the complete internal objects for assertions' do
    app = RequestExcerptScenario::APP.new
    session = Rack::Test::Session.new(app)
    RequestExcerptScenario.drive_chain(session)

    assert_equal 3, session.request_records.size
    assert_equal 3, session.excerpts.size
    assert_equal 3, session.records.size
    assert_equal 3, session.request_excerpts.size

    assert_equal ['/chain/start', '/chain/step-two', '/chain/step-three'],
                 session.request_records.map { |record| record.env['PATH_INFO'] }
    assert_equal [1, 2, 3], session.request_records.map(&:sequence)
    assert_equal session.chain_id, session.last_record.chain_id
    assert_equal [session.chain_id] * 3, session.request_records.map(&:chain_id)

    # The legacy last_* entry points keep pointing at the final hop.
    assert_same session.last_record.request, session.last_request
    assert_same session.last_record.response, session.last_response
    assert_equal 409, session.last_response.status
    assert_equal 3, session.last_excerpt.sequence

    # The internal record is the untrimmed object: the exact env hash the app
    # received plus the original Rack request/response objects remain usable.
    last = session.last_record
    assert_kind_of Rack::Request, last.request
    assert_kind_of Rack::MockResponse, last.response
    assert_same last.env, last.request.env
    assert_equal 'GET', last.request.request_method
    assert_equal '127.0.0.1', last.env['REMOTE_ADDR']
    assert_equal true, last.env['rack.test']
    assert_equal '/chain/step-three', last.env['PATH_INFO']
  end

  it 'binds every same-named header to the hop the app actually received' do
    app = RequestExcerptScenario::APP.new
    session = Rack::Test::Session.new(app)
    RequestExcerptScenario.drive_chain(session)

    expected_tags = [RequestExcerptScenario::APP::BASELINE_TAG, RequestExcerptScenario::APP::OVERWRITE_TAG, RequestExcerptScenario::APP::OVERWRITE_TAG]
    expected_statuses = [302, 302, 409]
    expected_hop_headers = [RequestExcerptScenario::APP::HOP_ONE, RequestExcerptScenario::APP::HOP_TWO_OVERWRITTEN, RequestExcerptScenario::APP::HOP_THREE_EARLY]

    3.times do |index|
      actual = app.requests[index]
      record = session.request_records[index]
      excerpt = session.excerpts[index]
      response_ground_truth = app.responses[index]

      # Ground truth captured inside the in-memory app.
      assert_equal "/chain/#{%w[start step-two step-three][index]}", actual[:path]
      assert_equal expected_tags[index], actual[:tag]

      # Internal record is exactly the environment the app received.
      assert_equal expected_tags[index], record.env[RequestExcerptScenario::APP::TRACKED_ENV_KEY]
      assert_equal expected_statuses[index], record.response.status

      # Public excerpt projects the same frozen actual value.
      assert_equal expected_tags[index], excerpt.request_header(RequestExcerptScenario::APP::TRACKED_HEADER).value
      assert_equal expected_tags[index], excerpt.request_headers[RequestExcerptScenario::APP::TRACKED_HEADER].value
      assert_equal expected_statuses[index], excerpt.status

      # Response headers: app-generated ground truth, internal response object,
      # and public excerpt all agree per hop (Rack stores lower-case keys).
      assert_equal expected_hop_headers[index], response_ground_truth[:headers]['X-Hop']
      assert_equal expected_hop_headers[index], record.response.headers['x-hop']
      assert_equal expected_hop_headers[index], excerpt.response_header('X-Hop').value
      assert_equal expected_hop_headers[index], excerpt.response_headers['X-Hop'].value

      # The app-side captured canonical header map matches the projection.
      assert_equal expected_tags[index], actual[:headers][RequestExcerptScenario::APP::TRACKED_HEADER]
    end

    # Same-named fields must not bleed across records after later hops overwrite
    # them (request default and response X-Hop overwrite).
    assert_equal expected_tags, app.requests.map { |request_snapshot| request_snapshot[:tag] }
    assert_equal expected_hop_headers,
                 app.responses.map { |response_snapshot| response_snapshot[:headers]['X-Hop'] }
    assert_equal RequestExcerptScenario::APP::HOP_ONE, session.excerpts[0].response_header('X-Hop').value
    assert_equal RequestExcerptScenario::APP::HOP_TWO_OVERWRITTEN, session.excerpts[1].response_header('X-Hop').value
    assert_equal RequestExcerptScenario::APP::HOP_THREE_EARLY, session.excerpts[2].response_header('X-Hop').value

    # Hop 2 is where the same-name response header is overwritten inside the
    # app while producing that hop's response: the shared base value is
    # replaced before the headers leave the app.
    hop_two_response = app.responses[1][:headers]
    assert_equal RequestExcerptScenario::APP::HOP_TWO_BASE, Rack::Test::RequestChainApp::HOP_TWO_BASE
    refute_equal RequestExcerptScenario::APP::HOP_TWO_BASE, hop_two_response['X-Hop']
    assert_equal RequestExcerptScenario::APP::HOP_TWO_OVERWRITTEN, hop_two_response['X-Hop']
  end

  it 'keeps old excerpts frozen after the current session default header changes' do
    app = RequestExcerptScenario::APP.new
    session = Rack::Test::Session.new(app)
    RequestExcerptScenario.drive_chain(session)

    report_before = session.report.to_json
    excerpt_fields_before = session.excerpts[0].fields

    # Change the CURRENT session default after the chain was recorded.
    session.header(RequestExcerptScenario::APP::TRACKED_HEADER, RequestExcerptScenario::APP::MUTATED_TAG)
    session.excerpt_fields = RequestExcerptScenario.release_fields

    # The already-recorded debug objects and their field list do not move.
    assert_equal RequestExcerptScenario::APP::BASELINE_TAG,
                 session.excerpts[0].request_header(RequestExcerptScenario::APP::TRACKED_HEADER).value
    assert_equal RequestExcerptScenario::APP::OVERWRITE_TAG,
                 session.excerpts[1].request_header(RequestExcerptScenario::APP::TRACKED_HEADER).value
    assert_equal RequestExcerptScenario::APP::OVERWRITE_TAG,
                 session.excerpts[2].request_header(RequestExcerptScenario::APP::TRACKED_HEADER).value
    assert_same excerpt_fields_before, session.excerpts[0].fields

    # A report regenerated from the frozen excerpts is identical to the one
    # produced before the default-header mutation.
    assert_equal report_before, session.report.to_json
    reparsed = JSON.parse(report_before)
    assert_equal 3, reparsed['excerpts'].size
    assert_equal RequestExcerptScenario::APP::BASELINE_TAG,
                 reparsed['excerpts'][0]['request_headers'][RequestExcerptScenario::APP::TRACKED_HEADER]['value']
    assert_equal RequestExcerptScenario::APP::OVERWRITE_TAG,
                 reparsed['excerpts'][2]['request_headers'][RequestExcerptScenario::APP::TRACKED_HEADER]['value']

    # The mutated default does affect a NEW request to the same app: the guard
    # no longer sees the overwrite value, so step three completes instead of
    # returning early. This fourth hop is bound to the new default.
    follow_up = session.get('/chain/step-three')
    assert_equal 4, session.request_records.size
    assert_equal RequestExcerptScenario::APP::MUTATED_TAG, app.requests[3][:tag]
    assert_equal 200, follow_up.status
    assert_equal 'completed', follow_up['X-Decision']
    assert_equal RequestExcerptScenario::APP::HOP_THREE_COMPLETE, session.last_excerpt.response_header('X-Hop').value

    # The original three excerpts remain untouched by the fourth hop.
    assert_equal 3, session.excerpts[0..2].size
    assert_equal RequestExcerptScenario::APP::BASELINE_TAG,
                 session.excerpts[0].request_header(RequestExcerptScenario::APP::TRACKED_HEADER).value
  end
end

describe Rack::Test::RequestReport, 'shared field list and delivery states' do
  include RequestExcerptScenario

  it 'uses one field list for the debug object and the report structure' do
    app = RequestExcerptScenario::APP.new
    session = Rack::Test::Session.new(app, excerpt_fields: RequestExcerptScenario.release_fields)
    RequestExcerptScenario.drive_chain(session)

    report = session.report.to_h
    first_excerpt = session.excerpts[0]
    middle_excerpt = session.excerpts[1]

    expected_field_names = RequestExcerptScenario.release_fields.map(&:name)
    assert_equal expected_field_names, first_excerpt.fields.map(&:name)
    assert_equal expected_field_names, report['field_list'].map { |field| field['name'].to_sym }

    # Direct debug hash and JSON report walk the same ordered field list.
    assert_equal first_excerpt.to_h.keys.map(&:to_s), first_excerpt.to_report.keys
    assert_equal middle_excerpt.to_report.keys.map(&:to_sym), middle_excerpt.fields.map(&:name)
    assert_equal first_excerpt.to_report['sequence'], report['excerpts'][0]['sequence']
  end

  it 'distinguishes a field not delivered at that stage from an empty value' do
    app = RequestExcerptScenario::APP.new
    session = Rack::Test::Session.new(app, excerpt_fields: RequestExcerptScenario.release_fields)
    RequestExcerptScenario.drive_chain(session)

    report = JSON.parse(session.report.to_json)
    hops = report['excerpts']

    # Tracked request header is delivered on every hop with the hop-bound value.
    assert_equal 'delivered', hops[0]['x_regression_tag']['state']
    assert_equal RequestExcerptScenario::APP::BASELINE_TAG, hops[0]['x_regression_tag']['value']
    assert_equal RequestExcerptScenario::APP::OVERWRITE_TAG, hops[1]['x_regression_tag']['value']
    assert_equal RequestExcerptScenario::APP::OVERWRITE_TAG, hops[2]['x_regression_tag']['value']

    # Location is delivered by the two redirect hops but not by the early
    # 409 response of hop 3.
    assert_equal 'delivered', hops[0]['location']['state']
    assert_equal '/chain/step-two', hops[0]['location']['value']
    assert_equal 'delivered', hops[1]['location']['state']
    assert_equal '/chain/step-three', hops[1]['location']['value']
    assert_equal 'not_delivered', hops[2]['location']['state']
    assert_equal false, hops[2]['location']['delivered']
    assert_nil hops[2]['location']['value']

    # X-Empty is delivered on hop 2 with an explicit empty string: it must be
    # reported as delivered-with-empty, never as not-delivered.
    empty_row = hops[1]['x_empty']
    assert_equal 'delivered', empty_row['state']
    assert_equal true, empty_row['delivered']
    assert_equal '', empty_row['value']

    # X-Optional is present on hop 1, omitted by hop 2, and omitted again by
    # the early-return hop 3.
    assert_equal 'optional-at-hop-one', hops[0]['x_optional']['value']
    assert_equal 'delivered', hops[0]['x_optional']['state']
    assert_equal 'not_delivered', hops[1]['x_optional']['state']
    assert_equal 'not_delivered', hops[2]['x_optional']['state']

    # The generic header bundles carry the same delivery-aware rows, including
    # the empty value rather than dropping it.
    bundle_empty = hops[1]['response_headers']['X-Empty']
    assert_equal 'delivered', bundle_empty['state']
    assert_equal '', bundle_empty['value']
    # The early-return hop simply has no Location header in its bundle; the
    # declared named field above carries the explicit not_delivered state.
    refute hops[2]['response_headers'].key?('Location')
    refute hops[2]['response_headers'].key?('X-Optional')

    # The debug objects expose the same distinction through RecordedField.
    empty_field = session.excerpts[1].x_empty
    assert_kind_of Rack::Test::RecordedField, empty_field
    assert empty_field.delivered?
    assert empty_field.empty?
    refute empty_field.not_delivered?

    missing_location = session.excerpts[2].location
    assert_kind_of Rack::Test::RecordedField, missing_location
    assert missing_location.not_delivered?
    refute missing_location.delivered?
    refute missing_location.empty?
    assert_nil missing_location.value

    missing_optional = session.excerpts[2].x_optional
    assert missing_optional.not_delivered?
    refute missing_optional.empty?

    # The whole report is JSON-safe and keeps three ordered hops.
    assert_equal 3, report['excerpts'].size
    JSON.generate(report)
  end
end

describe Rack::Test::Methods, 'recording delegation' do
  it 'delegates the public and internal recording entry points to the current session' do
    host_class = Class.new do
      include Rack::Test::Methods

      def app
        Rack::Test::RequestChainApp.new
      end
    end
    host = host_class.new

    host.header(Rack::Test::RequestChainApp::TRACKED_HEADER,
                Rack::Test::RequestChainApp::BASELINE_TAG)
    host.get('/chain/start')

    assert_equal 1, host.records.size
    assert_equal 1, host.request_records.size
    assert_equal 1, host.excerpts.size
    assert_equal 1, host.request_excerpts.size
    assert_equal 1, host.last_record.sequence
    assert_equal 1, host.last_excerpt.sequence
    assert_kind_of Rack::Test::RequestReport, host.report
    assert_kind_of Rack::Test::RequestReport, host.request_report
    assert_equal 302, host.last_response.status
    assert_same host.last_record.response, host.last_response
  end
end

describe Rack::Test::RecordedField, 'header delivery semantics' do
  it 'keeps delivered-empty and not-delivered as distinct states' do
    empty = Rack::Test::RecordedField.new('X-Empty', '', stage: :response)
    assert_equal Rack::Test::RecordedField::DELIVERED, empty.state
    assert empty.delivered?
    assert empty.empty?

    absent = Rack::Test::RecordedField.new(
      'X-Missing', nil, stage: :response, state: Rack::Test::RecordedField::NOT_DELIVERED
    )
    assert absent.not_delivered?
    refute absent.empty?
    assert_equal(
      { 'name' => 'X-Missing', 'stage' => 'response', 'state' => 'not_delivered',
        'delivered' => false, 'value' => nil },
      absent.to_h
    )
  end

  it 'canonicalizes request CGI and response HTTP header spellings together' do
    assert_equal 'X-Regression-Tag', Rack::Test.canonical_header_name('HTTP_X_REGRESSION_TAG')
    assert_equal 'X-Regression-Tag', Rack::Test.canonical_header_name('x-regression-tag')
    assert_equal 'X-Regression-Tag', Rack::Test.canonical_header_name('X-Regression-Tag')
    assert_equal 'Content-Type', Rack::Test.canonical_header_name('CONTENT_TYPE')
    assert_equal 'Content-Length', Rack::Test.canonical_header_name('CONTENT_LENGTH')
    assert_equal 'Set-Cookie', Rack::Test.canonical_header_name('set-cookie')
  end
end
