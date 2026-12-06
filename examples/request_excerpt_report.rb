# frozen_string_literal: true

# Executable release-regression demonstration for Rack::Test request excerpts.
#
# It drives the in-memory multi-hop app from
# spec/fixtures/request_chain_app.rb, prints the frozen JSON report handed to
# external maintainers, and checks the acceptance invariants:
#
#   * each hop's report agrees with the headers the app actually received and
#     generated, and with the internal complete records;
#   * the same-named header is bound to its own hop across the overwrite;
#   * changing the current session default header after the chain does not
#     rewrite the old excerpts;
#   * the report distinguishes a field not delivered at that stage
#     ("state": 'not_delivered') from a delivered empty value ("value": "").
#
# Run from the repository root with the pinned bundle:
#
#   .feedback/bundle-env exec ruby -Ilib examples/request_excerpt_report.rb

require 'rack/test'
require_relative '../spec/fixtures/request_chain_app'

App = Rack::Test::RequestChainApp

def check(label, condition)
  raise "FAIL: #{label}" unless condition
  puts "PASS #{label}"
end

app = App.new
session = Rack::Test::Session.new(app, excerpt_fields: App.excerpt_fields)

session.header(App::TRACKED_HEADER, App::BASELINE_TAG)
session.get('/chain/start')
session.header(App::TRACKED_HEADER, App::OVERWRITE_TAG)
session.follow_redirect! # hop 2: overwrite of the same-named default header
session.follow_redirect! # hop 3: guard check, early 409 return

report = session.report
puts '--- request excerpt report (JSON) ---'
puts report.pretty_json
puts '--- checks ---'

chain_json = report.to_json
hops = JSON.parse(chain_json)['excerpts']

check('three hops recorded in chain order', hops.map { |hop| hop['sequence'] } == [1, 2, 3])
check('hop paths follow the chain',
      hops.map { |hop| hop['path'] } == ['/chain/start', '/chain/step-two', '/chain/step-three'])
check('hop statuses are 302, 302, early 409', hops.map { |hop| hop['status'] } == [302, 302, 409])

expected_tags = [App::BASELINE_TAG, App::OVERWRITE_TAG, App::OVERWRITE_TAG]
check('public excerpt tags match the environment the app received',
      hops.each_with_index.all? { |hop, index| hop['x_regression_tag']['value'] == expected_tags[index] &&
        app.requests[index][:tag] == expected_tags[index] &&
        session.request_records[index].env[App::TRACKED_ENV_KEY] == expected_tags[index] })

expected_hop_headers = [App::HOP_ONE, App::HOP_TWO_OVERWRITTEN, App::HOP_THREE_EARLY]
check('per-hop X-Hop values match app output, internal record and public excerpt',
      3.times.all? do |index|
        app.responses[index][:headers]['X-Hop'] == expected_hop_headers[index] &&
          session.request_records[index].response.headers['x-hop'] == expected_hop_headers[index] &&
          hops[index]['x_hop']['value'] == expected_hop_headers[index]
      end)

empty_row = hops[1]['x_empty']
check('delivered empty value is reported as delivered with ""',
      empty_row['state'] == 'delivered' && empty_row['delivered'] == true && empty_row['value'] == '')

check('Location is not delivered by the early-return hop 3',
      hops[2]['location']['state'] == 'not_delivered' &&
        hops[2]['location']['delivered'] == false && hops[2]['location']['value'].nil?)

check('X-Optional is delivered on hop 1 but not on hops 2 and 3',
      hops[0]['x_optional']['state'] == 'delivered' &&
        hops[0]['x_optional']['value'] == 'optional-at-hop-one' &&
        hops[1]['x_optional']['state'] == 'not_delivered' &&
        hops[2]['x_optional']['state'] == 'not_delivered')

# Mutate the current session default after the excerpts were frozen.
session.header(App::TRACKED_HEADER, App::MUTATED_TAG)
check('old debug excerpts keep the recorded baseline value',
      session.excerpts[0].request_header(App::TRACKED_HEADER).value == App::BASELINE_TAG)
check('the regenerated chain report is unchanged by the default-header mutation',
      session.report.to_json == chain_json)

# The mutated default reaches a new request and changes the guard branch.
follow_up = session.get('/chain/step-three')
check('the new request sees the mutated default and takes the completed branch',
      app.requests[3][:tag] == App::MUTATED_TAG && follow_up.status == 200)

# The archived report captured before the extra request remains a frozen
# three-hop document even though the live session now has a fourth hop.
check('the archived report stays a frozen three-hop document',
      JSON.parse(chain_json)['excerpts'].size == 3 &&
        JSON.parse(session.report.to_json)['excerpts'].size == 4)

puts 'ALL REQUEST EXCERPT CHECKS PASSED'
