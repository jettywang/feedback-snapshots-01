# frozen_string_literal: true

require_relative '../spec_helper'
require_relative '../fixtures/side_effect_boundary_app'

describe 'side-effect boundary for a replayed transactional request' do
  def build_app
    events = SideEffectBoundary::EventLog.new
    store = SideEffectBoundary::LedgerStore.new(events)
    app = SideEffectBoundary::RequestRecorder.new(
      SideEffectBoundary::ReplayGate.new(
        SideEffectBoundary::BodyAccessObserver.new(
          SideEffectBoundary::PolicyGuard.new(
            SideEffectBoundary::LedgerApp.new(store, events),
            events
          ),
          events
        ),
        events
      ),
      events
    )
    [app, store, events]
  end

  def replay_post(mode)
    app, store, events = build_app
    session = Rack::Test::Session.new(app)

    initial_response = session.post("/ledger?mode=#{mode}", 'amount=100')
    replayed_response = session.follow_redirect!

    [initial_response, replayed_response, store, events]
  end

  def received_requests(events)
    events.entries.select { |entry| entry.name == :request_received }
  end

  def entry_names_for(events, request_id)
    events.entries.select { |entry| entry.request_id == request_id }.map(&:name)
  end

  it 'drives one method-preserving replay through the same route' do
    initial_response, _, _, events = replay_post('commit')

    initial_response.status.must_equal 307
    initial_response.body.must_be_empty
    initial_response['location'].must_equal '/ledger?mode=commit&replayed=1'

    requests = received_requests(events).map do |entry|
      [entry.request_id, entry.data[:method], entry.data[:path], entry.data[:query]]
    end

    requests.must_equal [
      [1, 'POST', '/ledger', 'mode=commit'],
      [2, 'POST', '/ledger', 'mode=commit&replayed=1']
    ]
  end

  it 'rejects at precheck before body handling, staging, or cleanup' do
    _, response, store, events = replay_post('deny')

    response.status.must_equal 403
    response.body.must_equal '{"decision":"denied","stage":"precheck"}'

    entry_names_for(events, 1).must_equal [
      :request_received,
      :method_preserving_redirect,
      :response_finished
    ]
    entry_names_for(events, 2).must_equal [
      :request_received,
      :precheck,
      :precheck_rejected,
      :response_finished
    ]

    events.names.wont_include :body_read
    events.names.wont_include :body_parsed
    events.names.wont_include :entry_staged
    events.names.wont_include :entry_committed
    events.names.wont_include :staging_cleanup
    store.staged.must_be_empty
    store.committed.must_be_empty
  end

  it 'stages and rolls back the normal business failure after body handling' do
    _, response, store, events = replay_post('rollback')

    response.status.must_equal 403
    response.body.must_equal '{"decision":"denied","stage":"rolled_back"}'

    entry_names_for(events, 1).must_equal [
      :request_received,
      :method_preserving_redirect,
      :response_finished
    ]
    entry_names_for(events, 2).must_equal [
      :request_received,
      :precheck,
      :body_read,
      :body_parsed,
      :entry_staged,
      :business_check_failed,
      :entry_rolled_back,
      :staging_cleanup,
      :response_finished
    ]

    events.entries.select { |entry| entry.name == :body_parsed }.map { |entry| entry.data[:amount] }.must_equal ['100']
    staged = events.entries.find { |entry| entry.name == :entry_staged }
    staged.data.must_equal(id: 'entry-1', amount: 100)
    cleanup = events.entries.find { |entry| entry.name == :staging_cleanup }
    cleanup.data.must_equal(id: 'entry-1')
    events.names.wont_include :entry_committed
    store.staged.must_be_empty
    store.committed.must_be_empty
  end

  it 'keeps the two rejection routes distinguishable even though both stores are empty' do
    _, precheck_response, precheck_store, precheck_events = replay_post('deny')
    _, rollback_response, rollback_store, rollback_events = replay_post('rollback')

    precheck_response.status.must_equal 403
    rollback_response.status.must_equal 403
    precheck_response.body.wont_equal rollback_response.body

    precheck_store.staged.must_be_empty
    precheck_store.committed.must_be_empty
    rollback_store.staged.must_be_empty
    rollback_store.committed.must_be_empty

    precheck_events.names.wont_include :body_read
    precheck_events.names.wont_include :body_parsed
    precheck_events.names.wont_include :entry_staged
    precheck_events.names.wont_include :staging_cleanup

    rollback_events.names.must_include :body_read
    rollback_events.names.must_include :body_parsed
    rollback_events.names.must_include :entry_staged
    rollback_events.names.must_include :entry_rolled_back
    rollback_events.names.must_include :staging_cleanup
  end

  it 'commits after body handling and staging when the business check passes' do
    _, response, store, events = replay_post('commit')

    response.status.must_equal 201
    response.body.must_equal '{"decision":"committed","entry_id":"entry-1"}'

    entry_names_for(events, 1).must_equal [
      :request_received,
      :method_preserving_redirect,
      :response_finished
    ]
    entry_names_for(events, 2).must_equal [
      :request_received,
      :precheck,
      :body_read,
      :body_parsed,
      :entry_staged,
      :business_check_passed,
      :entry_committed,
      :staging_cleanup,
      :response_finished
    ]

    store.staged.must_be_empty
    store.committed.values.map(&:id).must_equal ['entry-1']
    store.committed.values.map(&:amount).must_equal [100]
    store.committed.values.map(&:state).must_equal [:committed]
    cleanup = events.entries.find { |entry| entry.name == :staging_cleanup }
    cleanup.data.must_equal(id: 'entry-1')
  end
end
