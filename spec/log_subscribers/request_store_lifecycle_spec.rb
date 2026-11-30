# frozen_string_literal: true

require 'lograge/log_subscribers/action_controller'
require 'active_support'
require 'active_support/notifications'
require 'active_support/core_ext/string'
require 'action_dispatch'
require 'logger'

describe 'Lograge request data lifecycle' do
  let(:log_output) { StringIO.new }
  let(:logger) do
    Logger.new(log_output).tap { |logger| logger.formatter = ->(_, _, _, msg) { msg } }
  end

  let(:subscriber) { Lograge::LogSubscribers::ActionController.new }

  let(:event) do
    ActiveSupport::Notifications::Event.new(
      'process_action.action_controller',
      Time.now,
      Time.now,
      2,
      status: 200,
      controller: 'HomeController',
      action: 'index',
      format: 'application/json',
      method: 'GET',
      path: '/home?foo=bar',
      params: { 'foo' => 'bar' },
      db_runtime: 0.02,
      view_runtime: 0.01
    )
  end

  let(:redirect_event) do
    ActiveSupport::Notifications::Event.new(
      'redirect_to.action_controller',
      Time.now,
      Time.now,
      1,
      location: 'http://example.com/login?token=secret',
      status: 302
    )
  end

  let(:unpermitted_event) do
    ActiveSupport::Notifications::Event.new(
      'unpermitted_parameters.action_controller',
      Time.now,
      Time.now,
      1,
      keys: %w[password ssn]
    )
  end

  before do
    Lograge.logger = logger
    Lograge.formatter = Lograge::Formatters::KeyValue.new
    Lograge.ignore_nothing
    ::RequestStore.clear!
  end

  after do
    ::RequestStore.clear!
    Lograge.ignore_nothing
    Lograge.custom_options = nil
    Lograge.before_format = nil
  end

  def audit_events
    events = []
    subscription = ActiveSupport::Notifications.subscribe('scrub_request_store.lograge') do |*args|
      events << ActiveSupport::Notifications::Event.new(*args)
    end
    yield
    events
  ensure
    ActiveSupport::Notifications.unsubscribe(subscription)
  end

  describe 'normal request with a redirect and unpermitted parameters' do
    it 'holds the fragments only while processing and scrubs them afterwards' do
      audits = audit_events do
        subscriber.redirect_to(redirect_event)
        subscriber.unpermitted_parameters(unpermitted_event)

        expect(Lograge::RequestStore.keys).to match_array(%i[lograge_location lograge_unpermitted_params])
        expect(Lograge::RequestStore[:lograge_location]).to eq('http://example.com/login?token=secret')

        subscriber.process_action(event)
      end

      expect(Lograge::RequestStore).to be_empty
      expect(Lograge::RequestStore[:lograge_location]).to be_nil
      expect(Lograge::RequestStore[:lograge_unpermitted_params]).to be_nil

      expect(audits.size).to eq(1)
      expect(audits.first.payload).to include(
        reason: :completed,
        event: 'process_action.action_controller',
        keys: %i[lograge_location lograge_unpermitted_params]
      )
      # The audit trail records key names only, never request values.
      expect(audits.first.payload).not_to include(:secret, :password, :ssn)
    end

    it 'keeps only the permitted summary in the log line' do
      subscriber.redirect_to(redirect_event)
      subscriber.unpermitted_parameters(unpermitted_event)
      subscriber.process_action(event)

      line = log_output.string
      expect(line).to include('location=http://example.com/login')
      expect(line).to include('unpermitted_params=["password", "ssn"]')
      expect(line).not_to include('token=secret')
      expect(line).not_to include('?foo=bar')
    end
  end

  describe 'a second normal request following the first' do
    it 'starts with no leftover fragments and scrubs again when done' do
      subscriber.redirect_to(redirect_event)
      subscriber.process_action(event)
      expect(Lograge::RequestStore).to be_empty

      audits = audit_events { subscriber.process_action(event) }

      expect(Lograge::RequestStore).to be_empty
      expect(audits.size).to eq(1)
      expect(audits.first.payload).to include(reason: :completed, keys: [])
      expect(log_output.string.scan('method=GET').size).to eq(2)
    end
  end

  describe 'an interrupted request' do
    context 'when formatting raises halfway through the callback' do
      before do
        Lograge.formatter = ->(_data) { raise 'formatter blew up' }
      end

      it 'scrubs the fragments, re-raises, and reports the error reason' do
        audits = audit_events do
          subscriber.redirect_to(redirect_event)
          subscriber.unpermitted_parameters(unpermitted_event)

          expect { subscriber.process_action(event) }.to raise_error('formatter blew up')
        end

        expect(Lograge::RequestStore).to be_empty
        expect(audits.size).to eq(1)
        expect(audits.first.payload).to include(
          reason: :error,
          event: 'process_action.action_controller',
          keys: %i[lograge_location lograge_unpermitted_params]
        )
      end
    end

    context 'when the event is ignored and never reaches the formatter' do
      before do
        Lograge.ignore(->(evt) { evt.payload[:action] == 'index' })
      end

      it 'still scrubs fragments collected earlier in the request' do
        audits = audit_events do
          subscriber.redirect_to(redirect_event)
          expect { subscriber.process_action(event) }.not_to raise_error
        end

        expect(log_output.string).to be_blank
        expect(Lograge::RequestStore).to be_empty
        expect(audits.size).to eq(1)
        expect(audits.first.payload).to include(
          reason: :ignored,
          event: 'process_action.action_controller',
          keys: [:lograge_location]
        )
      end
    end
  end

  describe 'coexistence with application-owned request data' do
    it 'never reads, clears or overwrites keys outside the Lograge namespace' do
      ::RequestStore.store[:app_owned] = 'retain me'

      subscriber.redirect_to(redirect_event)
      subscriber.process_action(event)

      expect(::RequestStore.store[:app_owned]).to eq('retain me')
      expect(::RequestStore.store[:lograge_location]).to be_nil
      expect(Lograge::RequestStore).to be_empty
    end

    it 'rejects keys that are not on the explicit permit list' do
      expect { Lograge::RequestStore[:not_allowed] = 'x' }.to raise_error(ArgumentError)
      expect { Lograge::RequestStore[:not_allowed] }.to raise_error(ArgumentError)
    end
  end
end
