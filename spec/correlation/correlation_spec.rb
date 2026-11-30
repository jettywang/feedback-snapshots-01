# frozen_string_literal: true

require 'stringio'
require 'logger'
require 'active_support'
require 'active_support/notifications'
require 'lograge'
require 'lograge/formatters/key_value'

describe Lograge::Correlation do
  let(:evidence) { [] }
  let(:sink) { ->(record) { evidence << record } }
  let(:log_output) { StringIO.new }
  let(:logger) do
    Logger.new(log_output).tap { |log| log.formatter = ->(_, _, _, msg) { msg } }
  end

  # A minimal Lograge subscriber standing in for the controller/cable ones.
  let(:subscriber) do
    Class.new(Lograge::LogSubscribers::Base) do
      def initial_data(payload)
        { method: payload[:method], path: payload[:path] }
      end
    end.new
  end

  before do
    Lograge.logger = logger
    Lograge.formatter = Lograge::Formatters::KeyValue.new
    Lograge.ignore_nothing
    described_class.configure(enabled: true, id_generator: -> { SecureRandom.uuid }, sink: sink)
  end

  after do
    described_class.reset!
    Lograge.ignore_nothing
    RequestStore.clear!
  end

  def process_action(method: 'POST', path: '/approvals')
    event = ActiveSupport::Notifications::Event.new(
      'process_action.action_controller',
      Time.now, Time.now, 1, method: method, path: path, status: 200
    )
    subscriber.send(:process_main_event, event)
  end

  def full_request(method: 'POST', path: '/approvals')
    ActiveSupport::Notifications.instrument('start_processing.action_controller') do
      ActiveSupport::Notifications.instrument('sql.active_record') do
        ActiveSupport::Notifications.instrument('render_template.action_view') { }
      end
      process_action(method: method, path: path)
    end
  end

  describe '.enabled? / .reset!' do
    it 'is enabled after configuration' do
      expect(described_class.enabled?).to be(true)
    end

    it 'removes its subscription and state on reset' do
      described_class.reset!
      expect(described_class.enabled?).to be(false)
      expect(described_class.subscriber).to be_nil
      expect(RequestStore.store).to be_empty
    end
  end

  describe 'evidence contents' do
    it 'stores only category, source, sequence and the correlation id, never payload data' do
      full_request

      confirmed = evidence.select { |record| record[:confirmed] }
      expect(confirmed.map { |record| record[:category] }).to eq(
        # start_processing is recorded when it begins; the rest finish in
        # innermost-first order, with the terminal event last.
        %w[start_processing render_template sql process_action]
      )
      expect(confirmed.map { |record| record[:source] }.uniq).to match_array(
        %w[action_controller action_view active_record]
      )
      expect(confirmed.first.keys).to match_array(
        %i[correlation_id confirmed sequence category source]
      )
      expect(evidence.map(&:keys).flatten).not_to include(:payload, :params, :sql)
    end

    it 'numbers confirmed evidence sequentially within one processing' do
      full_request

      sequences = evidence.select { |r| r[:confirmed] }.map { |r| r[:sequence] }
      expect(sequences).to eq((1..4).to_a)
    end
  end

  describe 'correlation with the compact log line' do
    it 'annotates the single line with the same correlation id as the evidence' do
      full_request

      line = log_output.string
      cid = evidence.first[:correlation_id]
      expect(line).to include("correlation_id=#{cid}")
      expect(evidence.select { |r| r[:confirmed] }.map { |r| r[:correlation_id] }.uniq).to eq([cid])
    end

    it 'keeps the original minimal fields alongside the single correlation field' do
      full_request

      line = log_output.string
      expect(line).to include('method=POST').and include('path=/approvals')
      expect(line).to include('status=200')
      expect(line.scan('correlation_id=').size).to eq(1)
    end
  end

  describe 'separate processings' do
    it 'assigns distinct correlation ids to separate requests' do
      full_request(path: '/approvals/1')
      full_request(path: '/approvals/2')

      ids = evidence.select { |r| r[:confirmed] }.map { |r| r[:correlation_id] }.uniq
      expect(ids.size).to eq(2)
      expect(log_output.string.scan('correlation_id=').size).to eq(2)
    end
  end

  describe 'Action Cable events' do
    let(:cable_subscriber) { Lograge::LogSubscribers::ActionCable.new }

    it 'records a connect event once even though it is both boundary and terminal' do
      event = ActiveSupport::Notifications::Event.new(
        'connect.action_cable', Time.now, Time.now, 1,
        connection_class: 'ApplicationCable::Connection', action: 'connect', data: {}
      )

      ActiveSupport::Notifications.instrument('connect.action_cable') do
        cable_subscriber.connect(event)
      end

      connect_evidence = evidence.select { |r| r[:category] == 'connect' }
      expect(connect_evidence.size).to eq(1)
      expect(connect_evidence.first[:confirmed]).to be(true)
      expect(RequestStore.store).to be_empty
    end
  end

  describe 'unconfirmed notifications' do
    it 'marks a notification outside any request boundary as unconfirmed' do
      ActiveSupport::Notifications.instrument('sql.active_record') { }

      expect(evidence.size).to eq(1)
      record = evidence.first
      expect(record[:confirmed]).to be(false)
      expect(record[:correlation_id]).to be_nil
      expect(record[:sequence]).to be_nil
      expect(record[:category]).to eq('sql')
      expect(record[:source]).to eq('active_record')
    end

    it 'defensively opens a context from the terminal event without a boundary' do
      ActiveSupport::Notifications.instrument('sql.active_record') { }
      process_action

      expect(evidence.map { |r| r[:confirmed] }).to eq([false, true])
      expect(evidence.last[:correlation_id]).not_to be_nil
      expect(log_output.string).to include("correlation_id=#{evidence.last[:correlation_id]}")
      expect(RequestStore.store).to be_empty
    end

    it 'never attaches an unconfirmed notification to a later request' do
      ActiveSupport::Notifications.instrument('sql.active_record') { }
      full_request

      unconfirmed = evidence.reject { |r| r[:confirmed] }
      confirmed = evidence.select { |r| r[:confirmed] }
      expect(unconfirmed.size).to eq(1)
      expect(confirmed.map { |r| r[:correlation_id] }.uniq.size).to eq(1)
      expect(confirmed).not_to include(hash_including(category: 'sql', source: 'active_record',
                                                      correlation_id: nil))
    end

    it 'treats a notification on a thread without a boundary as unconfirmed' do
      thread = Thread.new do
        ActiveSupport::Notifications.instrument('sql.active_record') { }
      end
      thread.join

      expect(evidence).to contain_exactly(
        hash_including(confirmed: false, correlation_id: nil,
                       category: 'sql', source: 'active_record')
      )
    end
  end

  describe 'ignored events' do
    before { Lograge.ignore(->(event) { event.name == 'process_action.action_controller' }) }

    it 'discards the open context without emitting evidence or a log line' do
      full_request

      expect(log_output.string).to be_empty
      expect(evidence).to be_empty
      expect(RequestStore.store).to be_empty
    end
  end

  describe 'disabled behaviour' do
    before { described_class.reset! }

    it 'leaves the compact log line untouched and records nothing' do
      process_action

      expect(log_output.string).not_to include('correlation_id')
      expect(evidence).to be_empty
    end
  end

  describe 'custom watched events' do
    before do
      described_class.reset!
      described_class.configure(
        enabled: true,
        sink: sink,
        watched_events: /\.action_controller\z/,
        boundary_events: %w[start_processing.action_controller],
        terminal_events: %w[process_action.action_controller]
      )
    end

    it 'only observes notifications matching the watched pattern' do
      full_request

      sources = evidence.select { |r| r[:confirmed] }.map { |r| r[:source] }.uniq
      expect(sources).to eq(['action_controller'])
    end
  end

  describe '.split_name' do
    it 'splits a namespaced notification into category and source' do
      expect(described_class.send(:split_name, 'process_action.action_controller'))
        .to eq(%w[process_action action_controller])
    end

    it 'uses an unknown source when the name has no namespace' do
      expect(described_class.send(:split_name, 'orphan')).to eq(['orphan', 'unknown'])
    end
  end
end
