# frozen_string_literal: true

require_relative 'helper'

separate_testing do
  require_relative '../lib/rack/events'
end

module Rack
  class TestEvents < Minitest::Test
    class EventMiddleware
      attr_reader :events

      def initialize(events)
        @events = events
      end

      def on_start(req, res)
        events << [self, __method__]
      end

      def on_commit(req, res)
        events << [self, __method__]
      end

      def on_send(req, res)
        events << [self, __method__]
      end

      def on_finish(req, res)
        events << [self, __method__]
      end

      def on_error(req, res, e)
        events << [self, __method__]
      end
    end

    class OutcomeMiddleware
      attr_reader :events

      def initialize(events)
        @events = events
      end

      def on_start(req, res)
        events << [:on_start]
      end

      def on_commit(req, res)
        events << [:on_commit]
      end

      def on_send(req, res)
        events << [:on_send]
      end

      def on_finish(req, res, outcome = nil)
        events << [:on_finish, outcome, res&.terminal_state]
      end

      def on_error(req, res, e)
        events << [:on_error, e.class]
      end
    end

    class StateReaderMiddleware
      attr_reader :states

      def initialize
        @states = []
      end

      def on_start(req, res); end
      def on_commit(req, res); end
      def on_send(req, res); end
      def on_finish(req, res)
        states << res.terminal_state
      end
      def on_error(req, res, e); end
    end

    def test_events_fire
      events = []
      ret = [200, {}, []]
      app = lambda { |env| events << [app, :call]; ret }
      se = EventMiddleware.new events
      e = Events.new app, [se]
      triple = e.call({})
      response_body = []
      triple[2].each { |x| response_body << x }
      triple[2].close
      triple[2] = response_body
      assert_equal ret, triple
      assert_equal [[se, :on_start],
                    [app, :call],
                    [se, :on_commit],
                    [se, :on_send],
                    [se, :on_finish],
      ], events
    end

    def test_send_and_finish_are_not_run_until_body_is_sent
      events = []
      ret = [200, {}, []]
      app = lambda { |env| events << [app, :call]; ret }
      se = EventMiddleware.new events
      e = Events.new app, [se]
      e.call({})
      assert_equal [[se, :on_start],
                    [app, :call],
                    [se, :on_commit],
      ], events
    end

    def test_send_is_called_on_each
      events = []
      ret = [200, {}, []]
      app = lambda { |env| events << [app, :call]; ret }
      se = EventMiddleware.new events
      e = Events.new app, [se]
      triple = e.call({})
      triple[2].each { |x| }
      assert_equal [[se, :on_start],
                    [app, :call],
                    [se, :on_commit],
                    [se, :on_send],
      ], events
    end

    def test_send_is_called_on_call
      events = []
      ret = [200, {}, lambda { |stream| stream.close }]
      app = lambda { |env| events << [app, :call]; ret }
      se = EventMiddleware.new events
      e = Events.new app, [se]
      triple = e.call({})
      triple[2].call(StringIO.new)
      assert_equal [[se, :on_start],
                    [app, :call],
                    [se, :on_commit],
                    [se, :on_send],
      ], events
    end

    def test_finish_is_called_on_close
      events = []
      ret = [200, {}, []]
      app = lambda { |env| events << [app, :call]; ret }
      se = EventMiddleware.new events
      e = Events.new app, [se]
      triple = e.call({})
      triple[2].each { |x| }
      triple[2].close
      assert_equal [[se, :on_start],
                    [app, :call],
                    [se, :on_commit],
                    [se, :on_send],
                    [se, :on_finish],
      ], events
    end

    def test_finish_is_called_in_reverse_order
      events = []
      ret = [200, {}, []]
      app = lambda { |env| events << [app, :call]; ret }
      se1 = EventMiddleware.new events
      se2 = EventMiddleware.new events
      se3 = EventMiddleware.new events

      e = Events.new app, [se1, se2, se3]
      triple = e.call({})
      triple[2].each { |x| }
      triple[2].close

      groups = events.group_by { |x| x.last }
      assert_equal groups[:on_start].map(&:first), groups[:on_finish].map(&:first).reverse
      assert_equal groups[:on_commit].map(&:first), groups[:on_finish].map(&:first)
      assert_equal groups[:on_send].map(&:first), groups[:on_finish].map(&:first)
    end

    def test_finish_is_called_if_there_is_an_exception
      events = []
      app = lambda { |env| raise }
      se = EventMiddleware.new events
      e = Events.new app, [se]
      assert_raises(RuntimeError) do
        e.call({})
      end
      assert_equal [[se, :on_start],
                    [se, :on_error],
                    [se, :on_finish],
      ], events
    end

    def test_evented_body_proxy_respond_to_each_matches_body
      app = lambda { |env| [200, {}, lambda { |stream| stream.close }] }
      e = Events.new app, []
      triple = e.call({})
      refute triple[2].respond_to?(:each)
    end

    def test_evented_body_proxy_respond_to_other_methods
      app = lambda { |env| [200, {}, []] }
      e = Events.new app, []
      triple = e.call({})
      assert triple[2].respond_to?(:close)
      refute triple[2].respond_to?(:nonexistent_method)
    end

    def test_finish_reports_complete_outcome_after_body_is_fully_sent
      events = []
      app = lambda { |env| [200, {}, %w[alpha beta gamma]] }
      e = Events.new app, [OutcomeMiddleware.new(events)]
      triple = e.call({})
      triple[2].each { |_chunk| }
      triple[2].close
      assert_equal [
        [:on_start],
        [:on_commit],
        [:on_send],
        [:on_finish, Rack::BodyProxy::TERMINAL_COMPLETE, :complete],
      ], events
      assert triple[2].terminal_complete?
    end

    def test_finish_reports_aborted_outcome_when_iteration_fails
      events = []
      body = Class.new {
        def each
          5.times { |index| yield "chunk#{index}" }
        end

        def close
        end
      }.new
      app = lambda { |env| [200, {}, body] }
      e = Events.new app, [OutcomeMiddleware.new(events)]
      triple = e.call({})
      assert_raises(RuntimeError) do
        triple[2].each { |chunk| raise "broken pipe" if chunk == "chunk2" }
      end
      triple[2].close
      triple[2].close

      finishes = events.select { |event| event.first == :on_finish }
      assert_equal [[:on_finish, Rack::BodyProxy::TERMINAL_ABORTED, :aborted]], finishes
      assert_equal 1, finishes.size
      assert triple[2].terminal_aborted?
    end

    def test_finish_reports_aborted_outcome_when_closed_before_iteration
      events = []
      app = lambda { |env| [200, {}, ["never read"]] }
      e = Events.new app, [OutcomeMiddleware.new(events)]
      triple = e.call({})
      triple[2].close
      assert_equal [:on_finish, :aborted, :aborted], events.last
    end

    def test_legacy_two_argument_handler_keeps_classic_call
      handler = EventMiddleware.new([])
      app = lambda { |env| [200, {}, ["ok"]] }
      e = Events.new app, [handler]
      triple = e.call({})
      triple[2].each { }
      triple[2].close
      assert_equal [[handler, :on_start],
                    [handler, :on_commit],
                    [handler, :on_send],
                    [handler, :on_finish]], handler.events
    end

    def test_two_argument_handler_can_read_terminal_state_from_response
      reader = StateReaderMiddleware.new
      app = lambda { |env| [200, {}, ["ok"]] }
      e = Events.new app, [reader]
      triple = e.call({})
      triple[2].each { }
      triple[2].close
      assert_equal [:complete], reader.states
    end

    def test_exception_path_reports_error_outcome_once
      events = []
      app = lambda { |env| raise "boom" }
      e = Events.new app, [OutcomeMiddleware.new(events)]
      assert_raises(RuntimeError) { e.call({}) }
      assert_equal [
        [:on_start],
        [:on_error, RuntimeError],
        [:on_finish, :error, nil],
      ], events
    end
  end
end
