# frozen_string_literal: true

require_relative 'spec_helper'

RSpec.describe 'runtime request-log configuration switching' do
  # The four phases are asserted in the same order the service performs them:
  # native -> dual -> (partial failure) -> lean -> revert, with an in-flight
  # request crossing one of the switches.
  describe 'configuration lifecycle' do
    it 'starts in the native Rails pipeline' do
      response = request
      expect(response.status).to eq(200)
      expect(boot.current.mode).to eq(:native)
      expect(native_sink.lines).not_to be_empty
      expect(native_sink.lines.grep(/Started GET/)).to be_present
      expect(lograge_sink.lines).to be_empty
    end

    it 'publishes dual output: native Rails lines plus one Lograge line' do
      coordinator.publish(mode: :dual)
      reset_sinks!

      response = request('/hello?id=dual')
      expect(response.status).to eq(200)
      expect(boot.current.mode).to eq(:dual)
      expect(native_sink.lines.grep(/Started GET/)).to be_present
      expect(native_sink.lines.grep(/Completed 200/)).to be_present
      expect(lograge_sink.lines.size).to eq(1)
      expect(lograge_sink.lines.last).to include('path=/hello', 'status=200', 'action=hello')
    end

    it 'publishes lean output: only the Lograge line, no native Rails lines' do
      coordinator.publish(mode: :dual)
      coordinator.publish(mode: :lean)
      reset_sinks!

      response = request('/hello?id=lean')
      expect(response.status).to eq(200)
      expect(boot.current.mode).to eq(:lean)
      expect(native_sink.lines).to be_empty
      expect(lograge_sink.lines.size).to eq(1)
      expect(lograge_sink.lines.last).to include('path=/hello', 'status=200')
    end

    it 'reverts to native Rails processing with no Lograge output' do
      coordinator.publish(mode: :dual)
      coordinator.publish(mode: :lean)
      coordinator.revert
      reset_sinks!

      response = request('/hello?id=revert')
      expect(response.status).to eq(200)
      expect(boot.current.mode).to eq(:native)
      expect(native_sink.lines.grep(/Started GET/)).to be_present
      expect(native_sink.lines.grep(/Completed 200/)).to be_present
      expect(lograge_sink.lines).to be_empty
      expect(gating_listeners).to eq(0)
    end
  end

  describe 'partial registration failure' do
    it 'keeps the previously active configuration and leaks no listeners' do
      coordinator.publish(mode: :dual)
      listeners_before = gating_listeners
      generation_before = boot.current.generation

      expect do
        coordinator.publish(mode: :lean, inject_failure_after: 0)
      end.to raise_error(LogRuntime::Manager::PublishFailed) do |error|
        expect(error.failed_step).to eq('attach_lograge_subscriber')
      end

      # The failed publish never became visible.
      expect(boot.current.mode).to eq(:dual)
      expect(boot.current.generation).to eq(generation_before)
      expect(gating_listeners).to eq(listeners_before)

      # The surviving dual configuration keeps serving requests.
      reset_sinks!
      response = request('/hello?id=after-failure')
      expect(response.status).to eq(200)
      expect(native_sink.lines).not_to be_empty
      expect(lograge_sink.lines.size).to eq(1)
    end

    it 'rolls back a failure after the native-silencing step too' do
      coordinator.publish(mode: :lean)
      framework_before = ActiveSupport::Notifications.notifier
                                        .all_listeners_for('process_action.action_controller').size

      # A second lean publish forced to fail on its second step.
      expect do
        coordinator.publish(mode: :lean, inject_failure_after: 1)
      end.to raise_error(LogRuntime::Manager::PublishFailed)

      framework_after = ActiveSupport::Notifications.notifier
                                       .all_listeners_for('process_action.action_controller').size
      expect(framework_after).to eq(framework_before)
      expect(boot.current.mode).to eq(:lean)
    end
  end

  describe 'repeated publishing' do
    it 'does not stack Lograge callbacks' do
      5.times { coordinator.publish(mode: :dual) }
      expect(gating_listeners).to eq(1)

      4.times { |i| coordinator.publish(mode: i.even? ? :lean : :dual) }
      expect(gating_listeners).to eq(1)

      coordinator.revert
      expect(gating_listeners).to eq(0)

      # Reverting again stays clean and native.
      coordinator.revert
      expect(gating_listeners).to eq(0)
      expect(boot.current.mode).to eq(:native)
    end
  end

  describe 'in-flight request crossing a switch' do
    it 'finishes under the snapshot it entered with (dual -> lean)' do
      coordinator.publish(mode: :dual)
      reset_sinks!

      status, native_lines, lograge_lines =
        in_flight_request(-> { coordinator.publish(mode: :lean) })

      expect(status).to eq(200)
      # Entered while dual: native Rails lines survive even though lean is now
      # active, and exactly one Lograge line is emitted — never two lean passes.
      expect(native_lines.grep(/Started GET/)).to be_present
      expect(native_lines.grep(/Completed 200/)).to be_present
      expect(lograge_lines.size).to eq(1)
      expect(boot.current.mode).to eq(:lean)
    end

    it 'keeps lean suppression for a request entered in lean, switched to dual' do
      coordinator.publish(mode: :lean)
      reset_sinks!

      status, native_lines, lograge_lines =
        in_flight_request(-> { coordinator.publish(mode: :dual) })

      expect(status).to eq(200)
      expect(native_lines).to be_empty
      expect(lograge_lines.size).to eq(1)
    end

    it 'keeps native processing for a request entered native, switched lean' do
      reset_sinks!

      status, native_lines, lograge_lines =
        in_flight_request(-> { coordinator.publish(mode: :lean) })

      expect(status).to eq(200)
      expect(native_lines.grep(/Started GET/)).to be_present
      expect(lograge_lines).to be_empty
    end
  end
end
